
import csv
import io
import os
import shutil
import subprocess
import tempfile
import threading
import time
import warnings

from pathlib import Path

from fastapi import (
    APIRouter,
    Depends,
    File,
    UploadFile,
    HTTPException
)

from PIL import (
    Image,
    ImageOps,
    ImageFilter,
    UnidentifiedImageError
)

from app.api.auth import get_current_user


router = APIRouter(
    prefix="/api/assistant",
    tags=["Screenshot OCR"],
    dependencies=[Depends(get_current_user)]
)

OCR_LOCK = threading.BoundedSemaphore(1)

MAX_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 12000000
TARGET_WIDTH = 1800
MIN_CONFIDENCE = 60
TOTAL_TIMEOUT = 65


def executable():
    configured = os.getenv("TESSERACT_CMD")

    if configured and Path(configured).is_file():
        return configured

    found = shutil.which("tesseract")

    if found:
        return found

    windows_path = (
        r"C:\Program Files\Tesseract-OCR"
        r"\tesseract.exe"
    )

    if Path(windows_path).is_file():
        return windows_path

    return None


def available_languages(exe):
    result = subprocess.run(
        [exe, "--list-langs"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True
    )

    return set(
        result.stdout.strip().splitlines()[1:]
    )


def prepare_images(image):
    image = ImageOps.exif_transpose(image)

    if "A" in image.getbands():
        rgba = image.convert("RGBA")
        background = Image.new(
            "RGBA", rgba.size, "white"
        )
        background.alpha_composite(rgba)
        image = background.convert("RGB")
    else:
        image = image.convert("RGB")

    width, height = image.size

    scale = min(
        max(1, TARGET_WIDTH / width),
        3,
        (MAX_PIXELS / (width * height)) ** 0.5
    )

    if scale != 1:
        image = image.resize(
            (
                max(1, int(width * scale)),
                max(1, int(height * scale))
            ),
            Image.Resampling.LANCZOS
        )

    gray = ImageOps.grayscale(image)

    histogram = gray.histogram()
    pixels = gray.width * gray.height

    average = sum(
        i * count
        for i, count in enumerate(histogram)
    ) / pixels

    if average < 100:
        gray = ImageOps.invert(gray)

    contrast = ImageOps.autocontrast(
        gray, cutoff=1
    )

    sharpened = contrast.filter(
        ImageFilter.UnsharpMask(
            radius=1.5,
            percent=130,
            threshold=3
        )
    )

    # Local adaptive thresholding
    blurred = contrast.filter(
        ImageFilter.BoxBlur(12)
    )

    from PIL import ImageChops

    difference = ImageChops.subtract(
        contrast,
        blurred,
        scale=1,
        offset=128
    )

    binary = difference.point(
        lambda p: 0 if p < 118 else 255
    )

    return [
        ("original", image),
        ("enhanced", sharpened),
        ("adaptive", binary)
    ]


def run_ocr(exe, path, psm, timeout):
    env = os.environ.copy()
    env["OMP_THREAD_LIMIT"] = "2"

    result = subprocess.run(
        [
            exe,
            str(path),
            "stdout",
            "-l", "eng",
            "--oem", "1",
            "--psm", str(psm),
            "-c", "preserve_interword_spaces=1",
            "tsv"
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=True,
        env=env
    )

    reader = csv.DictReader(
        io.StringIO(result.stdout),
        delimiter="\t"
    )

    lines = {}
    weighted_confidence = 0
    total_characters = 0
    recognized_words = 0
    low_confidence_words = 0

    for row in reader:
        word = (row.get("text") or "").strip()

        if not word:
            continue

        try:
            confidence = float(
                row.get("conf", -1)
            )
        except (ValueError, TypeError):
            continue

        if confidence < 0:
            continue

        key = (
            row.get("page_num"),
            row.get("block_num"),
            row.get("par_num"),
            row.get("line_num")
        )

        lines.setdefault(key, []).append(word)

        characters = len(word)

        weighted_confidence += (
            confidence * characters
        )

        total_characters += characters
        recognized_words += 1

        if confidence < 40:
            low_confidence_words += 1

    text = "\n".join(
        " ".join(words)
        for words in lines.values()
    )

    confidence = (
        weighted_confidence / total_characters
        if total_characters else 0
    )

    # Balance confidence with text coverage.
    score = (
        confidence
        + min(total_characters / 30, 15)
        - (
            low_confidence_words
            / max(recognized_words, 1)
        ) * 20
    )

    return {
        "text": text,
        "confidence": round(confidence, 2),
        "word_count": recognized_words,
        "score": score
    }


@router.post("/screenshot")
def scan_screenshot(
    file: UploadFile = File(...)
):
    exe = executable()

    if not exe:
        raise HTTPException(
            503, "OCR engine unavailable."
        )

    if not OCR_LOCK.acquire(blocking=False):
        raise HTTPException(
            429,
            "OCR is busy. Try again shortly."
        )

    try:
        raw = file.file.read(MAX_BYTES + 1)

        if len(raw) > MAX_BYTES:
            raise HTTPException(
                413,
                "Maximum image size is 5 MB."
            )

        languages = available_languages(exe)

        if "eng" not in languages:
            raise HTTPException(
                503,
                "English OCR language data missing."
            )

        with warnings.catch_warnings():
            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(io.BytesIO(raw)) as image:
                if image.format not in {
                    "PNG", "JPEG", "WEBP"
                }:
                    raise HTTPException(
                        415,
                        "Use PNG, JPEG or WEBP."
                    )

                if (
                    image.width * image.height
                    > MAX_PIXELS
                ):
                    raise HTTPException(
                        413,
                        "Image dimensions too large."
                    )

                image.load()
                variants = prepare_images(image)

        candidates = []
        started = time.monotonic()

        with tempfile.TemporaryDirectory() as tmp:
            for name, variant in variants:
                path = Path(tmp) / f"{name}.png"
                variant.save(path)

                # Automatic layout and sparse text.
                for psm in (3, 11):
                    remaining = (
                        TOTAL_TIMEOUT
                        - (time.monotonic() - started)
                    )

                    if remaining < 2:
                        break

                    try:
                        result = run_ocr(
                            exe,
                            path,
                            psm,
                            min(15, remaining)
                        )
                    except (
                        subprocess.TimeoutExpired,
                        subprocess.CalledProcessError
                    ):
                        continue

                    if result["text"].strip():
                        result["method"] = name
                        result["page_mode"] = psm
                        candidates.append(result)

                if (
                    time.monotonic() - started
                    >= TOTAL_TIMEOUT
                ):
                    break

        if not candidates:
            raise HTTPException(
                422,
                "No readable text detected. "
                "Upload a clearer screenshot."
            )

        best = max(
            candidates,
            key=lambda item: item["score"]
        )

        confidence = best["confidence"]
        text = best["text"]

        if confidence < MIN_CONFIDENCE:
            raise HTTPException(
                422,
                f"Unreliable OCR ({confidence:.0f}% "
                "recognition confidence). "
                "Crop the screenshot around the "
                "message and upload a clearer image."
            )

        return {
            "text": text[:3000],
            "truncated": len(text) > 3000,
            "languages": ["eng"],
            "confidence": confidence,
            "word_count": best["word_count"],
            "processing_method": best["method"],
            "page_mode": best["page_mode"],
            "requires_review": True,
            "warning": (
                "Review extracted text before analysis. "
                "OCR confidence does not guarantee "
                "correct recognition."
            )
        }

    except HTTPException:
        raise

    except (
        UnidentifiedImageError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        OSError
    ):
        raise HTTPException(
            400,
            "Invalid or unsupported image."
        )

    except subprocess.TimeoutExpired:
        raise HTTPException(
            504,
            "OCR processing timed out."
        )

    except subprocess.CalledProcessError:
        raise HTTPException(
            503,
            "OCR engine processing failed."
        )

    finally:
        OCR_LOCK.release()
        file.file.close()
