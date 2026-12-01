import hashlib
import io
import re
import stat
import zipfile
import unicodedata

from pathlib import PurePosixPath

MAX_BYTES = 10 * 1024 * 1024

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com",
    ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".hta",
    ".msi", ".lnk", ".apk", ".jar",
    ".wsf", ".sh", ".elf"
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".jpg", ".jpeg", ".png",
    ".txt", ".doc", ".docx", ".xls",
    ".xlsx", ".ppt", ".pptx", ".webp"
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm"
}

ZIP_EXTENSIONS = {
    ".zip", ".docx", ".xlsx", ".pptx",
    ".docm", ".xlsm", ".pptm",
    ".apk", ".jar", ".odt", ".ods", ".odp"
}


def clean_name(name):
    name = str(name or "unnamed")
    name = name.replace("\\", "/").split("/")[-1]
    return name[:255]


def extension(name):
    return PurePosixPath(
        unicodedata.normalize("NFKC", name)
        .lower().rstrip(" .")
    ).suffix


def detect_format(data):

    if data.startswith(b"MZ"):
        return "Windows executable header"

    if data.startswith(b"\x7fELF"):
        return "ELF executable"

    if data.startswith(b"%PDF-"):
        return "PDF"

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"

    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"

    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"

    if data.startswith((
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08"
    )):
        return "ZIP container"

    if data.startswith(b"Rar!\x1a\x07"):
        return "RAR archive"

    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"

    if data.startswith(b"\x1f\x8b"):
        return "GZIP archive"

    if data.startswith(
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    ):
        return "OLE compound document"

    if (
        data.startswith(b"RIFF")
        and data[8:12] == b"WEBP"
    ):
        return "WEBP"

    if data.startswith(b"\x4c\x00\x00\x00"
                       b"\x01\x14\x02\x00"):
        return "Windows shortcut header"

    sample = data[:4096]

    try:
        decoded = sample.decode("utf-8")
        if "\x00" not in decoded:
            return "Text or script"
    except UnicodeDecodeError:
        pass

    return "Unknown binary format"


def analyze_file(data, filename):

    if not data:
        raise ValueError("The selected file is empty.")

    if len(data) > MAX_BYTES:
        raise ValueError("Maximum file size is 10 MB.")

    name = clean_name(filename)
    ext = extension(name)
    detected = detect_format(data)

    indicators = []
    archive = None
    limitations = []

    def add(code, points, description):

        if not any(
            item["code"] == code
            for item in indicators
        ):
            indicators.append({
                "code": code,
                "weight": points,
                "description": description
            })

    if ext in EXECUTABLE_EXTENSIONS:
        add(
            "executable_extension", 25,
            "Filename has an executable or script extension."
        )

    if ext in MACRO_EXTENSIONS:
        add(
            "macro_extension", 15,
            "Document format can contain executable macros."
        )

    if detected in {
        "Windows executable header",
        "ELF executable",
        "Windows shortcut header"
    }:
        add(
            "executable_signature", 35,
            "File header indicates executable or shortcut content."
        )

    suffixes = PurePosixPath(
        name.lower()
    ).suffixes

    if (
        len(suffixes) >= 2
        and suffixes[-2] in DOCUMENT_EXTENSIONS
        and ext in EXECUTABLE_EXTENSIONS
    ):
        add(
            "double_extension", 30,
            "A document extension is followed by an executable extension."
        )

    if re.search(
        r"[\u202a-\u202e\u2066-\u2069\u200b]",
        name
    ):
        add(
            "hidden_filename_characters", 20,
            "Filename contains invisible or directional characters."
        )

    expected = {
        ".pdf": {"PDF"},
        ".png": {"PNG"},
        ".jpg": {"JPEG"},
        ".jpeg": {"JPEG"},
        ".gif": {"GIF"},
        ".webp": {"WEBP"},
        ".exe": {"Windows executable header"},
        ".dll": {"Windows executable header"},
        ".lnk": {"Windows shortcut header"},
        ".rar": {"RAR archive"},
        ".7z": {"7-Zip archive"},
        ".gz": {"GZIP archive"},
    }

    for zip_ext in ZIP_EXTENSIONS:
        expected[zip_ext] = {"ZIP container"}

    if ext in expected and detected not in expected[ext]:
        add(
            "signature_mismatch", 30,
            "Filename extension does not match the detected file header."
        )

    if detected == "ZIP container":

        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:

                entries = z.infolist()

                total_size = sum(
                    item.file_size for item in entries
                )

                archive = {
                    "entry_count": len(entries),
                    "declared_uncompressed_bytes": total_size,
                    "entries": [],
                    "metadata_only": True,
                    "truncated": len(entries) > 100
                }

                if len(entries) > 1000:
                    add(
                        "many_entries", 15,
                        "Archive contains more than 1000 entries."
                    )

                if total_size > 100 * 1024 * 1024:
                    add(
                        "large_archive", 25,
                        "Archive declares a large expanded size."
                    )

                for item in entries:

                    member = item.filename.replace("\\", "/")
                    member_ext = extension(member)
                    flags = []

                    if member_ext in EXECUTABLE_EXTENSIONS:
                        flags.append("Executable or script")

                        add(
                            "archive_executable", 25,
                            "Archive contains executable or script filenames."
                        )

                    if (
                        member.startswith("/")
                        or re.match(r"^[A-Za-z]:", member)
                        or ".." in member.split("/")
                    ):
                        flags.append("Unsafe extraction path")

                        add(
                            "archive_path", 35,
                            "Archive contains potentially unsafe extraction paths."
                        )

                    mode = item.external_attr >> 16

                    if stat.S_ISLNK(mode):
                        flags.append("Symbolic link")

                        add(
                            "archive_symlink", 20,
                            "Archive contains symbolic link metadata."
                        )

                    if item.flag_bits & 1:
                        flags.append("Encrypted")

                        add(
                            "archive_encrypted", 10,
                            "Encrypted archive entries cannot be inspected."
                        )

                    if (
                        item.file_size > 1024 * 1024
                        and item.file_size /
                        max(item.compress_size, 1) > 100
                    ):
                        flags.append("High compression ratio")

                        add(
                            "archive_compression", 30,
                            "Archive metadata indicates unusually high compression."
                        )

                    if member.lower().endswith(
                        "vbaproject.bin"
                    ):
                        flags.append("Possible VBA macros")

                        add(
                            "office_macros", 25,
                            "Office container includes a VBA project filename."
                        )

                    if len(archive["entries"]) < 100:
                        archive["entries"].append({
                            "name": member[:250],
                            "size": item.file_size,
                            "flags": flags
                        })

                limitations.append(
                    "ZIP inspection uses metadata only. "
                    "No archive members were extracted or executed."
                )

        except (
            zipfile.BadZipFile,
            ValueError,
            UnicodeError,
            NotImplementedError
        ):
            add(
                "invalid_archive", 15,
                "ZIP header detected but archive metadata could not be read."
            )

    elif detected in {
        "RAR archive",
        "7-Zip archive",
        "GZIP archive",
        "OLE compound document"
    }:
        limitations.append(
            "Internal content inspection is not supported for this format."
        )

    if detected == "Unknown binary format":
        limitations.append(
            "The file format could not be identified."
        )

    score = min(
        100,
        sum(item["weight"] for item in indicators)
    )

    if score >= 60:
        category = "HIGH SUSPICION"
    elif score >= 30:
        category = "MODERATE SUSPICION"
    elif score > 0:
        category = "LOW SUSPICION"
    else:
        category = "NO INDICATORS DETECTED"

    return {
        "engine_version": "1.0",
        "filename": name,
        "size_bytes": len(data),
        "extension": ext or "None",
        "detected_format": detected,
        "risk_score": score,
        "risk_category": category,
        "hashes": {
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha1": hashlib.sha1(
                data, usedforsecurity=False
            ).hexdigest(),
            "md5": hashlib.md5(
                data, usedforsecurity=False
            ).hexdigest()
        },
        "indicators": indicators,
        "archive": archive,
        "limitations": limitations,
        "executed": False,
        "reputation_checked": False,
        "saved_to_history": False,
        "disclaimer": (
            "Static heuristic assessment only. "
            "No antivirus signature database or external "
            "hash reputation service was queried. "
            "A low score does not establish file safety."
        )
    }
