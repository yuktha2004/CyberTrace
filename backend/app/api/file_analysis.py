import threading

from fastapi import (
    APIRouter, Depends, File,
    UploadFile, HTTPException, Response
)

from app.api.auth import get_current_user

from app.services.file_analyzer import (
    analyze_file, MAX_BYTES
)

router = APIRouter(
    prefix="/api/assistant",
    tags=["File Security Scanner"],
    dependencies=[Depends(get_current_user)]
)

SCAN_LOCK = threading.BoundedSemaphore(1)


@router.post("/file-scan")
def scan_file(
    response: Response,
    file: UploadFile = File(...)
):

    if not SCAN_LOCK.acquire(blocking=False):
        file.file.close()
        raise HTTPException(
            429, "File scanner busy. Try again shortly."
        )

    try:
        data = file.file.read(MAX_BYTES + 1)

        if len(data) > MAX_BYTES:
            raise HTTPException(
                413, "Maximum file size is 10 MB."
            )

        if not data:
            raise HTTPException(
                400, "The selected file is empty."
            )

        response.headers["Cache-Control"] = "no-store"

        return analyze_file(
            data,
            file.filename or "unnamed"
        )

    except ValueError as error:
        raise HTTPException(400, str(error))

    finally:
        try:
            file.file.close()
        finally:
            SCAN_LOCK.release()
