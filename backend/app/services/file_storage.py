import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import UploadFile, HTTPException, status
from app.core.config import settings
from app.core.logging import logger
from app.services.hasher import ForensicHasher

class StorageService:
    @classmethod
    def sanitize_filename(cls, filename: str) -> str:
        # Strip path traversal attempts and special characters
        name = Path(filename).name
        # Keep alphanumeric, dots, underscores, dashes
        cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
        return cleaned or f"memory_dump_{uuid.uuid4().hex[:8]}.raw"

    @classmethod
    def validate_file(cls, filename: str):
        ext = Path(filename).suffix.lower()
        if ext not in settings.ALLOWED_EXTENSIONS:
            allowed = ", ".join(settings.ALLOWED_EXTENSIONS)
            logger.warning(f"File validation rejected: extension '{ext}' not in allowed list: {allowed}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported file extension '{ext}'. MemoryGuard supports: {allowed}",
            )

    @classmethod
    async def save_uploaded_dump(
        cls,
        upload_file: UploadFile,
        case_id: str,
    ) -> dict:
        """
        Saves uploaded file to disk while calculating SHA-256 simultaneously in a streaming fashion.
        Prevents multiple passes over gigabyte-scale memory dumps.
        """
        raw_name = upload_file.filename or "unknown.raw"
        cls.validate_file(raw_name)

        safe_name = cls.sanitize_filename(raw_name)
        case_dir = settings.upload_path / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        destination_path = case_dir / safe_name
        hasher = ForensicHasher.create_hasher()
        total_bytes = 0

        logger.info(f"Receiving forensic dump: {safe_name} (Case ID: {case_id}) -> {destination_path}")

        try:
            with open(destination_path, "wb") as buffer:
                while chunk := await upload_file.read(ForensicHasher.CHUNK_SIZE):
                    total_bytes += len(chunk)
                    if total_bytes > settings.MAX_UPLOAD_SIZE_BYTES:
                        # Clean up partial file on limit violation
                        buffer.close()
                        if destination_path.exists():
                            destination_path.unlink()
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_BYTES // (1024*1024*1024)} GB",
                        )
                    hasher.update(chunk)
                    buffer.write(chunk)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error writing dump file {destination_path}: {str(e)}")
            if destination_path.exists():
                destination_path.unlink()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to securely store memory dump: {str(e)}",
            )

        sha256_hash = hasher.hexdigest().upper()
        logger.info(
            f"Successfully stored dump {safe_name} ({total_bytes} bytes). SHA-256: {sha256_hash}"
        )

        return {
            "file_name": safe_name,
            "file_path": str(destination_path),
            "file_size": total_bytes,
            "sha256_hash": sha256_hash,
            "file_extension": Path(safe_name).suffix.lower(),
        }
