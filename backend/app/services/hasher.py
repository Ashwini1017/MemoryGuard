import hashlib
from pathlib import Path
from typing import BinaryIO

class ForensicHasher:
    """Calculates cryptographic hashes with streaming for large forensic memory dumps."""
    
    CHUNK_SIZE = 1024 * 1024  # 1 MB chunk

    @classmethod
    def calculate_sha256_file(cls, file_path: Path) -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(cls.CHUNK_SIZE):
                sha256.update(chunk)
        return sha256.hexdigest().upper()

    @classmethod
    def calculate_sha256_stream(cls, file_obj: BinaryIO) -> str:
        sha256 = hashlib.sha256()
        file_obj.seek(0)
        while chunk := file_obj.read(cls.CHUNK_SIZE):
            sha256.update(chunk)
        file_obj.seek(0)
        return sha256.hexdigest().upper()

    @classmethod
    def create_hasher(cls):
        """Returns a new SHA-256 hash object for inline streaming updates."""
        return hashlib.sha256()
