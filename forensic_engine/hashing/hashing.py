import hashlib
from pathlib import Path


def calculate_sha256(file_path: str) -> str:
    """
    Calculate the SHA-256 hash of a file.

    The file is read in chunks so that large forensic
    evidence files do not need to be loaded entirely
    into memory.
    """

    sha256 = hashlib.sha256()

    file = Path(file_path)

    if not file.exists():
        raise FileNotFoundError(
            f"Evidence file not found: {file_path}"
        )

    with file.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            sha256.update(chunk)

    return sha256.hexdigest()