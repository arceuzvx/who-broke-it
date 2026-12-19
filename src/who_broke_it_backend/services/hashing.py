"""SHA-256 hashing utilities for evidence integrity verification."""

import hashlib
import hmac
from typing import BinaryIO


def compute_sha256(content: bytes) -> str:
    """
    Compute SHA-256 hash of bytes content.

    Args:
        content: Raw bytes to hash

    Returns:
        Hexadecimal SHA-256 hash string (64 characters)
    """
    return hashlib.sha256(content).hexdigest()


def compute_sha256_from_file(file_obj: BinaryIO) -> str:
    """
    Compute SHA-256 hash of a file object.

    Reads the file in chunks to handle large files efficiently.
    The file position is reset to the beginning after hashing.

    Args:
        file_obj: File-like object opened in binary mode

    Returns:
        Hexadecimal SHA-256 hash string (64 characters)
    """
    sha256_hash = hashlib.sha256()

    # Read in 8KB chunks
    for chunk in iter(lambda: file_obj.read(8192), b""):
        sha256_hash.update(chunk)

    # Reset file position
    file_obj.seek(0)

    return sha256_hash.hexdigest()


def compute_sha256_from_string(content: str) -> str:
    """
    Compute SHA-256 hash of a string.

    Args:
        content: String to hash (encoded as UTF-8)

    Returns:
        Hexadecimal SHA-256 hash string (64 characters)
    """
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def verify_hash(content: bytes, expected_hash: str) -> bool:
    """
    Verify that content matches an expected SHA-256 hash.

    Args:
        content: Raw bytes to verify
        expected_hash: Expected SHA-256 hash (hexadecimal string)

    Returns:
        True if hash matches, False otherwise
    """
    actual_hash = compute_sha256(content)
    # Use constant-time comparison to prevent timing attacks
    return hmac.compare_digest(actual_hash, expected_hash)
