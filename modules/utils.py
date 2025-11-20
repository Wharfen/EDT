"""
Utilities Module
Encoding, File I/O, Padding, Compression, Binary Operations
"""
import base64
import os
import zlib
import gzip
import json
from pathlib import Path
from typing import Union, Optional, Literal
import hashlib


# ============================================================================
# BASE ENCODING (Base64, Base32, Hex)
# ============================================================================

def encode_base64(data: bytes) -> str:
    """Standard Base64 encoding"""
    return base64.b64encode(data).decode('utf-8')

def decode_base64(data: str) -> bytes:
    """Standard Base64 decoding"""
    return base64.b64decode(data)

def encode_base64_url(data: bytes) -> str:
    """URL-safe Base64 encoding (no padding)"""
    return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')

def decode_base64_url(data: str) -> bytes:
    """URL-safe Base64 decoding"""
    # Add padding if needed
    padding = 4 - len(data) % 4
    if padding != 4:
        data += '=' * padding
    return base64.urlsafe_b64decode(data)

def encode_base32(data: bytes) -> str:
    """Base32 encoding (more compact than Base64)"""
    return base64.b32encode(data).decode('utf-8')

def decode_base32(data: str) -> bytes:
    """Base32 decoding"""
    return base64.b32decode(data)

def encode_hex(data: bytes) -> str:
    """Hexadecimal encoding"""
    return data.hex()

def decode_hex(data: str) -> bytes:
    """Hexadecimal decoding"""
    return bytes.fromhex(data)


# ============================================================================
# PKCS#7 PADDING
# ============================================================================

def pad_data(data: bytes, block_size: int = 16) -> bytes:
    """
    PKCS#7 padding for block ciphers
    Adds N bytes of value N to make data multiple of block_size
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad_data(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding
    Validates padding before removal
    """
    if not data:
        return data
    
    pad_len = data[-1]
    
    # Validate padding
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")
    
    # Check all padding bytes are correct
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding bytes")
    
    return data[:-pad_len]


# ============================================================================
# FILE I/O (Text, Binary, JSON)
# ============================================================================

def read_file(path: Union[str, Path], encoding: str = "utf-8") -> str:
    """Read text file"""
    return Path(path).read_text(encoding=encoding).strip()

def write_file(path: Union[str, Path], content: Union[str, bytes], encoding: str = "utf-8"):
    """Write text or binary file"""
    path = Path(path)
    
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding=encoding)

def read_binary(path: Union[str, Path]) -> bytes:
    """Read binary file"""
    return Path(path).read_bytes()

def write_binary(path: Union[str, Path], data: bytes):
    """Write binary file"""
    Path(path).write_bytes(data)

def read_json(path: Union[str, Path]) -> dict:
    """Read JSON file"""
    return json.loads(Path(path).read_text())

def write_json(path: Union[str, Path], data: dict, indent: int = 2):
    """Write JSON file with pretty formatting"""
    Path(path).write_text(json.dumps(data, indent=indent))


# ============================================================================
# FILE OPERATIONS (Secure Delete, Backup)
# ============================================================================

def secure_delete(path: Union[str, Path], passes: int = 3):
    """
    Securely delete file by overwriting with random data
    Multiple passes for extra security
    """
    path = Path(path)
    if not path.exists():
        return
    
    size = path.stat().st_size
    
    with open(path, 'ba+', buffering=0) as f:
        for _ in range(passes):
            f.seek(0)
            f.write(os.urandom(size))
    
    path.unlink()

def backup_file(path: Union[str, Path], suffix: str = ".backup") -> str:
    """
    Create backup of file
    Returns backup file path
    """
    path = Path(path)
    backup_path = path.with_suffix(path.suffix + suffix)
    
    # Avoid overwriting existing backups
    counter = 1
    while backup_path.exists():
        backup_path = path.with_suffix(f"{path.suffix}{suffix}.{counter}")
        counter += 1
    
    backup_path.write_bytes(path.read_bytes())
    return str(backup_path)


# ============================================================================
# COMPRESSION (ZLIB, GZIP)
# ============================================================================

def compress_data(data: bytes, method: Literal["zlib", "gzip"] = "zlib", level: int = 6) -> bytes:
    """
    Compress data using zlib or gzip
    Level: 0 (no compression) to 9 (max compression)
    """
    if method == "zlib":
        return zlib.compress(data, level=level)
    elif method == "gzip":
        return gzip.compress(data, compresslevel=level)
    else:
        raise ValueError(f"Unsupported compression method: {method}")

def decompress_data(data: bytes, method: Literal["zlib", "gzip"] = "zlib") -> bytes:
    """Decompress data"""
    if method == "zlib":
        return zlib.decompress(data)
    elif method == "gzip":
        return gzip.decompress(data)
    else:
        raise ValueError(f"Unsupported compression method: {method}")


# ============================================================================
# BINARY UTILITIES
# ============================================================================

def xor_bytes(data: bytes, key: bytes) -> bytes:
    """
    XOR two byte arrays
    Key repeats if shorter than data
    """
    return bytes(a ^ b for a, b in zip(data, (key * (len(data) // len(key) + 1))[:len(data)]))

def split_bytes(data: bytes, chunk_size: int) -> list[bytes]:
    """Split bytes into chunks"""
    return [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]

def bytes_to_bits(data: bytes) -> str:
    """Convert bytes to binary string"""
    return ''.join(format(byte, '08b') for byte in data)

def bits_to_bytes(bits: str) -> bytes:
    """Convert binary string to bytes"""
    # Pad to multiple of 8
    bits = bits + '0' * (8 - len(bits) % 8)
    return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))


# ============================================================================
# STRING UTILITIES
# ============================================================================

def sanitize_filename(filename: str) -> str:
    """
    Remove dangerous characters from filename
    Replace with underscores
    """
    import re
    # Remove path separators and dangerous chars
    filename = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', filename)
    # Remove leading/trailing dots and spaces
    filename = filename.strip('. ')
    return filename or "unnamed"

def format_bytes(size_bytes: int) -> str:
    """Format bytes as human-readable string"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"

def truncate_string(text: str, max_length: int = 50, suffix: str = "...") -> str:
    """Truncate string with ellipsis"""
    if len(text) <= max_length:
        return text
    return text[:max_length - len(suffix)] + suffix


# ============================================================================
# CHECKSUM & INTEGRITY
# ============================================================================

def calculate_checksum(data: bytes, algorithm: str = "sha256") -> str:
    """
    Calculate checksum of data
    Algorithms: md5, sha1, sha256, sha512
    """
    if algorithm == "md5":
        return hashlib.md5(data).hexdigest()
    elif algorithm == "sha1":
        return hashlib.sha1(data).hexdigest()
    elif algorithm == "sha256":
        return hashlib.sha256(data).hexdigest()
    elif algorithm == "sha512":
        return hashlib.sha512(data).hexdigest()
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

def verify_checksum(data: bytes, expected: str, algorithm: str = "sha256") -> bool:
    """Verify data matches expected checksum"""
    actual = calculate_checksum(data, algorithm)
    return actual.lower() == expected.lower()

def file_checksum(path: Union[str, Path], algorithm: str = "sha256") -> str:
    """Calculate checksum of file"""
    return calculate_checksum(Path(path).read_bytes(), algorithm)


# ============================================================================
# ENTROPY ANALYSIS
# ============================================================================

def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of data
    Returns value between 0 (no randomness) and 8 (perfect randomness for bytes)
    """
    if not data:
        return 0.0
    
    # Count byte frequencies
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    
    # Calculate entropy
    entropy = 0.0
    length = len(data)
    
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * (p.bit_length() - 1)
    
    return entropy

def is_likely_encrypted(data: bytes, threshold: float = 7.5) -> bool:
    """
    Heuristic to detect if data is encrypted
    High entropy suggests encryption/compression
    """
    return calculate_entropy(data) >= threshold


# ============================================================================
# RANDOM UTILITIES
# ============================================================================

def generate_random_bytes(length: int) -> bytes:
    """Generate cryptographically secure random bytes"""
    return os.urandom(length)

def generate_random_string(length: int, charset: str = "alphanumeric") -> str:
    """
    Generate random string
    Charsets: alphanumeric, alpha, numeric, hex, ascii
    """
    import string
    import secrets
    
    charsets = {
        "alphanumeric": string.ascii_letters + string.digits,
        "alpha": string.ascii_letters,
        "numeric": string.digits,
        "hex": string.hexdigits.lower(),
        "ascii": string.printable[:-5],  # Exclude whitespace
    }
    
    chars = charsets.get(charset, charsets["alphanumeric"])
    return ''.join(secrets.choice(chars) for _ in range(length))


# ============================================================================
# TIMING UTILITIES
# ============================================================================

def timing_safe_compare(a: Union[str, bytes], b: Union[str, bytes]) -> bool:
    """
    Constant-time comparison to prevent timing attacks
    """
    import hmac
    
    if isinstance(a, str):
        a = a.encode('utf-8')
    if isinstance(b, str):
        b = b.encode('utf-8')
    
    return hmac.compare_digest(a, b)


# ============================================================================
# METADATA
# ============================================================================

def get_file_metadata(path: Union[str, Path]) -> dict:
    """Get comprehensive file metadata"""
    path = Path(path)
    stat = path.stat()
    
    return {
        "path": str(path.absolute()),
        "name": path.name,
        "size": stat.st_size,
        "size_formatted": format_bytes(stat.st_size),
        "modified": stat.st_mtime,
        "created": stat.st_ctime,
        "is_file": path.is_file(),
        "is_dir": path.is_dir(),
        "extension": path.suffix,
        "permissions": oct(stat.st_mode)[-3:],
    }

def add_metadata_to_encrypted(
    ciphertext: bytes,
    metadata: dict,
    separator: bytes = b"|||META|||"
) -> bytes:
    """
    Append metadata to encrypted data
    Useful for storing algorithm info, timestamps, etc.
    """
    meta_json = json.dumps(metadata).encode('utf-8')
    return ciphertext + separator + meta_json

def extract_metadata_from_encrypted(
    data: bytes,
    separator: bytes = b"|||META|||"
) -> tuple[bytes, Optional[dict]]:
    """
    Extract metadata from encrypted data
    Returns: (ciphertext, metadata_dict or None)
    """
    if separator not in data:
        return data, None
    
    ciphertext, meta_json = data.rsplit(separator, 1)
    try:
        metadata = json.loads(meta_json.decode('utf-8'))
        return ciphertext, metadata
    except:
        return data, None


# ============================================================================
# PATH UTILITIES
# ============================================================================

def ensure_directory(path: Union[str, Path]):
    """Create directory if it doesn't exist"""
    Path(path).mkdir(parents=True, exist_ok=True)

def list_files(directory: Union[str, Path], pattern: str = "*", recursive: bool = False) -> list[Path]:
    """
    List files in directory
    Pattern supports wildcards: *.txt, file*.py, etc.
    """
    path = Path(directory)
    
    if recursive:
        return list(path.rglob(pattern))
    else:
        return list(path.glob(pattern))


# ============================================================================
# CONVERSION UTILITIES
# ============================================================================

def string_to_bytes(text: str, encoding: str = "utf-8") -> bytes:
    """Convert string to bytes with specified encoding"""
    return text.encode(encoding)

def bytes_to_string(data: bytes, encoding: str = "utf-8", errors: str = "strict") -> str:
    """Convert bytes to string"""
    return data.decode(encoding, errors=errors)

def int_to_bytes(n: int, length: int, byteorder: str = "big") -> bytes:
    """Convert integer to bytes"""
    return n.to_bytes(length, byteorder)

def bytes_to_int(data: bytes, byteorder: str = "big") -> int:
    """Convert bytes to integer"""
    return int.from_bytes(data, byteorder)
