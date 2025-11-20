"""
EDT (Encryption Decryption Tool)

A comprehensive, modern cryptographic toolkit featuring:
- Classical ciphers: Caesar, Vigenère, Playfair, Beaufort, Autokey, Rail Fence, Atbash
- Modern symmetric: AES-256 (GCM/CBC/CTR), ChaCha20-Poly1305
- Asymmetric crypto: RSA-4096, ECC (P-256/384/521), Ed25519
- Hashing: SHA-256/512, SHA3-256/512, BLAKE2b
- Key management: Generation, storage, rotation, validation
- Analysis tools: Frequency analysis, entropy calculation, Kasiski examination
- Advanced features: Compression, multiple KDFs, secure key derivation

"""

from .classical import (
    # Caesar
    caesar_encrypt, caesar_decrypt, caesar_bruteforce,
    # Atbash
    atbash_encrypt, atbash_decrypt,
    # Vigenère
    vigenere_encrypt, vigenere_decrypt,
    # Rail Fence
    transposition_encrypt, transposition_decrypt,
    # Playfair
    playfair_encrypt, playfair_decrypt,
    # Beaufort
    beaufort_encrypt, beaufort_decrypt,
    # Autokey
    autokey_encrypt, autokey_decrypt,
    # Analysis
    frequency_analysis, kasiski_examination,
)

from .modern import (
    # AES
    aes_encrypt, aes_decrypt,
    # ChaCha20
    chacha20_encrypt, chacha20_decrypt,
    # RSA
    rsa_encrypt, rsa_decrypt, rsa_sign, rsa_verify,
    # ECC
    ecc_encrypt, ecc_decrypt,
    # Ed25519 (FIXED: Added missing functions)
    ed25519_sign, ed25519_verify,
    # Hashing
    sha256_hash, sha512_hash, sha3_256_hash, sha3_512_hash, blake2b_hash,
    # HMAC
    hmac_sign, hmac_verify,
    # File operations
    encrypt_file, decrypt_file,
)

from .keys import (
    # Generation
    generate_rsa_keys, generate_ecc_keys, generate_ed25519_keys,
    generate_symmetric_key, generate_password,
    # Storage
    save_key_to_file, save_keypair,
    # Loading
    load_private_key, load_public_key,
    # Conversion
    export_public_key_ssh, export_private_key_der,
    # Info
    get_key_fingerprint, get_key_info,
    # Validation
    validate_keypair,
    # Rotation
    rotate_keypair,
    # Key derivation
    derive_key_from_password,
)

from .utils import (
    # Encoding
    encode_base64, decode_base64,
    encode_base64_url, decode_base64_url,
    encode_base32, decode_base32,
    encode_hex, decode_hex,
    # Padding
    pad_data, unpad_data,
    # File I/O
    read_file, write_file,
    read_binary, write_binary,
    read_json, write_json,
    # File operations
    secure_delete, backup_file,
    # Compression
    compress_data, decompress_data,
    # Binary ops
    xor_bytes, split_bytes, bytes_to_bits, bits_to_bytes,
    # String utilities
    sanitize_filename, format_bytes, truncate_string,
    # Checksum
    calculate_checksum, verify_checksum, file_checksum,
    # Entropy
    calculate_entropy, is_likely_encrypted,
    # Random
    generate_random_bytes, generate_random_string,
    # Timing
    timing_safe_compare,
    # Metadata
    get_file_metadata, add_metadata_to_encrypted, extract_metadata_from_encrypted,
    # Path utilities
    ensure_directory, list_files,
    # Conversion
    string_to_bytes, bytes_to_string, int_to_bytes, bytes_to_int,
)

from .cli import (
    # Algorithm queries
    get_supported_algorithms,
    get_classical_algorithms,
    get_modern_algorithms,
    get_hash_algorithms,
    get_algorithm_info,
    # Filtering
    list_algorithms_by_security,
    list_algorithms_by_type,
    # Recommendations
    recommend_algorithm,
    # Analysis
    analyze_security,
    compare_algorithms,
    # Validation
    validate_algorithm_for_mode,
    # Output
    format_algorithm_table,
    export_algorithm_list,
)

from .exceptions import (
    # Base
    CryptoException,
    # Encryption/Decryption
    EncryptionError, DecryptionError, AuthenticationError, PaddingError,
    # Key management
    KeyError, KeyGenerationError, KeyLengthError, KeyLoadError, KeyFormatError, PasswordError,
    # Input/Output
    InputError, FileError, FileNotFoundError, FilePermissionError,
    # Algorithm
    AlgorithmError, UnsupportedAlgorithmError, AlgorithmMismatchError,
    # Mode
    ModeError, UnsupportedModeError,
    # Encoding
    EncodingError, Base64DecodeError, HexDecodeError,
    # Validation
    ValidationError, ChecksumError, SignatureError, IntegrityError,
    # Cipher-specific
    CaesarError, VigenereError, RSAError, AESError, ECCError,
    # Operations
    OperationNotSupportedError, OperationTimeoutError,
    # Configuration
    ConfigurationError, ParameterError,
    # Helpers
    handle_crypto_exception, format_exception, get_error_description,
)

__version__ = "2.0.0"
__author__ = "EDT Team"
__license__ = "MIT"
__title__ = "EDT - Encryption Decryption Tool"

__all__ = [
    # Classical ciphers
    "caesar_encrypt", "caesar_decrypt", "caesar_bruteforce",
    "atbash_encrypt", "atbash_decrypt",
    "vigenere_encrypt", "vigenere_decrypt",
    "transposition_encrypt", "transposition_decrypt",
    "playfair_encrypt", "playfair_decrypt",
    "beaufort_encrypt", "beaufort_decrypt",
    "autokey_encrypt", "autokey_decrypt",
    "frequency_analysis", "kasiski_examination",
    
    # Modern encryption
    "aes_encrypt", "aes_decrypt",
    "chacha20_encrypt", "chacha20_decrypt",
    "rsa_encrypt", "rsa_decrypt", "rsa_sign", "rsa_verify",
    "ecc_encrypt", "ecc_decrypt",
    "ed25519_sign", "ed25519_verify",
    "sha256_hash", "sha512_hash", "sha3_256_hash", "sha3_512_hash", "blake2b_hash",
    "hmac_sign", "hmac_verify",
    "encrypt_file", "decrypt_file",
    
    # Key management
    "generate_rsa_keys", "generate_ecc_keys", "generate_ed25519_keys",
    "generate_symmetric_key", "generate_password",
    "save_key_to_file", "save_keypair",
    "load_private_key", "load_public_key",
    "export_public_key_ssh", "export_private_key_der",
    "get_key_fingerprint", "get_key_info",
    "validate_keypair", "rotate_keypair",
    "derive_key_from_password",
    
    # Utilities
    "encode_base64", "decode_base64",
    "encode_base64_url", "decode_base64_url",
    "encode_base32", "decode_base32",
    "encode_hex", "decode_hex",
    "pad_data", "unpad_data",
    "read_file", "write_file",
    "read_binary", "write_binary",
    "read_json", "write_json",
    "secure_delete", "backup_file",
    "compress_data", "decompress_data",
    "xor_bytes", "split_bytes", "bytes_to_bits", "bits_to_bytes",
    "sanitize_filename", "format_bytes", "truncate_string",
    "calculate_checksum", "verify_checksum", "file_checksum",
    "calculate_entropy", "is_likely_encrypted",
    "generate_random_bytes", "generate_random_string",
    "timing_safe_compare",
    "get_file_metadata", "add_metadata_to_encrypted", "extract_metadata_from_encrypted",
    "ensure_directory", "list_files",
    "string_to_bytes", "bytes_to_string", "int_to_bytes", "bytes_to_int",
    
    # CLI
    "get_supported_algorithms", "get_classical_algorithms",
    "get_modern_algorithms", "get_hash_algorithms",
    "get_algorithm_info",
    "list_algorithms_by_security", "list_algorithms_by_type",
    "recommend_algorithm",
    "analyze_security", "compare_algorithms",
    "validate_algorithm_for_mode",
    "format_algorithm_table", "export_algorithm_list",
    
    # Exceptions
    "CryptoException",
    "EncryptionError", "DecryptionError", "AuthenticationError", "PaddingError",
    "KeyError", "KeyGenerationError", "KeyLengthError", "KeyLoadError", "KeyFormatError", "PasswordError",
    "InputError", "FileError", "FileNotFoundError", "FilePermissionError",
    "AlgorithmError", "UnsupportedAlgorithmError", "AlgorithmMismatchError",
    "ModeError", "UnsupportedModeError",
    "EncodingError", "Base64DecodeError", "HexDecodeError",
    "ValidationError", "ChecksumError", "SignatureError", "IntegrityError",
    "CaesarError", "VigenereError", "RSAError", "AESError", "ECCError",
    "OperationNotSupportedError", "OperationTimeoutError",
    "ConfigurationError", "ParameterError",
    "handle_crypto_exception", "format_exception", "get_error_description",
]


# Module-level convenience functions
def quick_encrypt(text: str, password: str, algorithm: str = "aes-gcm") -> str:
    """Quick encryption with sensible defaults"""
    if algorithm.startswith("aes"):
        mode = algorithm.split("-")[1] if "-" in algorithm else "gcm"
        ct = aes_encrypt(text, password, mode=mode)
        return encode_base64(ct)
    elif algorithm == "chacha20":
        ct = chacha20_encrypt(text, password)
        return encode_base64(ct)
    else:
        raise UnsupportedAlgorithmError(algorithm)


def quick_decrypt(ciphertext: str, password: str, algorithm: str = "aes-gcm") -> str:
    """Quick decryption with sensible defaults"""
    ct_bytes = decode_base64(ciphertext)
    
    if algorithm.startswith("aes"):
        mode = algorithm.split("-")[1] if "-" in algorithm else "gcm"
        return aes_decrypt(ct_bytes, password, mode=mode)
    elif algorithm == "chacha20":
        return chacha20_decrypt(ct_bytes, password)
    else:
        raise UnsupportedAlgorithmError(algorithm)


def quick_hash(text: str, algorithm: str = "sha256") -> str:
    """Quick hashing with sensible defaults"""
    hash_funcs = {
        "sha256": sha256_hash,
        "sha512": sha512_hash,
        "sha3-256": sha3_256_hash,
        "sha3-512": sha3_512_hash,
        "blake2b": blake2b_hash,
    }
    
    if algorithm not in hash_funcs:
        raise UnsupportedAlgorithmError(algorithm)
    
    return hash_funcs[algorithm](text)
