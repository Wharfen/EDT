"""
Exceptions Module
Comprehensive error handling for cryptographic operations
"""


# ============================================================================
# BASE EXCEPTION
# ============================================================================

class CryptoException(Exception):
    """Base exception for all crypto-related errors"""
    def __init__(self, message: str, code: int = None):
        super().__init__(message)
        self.message = message
        self.code = code
    
    def __str__(self):
        if self.code:
            return f"[Error {self.code}] {self.message}"
        return self.message


# ============================================================================
# ENCRYPTION/DECRYPTION ERRORS
# ============================================================================

class EncryptionError(CryptoException):
    """Raised when encryption fails"""
    def __init__(self, message: str = "Encryption operation failed", code: int = 1001):
        super().__init__(message, code)


class DecryptionError(CryptoException):
    """Raised when decryption fails"""
    def __init__(self, message: str = "Decryption operation failed", code: int = 1002):
        super().__init__(message, code)


class AuthenticationError(CryptoException):
    """Raised when AEAD authentication fails"""
    def __init__(self, message: str = "Authentication tag verification failed", code: int = 1003):
        super().__init__(message, code)


class PaddingError(CryptoException):
    """Raised when padding is invalid"""
    def __init__(self, message: str = "Invalid padding detected", code: int = 1004):
        super().__init__(message, code)


# ============================================================================
# KEY MANAGEMENT ERRORS
# ============================================================================

class KeyError(CryptoException):
    """Raised for invalid or missing keys"""
    def __init__(self, message: str = "Invalid or missing key", code: int = 2001):
        super().__init__(message, code)


class KeyGenerationError(CryptoException):
    """Raised when key generation fails"""
    def __init__(self, message: str = "Key generation failed", code: int = 2002):
        super().__init__(message, code)


class KeyLengthError(CryptoException):
    """Raised when key length is invalid"""
    def __init__(self, message: str = "Invalid key length", code: int = 2003):
        super().__init__(message, code)


class KeyLoadError(CryptoException):
    """Raised when key loading fails"""
    def __init__(self, message: str = "Failed to load key from file", code: int = 2004):
        super().__init__(message, code)


class KeyFormatError(CryptoException):
    """Raised when key format is incorrect"""
    def __init__(self, message: str = "Invalid key format", code: int = 2005):
        super().__init__(message, code)


class PasswordError(CryptoException):
    """Raised for password-related issues"""
    def __init__(self, message: str = "Invalid password", code: int = 2006):
        super().__init__(message, code)


# ============================================================================
# INPUT/OUTPUT ERRORS
# ============================================================================

class InputError(CryptoException):
    """Raised for bad user input"""
    def __init__(self, message: str = "Invalid input provided", code: int = 3001):
        super().__init__(message, code)


class FileError(CryptoException):
    """Raised for file operation errors"""
    def __init__(self, message: str = "File operation failed", code: int = 3002):
        super().__init__(message, code)


class FileNotFoundError(FileError):
    """Raised when file doesn't exist"""
    def __init__(self, filename: str):
        super().__init__(f"File not found: {filename}", code=3003)
        self.filename = filename


class FilePermissionError(FileError):
    """Raised for permission issues"""
    def __init__(self, filename: str):
        super().__init__(f"Permission denied: {filename}", code=3004)
        self.filename = filename


# ============================================================================
# ALGORITHM ERRORS
# ============================================================================

class AlgorithmError(CryptoException):
    """Raised for algorithm-related issues"""
    def __init__(self, message: str = "Algorithm error", code: int = 4001):
        super().__init__(message, code)


class UnsupportedAlgorithmError(AlgorithmError):
    """Raised when algorithm is not supported"""
    def __init__(self, algorithm: str):
        super().__init__(f"Unsupported algorithm: {algorithm}", code=4002)
        self.algorithm = algorithm


class AlgorithmMismatchError(AlgorithmError):
    """Raised when algorithm doesn't match expected"""
    def __init__(self, expected: str, actual: str):
        super().__init__(
            f"Algorithm mismatch: expected {expected}, got {actual}",
            code=4003
        )
        self.expected = expected
        self.actual = actual


# ============================================================================
# MODE ERRORS
# ============================================================================

class ModeError(CryptoException):
    """Raised for cipher mode errors"""
    def __init__(self, message: str = "Invalid cipher mode", code: int = 5001):
        super().__init__(message, code)


class UnsupportedModeError(ModeError):
    """Raised when mode is not supported"""
    def __init__(self, mode: str, algorithm: str = None):
        msg = f"Unsupported mode: {mode}"
        if algorithm:
            msg += f" for algorithm {algorithm}"
        super().__init__(msg, code=5002)
        self.mode = mode
        self.algorithm = algorithm


# ============================================================================
# ENCODING ERRORS
# ============================================================================

class EncodingError(CryptoException):
    """Raised for encoding/decoding errors"""
    def __init__(self, message: str = "Encoding error", code: int = 6001):
        super().__init__(message, code)


class Base64DecodeError(EncodingError):
    """Raised when Base64 decoding fails"""
    def __init__(self):
        super().__init__("Invalid Base64 data", code=6002)


class HexDecodeError(EncodingError):
    """Raised when hex decoding fails"""
    def __init__(self):
        super().__init__("Invalid hexadecimal data", code=6003)


# ============================================================================
# VALIDATION ERRORS
# ============================================================================

class ValidationError(CryptoException):
    """Raised when validation fails"""
    def __init__(self, message: str = "Validation failed", code: int = 7001):
        super().__init__(message, code)


class ChecksumError(ValidationError):
    """Raised when checksum verification fails"""
    def __init__(self, expected: str = None, actual: str = None):
        msg = "Checksum verification failed"
        if expected and actual:
            msg += f": expected {expected}, got {actual}"
        super().__init__(msg, code=7002)
        self.expected = expected
        self.actual = actual


class SignatureError(ValidationError):
    """Raised when signature verification fails"""
    def __init__(self):
        super().__init__("Digital signature verification failed", code=7003)


class IntegrityError(ValidationError):
    """Raised when data integrity check fails"""
    def __init__(self, message: str = "Data integrity compromised"):
        super().__init__(message, code=7004)


# ============================================================================
# CIPHER-SPECIFIC ERRORS
# ============================================================================

class CaesarError(CryptoException):
    """Raised for Caesar cipher errors"""
    def __init__(self, message: str = "Caesar cipher error", code: int = 8001):
        super().__init__(message, code)


class VigenereError(CryptoException):
    """Raised for Vigenère cipher errors"""
    def __init__(self, message: str = "Vigenère cipher error", code: int = 8002):
        super().__init__(message, code)


class RSAError(CryptoException):
    """Raised for RSA-specific errors"""
    def __init__(self, message: str = "RSA operation failed", code: int = 8003):
        super().__init__(message, code)


class AESError(CryptoException):
    """Raised for AES-specific errors"""
    def __init__(self, message: str = "AES operation failed", code: int = 8004):
        super().__init__(message, code)


class ECCError(CryptoException):
    """Raised for ECC-specific errors"""
    def __init__(self, message: str = "ECC operation failed", code: int = 8005):
        super().__init__(message, code)


# ============================================================================
# OPERATION ERRORS
# ============================================================================

class OperationNotSupportedError(CryptoException):
    """Raised when operation is not supported by algorithm"""
    def __init__(self, operation: str, algorithm: str):
        super().__init__(
            f"Operation '{operation}' not supported by {algorithm}",
            code=9001
        )
        self.operation = operation
        self.algorithm = algorithm


class OperationTimeoutError(CryptoException):
    """Raised when operation times out"""
    def __init__(self, operation: str, timeout: float):
        super().__init__(
            f"Operation '{operation}' timed out after {timeout}s",
            code=9002
        )
        self.operation = operation
        self.timeout = timeout


# ============================================================================
# CONFIGURATION ERRORS
# ============================================================================

class ConfigurationError(CryptoException):
    """Raised for configuration errors"""
    def __init__(self, message: str = "Invalid configuration", code: int = 10001):
        super().__init__(message, code)


class ParameterError(ConfigurationError):
    """Raised when parameters are invalid"""
    def __init__(self, param_name: str, reason: str):
        super().__init__(
            f"Invalid parameter '{param_name}': {reason}",
            code=10002
        )
        self.param_name = param_name
        self.reason = reason


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def handle_crypto_exception(func):
    """
    Decorator to catch and re-raise crypto exceptions with context
    Usage:
        @handle_crypto_exception
        def my_function():
            ...
    """
    from functools import wraps
    
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except CryptoException:
            raise
        except ValueError as e:
            raise ValidationError(str(e))
        except FileNotFoundError as e:
            raise FileError(f"File not found: {e.filename}")
        except PermissionError as e:
            raise FilePermissionError(str(e))
        except Exception as e:
            raise CryptoException(f"Unexpected error in {func.__name__}: {e}")
    
    return wrapper


def format_exception(exc: CryptoException) -> str:
    """Format exception for user-friendly display"""
    return f"""
╔════════════════════════════════════════
║ CRYPTO ERROR
╠════════════════════════════════════════
║ Type: {exc.__class__.__name__}
║ Code: {exc.code or 'N/A'}
║ Message: {exc.message}
╚════════════════════════════════════════
"""


# ============================================================================
# ERROR CODES REFERENCE
# ============================================================================

ERROR_CODES = {
    # Encryption/Decryption (1000-1999)
    1001: "Encryption failed",
    1002: "Decryption failed",
    1003: "Authentication failed",
    1004: "Invalid padding",
    
    # Key Management (2000-2999)
    2001: "Invalid or missing key",
    2002: "Key generation failed",
    2003: "Invalid key length",
    2004: "Key load failed",
    2005: "Invalid key format",
    2006: "Invalid password",
    
    # Input/Output (3000-3999)
    3001: "Invalid input",
    3002: "File operation failed",
    3003: "File not found",
    3004: "Permission denied",
    
    # Algorithm (4000-4999)
    4001: "Algorithm error",
    4002: "Unsupported algorithm",
    4003: "Algorithm mismatch",
    
    # Mode (5000-5999)
    5001: "Invalid cipher mode",
    5002: "Unsupported mode",
    
    # Encoding (6000-6999)
    6001: "Encoding error",
    6002: "Base64 decode error",
    6003: "Hex decode error",
    
    # Validation (7000-7999)
    7001: "Validation failed",
    7002: "Checksum error",
    7003: "Signature verification failed",
    7004: "Data integrity compromised",
    
    # Cipher-specific (8000-8999)
    8001: "Caesar cipher error",
    8002: "Vigenère cipher error",
    8003: "RSA error",
    8004: "AES error",
    8005: "ECC error",
    
    # Operations (9000-9999)
    9001: "Operation not supported",
    9002: "Operation timeout",
    
    # Configuration (10000-10999)
    10001: "Configuration error",
    10002: "Invalid parameter",
}


def get_error_description(code: int) -> str:
    """Get human-readable description of error code"""
    return ERROR_CODES.get(code, "Unknown error")
