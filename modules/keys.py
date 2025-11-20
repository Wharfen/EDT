"""
Key Management Module
RSA (2048/4096), ECC (P-256/P-384/P-521), Ed25519, Key Derivation, Password-Protected Keys
"""
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, 
    BestAvailableEncryption, NoEncryption
)
import os
from pathlib import Path
from typing import Optional, Tuple, Literal
import secrets


# ============================================================================
# RSA KEY GENERATION (2048, 3072, 4096-bit)
# ============================================================================

def generate_rsa_keys(
    key_size: int = 4096,
    password: Optional[str] = None
) -> Tuple[bytes, bytes]:
    """
    Generate RSA key pair with optional password protection
    Returns: (private_key_pem, public_key_pem)
    """
    if key_size not in [2048, 3072, 4096]:
        raise ValueError("Key size must be 2048, 3072, or 4096")
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    
    encryption = (
        BestAvailableEncryption(password.encode('utf-8'))
        if password
        else NoEncryption()
    )
    
    priv_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    
    pub_pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    
    return priv_pem, pub_pem


# ============================================================================
# ECC KEY GENERATION (P-256, P-384, P-521)
# ============================================================================

def generate_ecc_keys(
    curve: Literal["p256", "p384", "p521"] = "p384",
    password: Optional[str] = None
) -> Tuple[bytes, bytes]:
    """
    Generate Elliptic Curve key pair
    Curves: SECP256R1, SECP384R1, SECP521R1
    """
    curve_map = {
        "p256": ec.SECP256R1(),
        "p384": ec.SECP384R1(),
        "p521": ec.SECP521R1(),
    }
    
    if curve not in curve_map:
        raise ValueError(f"Unsupported curve: {curve}")
    
    private_key = ec.generate_private_key(curve_map[curve], default_backend())
    public_key = private_key.public_key()
    
    encryption = (
        BestAvailableEncryption(password.encode('utf-8'))
        if password
        else NoEncryption()
    )
    
    priv_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    
    pub_pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    
    return priv_pem, pub_pem


# ============================================================================
# ED25519 KEYS (Signing) - NEW
# ============================================================================

def generate_ed25519_keys(password: Optional[str] = None) -> Tuple[bytes, bytes]:
    """
    Generate Ed25519 key pair for digital signatures
    Fast, secure, modern signature algorithm
    """
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    
    encryption = (
        BestAvailableEncryption(password.encode('utf-8'))
        if password
        else NoEncryption()
    )
    
    priv_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    
    pub_pem = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    
    return priv_pem, pub_pem


# ============================================================================
# KEY STORAGE WITH PERMISSIONS
# ============================================================================

def save_key_to_file(
    key_bytes: bytes, 
    filename: str,
    permissions: int = 0o600
):
    """
    Save key to file with secure permissions
    Default: owner read/write only (0o600)
    """
    path = Path(filename)
    path.write_bytes(key_bytes)
    
    try:
        os.chmod(filename, permissions)
    except (OSError, AttributeError):
        pass
    
    print(f"[+] Key saved → {filename} (permissions: {oct(permissions)})")

def save_keypair(
    private_pem: bytes,
    public_pem: bytes,
    base_name: str = "keypair",
    output_dir: str = "."
):
    """Save keypair with standardized naming"""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    priv_file = output_path / f"{base_name}_private.pem"
    pub_file = output_path / f"{base_name}_public.pem"
    
    save_key_to_file(private_pem, str(priv_file), permissions=0o600)
    save_key_to_file(public_pem, str(pub_file), permissions=0o644)
    
    return str(priv_file), str(pub_file)


# ============================================================================
# KEY LOADING WITH PASSWORD SUPPORT
# ============================================================================

def load_private_key(filename: str, password: Optional[str] = None):
    """Load private key from PEM file with optional password"""
    data = Path(filename).read_bytes()
    pwd = password.encode('utf-8') if password else None
    
    return serialization.load_pem_private_key(data, password=pwd, backend=default_backend())

def load_public_key(filename: str):
    """Load public key from PEM file"""
    data = Path(filename).read_bytes()
    return serialization.load_pem_public_key(data, backend=default_backend())


# ============================================================================
# KEY CONVERSION & EXPORT
# ============================================================================

def export_public_key_ssh(public_key_pem: bytes) -> bytes:
    """Export public key in OpenSSH format"""
    public_key = serialization.load_pem_public_key(public_key_pem)
    return public_key.public_bytes(
        encoding=Encoding.OpenSSH,
        format=PublicFormat.OpenSSH
    )

def export_private_key_der(private_key_pem: bytes, password: Optional[str] = None) -> bytes:
    """Export private key in DER format"""
    pwd = password.encode('utf-8') if password else None
    private_key = serialization.load_pem_private_key(private_key_pem, password=pwd)
    
    encryption = (
        BestAvailableEncryption(password.encode('utf-8'))
        if password
        else NoEncryption()
    )
    
    return private_key.private_bytes(
        encoding=Encoding.DER,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


# ============================================================================
# KEY FINGERPRINTING
# ============================================================================

def get_key_fingerprint(public_key_pem: bytes, algorithm: str = "sha256") -> str:
    """
    Generate key fingerprint for verification
    Returns hex string of hash
    """
    algo_map = {
        "sha256": hashes.SHA256(),
        "sha512": hashes.SHA512(),
        "md5": hashes.MD5(),
    }
    
    digest = hashes.Hash(algo_map.get(algorithm, hashes.SHA256()), backend=default_backend())
    digest.update(public_key_pem)
    
    return digest.finalize().hex()


# ============================================================================
# KEY INFORMATION
# ============================================================================

def get_key_info(key_path: str, password: Optional[str] = None) -> dict:
    """
    Extract information about a key file
    Returns: type, size, format, encrypted status
    """
    data = Path(key_path).read_bytes()
    
    info = {
        "file": key_path,
        "size_bytes": len(data),
        "format": None,
        "type": None,
        "key_size": None,
        "encrypted": False,
    }
    
    if b'-----BEGIN' in data:
        info["format"] = "PEM"
    else:
        info["format"] = "DER"
    
    if b'ENCRYPTED' in data:
        info["encrypted"] = True
    
    try:
        pwd = password.encode('utf-8') if password else None
        
        try:
            key = serialization.load_pem_private_key(data, password=pwd, backend=default_backend())
            
            if isinstance(key, rsa.RSAPrivateKey):
                info["type"] = "RSA Private"
                info["key_size"] = key.key_size
            elif isinstance(key, ec.EllipticCurvePrivateKey):
                info["type"] = "ECC Private"
                info["curve"] = key.curve.name
            elif isinstance(key, ed25519.Ed25519PrivateKey):
                info["type"] = "Ed25519 Private"
                info["key_size"] = 256
        except:
            key = serialization.load_pem_public_key(data, backend=default_backend())
            
            if isinstance(key, rsa.RSAPublicKey):
                info["type"] = "RSA Public"
                info["key_size"] = key.key_size
            elif isinstance(key, ec.EllipticCurvePublicKey):
                info["type"] = "ECC Public"
                info["curve"] = key.curve.name
            elif isinstance(key, ed25519.Ed25519PublicKey):
                info["type"] = "Ed25519 Public"
                info["key_size"] = 256
    except Exception as e:
        info["error"] = str(e)
    
    return info


# ============================================================================
# SECURE KEY GENERATION (Random)
# ============================================================================

def generate_symmetric_key(key_size: int = 32) -> bytes:
    """
    Generate cryptographically secure random key
    Default: 32 bytes (256 bits) for AES-256
    """
    if key_size not in [16, 24, 32]:
        raise ValueError("Key size must be 16, 24, or 32 bytes")
    
    return secrets.token_bytes(key_size)

def generate_password(
    length: int = 32,
    use_symbols: bool = True,
    use_numbers: bool = True,
    use_uppercase: bool = True
) -> str:
    """Generate cryptographically secure random password"""
    import string
    
    chars = string.ascii_lowercase
    if use_uppercase:
        chars += string.ascii_uppercase
    if use_numbers:
        chars += string.digits
    if use_symbols:
        chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    return ''.join(secrets.choice(chars) for _ in range(length))


# ============================================================================
# KEY DERIVATION (Password → Key)
# ============================================================================

def derive_key_from_password(
    password: str,
    salt: Optional[bytes] = None,
    iterations: int = 600_000,
    key_length: int = 32
) -> Tuple[bytes, bytes]:
    """
    Derive encryption key from password using PBKDF2
    Returns: (key, salt)
    """
    if salt is None:
        salt = os.urandom(16)
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    
    key = kdf.derive(password.encode('utf-8'))
    return key, salt


# ============================================================================
# KEY ROTATION
# ============================================================================

def rotate_keypair(
    old_private_path: str,
    new_base_name: str,
    key_type: Literal["rsa", "ecc", "ed25519"] = "rsa",
    password: Optional[str] = None
) -> Tuple[str, str]:
    """
    Generate new keypair and archive old one
    Returns: (new_private_path, new_public_path)
    """
    old_path = Path(old_private_path)
    if old_path.exists():
        archive_name = old_path.stem + f".{secrets.token_hex(4)}.old" + old_path.suffix
        old_path.rename(old_path.parent / archive_name)
        print(f"[+] Old key archived → {archive_name}")
    
    if key_type == "rsa":
        priv, pub = generate_rsa_keys(password=password)
    elif key_type == "ecc":
        priv, pub = generate_ecc_keys(password=password)
    elif key_type == "ed25519":
        priv, pub = generate_ed25519_keys(password=password)
    else:
        raise ValueError(f"Unsupported key type: {key_type}")
    
    return save_keypair(priv, pub, base_name=new_base_name)


# ============================================================================
# KEY VALIDATION
# ============================================================================

def validate_keypair(private_key_path: str, public_key_path: str, password: Optional[str] = None) -> bool:
    """
    Verify that private and public keys are a valid pair
    """
    try:
        priv = load_private_key(private_key_path, password)
        pub = load_public_key(public_key_path)
        
        derived_pub = priv.public_key()
        
        derived_pub_bytes = derived_pub.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo
        )
        
        pub_bytes = pub.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo
        )
        
        return derived_pub_bytes == pub_bytes
    
    except Exception:
        return False
