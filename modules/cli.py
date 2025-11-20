"""
CLI Module
Advanced command interface with rich formatting and algorithm details
"""
from typing import List, Dict, Any


# ============================================================================
# ALGORITHM REGISTRY
# ============================================================================

CLASSICAL_ALGORITHMS = {
    "caesar": {
        "name": "Caesar Cipher",
        "type": "substitution",
        "security": "educational",
        "key": "integer shift (0-25)",
        "description": "Simple shift cipher, easily broken",
    },
    "atbash": {
        "name": "Atbash Cipher",
        "type": "substitution",
        "security": "educational",
        "key": "none (fixed)",
        "description": "Hebrew alphabet reversal, no key needed",
    },
    "vigenere": {
        "name": "Vigenère Cipher",
        "type": "polyalphabetic",
        "security": "low",
        "key": "keyword/phrase",
        "description": "Polyalphabetic substitution, vulnerable to frequency analysis",
    },
    "transposition": {
        "name": "Rail Fence Cipher",
        "type": "transposition",
        "security": "low",
        "key": "number of rails",
        "description": "Zigzag pattern transposition",
    },
    "playfair": {
        "name": "Playfair Cipher",
        "type": "digraph substitution",
        "security": "low",
        "key": "keyword (5×5 matrix)",
        "description": "Encrypts pairs of letters, harder to break than simple substitution",
    },
    "beaufort": {
        "name": "Beaufort Cipher",
        "type": "polyalphabetic",
        "security": "low",
        "key": "keyword/phrase",
        "description": "Reciprocal cipher similar to Vigenère",
    },
    "autokey": {
        "name": "Autokey Cipher",
        "type": "polyalphabetic",
        "security": "low-medium",
        "key": "initial keyword",
        "description": "Key extends with plaintext, more secure than Vigenère",
    },
}

MODERN_ALGORITHMS = {
    "aes-gcm": {
        "name": "AES-256-GCM",
        "type": "symmetric AEAD",
        "security": "high",
        "key": "password (PBKDF2/Scrypt derived)",
        "description": "Industry standard authenticated encryption, NSA Suite B",
    },
    "aes-cbc": {
        "name": "AES-256-CBC",
        "type": "symmetric block",
        "security": "high",
        "key": "password (PBKDF2 derived)",
        "description": "AES with CBC mode, requires padding",
    },
    "aes-ctr": {
        "name": "AES-256-CTR",
        "type": "symmetric stream",
        "security": "high",
        "key": "password (PBKDF2 derived)",
        "description": "AES counter mode, converts block cipher to stream cipher",
    },
    "chacha20": {
        "name": "ChaCha20-Poly1305",
        "type": "symmetric AEAD",
        "security": "high",
        "key": "password (Scrypt derived)",
        "description": "Modern alternative to AES, faster on mobile devices",
    },
    "rsa": {
        "name": "RSA-4096-OAEP",
        "type": "asymmetric",
        "security": "high",
        "key": "public/private keypair",
        "description": "Asymmetric encryption with OAEP padding, slow for large data",
    },
    "ecc": {
        "name": "ECC-SECP384R1",
        "type": "asymmetric",
        "security": "high",
        "key": "ECC public/private keypair",
        "description": "Elliptic curve crypto, smaller keys than RSA with equivalent security",
    },
}

HASH_ALGORITHMS = {
    "sha256": {
        "name": "SHA-256",
        "type": "cryptographic hash",
        "security": "high",
        "output": "256-bit (64 hex chars)",
        "description": "SHA-2 family, widely used in blockchain and certificates",
    },
    "sha512": {
        "name": "SHA-512",
        "type": "cryptographic hash",
        "security": "high",
        "output": "512-bit (128 hex chars)",
        "description": "SHA-2 family, more secure than SHA-256",
    },
    "sha3-256": {
        "name": "SHA3-256",
        "type": "cryptographic hash",
        "security": "high",
        "output": "256-bit (64 hex chars)",
        "description": "Keccak-based, different construction from SHA-2",
    },
    "sha3-512": {
        "name": "SHA3-512",
        "type": "cryptographic hash",
        "security": "high",
        "output": "512-bit (128 hex chars)",
        "description": "Keccak-based, quantum-resistant properties",
    },
    "blake2b": {
        "name": "BLAKE2b",
        "type": "cryptographic hash",
        "security": "high",
        "output": "configurable (default 512-bit)",
        "description": "Faster than SHA-2/3, used in Zcash cryptocurrency",
    },
}


# ============================================================================
# ALGORITHM QUERIES
# ============================================================================

def get_supported_algorithms() -> List[str]:
    """Return sorted list of all supported algorithm names"""
    all_algos = (
        list(CLASSICAL_ALGORITHMS.keys()) +
        list(MODERN_ALGORITHMS.keys()) +
        list(HASH_ALGORITHMS.keys())
    )
    return sorted(all_algos)

def get_classical_algorithms() -> List[str]:
    """Return list of classical cipher names"""
    return sorted(CLASSICAL_ALGORITHMS.keys())

def get_modern_algorithms() -> List[str]:
    """Return list of modern encryption algorithm names"""
    return sorted(MODERN_ALGORITHMS.keys())

def get_hash_algorithms() -> List[str]:
    """Return list of hash function names"""
    return sorted(HASH_ALGORITHMS.keys())

def get_algorithm_info(algorithm: str) -> Dict[str, Any]:
    """
    Get detailed information about an algorithm
    Returns None if algorithm not found
    """
    if algorithm in CLASSICAL_ALGORITHMS:
        return {**CLASSICAL_ALGORITHMS[algorithm], "category": "classical"}
    elif algorithm in MODERN_ALGORITHMS:
        return {**MODERN_ALGORITHMS[algorithm], "category": "modern"}
    elif algorithm in HASH_ALGORITHMS:
        return {**HASH_ALGORITHMS[algorithm], "category": "hash"}
    return None

def list_algorithms_by_security(level: str) -> List[str]:
    """
    Filter algorithms by security level
    Levels: educational, low, low-medium, medium, high
    """
    results = []
    all_dicts = [CLASSICAL_ALGORITHMS, MODERN_ALGORITHMS, HASH_ALGORITHMS]
    
    for algo_dict in all_dicts:
        for name, info in algo_dict.items():
            if info.get("security") == level:
                results.append(name)
    
    return sorted(results)

def list_algorithms_by_type(algo_type: str) -> List[str]:
    """
    Filter algorithms by type
    Types: substitution, transposition, symmetric, asymmetric, hash
    """
    results = []
    all_dicts = [CLASSICAL_ALGORITHMS, MODERN_ALGORITHMS, HASH_ALGORITHMS]
    
    for algo_dict in all_dicts:
        for name, info in algo_dict.items():
            if algo_type.lower() in info.get("type", "").lower():
                results.append(name)
    
    return sorted(results)


# ============================================================================
# ALGORITHM RECOMMENDATIONS
# ============================================================================

def recommend_algorithm(use_case: str) -> Dict[str, Any]:
    """
    Recommend algorithm based on use case
    Use cases: password, file, message, signature, learning
    """
    recommendations = {
        "password": {
            "primary": "aes-gcm",
            "alternative": "chacha20",
            "reason": "Authenticated encryption with password-based key derivation",
        },
        "file": {
            "primary": "aes-gcm",
            "alternative": "aes-ctr",
            "reason": "Fast symmetric encryption for large files",
        },
        "message": {
            "primary": "rsa",
            "alternative": "ecc",
            "reason": "Asymmetric encryption for secure message exchange",
        },
        "signature": {
            "primary": "ed25519",
            "alternative": "rsa",
            "reason": "Digital signatures for authenticity verification",
        },
        "hash": {
            "primary": "sha256",
            "alternative": "blake2b",
            "reason": "Cryptographic hashing for integrity checks",
        },
        "learning": {
            "primary": "caesar",
            "alternative": "vigenere",
            "reason": "Educational ciphers to understand crypto fundamentals",
        },
    }
    
    return recommendations.get(use_case.lower(), {
        "primary": "aes-gcm",
        "alternative": "chacha20",
        "reason": "Default: secure symmetric encryption"
    })


# ============================================================================
# SECURITY ANALYSIS
# ============================================================================

def analyze_security(algorithm: str) -> Dict[str, Any]:
    """
    Provide security analysis for an algorithm
    """
    info = get_algorithm_info(algorithm)
    if not info:
        return {"error": "Algorithm not found"}
    
    analysis = {
        "algorithm": algorithm,
        "name": info.get("name"),
        "security_level": info.get("security"),
        "category": info.get("category"),
    }
    
    # Security warnings
    if info.get("security") in ["educational", "low"]:
        analysis["warning"] = "⚠️  Not secure for real-world use - educational/historical only"
        analysis["attacks"] = ["Frequency analysis", "Brute force", "Known plaintext"]
    elif info.get("security") == "low-medium":
        analysis["warning"] = "⚠️  Weak security - use modern alternatives"
        analysis["attacks"] = ["Statistical analysis", "Dictionary attacks"]
    else:
        analysis["status"] = "✓ Secure for production use"
        analysis["attacks"] = ["Requires quantum computers or significant resources"]
    
    # Key size recommendations
    if "rsa" in algorithm:
        analysis["recommended_key_size"] = "4096 bits (minimum 2048)"
    elif "aes" in algorithm:
        analysis["recommended_key_size"] = "256 bits"
    elif "ecc" in algorithm:
        analysis["recommended_key_size"] = "384 bits (P-384 curve)"
    
    return analysis


# ============================================================================
# COMPARISON UTILITIES
# ============================================================================

def compare_algorithms(algo1: str, algo2: str) -> Dict[str, Any]:
    """
    Compare two algorithms side-by-side
    """
    info1 = get_algorithm_info(algo1)
    info2 = get_algorithm_info(algo2)
    
    if not info1 or not info2:
        return {"error": "One or both algorithms not found"}
    
    return {
        "algorithm_1": {
            "name": algo1,
            **info1
        },
        "algorithm_2": {
            "name": algo2,
            **info2
        },
        "recommendation": _compare_security(info1, info2)
    }

def _compare_security(info1: Dict, info2: Dict) -> str:
    """Internal helper to compare security levels"""
    security_order = ["educational", "low", "low-medium", "medium", "high"]
    
    level1 = info1.get("security", "")
    level2 = info2.get("security", "")
    
    if level1 == level2:
        return "Both algorithms have similar security levels"
    
    try:
        idx1 = security_order.index(level1)
        idx2 = security_order.index(level2)
        
        if idx1 > idx2:
            return f"{info1.get('name')} is more secure than {info2.get('name')}"
        else:
            return f"{info2.get('name')} is more secure than {info1.get('name')}"
    except ValueError:
        return "Unable to compare security levels"


# ============================================================================
# VALIDATION
# ============================================================================

def validate_algorithm_for_mode(algorithm: str, mode: str) -> bool:
    """
    Check if algorithm supports the requested mode
    Modes: encrypt, decrypt, hash, sign
    """
    info = get_algorithm_info(algorithm)
    if not info:
        return False
    
    category = info.get("category")
    
    if mode == "hash":
        return category == "hash"
    elif mode in ["encrypt", "decrypt"]:
        return category in ["classical", "modern"]
    elif mode == "sign":
        return algorithm in ["rsa", "ecc", "ed25519"]
    
    return False


# ============================================================================
# FORMATTED OUTPUT HELPERS
# ============================================================================

def format_algorithm_table() -> str:
    """
    Generate formatted table of all algorithms
    For terminal display
    """
    lines = []
    lines.append("=" * 80)
    lines.append(f"{'ALGORITHM':<20} {'TYPE':<20} {'SECURITY':<12} {'KEY':<25}")
    lines.append("=" * 80)
    
    for name, info in sorted(CLASSICAL_ALGORITHMS.items()):
        lines.append(
            f"{name:<20} {info['type']:<20} {info['security']:<12} {info['key']:<25}"
        )
    
    lines.append("-" * 80)
    
    for name, info in sorted(MODERN_ALGORITHMS.items()):
        lines.append(
            f"{name:<20} {info['type']:<20} {info['security']:<12} {info['key']:<25}"
        )
    
    lines.append("-" * 80)
    
    for name, info in sorted(HASH_ALGORITHMS.items()):
        output = info.get('output', 'varies')
        lines.append(
            f"{name:<20} {info['type']:<20} {info['security']:<12} {output:<25}"
        )
    
    lines.append("=" * 80)
    
    return "\n".join(lines)


# ============================================================================
# EXPORT CAPABILITIES
# ============================================================================

def export_algorithm_list(format: str = "json") -> str:
    """
    Export algorithm list in various formats
    Formats: json, yaml, csv
    """
    import json
    
    data = {
        "classical": CLASSICAL_ALGORITHMS,
        "modern": MODERN_ALGORITHMS,
        "hash": HASH_ALGORITHMS,
    }
    
    if format == "json":
        return json.dumps(data, indent=2)
    elif format == "csv":
        lines = ["Algorithm,Name,Type,Security,Key"]
        for category in data.values():
            for algo, info in category.items():
                key = info.get('key', info.get('output', 'N/A'))
                lines.append(f"{algo},{info['name']},{info['type']},{info['security']},{key}")
        return "\n".join(lines)
    
    return str(data)
