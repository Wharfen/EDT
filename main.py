#!/usr/bin/env python3
"""
EDT - Encryption Decryption Tool

"""
import argparse
import sys
from pathlib import Path
from typing import Optional

from modules import (
    classical as cc,
    modern as mc,
    keys as km,
    cli,
    utils,
    exceptions,
)


# ============================================================================
# CLI BANNER
# ============================================================================

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║                ███████╗██████╗ ████████╗                    ║
║                ██╔════╝██╔══██╗╚══██╔══╝                    ║
║                █████╗  ██║  ██║   ██║                       ║
║                ██╔══╝  ██║  ██║   ██║                       ║
║                ███████╗██████╔╝   ██║                       ║
║                ╚══════╝╚═════╝    ╚═╝                       ║
║                                                              ║
║         Encryption Decryption Tool - Enhanced Edition       ║
║            Classical & Modern Cryptographic Suite           ║
╚══════════════════════════════════════════════════════════════╝
"""


# ============================================================================
# MAIN CLI HANDLER
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        prog="edt",
        description="EDT - Multi-Algorithm Encryption/Decryption Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Classical Ciphers:
    edt -a caesar -m encrypt -i msg.txt -o out.txt -k 13
    edt -a vigenere -m decrypt -i cipher.txt -o plain.txt -k SECRET
    edt -a playfair -m encrypt -i msg.txt -o enc.txt -k KEYWORD
    edt -a autokey -m encrypt -i msg.txt -o enc.txt -k START
  
  Modern Encryption:
    edt -a aes-gcm -m encrypt -i file.txt -o file.enc -k "myPass123"
    edt -a chacha20 -m encrypt -i data.txt -o data.enc -k "secure_password"
    edt -a aes-ctr -m decrypt -i file.enc -o file.txt -k "myPass123"
  
  Asymmetric Crypto:
    edt -a rsa -m encrypt -i msg.txt -o msg.enc --pubkey public.pem
    edt -a rsa -m decrypt -i msg.enc -o msg.txt --privkey private.pem
    edt -a ecc -m encrypt -i secret.txt -o secret.enc --pubkey ecc_pub.pem
  
  Hashing:
    edt -a sha256 -m hash -i file.txt -o hash.txt
    edt -a blake2b -m hash -i data.txt -o checksum.txt
    edt -a sha3-512 -m hash -i document.txt -o digest.txt
  
  Key Generation:
    edt --generate-keys rsa --output keypair --size 4096
    edt --generate-keys ecc --output ecc_keys --curve p384
    edt --generate-keys ed25519 --output signing_keys
  
  Analysis Tools:
    edt --analyze caesar_cipher.txt
    edt --list-algorithms
    edt --algorithm-info aes-gcm
    edt --recommend file
        """,
    )

    # Main operation arguments
    parser.add_argument("-a", "--algorithm", choices=cli.get_supported_algorithms())
    parser.add_argument("-m", "--mode", choices=["encrypt", "decrypt", "hash", "sign", "verify"])
    parser.add_argument("-i", "--input", help="Input file or text")
    parser.add_argument("-o", "--output", help="Output file")
    parser.add_argument("-k", "--key", help="Key/password/shift value")
    
    # Key file arguments
    parser.add_argument("--pubkey", help="Path to public key (PEM)")
    parser.add_argument("--privkey", help="Path to private key (PEM)")
    parser.add_argument("--key-password", help="Password for encrypted private key")
    
    # Algorithm-specific options
    parser.add_argument("--kdf", choices=["pbkdf2", "scrypt"], default="pbkdf2", 
                       help="Key derivation function (for AES)")
    parser.add_argument("--cipher-mode", choices=["gcm", "cbc", "ctr"], 
                       help="Cipher mode (for AES)")
    parser.add_argument("--compression", action="store_true",
                       help="Compress data before encryption")
    
    # Key generation
    parser.add_argument("--generate-keys", choices=["rsa", "ecc", "ed25519"],
                       help="Generate keypair")
    parser.add_argument("--size", type=int, choices=[2048, 3072, 4096],
                       help="Key size in bits (RSA only)")
    parser.add_argument("--curve", choices=["p256", "p384", "p521"],
                       help="Elliptic curve (ECC only)")
    
    # Analysis and info
    parser.add_argument("--list-algorithms", action="store_true",
                       help="List all supported algorithms")
    parser.add_argument("--algorithm-info", metavar="ALGO",
                       help="Show detailed info about algorithm")
    parser.add_argument("--recommend", choices=["password", "file", "message", "hash", "learning"],
                       help="Get algorithm recommendation for use case")
    parser.add_argument("--analyze", metavar="FILE",
                       help="Analyze ciphertext (frequency, entropy)")
    parser.add_argument("--bruteforce", metavar="FILE",
                       help="Bruteforce classical cipher")
    
    # Miscellaneous
    parser.add_argument("--banner", action="store_true", help="Show banner")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--version", action="version", version="EDT v2.0.0")

    args = parser.parse_args()

    # Show banner if requested
    if args.banner:
        print(BANNER)
        return

    # Handle info commands
    if args.list_algorithms:
        print("\n" + cli.format_algorithm_table())
        return
    
    if args.algorithm_info:
        info = cli.get_algorithm_info(args.algorithm_info)
        if info:
            print(f"\n{'='*70}")
            print(f"Algorithm: {info['name']}")
            print(f"{'='*70}")
            print(f"Type:        {info['type']}")
            print(f"Security:    {info['security']}")
            print(f"Key/Input:   {info.get('key', info.get('output', 'N/A'))}")
            print(f"Category:    {info['category']}")
            print(f"\nDescription: {info['description']}")
            print(f"{'='*70}\n")
        else:
            print(f"[-] Algorithm '{args.algorithm_info}' not found")
        return
    
    if args.recommend:
        rec = cli.recommend_algorithm(args.recommend)
        print(f"\n{'='*70}")
        print(f"Recommendation for: {args.recommend.upper()}")
        print(f"{'='*70}")
        print(f"Primary:     {rec['primary']}")
        print(f"Alternative: {rec['alternative']}")
        print(f"Reason:      {rec['reason']}")
        print(f"{'='*70}\n")
        return
    
    # Handle key generation
    if args.generate_keys:
        handle_key_generation(args)
        return
    
    # Handle analysis
    if args.analyze:
        handle_analysis(args.analyze, args.verbose)
        return
    
    if args.bruteforce:
        handle_bruteforce(args.bruteforce)
        return
    
    # Validate required arguments
    if not all([args.algorithm, args.mode, args.input, args.output]):
        parser.error("Required: -a/--algorithm, -m/--mode, -i/--input, -o/--output")
    
    # Process main operation
    try:
        process_operation(args)
    except exceptions.CryptoException as e:
        print(f"\n[-] {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    except Exception as e:
        print(f"\n[-] Unexpected error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


# ============================================================================
# OPERATION PROCESSOR
# ============================================================================

def process_operation(args):
    """Main operation handler for encrypt/decrypt/hash"""
    
    # Read input
    input_path = Path(args.input)
    if input_path.is_file():
        data = utils.read_file(input_path) if args.algorithm in cli.get_classical_algorithms() else utils.read_binary(input_path)
    else:
        data = args.input.strip()
    
    algo = args.algorithm.lower()
    result = None

    # ========== CLASSICAL CIPHERS ==========
    if algo == "caesar":
        shift = int(args.key or 0)
        result = cc.caesar_encrypt(data, shift) if args.mode == "encrypt" else cc.caesar_decrypt(data, shift)
    
    elif algo == "atbash":
        result = cc.atbash_encrypt(data)
    
    elif algo == "vigenere":
        if not args.key:
            raise exceptions.KeyError("Vigenère requires --key")
        result = cc.vigenere_encrypt(data, args.key) if args.mode == "encrypt" else cc.vigenere_decrypt(data, args.key)
    
    elif algo == "transposition":
        rails = int(args.key or 3)
        result = cc.transposition_encrypt(data, rails) if args.mode == "encrypt" else cc.transposition_decrypt(data, rails)
    
    elif algo == "playfair":
        if not args.key:
            raise exceptions.KeyError("Playfair requires --key")
        result = cc.playfair_encrypt(data, args.key) if args.mode == "encrypt" else cc.playfair_decrypt(data, args.key)
    
    elif algo == "beaufort":
        if not args.key:
            raise exceptions.KeyError("Beaufort requires --key")
        result = cc.beaufort_encrypt(data, args.key)
    
    elif algo == "autokey":
        if not args.key:
            raise exceptions.KeyError("Autokey requires --key")
        result = cc.autokey_encrypt(data, args.key) if args.mode == "encrypt" else cc.autokey_decrypt(data, args.key)
    
    # ========== MODERN SYMMETRIC ==========
    elif algo.startswith("aes"):
        if not args.key:
            raise exceptions.KeyError("AES requires password with --key")
        
        mode = args.cipher_mode or algo.split("-")[1] if "-" in algo else "gcm"
        
        if args.mode == "encrypt":
            if isinstance(data, str):
                data = data.encode('utf-8')
            if args.compression:
                data = utils.compress_data(data)
            ciphertext = mc.aes_encrypt(data, args.key, mode=mode, kdf=args.kdf)
            result = utils.encode_base64(ciphertext)
        else:
            ciphertext = utils.decode_base64(data) if isinstance(data, str) else data
            plaintext = mc.aes_decrypt(ciphertext, args.key, mode=mode, kdf=args.kdf)
            if args.compression:
                plaintext = utils.decompress_data(plaintext.encode('utf-8')).decode('utf-8')
            result = plaintext
    
    elif algo == "chacha20":
        if not args.key:
            raise exceptions.KeyError("ChaCha20 requires password with --key")
        
        if args.mode == "encrypt":
            if isinstance(data, str):
                data = data.encode('utf-8')
            ciphertext = mc.chacha20_encrypt(data, args.key)
            result = utils.encode_base64(ciphertext)
        else:
            ciphertext = utils.decode_base64(data) if isinstance(data, str) else data
            result = mc.chacha20_decrypt(ciphertext, args.key)
    
    # ========== ASYMMETRIC ==========
    elif algo == "rsa":
        if args.mode == "encrypt":
            if not args.pubkey:
                raise exceptions.InputError("RSA encryption requires --pubkey")
            pub_pem = Path(args.pubkey).read_bytes()
            ct = mc.rsa_encrypt(data, pub_pem)
            result = utils.encode_base64(ct)
        
        elif args.mode == "decrypt":
            if not args.privkey:
                raise exceptions.InputError("RSA decryption requires --privkey")
            priv_pem = Path(args.privkey).read_bytes()
            ct = utils.decode_base64(data) if isinstance(data, str) else data
            result = mc.rsa_decrypt(ct, priv_pem)
    
    elif algo == "ecc":
        if args.mode == "encrypt":
            if not args.pubkey:
                raise exceptions.InputError("ECC encryption requires --pubkey")
            pub_pem = Path(args.pubkey).read_bytes()
            ct = mc.ecc_encrypt(data, pub_pem)
            result = utils.encode_base64(ct)
        
        elif args.mode == "decrypt":
            if not args.privkey:
                raise exceptions.InputError("ECC decryption requires --privkey")
            priv_pem = Path(args.privkey).read_bytes()
            ct = utils.decode_base64(data) if isinstance(data, str) else data
            result = mc.ecc_decrypt(ct, priv_pem)
    
    # ========== HASHING ==========
    elif algo in cli.get_hash_algorithms():
        if args.mode != "hash":
            raise exceptions.OperationNotSupportedError(args.mode, algo)
        
        hash_funcs = {
            "sha256": mc.sha256_hash,
            "sha512": mc.sha512_hash,
            "sha3-256": mc.sha3_256_hash,
            "sha3-512": mc.sha3_512_hash,
            "blake2b": mc.blake2b_hash,
        }
        result = hash_funcs[algo](data)
    
    else:
        raise exceptions.UnsupportedAlgorithmError(algo)
    
    # Write output
    utils.write_file(args.output, result)
    print(f"\n[+] {algo.upper()} {args.mode} complete → {args.output}")
    
    if args.verbose:
        print(f"[*] Input size: {len(data) if isinstance(data, (str, bytes)) else 'N/A'}")
        print(f"[*] Output size: {len(result) if isinstance(result, (str, bytes)) else 'N/A'}")


# ============================================================================
# KEY GENERATION HANDLER
# ============================================================================

def handle_key_generation(args):
    """Handle keypair generation"""
    key_type = args.generate_keys
    output_name = args.output or f"{key_type}_keypair"
    password = args.key_password
    
    print(f"\n[*] Generating {key_type.upper()} keypair...")
    
    if key_type == "rsa":
        size = args.size or 4096
        priv, pub = km.generate_rsa_keys(key_size=size, password=password)
    elif key_type == "ecc":
        curve = args.curve or "p384"
        priv, pub = km.generate_ecc_keys(curve=curve, password=password)
    elif key_type == "ed25519":
        priv, pub = km.generate_ed25519_keys(password=password)
    
    priv_file, pub_file = km.save_keypair(priv, pub, base_name=output_name)
    
    print(f"[+] Keypair generated successfully!")
    print(f"[+] Private key: {priv_file}")
    print(f"[+] Public key:  {pub_file}")
    
    # Show fingerprint
    fingerprint = km.get_key_fingerprint(pub)
    print(f"[+] Fingerprint: {fingerprint[:32]}...")


# ============================================================================
# ANALYSIS HANDLER
# ============================================================================

def handle_analysis(filepath: str, verbose: bool = False):
    """Analyze ciphertext for entropy, frequency, etc."""
    print(f"\n[*] Analyzing: {filepath}\n")
    
    data = utils.read_binary(filepath)
    
    # File info
    print(f"{'='*70}")
    print(f"FILE INFORMATION")
    print(f"{'='*70}")
    print(f"Size: {utils.format_bytes(len(data))}")
    
    # Entropy analysis
    entropy = utils.calculate_entropy(data)
    print(f"Entropy: {entropy:.2f} bits/byte")
    
    if utils.is_likely_encrypted(data):
        print(f"Status: Likely encrypted/compressed (high entropy)")
    else:
        print(f"Status: Likely plaintext (low entropy)")
    
    # Frequency analysis (if text)
    try:
        text = data.decode('utf-8')
        freq = cc.frequency_analysis(text)
        
        print(f"\n{'='*70}")
        print(f"FREQUENCY ANALYSIS (Top 10)")
        print(f"{'='*70}")
        
        for i, (char, pct) in enumerate(list(freq.items())[:10]):
            bar = "█" * int(pct / 2)
            print(f"{char}: {pct:5.2f}% {bar}")
    except:
        pass
    
    print(f"{'='*70}\n")


# ============================================================================
# BRUTEFORCE HANDLER
# ============================================================================

def handle_bruteforce(filepath: str):
    """Bruteforce Caesar cipher"""
    print(f"\n[*] Bruteforcing Caesar cipher: {filepath}\n")
    
    text = utils.read_file(filepath)
    results = cc.caesar_bruteforce(text)
    
    print(f"{'='*70}")
    print(f"CAESAR BRUTEFORCE RESULTS")
    print(f"{'='*70}")
    
    for shift, plaintext in results:
        preview = utils.truncate_string(plaintext, 60)
        print(f"Shift {shift:2d}: {preview}")
    
    print(f"{'='*70}\n")


# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    main()
