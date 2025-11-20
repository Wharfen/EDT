# 🔐 EDT - Encryption Decryption Tool

**Pure text encryption. Beautiful. Unbreakable.**

A comprehensive command-line encryption/decryption tool supporting classical ciphers and modern cryptography with a beautiful terminal interface.

---

## ✨ Features

### 🎯 Classical Ciphers
- **Caesar Cipher** - Shift cipher with bruteforce support
- **Atbash Cipher** - Alphabet reversal
- **Vigenère Cipher** - Polyalphabetic substitution
- **Rail Fence** - Transposition cipher
- **Playfair Cipher** - Digraph substitution
- **Beaufort Cipher** - Reciprocal cipher
- **Autokey Cipher** - Self-extending key

### 🔒 Modern Cryptography
- **AES-256** (GCM/CBC/CTR modes) - Industry standard symmetric encryption
- **ChaCha20-Poly1305** - Modern AEAD cipher
- **RSA-4096** - Asymmetric encryption with OAEP
- **ECC (P-256/P-384/P-521)** - Elliptic curve cryptography
- **Ed25519** - Fast digital signatures

### #️⃣ Hash Functions
- **SHA-256/512** - Secure Hash Algorithm
- **SHA3-256/512** - Keccak-based hashing
- **BLAKE2b** - High-speed cryptographic hash
- **HMAC** - Message authentication codes

### 🛠️ Advanced Features
- Password-protected private keys
- Multiple KDFs (PBKDF2, Scrypt)
- Compression before encryption
- Frequency analysis & Kasiski examination
- Entropy analysis & file inspection
- Base64/Base32/Hex encoding
- Secure key generation & rotation

---

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/edt.git
cd edt

# Install dependencies
pip install -r requirements.txt

# Optional: Install in development mode
pip install -e .
```

### Requirements
- Python 3.9+
- cryptography >= 42.0.0
- rich >= 13.7.0
- typer >= 0.12.0

---

## 🚀 Quick Start

EDT provides **two interfaces**: a **Typer-based CLI** (`edt` command) for interactive use, and a **traditional argparse CLI** (`main.py`) for scripting.

### Using the `edt` Command (Recommended)

```bash
# Install as command
pip install -e .

# Encrypt with AES-GCM
edt encrypt "Hello World" --algo aes-gcm --key mypassword

# Decrypt
edt decrypt [ciphertext] --algo aes-gcm --key mypassword

# Generate RSA keypair
edt keygen rsa --output my_keys --size 4096

# Hash a file
edt hash "data to hash" --algo sha256

# List all algorithms
edt algorithms

# Show algorithm details
edt info aes-gcm
```

### Using main.py (For Scripting)

```bash
# Encrypt with AES-GCM
python main.py -a aes-gcm -m encrypt -i message.txt -o encrypted.bin -k "MyPassword123"

# Decrypt
python main.py -a aes-gcm -m decrypt -i encrypted.bin -o decrypted.txt -k "MyPassword123"

# Generate RSA keypair
python main.py --generate-keys rsa --output my_keys --size 4096

# Hash a file
python main.py -a sha256 -m hash -i document.pdf -o checksum.txt
```

---

## 📚 Usage Examples

### Classical Ciphers

```bash
# Caesar cipher (shift by 13)
python main.py -a caesar -m encrypt -i msg.txt -o cipher.txt -k 13

# Bruteforce Caesar cipher
python main.py --bruteforce cipher.txt

# Vigenère cipher
python main.py -a vigenere -m encrypt -i plain.txt -o cipher.txt -k SECRETKEY

# Playfair cipher
python main.py -a playfair -m encrypt -i msg.txt -o cipher.txt -k KEYWORD
```

### Modern Encryption

```bash
# AES-GCM with PBKDF2
python main.py -a aes-gcm -m encrypt -i data.txt -o data.enc -k "password" --kdf pbkdf2

# AES-CBC mode
python main.py -a aes-cbc -m encrypt -i file.txt -o file.enc -k "password"

# ChaCha20-Poly1305 with Scrypt KDF
python main.py -a chacha20 -m encrypt -i secrets.txt -o secrets.enc -k "password" --kdf scrypt

# With compression
python main.py -a aes-gcm -m encrypt -i large_file.txt -o compressed.enc -k "pass" --compression
```

### Asymmetric Cryptography

```bash
# Generate RSA-4096 keypair
python main.py --generate-keys rsa --output rsa_keys --size 4096

# Generate password-protected ECC keypair
python main.py --generate-keys ecc --output ecc_keys --curve p384 --key-password

# RSA encryption/decryption
python main.py -a rsa -m encrypt -i message.txt -o encrypted.bin --pubkey rsa_keys_public.pem
python main.py -a rsa -m decrypt -i encrypted.bin -o message.txt --privkey rsa_keys_private.pem

# ECC encryption/decryption
python main.py -a ecc -m encrypt -i secret.txt -o secret.enc --pubkey ecc_keys_public.pem
python main.py -a ecc -m decrypt -i secret.enc -o secret.txt --privkey ecc_keys_private.pem
```

### Hashing & Analysis

```bash
# SHA-256 hash
python main.py -a sha256 -m hash -i document.txt -o hash.txt

# BLAKE2b (faster)
python main.py -a blake2b -m hash -i large_file.bin -o hash.txt

# Analyze file entropy
python main.py --analyze suspicious_file.dat
```

---

## 🗂️ Project Structure

```
edt/
├── main.py                 # Argparse CLI entry point
├── modules/
│   ├── __init__.py        # Package initialization
│   ├── classical.py       # Classical ciphers (7 algorithms)
│   ├── modern.py          # Modern crypto (AES, ChaCha20, RSA, ECC, Ed25519)
│   ├── keys.py            # Key generation & management
│   ├── cli.py             # Algorithm registry & CLI helpers
│   ├── utils.py           # Utilities (encoding, compression, I/O)
│   ├── exceptions.py      # Custom exception hierarchy
│   └── tui.py             # Typer terminal interface
├── tests/
│   ├── test_classical.py
│   ├── test_modern.py
│   ├── test_keys.py
│   ├── test_cli.py
│   └── test_utils.py
├── requirements.txt
├── pyproject.toml
└── README.md
```

---

## 🔬 Algorithm Details

### Security Levels

| Level | Algorithms | Use Case |
|-------|-----------|----------|
| **Educational** | Caesar, Atbash | Learning only |
| **Low** | Vigenère, Transposition, Beaufort | Historical interest |
| **Low-Medium** | Playfair, Autokey | Educational crypto |
| **High** | AES, ChaCha20, RSA, ECC | Production use ✓ |

### Key Sizes

| Algorithm | Key Size | Notes |
|-----------|----------|-------|
| AES | 256-bit | Via PBKDF2 (600k iterations) |
| ChaCha20-Poly1305 | 256-bit | Via Scrypt (N=2²⁰) |
| RSA | 2048-4096 bit | 4096 recommended |
| ECC | P-256/384/521 | P-384 recommended |
| Ed25519 | 256-bit | Fast signatures |

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/

# Run specific test file
pytest tests/test_modern.py

# Verbose output
pytest -v tests/

# With coverage
pytest --cov=modules tests/
```

---

## 🔒 Security Considerations

### ✅ Best Practices
- Use **AES-GCM** or **ChaCha20-Poly1305** for symmetric encryption
- Use **RSA-4096** or **ECC-P384** for asymmetric encryption
- Always use strong, unique passwords (20+ characters)
- Enable password protection for private keys
- Use **Scrypt** KDF for memory-hard key derivation
- Verify file integrity with SHA-256 checksums

### ⚠️ Warnings
- **Never** use classical ciphers for real security
- Caesar, Vigenère, etc. are **educational only**
- Store private keys securely (chmod 600)
- Use different keys for different purposes
- Don't reuse encryption keys

---

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing`)
5. Open a Pull Request

---

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details

---

## 🙏 Acknowledgments

- [Python Cryptography](https://cryptography.io/) - Cryptographic primitives
- [Rich](https://rich.readthedocs.io/) - Beautiful terminal output
- [Typer](https://typer.tiangolo.com/) - Modern CLI framework

---

**EDT** - *Where encryption meets elegance* 🔐✨
