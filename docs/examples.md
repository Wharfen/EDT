# EDT CLI Usage Examples

This document provides practical examples illustrating common workflows and command usages with the EDT Advanced Encryption CLI tool.

---

## Classical Cipher Examples

### Caesar Cipher Encryption with Shift 13
```
python main.py -a caesar -m encrypt -i message.txt -o encrypted.txt -k 13
```
Encrypts `message.txt` by shifting letters 13 positions. Output saved to `encrypted.txt`.

### Vigenère Cipher Decryption
```
python main.py -a vigenere -m decrypt -i cipher.txt -o plain.txt -k SECRETKEY
```
Decrypts Vigenère ciphertext using the key `SECRETKEY`.

### Brute Force All Caesar Shifts
```
python main.py --bruteforce cipher.txt
```
Attempts all 26 shifts on the input ciphertext and prints previews.

---

## Modern Symmetric Encryption Examples

### AES-GCM File Encryption with Compression and Base64 Output
```
python main.py -a aes-gcm -m encrypt -i file.txt -o file.enc -k "StrongPass123" --compression
```
Encrypts `file.txt` using AES-GCM, compresses input before encryption, and outputs encrypted ciphertext.

### AES-CBC Decryption
```
python main.py -a aes-cbc -m decrypt -i file.enc -o decrypted.txt -k "StrongPass123"
```
Decrypts AES-CBC encrypted file.

### ChaCha20-Poly1305 Encryption
```
python main.py -a chacha20 -m encrypt -i data.txt -o data.enc -k "SecurePass!"
```
Encrypts `data.txt` with ChaCha20-Poly1305 AEAD cipher.

---

## Asymmetric Encryption Examples

### RSA Encryption with Public Key
```
python main.py -a rsa -m encrypt -i secret.txt -o secret.enc --pubkey public.pem
```
Encrypts using RSA public key from `public.pem`.

### RSA Decryption with Private Key and Password
```
python main.py -a rsa -m decrypt -i secret.enc -o secret.txt --privkey private.pem --key-password MyPassword
```
Decrypts RSA ciphertext using private key protected by `MyPassword`.

### ECC Encryption
```
python main.py -a ecc -m encrypt -i confidential.txt -o confidential.enc --pubkey ecc_pub.pem
```
Encrypts using Elliptic Curve Cryptography public key.

---

## Hashing Examples

### SHA256 Hash Generation
```
python main.py -a sha256 -m hash -i document.txt -o checksum.txt --verbose
```
Generates SHA256 hash of `document.txt` and prints it verbosely on console.

### BLAKE2b Hash of Binary File
```
python main.py -a blake2b -m hash -i executable.bin -o hash.txt
```
Hashes a binary file with BLAKE2b.

---

## Key Generation Examples

### Generate RSA Keypair with 4096-bit Key
```
python main.py --generate-keys rsa --size 4096 --output rsa_keys
```
Generates RSA keys saved as `rsa_keys_private.pem` and `rsa_keys_public.pem`.

### Generate ECC Keypair on Curve p384
```
python main.py --generate-keys ecc --curve p384 --output ecc_keys
```
Generates ECC keys using curve P-384.

### Generate Ed25519 Keypair
```
python main.py --generate-keys ed25519 --output ed_keys
```
Generates Ed25519 signing keys.

---

## Analysis and Cryptanalysis Examples

### Analyze File Entropy and Metadata
```
python main.py --analyze encrypted_file.dat
```
Prints entropy, likely encrypted status, and file metadata.

### Brute Force Caesar Cipher
```
python main.py --bruteforce ciphertext.txt
```
Displays all 26 possible Caesar decryptions.

### Frequency Analysis (Python API)
```python
from modules import classical

text = "YOUR CIPHERTEXT HERE"
freq = classical.frequency_analysis(text)
for char, percentage in freq.items():
    print(f"{char}: {percentage:.2f}%")
```

### Kasiski Examination (Python API)
```python
from modules import classical

ciphertext = "YOUR VIGENERE CIPHERTEXT"
distances = classical.kasiski_examination(ciphertext, seq_length=3)
for sequence, dist_list in distances.items():
    print(f"{sequence}: {dist_list}")
```

---

## Using the Typer CLI Interface

### Interactive Commands with `edt`

```bash
# Encrypt with AES-GCM
edt encrypt "Secret message" --algo aes-gcm --key mypassword

# Decrypt
edt decrypt [ciphertext] --algo aes-gcm --key mypassword

# Generate keys
edt keygen rsa --output keys --size 4096

# List all algorithms
edt algorithms

# Show algorithm information
edt info aes-gcm

# Encrypt file
edt encrypt-file input.txt output.enc --password mypass123

# Decrypt file
edt decrypt-file output.enc recovered.txt --password mypass123

# Analyze file
edt analyze suspicious.bin

# Show version
edt version
```

---

## Notes

- Replace file and key names with your actual paths
- Keys must be in PEM format for asymmetric operations
- Use `--verbose` for verbose output where supported
- Compression (`--compression`) option is available for file handling
- The `edt` command provides a more user-friendly interface than `main.py`
- For frequency analysis and Kasiski examination, use the Python API directly

---
