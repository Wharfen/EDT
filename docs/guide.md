# EDT Advanced Encryption CLI - Comprehensive User Guide

## Table of Contents

1. Introduction  
2. System Requirements  
3. Installation & Setup  
4. Getting Started with EDT  
5. Command Line Interface Overview  
6. Supported Algorithms  
7. Operation Modes  
8. Input and Output Handling  
9. Key Management and Security  
10. Performing Encryption and Decryption  
11. Hashing Functions  
12. Key Generation Procedures  
13. File Analysis and Cryptanalysis Tools  
14. Error Handling, Logging, and Troubleshooting  
15. Practical Use Cases and Examples  
16. Best Practices for Secure Usage  
17. Frequently Asked Questions (FAQ)  
18. Document Updates and Versioning

***

## 1. Introduction

EDT (Encryption Decryption Tool) is an advanced cryptographic command-line interface that integrates multiple encryption, decryption, hashing, and key management algorithms into a single versatile tool. It aims to provide users seamless access to classical cryptographic methods, modern symmetric encryption standards, secure asymmetric protocols, and essential auxiliary tools for cryptographic analysis and key generation. EDT is designed for security professionals, developers, and researchers requiring a powerful, scriptable interface for data protection and cryptanalysis.

***

## 2. System Requirements

To use EDT effectively, ensure the following prerequisites:

- **Operating System**: Compatible with major OS platforms (Linux, macOS, Windows) supporting Python 3.x execution.  
- **Python Version**: Python 3.9 or above is recommended for full compatibility and access to modern cryptographic libraries.  
- **Dependencies**: EDT depends on custom modules (`classical`, `modern`, `keys`, `cli`, `utils`, `exceptions`) which must be installed and accessible within the Python environment. These form the backbone for the various cryptographic operations.  
- **Permissions**: Ensure read and write permissions on input and output file paths and the ability to execute scripts from the terminal or shell.

***

## 3. Installation & Setup

### Obtaining EDT

Download or clone the repository containing the EDT tool. The repository includes the main executable script (`main.py`) and all required modules.

### Setting up environment

- Install necessary Python packages: `pip install -r requirements.txt`
- Confirm Python 3 is in your system's PATH.

### Verification

Run the help command to verify successful setup:

```bash
python main.py -h
```

This displays the CLI usage synopsis, options, and examples.

***

## 4. Getting Started with EDT

### Basic Syntax

Commands follow the syntax:

```bash
python main.py -a <algorithm> -m <mode> -i <input> -o <output> [optional flags]
```

- `-a/--algorithm`: Choose encryption, decryption, or hashing algorithm (e.g., `caesar`, `aes-gcm`, `rsa`).  
- `-m/--mode`: Specify operation mode – `encrypt`, `decrypt`, or `hash`.  
- `-i/--input`: Path to input file or direct text input if no file found.  
- `-o/--output`: File path for saving output.

Other options include key specification, compression, base64 encoding, verbosity, and advanced analysis tools detailed later.

***

## 5. Command Line Interface Overview

The CLI interface is carefully structured for flexibility and clarity:

- **Algorithm selection (`-a`)**: Limits user input to supported ciphers.  
- **Mode selection (`-m`)**: Defines operational intent.  
- **Input/output parameters (`-i` and `-o`)**: Direct file or text data flow.  
- **Key management flags (`-k`, `--pubkey`, `--privkey`)**: Required for algorithm-specific cryptographic operations.  
- **Advanced options**: Compression (`--compression`), key derivation functions (`--kdf`), verbosity (`--verbose`), and cryptanalysis commands like bruteforce (`--bruteforce`).

The CLI includes comprehensive help text guiding users through proper usage and syntax.

***

## 6. Supported Algorithms

### Classical Ciphers

- **Caesar cipher**: Simple letter shift with configurable numeric key.  
- **Vigenère cipher**: Polyalphabetic substitution requiring string key.  
- **Playfair cipher**: Digraph substitution with keyword.  
- **Atbash cipher**: Fixed substitution cipher, keyless.  
- **Transposition cipher**: Rearranges text based on rails (rows).  
- **Beaufort and Autokey ciphers**: Variants of polyalphabetic substitution needing keys.

### Modern Symmetric Encryption

- **AES Modes**:  
  - GCM (Authenticated encryption with associated data)  
  - CBC (Cipher block chaining)  
  - CTR (Counter mode)  
- **ChaCha20**: High-speed stream cipher.

### Asymmetric Encryption

- **RSA**: Widely used public-key crypto supporting configurable key sizes.  
- **ECC**: Elliptic-curve cryptography using named curves.  
- **Ed25519**: Signature scheme key generation (no encryption).

### Hashing Functions

- SHA2 family (SHA-256, SHA-512)  
- SHA3 family (SHA3-256, SHA3-512)  
- Blake2b (high-performance hash)

***

## 7. Operation Modes

### Encrypt

Transforms plaintext input into ciphertext using selected cipher and key. Optionally compress before encryption.

### Decrypt

Reverses encryption to restore original plaintext, requiring correct keys and parameters.

### Hash

Generates fixed-length digest for integrity checking or fingerprinting.

***

## 8. Input and Output Handling

- Supports both files and direct input strings for plaintext or ciphertext.  
- Automatically adopts binary mode for modern symmetric and asymmetric ciphers.  
- Files must be accessible and writable with proper filesystem permissions.  
- Output compression and base64 encoding are supported for transportability.  
- Handles both text and binary files seamlessly.

***

## 9. Key Management and Security

- Supports password protection on private keys.  
- Key files adhere to standard PEM formats to ensure compatibility.  
- Key size and curve parameters are configurable for RSA and ECC.  
- Keys can be generated, inspected, saved, and used within the tool.  
- Advises secure storage and backup to prevent unauthorized data access.

***

## 10. Performing Encryption and Decryption

- Classical ciphers require keys specific to their algorithm (numeric or string).  
- Modern symmetric schemes require password-based keys combined with KDFs (PBKDF2, scrypt).  
- Asymmetric encryption uses public/private key pairs provided via PEM files.  
- Error checking ensures required parameters and keys are provided before proceeding.

***

## 11. Hashing Functions

- Supports multiple secure algorithms for integrity and fingerprinting.  
- Hash results are output to files and optionally printed on console with verbosity enabled.  
- Cannot be reversed, only verified against identical input.

***

## 12. Key Generation Procedures

- RSA keys generated per specified bit-length (2048–4096 bits).  
- ECC keys generated for named curves (p256, p384, p521).  
- Ed25519 keys generated for secure signature operations.  
- Private keys may be optionally encrypted with user password.

***

## 13. File Analysis and Cryptanalysis Tools

- File metadata and entropy measurements reveal randomness indicating encryption or compression.  
- Frequency analysis provides distribution statistics of characters useful for classical cipher breaking.  
- Kasiski examination identifies probable key lengths in polyalphabetic ciphers (e.g., Vigenère).  
- Brute forcing assists in decrypting Caesar ciphers via exhaustive key search.

***

## 14. Error Handling, Logging, and Troubleshooting

- Extensive custom exception handling for missing keys, invalid inputs, and unsupported algorithms.  
- Verbose mode enables detailed stack traces for developers.  
- Keyboard interrupts result in graceful termination.  
- Console messages guide users to correct usage and inform operation success/failure.

***

## 15. Practical Use Cases and Examples

- Encrypt textual and binary files for secure storage or transmission.  
- Decrypt files received from trusted sources using correct keys.  
- Generate cryptographic keys for use with email, messaging, or software signing.  
- Analyze suspicious ciphertexts for potential cryptographic weaknesses.  
- Supplement cryptographic workflows in enterprise or research environments.

***

## 16. Best Practices for Secure Usage

- Always use strong, unpredictable keys and passwords.  
- Protect private keys with passwords and store securely offline.  
- Verify outputs and data integrity using hashing.  
- Use compression judiciously to avoid potential attack surface enlargement.  
- Keep EDT and dependent libraries updated for security patches.  
- Regularly audit keys and revoke compromised credentials.

***

## 17. Frequently Asked Questions (FAQ)

Refer to the companion FAQ document for comprehensive answers to common user questions related to installation, usage, error troubleshooting, and cryptographic concepts.

***

## 18. Document Updates and Versioning

- Maintain a changelog for EDT releases and documentation revisions.  
- Ensure documentation is audited periodically to maintain accuracy.  
- Use version control systems to track updates and enable user rollback.
