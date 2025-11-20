### EDT Encryption Tool FAQ

**General**

1. What is EDT?  
   EDT (Encryption Decryption Tool) is a command-line tool offering multi-algorithm encryption, decryption, hashing, and cryptographic key management.

2. Which encryption algorithms are supported?  
   Classical ciphers: Caesar, Vigenère, Playfair, Atbash, Transposition, Beaufort, Autokey.  
   Modern symmetric encryption: AES (GCM, CBC, CTR), ChaCha20.  
   Asymmetric encryption: RSA, ECC.  
   Hashing: SHA256, SHA512, SHA3-256, SHA3-512, BLAKE2b.

3. What operation modes does EDT provide?  
   Encrypt, decrypt, and hash.

4. How do I specify the algorithm and mode?  
   Use `-a` or `--algorithm` for algorithm and `-m` or `--mode` for operation mode.

5. Can I use EDT without input/output files?  
   Input can be raw text if the given path does not point to a file; output requires a file path.

6. How is key handling done?  
   Keys/passwords are passed via `-k` for symmetric ciphers or `--pubkey`/`--privkey` for asymmetric keys.

7. Does EDT support compression?  
   Yes, with the `--compression` flag before encryption.

8. Can encrypted output be encoded for ease of transmission?  
   Yes, encrypted output is automatically base64-encoded for modern algorithms.

**Classical Ciphers**

9. How do I encrypt using the Caesar cipher?  
   Specify `-a caesar -m encrypt` with a shift key via `-k`.

10. Is a key required for the Atbash cipher?  
    No, Atbash works without a key.

11. What algorithms need a key?  
    Vigenère, Playfair, Beaufort, Autokey, and Caesar (for shift value).

12. How to decrypt a Playfair cipher?  
    Use `-a playfair -m decrypt -k KEYWORD`.

13. What is the default rail count for transposition cipher?  
    Default is 3 rails if none specified.

14. How to analyze text for frequency?  
    Use the `frequency_analysis()` function from the classical module in Python API.

15. Can EDT run brute force on Caesar cipher?  
    Yes, with `--bruteforce -i inputfile`.

16. What is Kasiski examination?  
    It's a method to analyze Vigenère cipher key length, available via `kasiski_examination()` function in Python API.

**Modern Symmetric Encryption**

17. What AES modes does EDT support?  
    GCM, CBC, and CTR.

18. Can I use ChaCha20 encryption?  
    Yes, specify `-a chacha20`.

19. Which key derivation functions are available?  
    PBKDF2 (default) and scrypt (`--kdf` flag).

20. How to encrypt with AES-GCM?  
    Add `-a aes-gcm -m encrypt -k PASSWORD`.

21. Is the key mandatory for AES and ChaCha20?  
    Yes, `-k` must be provided.

22. Can data be compressed before encrypting?  
    Yes, use `--compression`.

23. How are binary files handled?  
    Read and written in binary mode for modern ciphers.

**Asymmetric Encryption**

24. How to encrypt with RSA?  
    Provide `--pubkey` and specify `-a rsa -m encrypt`.

25. What files are needed for RSA decryption?  
    Private key file with `--privkey`.

26. Is base64 encoding used for RSA ciphertext?  
    Yes, encrypted data is base64 encoded.

27. How to generate RSA keys?  
    Use `--generate-keys rsa --size 4096 --output keyname`.

28. Does EDT support ECC encryption?  
    Yes, with `-a ecc` and PEM key files.

29. Can I decrypt ECC ciphertext?  
    Use `-m decrypt` with private key.

30. How are keys secured?  
    Private keys can be password-protected via `--key-password`.

31. Can Ed25519 keys be generated?  
    Yes, using `--generate-keys ed25519`.

**Hashing**

32. What hash algorithms are supported?  
    SHA256, SHA512, SHA3-256, SHA3-512, BLAKE2b.

33. How to hash a file?  
    Specify `-a sha256 -m hash -i file.txt -o out.txt`.

34. Is verbose hash output supported?  
    Yes, add `--verbose` to print hash to console.

35. Can hashing algorithms be mixed?  
    Only one algorithm used per invocation.

36. Are hashes reversible?  
    No, cryptographic hashes are one-way.

**Key Generation & Management**

37. How to generate ECC keys?  
    Use `--generate-keys ecc --output keys --curve p384`.

38. Can I choose RSA key size?  
    Yes, 2048, 3072, or 4096 bits.

39. Are key files PEM formatted?  
    Yes.

40. Can keys be password-protected?  
    Yes, specify `--key-password`.

41. How do I get info on a key file?  
    Use `edt info` or check keys module functions.

42. Where are keys saved?  
    Named after output base with suffixes for private/public.

43. Is key generation confirmed?  
    Yes, prints paths and status.

44. Can I generate Ed25519 keys?  
    Yes, Ed25519 keys supported.

**File and Data Handling**

45. Are input and output files mandatory?  
    Output is always required; input can be file or raw text.

46. How does EDT handle file types?  
    Text for classical ciphers; binary for modern and asymmetric.

47. Is overwrite protection included?  
    No explicit prompts; be cautious.

48. Can raw input be encrypted?  
    Yes, if input path is not found as file.

49. Does EDT automatically detect input mode?  
    Yes, reads binary for modern ciphers, text otherwise.

50. Are compressed files supported?  
    Compression is optional pre-encryption.

51. How to decode base64 ciphertext?  
    EDT handles base64 decoding internally if base64 output was used.

52. Can I encrypt without outputting to a file?  
    Currently, output file parameter is required.

53. How large can files be?  
    Limited only by system resources.

54. Can outputs be displayed in console?  
    Hashes can with verbose mode; encrypted binary outputs generally saved.

55. How are multi-part files handled?  
    Not natively supported; process parts manually.

**Analysis and Debugging**

56. How to analyze file entropy?  
    Use `--analyze -i file` or `edt analyze file`.

57. What entropy levels indicate encryption?  
    High entropy (close to 8 bits/byte) suggests encryption or compression.

58. Is checksum displayed in analysis?  
    Yes, SHA-256 is computed.

59. What does frequency analysis show?  
    Character frequency and percentage distribution. Use `classical.frequency_analysis()` function in Python API.

60. Can multiple analysis operations be chained?  
    Not directly; run commands separately.

61. How are errors communicated?  
    Via descriptive console messages.

62. Is stack trace shown on errors?  
    Only if verbose flag `--verbose` is used.

63. How does EDT handle missing keys?  
    Raises KeyError with message.

64. Are interrupt signals handled gracefully?  
    Yes, KeyboardInterrupt results in clean exit.

65. What to do on unexpected errors?  
    Use verbose mode to debug or check logs.

**Usage Examples**

66. Encrypt with Caesar cipher:  
    `python main.py -a caesar -m encrypt -i msg.txt -o enc.txt -k 3`

67. Decrypt Vigenère cipher:  
    `python main.py -a vigenere -m decrypt -i enc.txt -o dec.txt -k SECRET`

68. Encrypt file with AES-GCM:  
    `python main.py -a aes-gcm -m encrypt -i file.txt -o file.enc -k "Pass123"`

69. Decrypt file with ChaCha20:  
    `python main.py -a chacha20 -m decrypt -i file.enc -o file.txt -k "Pass123"`

70. Generate RSA 4096-bit keys:  
    `python main.py --generate-keys rsa --size 4096 --output rsa_keys`

71. Run frequency analysis:  
    Use `classical.frequency_analysis()` function from Python API

72. Perform Kasiski examination:  
    Use `classical.kasiski_examination()` function from Python API

73. Brute force Caesar cipher:  
    `python main.py --bruteforce -i cipher.txt`

74. Get info on AES-GCM algorithm:  
    `python main.py --algorithm-info aes-gcm`

75. Show key info for private.pem:  
    Use `keys.get_key_info()` function from Python API

**Security and Best Practices**

76. Is a key mandatory for encryption/decryption?  
    Yes, except Atbash cipher.

77. How to securely manage keys?  
    Store keys safely, use passwords for private keys.

78. Does EDT use secure defaults?  
    PBKDF2 is default KDF, strong algorithms implemented.

79. Can weak keys compromise security?  
    Yes, always use strong, unpredictable keys.

80. Is password strength enforced?  
    No enforcement, but strong passwords recommended.

81. Are private keys encrypted by default?  
    No, only if password is set during generation.

82. Can compressed files be attacked more easily?  
    Compression can add complexity; do not rely solely on compression for security.

83. How to verify integrity of decrypted data?  
    Use hashing functions pre and post decryption.

84. Is EDT open source?  
    The script suggests modular design, usually associated with open projects.

85. Are algorithm vulnerabilities addressed?  
    Supported algorithms are industry-standard and maintained.

**Technical Details**

86. Which languages/libraries does EDT use?  
    Python 3 with cryptography library for cryptographic primitives.

87. How are errors managed?  
    Custom exceptions and clear error messages.

88. Is parallel processing used?  
    No, operations appear sequential.

89. Does EDT support key derivation functions?  
    Yes, PBKDF2 and scrypt.

90. How are binary files handled?  
    Read and written as bytes, especially for modern encryption.

91. Is base64 encoding/decoding automatic?  
    Yes for modern algorithms.

92. What is the default ECC curve?  
    p384.

93. Can I specify private key password for decryptions?  
    Yes, use `--key-password`.

94. How is data compression implemented?  
    Uses zlib compression utility.

95. Can EDT write output to stdout?  
    Not by default; output file argument is required.

96. Are file metadata shown during analysis?  
    Yes, filename, size, and path are displayed.

97. Is entropy measured in bits per byte?  
    Yes, using Shannon entropy formula.

98. What does `utils.truncate_string` do?  
    Truncates long strings for preview during brute-force output.

99. Are all cryptographic exceptions custom defined?  
    Yes, in the exceptions module.

100. How is the command-line interface organized?  
     Uses argparse with clear options, help, and examples.
