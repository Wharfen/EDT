"""
Test suite for modern cryptography
"""
import pytest
from modules import modern as mc
from modules import utils


class TestAESEncryption:
    def test_aes_gcm_roundtrip(self):
        plaintext = "This is a super secret message!"
        password = "CorrectHorseBatteryStaple123"
        
        ciphertext = mc.aes_encrypt(plaintext, password, mode="gcm")
        recovered = mc.aes_decrypt(ciphertext, password, mode="gcm")
        
        assert recovered == plaintext
    
    def test_aes_cbc_roundtrip(self):
        plaintext = "Secret data in CBC mode"
        password = "MyPassword123"
        
        ciphertext = mc.aes_encrypt(plaintext, password, mode="cbc")
        recovered = mc.aes_decrypt(ciphertext, password, mode="cbc")
        
        assert recovered == plaintext
    
    def test_aes_ctr_roundtrip(self):
        plaintext = "CTR mode streaming cipher"
        password = "StreamKey456"
        
        ciphertext = mc.aes_encrypt(plaintext, password, mode="ctr")
        recovered = mc.aes_decrypt(ciphertext, password, mode="ctr")
        
        assert recovered == plaintext
    
    def test_aes_wrong_password_fails(self):
        plaintext = "Sensitive data"
        ciphertext = mc.aes_encrypt(plaintext, "right-password", mode="gcm")
        
        with pytest.raises(Exception):  # cryptography raises InvalidTag
            mc.aes_decrypt(ciphertext, "wrong-password", mode="gcm")
    
    def test_aes_with_scrypt_kdf(self):
        plaintext = "Testing Scrypt KDF"
        password = "ScryptPass789"
        
        ciphertext = mc.aes_encrypt(plaintext, password, kdf="scrypt")
        recovered = mc.aes_decrypt(ciphertext, password, kdf="scrypt")
        
        assert recovered == plaintext


class TestChaCha20Encryption:
    def test_chacha20_roundtrip(self):
        plaintext = "ChaCha20 is fast!"
        password = "MobileSecure123"
        
        ciphertext = mc.chacha20_encrypt(plaintext, password)
        recovered = mc.chacha20_decrypt(ciphertext, password)
        
        assert recovered == plaintext
    
    def test_chacha20_bytes_input(self):
        plaintext = b"Binary data here"
        password = "BinaryPass456"
        
        ciphertext = mc.chacha20_encrypt(plaintext, password)
        recovered = mc.chacha20_decrypt(ciphertext, password)
        
        assert recovered == plaintext.decode('utf-8')


class TestRSAEncryption:
    def test_rsa_roundtrip(self):
        from modules import keys as km
        
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        message = "RSA works perfectly!"
        
        ciphertext = mc.rsa_encrypt(message, pub_pem)
        recovered = mc.rsa_decrypt(ciphertext, priv_pem)
        
        assert recovered == message
    
    def test_rsa_sign_verify(self):
        from modules import keys as km
        
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        message = "Sign this message"
        
        signature = mc.rsa_sign(message, priv_pem)
        assert mc.rsa_verify(message, signature, pub_pem) == True
    
    def test_rsa_verify_wrong_signature(self):
        from modules import keys as km
        
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        message = "Original message"
        
        signature = mc.rsa_sign(message, priv_pem)
        assert mc.rsa_verify("Tampered message", signature, pub_pem) == False


class TestECCEncryption:
    def test_ecc_roundtrip(self):
        from modules import keys as km
        
        priv_pem, pub_pem = km.generate_ecc_keys(curve="p384")
        message = "ECC encryption test"
        
        ciphertext = mc.ecc_encrypt(message, pub_pem)
        recovered = mc.ecc_decrypt(ciphertext, priv_pem)
        
        assert recovered == message


class TestHashFunctions:
    def test_sha256_deterministic(self):
        text = "hello world"
        h1 = mc.sha256_hash(text)
        h2 = mc.sha256_hash(text)
        assert h1 == h2
        assert len(h1) == 64  # hex string
    
    def test_sha512_output_length(self):
        text = "test data"
        h = mc.sha512_hash(text)
        assert len(h) == 128  # 512 bits = 64 bytes = 128 hex chars
    
    def test_sha3_256_hash(self):
        text = "SHA3 test"
        h = mc.sha3_256_hash(text)
        assert len(h) == 64
        assert h.isalnum()
    
    def test_sha3_512_hash(self):
        text = "SHA3-512 test"
        h = mc.sha3_512_hash(text)
        assert len(h) == 128
    
    def test_blake2b_hash(self):
        text = "BLAKE2b test"
        h = mc.blake2b_hash(text)
        assert len(h) == 128  # default 64 bytes
    
    def test_blake2b_custom_size(self):
        text = "custom size"
        h = mc.blake2b_hash(text, digest_size=32)
        assert len(h) == 64  # 32 bytes = 64 hex chars
    
    def test_hash_bytes_input(self):
        data = b"binary input"
        h1 = mc.sha256_hash(data)
        h2 = mc.sha256_hash(data.decode('utf-8'))
        assert h1 == h2


class TestHMAC:
    def test_hmac_sign_verify(self):
        data = "Important message"
        key = "secret_key"
        
        signature = mc.hmac_sign(data, key)
        assert mc.hmac_verify(data, key, signature) == True
    
    def test_hmac_wrong_key_fails(self):
        data = "Message"
        key = "correct_key"
        
        signature = mc.hmac_sign(data, key)
        assert mc.hmac_verify(data, "wrong_key", signature) == False
    
    def test_hmac_sha512(self):
        data = "SHA-512 HMAC"
        key = "key"
        
        sig1 = mc.hmac_sign(data, key, algorithm="sha512")
        sig2 = mc.hmac_sign(data, key, algorithm="sha256")
        
        # Different algorithms should produce different signatures
        assert sig1 != sig2
        assert len(sig1) > len(sig2)  # SHA-512 is longer


class TestFileEncryption:
    def test_encrypt_decrypt_file(self, tmp_path):
        input_file = tmp_path / "plain.txt"
        encrypted_file = tmp_path / "encrypted.bin"
        decrypted_file = tmp_path / "decrypted.txt"
        
        # Create test file
        original_data = "This is secret file content!"
        input_file.write_text(original_data)
        
        # Encrypt
        mc.encrypt_file(str(input_file), str(encrypted_file), "password123")
        
        # Decrypt
        mc.decrypt_file(str(encrypted_file), str(decrypted_file), "password123")
        
        # Verify
        recovered_data = decrypted_file.read_text()
        assert recovered_data == original_data