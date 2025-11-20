"""
Test suite for key management
"""
import pytest
from pathlib import Path
from modules import keys as km
from modules import modern as mc


class TestRSAKeyGeneration:
    def test_rsa_key_generation_2048(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        assert b"BEGIN PRIVATE KEY" in priv_pem
        assert b"BEGIN PUBLIC KEY" in pub_pem
    
    def test_rsa_key_generation_4096(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=4096)
        
        assert len(priv_pem) > 3000  # 4096-bit keys are larger
        assert len(pub_pem) > 700
    
    def test_rsa_key_generation_with_password(self):
        password = "SecurePassword123"
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048, password=password)
        
        assert b"ENCRYPTED" in priv_pem
        assert b"ENCRYPTED" not in pub_pem
    
    def test_rsa_roundtrip(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        message = "RSA encryption test!"
        
        ciphertext = mc.rsa_encrypt(message, pub_pem)
        recovered = mc.rsa_decrypt(ciphertext, priv_pem)
        
        assert recovered == message


class TestECCKeyGeneration:
    def test_ecc_key_generation_p256(self):
        priv_pem, pub_pem = km.generate_ecc_keys(curve="p256")
        
        assert b"BEGIN PRIVATE KEY" in priv_pem
        assert b"BEGIN PUBLIC KEY" in pub_pem
    
    def test_ecc_key_generation_p384(self):
        priv_pem, pub_pem = km.generate_ecc_keys(curve="p384")
        
        assert priv_pem is not None
        assert pub_pem is not None
    
    def test_ecc_key_generation_p521(self):
        priv_pem, pub_pem = km.generate_ecc_keys(curve="p521")
        
        assert b"BEGIN PRIVATE KEY" in priv_pem
    
    def test_ecc_with_password(self):
        password = "ECCPass456"
        priv_pem, pub_pem = km.generate_ecc_keys(curve="p384", password=password)
        
        assert b"ENCRYPTED" in priv_pem


class TestEd25519KeyGeneration:
    def test_ed25519_generation(self):
        priv_pem, pub_pem = km.generate_ed25519_keys()
        
        assert b"BEGIN PRIVATE KEY" in priv_pem
        assert b"BEGIN PUBLIC KEY" in pub_pem
    
    def test_ed25519_with_password(self):
        password = "SigningKey789"
        priv_pem, pub_pem = km.generate_ed25519_keys(password=password)
        
        assert b"ENCRYPTED" in priv_pem


class TestKeySaving:
    def test_save_key_to_file(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        key_file = tmp_path / "test_key.pem"
        km.save_key_to_file(pub_pem, str(key_file))
        
        assert key_file.exists()
        assert key_file.read_bytes() == pub_pem
    
    def test_save_keypair(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        priv_file, pub_file = km.save_keypair(
            priv_pem, pub_pem, 
            base_name="test_pair",
            output_dir=str(tmp_path)
        )
        
        assert Path(priv_file).exists()
        assert Path(pub_file).exists()
        assert "test_pair_private.pem" in priv_file
        assert "test_pair_public.pem" in pub_file


class TestKeyLoading:
    def test_load_private_key(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        key_file = tmp_path / "private.pem"
        km.save_key_to_file(priv_pem, str(key_file))
        
        loaded_key = km.load_private_key(str(key_file))
        assert loaded_key is not None
    
    def test_load_public_key(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        key_file = tmp_path / "public.pem"
        km.save_key_to_file(pub_pem, str(key_file))
        
        loaded_key = km.load_public_key(str(key_file))
        assert loaded_key is not None
    
    def test_load_encrypted_private_key(self, tmp_path):
        password = "LoadTest123"
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048, password=password)
        
        key_file = tmp_path / "encrypted_private.pem"
        km.save_key_to_file(priv_pem, str(key_file))
        
        loaded_key = km.load_private_key(str(key_file), password=password)
        assert loaded_key is not None


class TestKeyConversion:
    def test_export_public_key_ssh(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        ssh_format = km.export_public_key_ssh(pub_pem)
        assert b"ssh-rsa" in ssh_format
    
    def test_export_private_key_der(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        der_format = km.export_private_key_der(priv_pem)
        assert isinstance(der_format, bytes)
        assert b"BEGIN" not in der_format  # DER is binary, not PEM


class TestKeyFingerprint:
    def test_get_key_fingerprint_sha256(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        fingerprint = km.get_key_fingerprint(pub_pem, algorithm="sha256")
        assert len(fingerprint) == 64  # SHA-256 hex
        assert fingerprint.isalnum()
    
    def test_get_key_fingerprint_sha512(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        fingerprint = km.get_key_fingerprint(pub_pem, algorithm="sha512")
        assert len(fingerprint) == 128  # SHA-512 hex
    
    def test_fingerprint_is_deterministic(self):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        fp1 = km.get_key_fingerprint(pub_pem)
        fp2 = km.get_key_fingerprint(pub_pem)
        
        assert fp1 == fp2


class TestKeyInfo:
    def test_get_key_info_rsa_private(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        key_file = tmp_path / "rsa_priv.pem"
        km.save_key_to_file(priv_pem, str(key_file))
        
        info = km.get_key_info(str(key_file))
        
        assert info["type"] == "RSA Private"
        assert info["key_size"] == 2048
        assert info["format"] == "PEM"
        assert info["encrypted"] == False
    
    def test_get_key_info_rsa_public(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=4096)
        
        key_file = tmp_path / "rsa_pub.pem"
        km.save_key_to_file(pub_pem, str(key_file))
        
        info = km.get_key_info(str(key_file))
        
        assert info["type"] == "RSA Public"
        assert info["key_size"] == 4096
    
    def test_get_key_info_encrypted(self, tmp_path):
        password = "InfoTest123"
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048, password=password)
        
        key_file = tmp_path / "encrypted.pem"
        km.save_key_to_file(priv_pem, str(key_file))
        
        info = km.get_key_info(str(key_file), password=password)
        
        assert info["encrypted"] == True
        assert info["type"] == "RSA Private"


class TestKeyValidation:
    def test_validate_keypair_valid(self, tmp_path):
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        
        priv_file = tmp_path / "private.pem"
        pub_file = tmp_path / "public.pem"
        
        km.save_key_to_file(priv_pem, str(priv_file))
        km.save_key_to_file(pub_pem, str(pub_file))
        
        assert km.validate_keypair(str(priv_file), str(pub_file)) == True
    
    def test_validate_keypair_mismatched(self, tmp_path):
        priv1_pem, pub1_pem = km.generate_rsa_keys(key_size=2048)
        priv2_pem, pub2_pem = km.generate_rsa_keys(key_size=2048)
        
        priv_file = tmp_path / "private1.pem"
        pub_file = tmp_path / "public2.pem"
        
        km.save_key_to_file(priv1_pem, str(priv_file))
        km.save_key_to_file(pub2_pem, str(pub_file))
        
        assert km.validate_keypair(str(priv_file), str(pub_file)) == False


class TestSymmetricKeyGeneration:
    def test_generate_symmetric_key_256(self):
        key = km.generate_symmetric_key(key_size=32)
        assert len(key) == 32
        assert isinstance(key, bytes)
    
    def test_generate_symmetric_key_128(self):
        key = km.generate_symmetric_key(key_size=16)
        assert len(key) == 16
    
    def test_generate_password(self):
        password = km.generate_password(length=32)
        assert len(password) == 32
        assert isinstance(password, str)
    
    def test_generate_password_no_symbols(self):
        password = km.generate_password(length=20, use_symbols=False)
        assert len(password) == 20
        # Check no common symbols
        assert not any(c in password for c in "!@#$%^&*()")


class TestKeyDerivation:
    def test_derive_key_from_password(self):
        password = "MyPassword123"
        key, salt = km.derive_key_from_password(password)
        
        assert len(key) == 32  # default 256 bits
        assert len(salt) == 16
        assert isinstance(key, bytes)
        assert isinstance(salt, bytes)
    
    def test_derive_key_deterministic_with_same_salt(self):
        password = "TestPass456"
        key1, salt = km.derive_key_from_password(password)
        key2, _ = km.derive_key_from_password(password, salt=salt)
        
        assert key1 == key2
    
    def test_derive_key_different_with_different_salt(self):
        password = "SamePassword"
        key1, salt1 = km.derive_key_from_password(password)
        key2, salt2 = km.derive_key_from_password(password)
        
        assert key1 != key2
        assert salt1 != salt2


class TestKeyRotation:
    def test_rotate_keypair(self, tmp_path):
        # Create initial keypair
        priv_pem, pub_pem = km.generate_rsa_keys(key_size=2048)
        old_file = tmp_path / "old_private.pem"
        km.save_key_to_file(priv_pem, str(old_file))
        
        # Rotate
        new_priv, new_pub = km.rotate_keypair(
            str(old_file),
            "new_keypair",
            key_type="rsa"
        )
        
        assert Path(new_priv).exists()
        assert Path(new_pub).exists()
        assert "new_keypair" in new_priv
        
        # Old key should be archived
        archived_files = list(tmp_path.glob("*.old.pem"))
        assert len(archived_files) > 0