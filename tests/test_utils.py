"""
Test suite for utility functions
"""
import pytest
from pathlib import Path
from modules import utils


class TestEncodingBase64:
    def test_base64_roundtrip(self):
        original = b"Secret message 123!@#"
        encoded = utils.encode_base64(original)
        decoded = utils.decode_base64(encoded)
        assert decoded == original
    
    def test_base64_url_safe(self):
        data = b"URL safe encoding test"
        encoded = utils.encode_base64_url(data)
        decoded = utils.decode_base64_url(encoded)
        assert decoded == data
        assert "=" not in encoded  # URL-safe removes padding


class TestEncodingBase32:
    def test_base32_roundtrip(self):
        data = b"Base32 test data"
        encoded = utils.encode_base32(data)
        decoded = utils.decode_base32(encoded)
        assert decoded == data


class TestEncodingHex:
    def test_hex_roundtrip(self):
        data = b"Hexadecimal encoding"
        encoded = utils.encode_hex(data)
        decoded = utils.decode_hex(encoded)
        assert decoded == data
    
    def test_hex_output_format(self):
        data = b"ABC"
        encoded = utils.encode_hex(data)
        assert encoded == "414243"


class TestPadding:
    def test_pad_data_pkcs7(self):
        data = b"Hello"
        padded = utils.pad_data(data, block_size=8)
        
        assert len(padded) == 8
        assert len(padded) % 8 == 0
        assert padded.endswith(b'\x03\x03\x03')
    
    def test_unpad_data_pkcs7(self):
        data = b"Hello"
        padded = utils.pad_data(data, block_size=8)
        unpadded = utils.unpad_data(padded)
        
        assert unpadded == data
    
    def test_pad_full_block(self):
        data = b"12345678"  # Exactly 8 bytes
        padded = utils.pad_data(data, block_size=8)
        
        # Should add full padding block
        assert len(padded) == 16
    
    def test_unpad_invalid_raises(self):
        # Invalid padding
        invalid_padded = b"Hello\x10\x10\x10"
        
        with pytest.raises(ValueError):
            utils.unpad_data(invalid_padded)


class TestFileIO:
    def test_read_write_file(self, tmp_path):
        test_file = tmp_path / "test.txt"
        content = "Test file content"
        
        utils.write_file(test_file, content)
        read_content = utils.read_file(test_file)
        
        assert read_content == content
    
    def test_read_write_binary(self, tmp_path):
        test_file = tmp_path / "test.bin"
        content = b"Binary content \x00\xFF"
        
        utils.write_binary(test_file, content)
        read_content = utils.read_binary(test_file)
        
        assert read_content == content
    
    def test_read_write_json(self, tmp_path):
        test_file = tmp_path / "test.json"
        content = {"key": "value", "number": 42, "nested": {"data": True}}
        
        utils.write_json(test_file, content)
        read_content = utils.read_json(test_file)
        
        assert read_content == content


class TestFileOperations:
    def test_backup_file(self, tmp_path):
        original = tmp_path / "original.txt"
        original.write_text("Original content")
        
        backup_path = utils.backup_file(original)
        
        assert Path(backup_path).exists()
        assert Path(backup_path).read_text() == "Original content"
        assert ".backup" in backup_path
    
    def test_secure_delete(self, tmp_path):
        test_file = tmp_path / "delete_me.txt"
        test_file.write_text("Sensitive data")
        
        assert test_file.exists()
        utils.secure_delete(test_file)
        assert not test_file.exists()


class TestCompression:
    def test_compress_decompress_zlib(self):
        data = b"This is test data to compress" * 100
        
        compressed = utils.compress_data(data, method="zlib")
        decompressed = utils.decompress_data(compressed, method="zlib")
        
        assert decompressed == data
        assert len(compressed) < len(data)  # Should be smaller
    
    def test_compress_decompress_gzip(self):
        data = b"GZIP compression test" * 50
        
        compressed = utils.compress_data(data, method="gzip")
        decompressed = utils.decompress_data(compressed, method="gzip")
        
        assert decompressed == data


class TestBinaryUtilities:
    def test_xor_bytes(self):
        data = b"Hello"
        key = b"Key"
        
        encrypted = utils.xor_bytes(data, key)
        decrypted = utils.xor_bytes(encrypted, key)
        
        assert decrypted == data
    
    def test_split_bytes(self):
        data = b"1234567890"
        chunks = utils.split_bytes(data, chunk_size=3)
        
        assert len(chunks) == 4
        assert chunks[0] == b"123"
        assert chunks[3] == b"0"
    
    def test_bytes_to_bits(self):
        data = b"A"  # ASCII 65 = 01000001
        bits = utils.bytes_to_bits(data)
        
        assert bits == "01000001"
    
    def test_bits_to_bytes(self):
        bits = "01000001"
        data = utils.bits_to_bytes(bits)
        
        assert data == b"A"
    
    def test_bytes_bits_roundtrip(self):
        original = b"Test123"
        bits = utils.bytes_to_bits(original)
        recovered = utils.bits_to_bytes(bits)
        
        assert recovered == original


class TestStringUtilities:
    def test_sanitize_filename(self):
        dangerous = "file<>:name/with\\bad|chars?.txt"
        safe = utils.sanitize_filename(dangerous)
        
        assert "<" not in safe
        assert ">" not in safe
        assert "/" not in safe
        assert "\\" not in safe
    
    def test_format_bytes(self):
        assert "B" in utils.format_bytes(500)
        assert "KB" in utils.format_bytes(1024)
        assert "MB" in utils.format_bytes(1024 * 1024)
        assert "GB" in utils.format_bytes(1024 * 1024 * 1024)
    
    def test_truncate_string(self):
        long_text = "This is a very long string that needs truncation"
        truncated = utils.truncate_string(long_text, max_length=20)
        
        assert len(truncated) <= 20
        assert "..." in truncated
    
    def test_truncate_short_string(self):
        short_text = "Short"
        truncated = utils.truncate_string(short_text, max_length=20)
        
        assert truncated == short_text


class TestChecksum:
    def test_calculate_checksum_sha256(self):
        data = b"Test data for checksum"
        checksum = utils.calculate_checksum(data, algorithm="sha256")
        
        assert len(checksum) == 64
        assert checksum.isalnum()
    
    def test_calculate_checksum_md5(self):
        data = b"MD5 test"
        checksum = utils.calculate_checksum(data, algorithm="md5")
        
        assert len(checksum) == 32
    
    def test_verify_checksum_valid(self):
        data = b"Verify this"
        expected = utils.calculate_checksum(data, algorithm="sha256")
        
        assert utils.verify_checksum(data, expected, algorithm="sha256") == True
    
    def test_verify_checksum_invalid(self):
        data = b"Original data"
        wrong_checksum = "0" * 64
        
        assert utils.verify_checksum(data, wrong_checksum, algorithm="sha256") == False
    
    def test_file_checksum(self, tmp_path):
        test_file = tmp_path / "checksum_test.txt"
        test_file.write_bytes(b"File content for checksum")
        
        checksum = utils.file_checksum(test_file, algorithm="sha256")
        
        assert len(checksum) == 64


class TestEntropy:
    def test_calculate_entropy_low(self):
        # Repetitive data has low entropy
        data = b"AAAAAAAAAA" * 100
        entropy = utils.calculate_entropy(data)
        
        assert entropy < 2.0
    
    def test_calculate_entropy_high(self):
        # Random data has high entropy
        import os
        data = os.urandom(1000)
        entropy = utils.calculate_entropy(data)
        
        assert entropy > 7.0
    
    def test_is_likely_encrypted_random(self):
        import os
        data = os.urandom(1000)
        
        assert utils.is_likely_encrypted(data) == True
    
    def test_is_likely_encrypted_text(self):
        data = b"This is plain text" * 50
        
        assert utils.is_likely_encrypted(data) == False


class TestRandomGeneration:
    def test_generate_random_bytes(self):
        random_bytes = utils.generate_random_bytes(32)
        
        assert len(random_bytes) == 32
        assert isinstance(random_bytes, bytes)
    
    def test_generate_random_bytes_unique(self):
        rb1 = utils.generate_random_bytes(32)
        rb2 = utils.generate_random_bytes(32)
        
        assert rb1 != rb2
    
    def test_generate_random_string(self):
        random_str = utils.generate_random_string(20, charset="alphanumeric")
        
        assert len(random_str) == 20
        assert random_str.isalnum()
    
    def test_generate_random_string_numeric(self):
        random_str = utils.generate_random_string(10, charset="numeric")
        
        assert len(random_str) == 10
        assert random_str.isdigit()
    
    def test_generate_random_string_hex(self):
        random_str = utils.generate_random_string(16, charset="hex")
        
        assert len(random_str) == 16
        assert all(c in "0123456789abcdef" for c in random_str)


class TestTimingSafeCompare:
    def test_timing_safe_compare_equal(self):
        a = "secret_value"
        b = "secret_value"
        
        assert utils.timing_safe_compare(a, b) == True
    
    def test_timing_safe_compare_different(self):
        a = "secret_value"
        b = "different_value"
        
        assert utils.timing_safe_compare(a, b) == False
    
    def test_timing_safe_compare_bytes(self):
        a = b"binary_secret"
        b = b"binary_secret"
        
        assert utils.timing_safe_compare(a, b) == True


class TestMetadata:
    def test_get_file_metadata(self, tmp_path):
        test_file = tmp_path / "metadata_test.txt"
        test_file.write_text("Content")
        
        metadata = utils.get_file_metadata(test_file)
        
        assert metadata["name"] == "metadata_test.txt"
        assert metadata["size"] > 0
        assert metadata["is_file"] == True
        assert metadata["extension"] == ".txt"
    
    def test_add_extract_metadata(self):
        ciphertext = b"Encrypted data here"
        metadata = {"algorithm": "aes-gcm", "timestamp": 1234567890}
        
        combined = utils.add_metadata_to_encrypted(ciphertext, metadata)
        extracted_ct, extracted_meta = utils.extract_metadata_from_encrypted(combined)
        
        assert extracted_ct == ciphertext
        assert extracted_meta == metadata
    
    def test_extract_metadata_none(self):
        data = b"No metadata here"
        ct, meta = utils.extract_metadata_from_encrypted(data)
        
        assert ct == data
        assert meta is None


class TestPathUtilities:
    def test_ensure_directory(self, tmp_path):
        new_dir = tmp_path / "new" / "nested" / "dir"
        
        utils.ensure_directory(new_dir)
        
        assert new_dir.exists()
        assert new_dir.is_dir()
    
    def test_list_files(self, tmp_path):
        # Create test files
        (tmp_path / "file1.txt").write_text("test")
        (tmp_path / "file2.txt").write_text("test")
        (tmp_path / "file3.py").write_text("test")
        
        txt_files = utils.list_files(tmp_path, pattern="*.txt")
        
        assert len(txt_files) == 2
        assert all(f.suffix == ".txt" for f in txt_files)


class TestConversionUtilities:
    def test_string_to_bytes(self):
        text = "Convert this"
        result = utils.string_to_bytes(text)
        
        assert isinstance(result, bytes)
        assert result == b"Convert this"
    
    def test_bytes_to_string(self):
        data = b"Byte data"
        result = utils.bytes_to_string(data)
        
        assert isinstance(result, str)
        assert result == "Byte data"
    
    def test_int_to_bytes(self):
        number = 65535
        result = utils.int_to_bytes(number, length=2, byteorder="big")
        
        assert result == b'\xff\xff'
    
    def test_bytes_to_int(self):
        data = b'\xff\xff'
        result = utils.bytes_to_int(data, byteorder="big")
        
        assert result == 65535
    
    def test_int_bytes_roundtrip(self):
        original = 123456
        as_bytes = utils.int_to_bytes(original, length=4, byteorder="big")
        recovered = utils.bytes_to_int(as_bytes, byteorder="big")
        
        assert recovered == original