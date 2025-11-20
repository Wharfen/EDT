"""
Test suite for classical ciphers
"""
import pytest
from modules import classical as cc


class TestCaesarCipher:
    def test_caesar_roundtrip(self):
        text = "Hello World!"
        encrypted = cc.caesar_encrypt(text, 13)
        decrypted = cc.caesar_decrypt(encrypted, 13)
        assert decrypted == text
    
    def test_caesar_full_alphabet(self):
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        encrypted = cc.caesar_encrypt(text, 1)
        assert encrypted == "BCDEFGHIJKLMNOPQRSTUVWXYZA"
    
    def test_caesar_bruteforce(self):
        ciphertext = "Khoor Zruog"
        results = cc.caesar_bruteforce(ciphertext)
        assert len(results) == 26
        assert any("Hello World" in result[1] for result in results)


class TestAtbashCipher:
    def test_atbash_is_inverse(self):
        text = "Attack at dawn"
        assert cc.atbash_encrypt(cc.atbash_encrypt(text)) == text
    
    def test_atbash_basic(self):
        assert cc.atbash_encrypt("ABC") == "ZYX"
        assert cc.atbash_encrypt("xyz") == "cba"


class TestVigenereCipher:
    def test_vigenere_roundtrip(self):
        text = "HelloVigenereWorld"
        key = "SECRET"
        encrypted = cc.vigenere_encrypt(text, key)
        decrypted = cc.vigenere_decrypt(encrypted, key)
        assert decrypted == text
    
    def test_vigenere_empty_key_raises(self):
        with pytest.raises(ValueError):
            cc.vigenere_encrypt("test", "")
    
    def test_vigenere_preserves_non_alpha(self):
        text = "Hello, World!"
        key = "KEY"
        encrypted = cc.vigenere_encrypt(text, key)
        assert "," in encrypted
        assert "!" in encrypted


class TestTranspositionCipher:
    def test_transposition_roundtrip(self):
        text = "WEAREDISCOVEREDFLEEATONCE"
        encrypted = cc.transposition_encrypt(text, rails=4)
        decrypted = cc.transposition_decrypt(encrypted, rails=4)
        assert decrypted == text
    
    def test_transposition_single_rail(self):
        text = "HELLO"
        encrypted = cc.transposition_encrypt(text, rails=1)
        assert encrypted == text
    
    def test_transposition_empty_string(self):
        encrypted = cc.transposition_encrypt("", rails=3)
        assert encrypted == ""


class TestPlayfairCipher:
    def test_playfair_roundtrip(self):
        text = "HIDETHEGOLD"
        key = "MONARCHY"
        encrypted = cc.playfair_encrypt(text, key)
        decrypted = cc.playfair_decrypt(encrypted, key)
        # Playfair might add padding X, so we need to be flexible
        assert "HIDE" in decrypted and "GOLD" in decrypted
    
    def test_playfair_removes_j(self):
        # J should be converted to I
        encrypted = cc.playfair_encrypt("JUMP", "KEY")
        assert "J" not in encrypted


class TestBeaufortCipher:
    def test_beaufort_is_reciprocal(self):
        text = "HELLO"
        key = "KEY"
        encrypted = cc.beaufort_encrypt(text, key)
        decrypted = cc.beaufort_decrypt(encrypted, key)
        assert decrypted == text
    
    def test_beaufort_empty_key_raises(self):
        with pytest.raises(ValueError):
            cc.beaufort_encrypt("test", "")


class TestAutokeyCipher:
    def test_autokey_roundtrip(self):
        text = "ATTACKATDAWN"
        key = "KEY"
        encrypted = cc.autokey_encrypt(text, key)
        decrypted = cc.autokey_decrypt(encrypted, key)
        assert decrypted == text
    
    def test_autokey_different_from_vigenere(self):
        text = "HELLO"
        key = "KEY"
        autokey_result = cc.autokey_encrypt(text, key)
        vigenere_result = cc.vigenere_encrypt(text, key)
        # Should be different because autokey extends with plaintext
        assert autokey_result != vigenere_result


class TestFrequencyAnalysis:
    def test_frequency_analysis_basic(self):
        text = "AAAAABBBCCD"
        freq = cc.frequency_analysis(text)
        assert freq['A'] > freq['B']
        assert freq['B'] > freq['C']
        assert freq['C'] == freq['D']
    
    def test_frequency_analysis_percentages(self):
        text = "AAAA"
        freq = cc.frequency_analysis(text)
        assert freq['A'] == 100.0
    
    def test_frequency_analysis_empty(self):
        freq = cc.frequency_analysis("")
        assert freq == {}


class TestKasiskiExamination:
    def test_kasiski_finds_repeated_sequences(self):
        # Create text with repeated patterns
        text = "ABCABC" * 3
        distances = cc.kasiski_examination(text, seq_length=3)
        assert "ABC" in distances
        assert len(distances["ABC"]) > 0
