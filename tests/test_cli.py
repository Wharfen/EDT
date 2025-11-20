"""
Test suite for CLI utilities
"""
import pytest
from modules import cli


class TestAlgorithmQueries:
    def test_get_supported_algorithms(self):
        algos = cli.get_supported_algorithms()
        
        assert isinstance(algos, list)
        assert len(algos) >= 15  # We have many algorithms now
        
        # Check some key algorithms
        expected = {
            "caesar", "vigenere", "atbash", "transposition",
            "playfair", "beaufort", "autokey",
            "aes-gcm", "aes-cbc", "aes-ctr", "chacha20",
            "rsa", "ecc",
            "sha256", "sha512", "blake2b"
        }
        assert expected.issubset(set(algos))
    
    def test_get_supported_algorithms_is_sorted(self):
        algos = cli.get_supported_algorithms()
        assert algos == sorted(algos)
    
    def test_get_classical_algorithms(self):
        algos = cli.get_classical_algorithms()
        
        assert "caesar" in algos
        assert "vigenere" in algos
        assert "playfair" in algos
        assert "aes-gcm" not in algos  # Should not include modern
    
    def test_get_modern_algorithms(self):
        algos = cli.get_modern_algorithms()
        
        assert "aes-gcm" in algos
        assert "chacha20" in algos
        assert "rsa" in algos
        assert "caesar" not in algos  # Should not include classical
    
    def test_get_hash_algorithms(self):
        algos = cli.get_hash_algorithms()
        
        assert "sha256" in algos
        assert "sha512" in algos
        assert "blake2b" in algos
        assert "aes-gcm" not in algos


class TestAlgorithmInfo:
    def test_get_algorithm_info_classical(self):
        info = cli.get_algorithm_info("caesar")
        
        assert info is not None
        assert info["name"] == "Caesar Cipher"
        assert info["type"] == "substitution"
        assert info["security"] == "educational"
        assert info["category"] == "classical"
    
    def test_get_algorithm_info_modern(self):
        info = cli.get_algorithm_info("aes-gcm")
        
        assert info is not None
        assert info["name"] == "AES-256-GCM"
        assert info["security"] == "high"
        assert info["category"] == "modern"
    
    def test_get_algorithm_info_hash(self):
        info = cli.get_algorithm_info("sha256")
        
        assert info is not None
        assert info["category"] == "hash"
        assert "256-bit" in info["output"]
    
    def test_get_algorithm_info_nonexistent(self):
        info = cli.get_algorithm_info("nonexistent-algo")
        assert info is None


class TestAlgorithmFiltering:
    def test_list_algorithms_by_security_high(self):
        algos = cli.list_algorithms_by_security("high")
        
        assert "aes-gcm" in algos
        assert "rsa" in algos
        assert "sha256" in algos
        assert "caesar" not in algos
    
    def test_list_algorithms_by_security_low(self):
        algos = cli.list_algorithms_by_security("low")
        
        assert "caesar" in algos
        assert "atbash" in algos
        assert "aes-gcm" not in algos
    
    def test_list_algorithms_by_security_educational(self):
        algos = cli.list_algorithms_by_security("educational")
        
        assert "caesar" in algos
        assert "atbash" in algos
    
    def test_list_algorithms_by_type_symmetric(self):
        algos = cli.list_algorithms_by_type("symmetric")
        
        assert "aes-gcm" in algos
        assert "chacha20" in algos
        assert "rsa" not in algos
    
    def test_list_algorithms_by_type_asymmetric(self):
        algos = cli.list_algorithms_by_type("asymmetric")
        
        assert "rsa" in algos
        assert "ecc" in algos
        assert "aes-gcm" not in algos
    
    def test_list_algorithms_by_type_hash(self):
        algos = cli.list_algorithms_by_type("hash")
        
        assert "sha256" in algos
        assert "blake2b" in algos


class TestRecommendations:
    def test_recommend_algorithm_password(self):
        rec = cli.recommend_algorithm("password")
        
        assert rec["primary"] in ["aes-gcm", "chacha20"]
        assert rec["alternative"] in ["aes-gcm", "chacha20"]
        assert "reason" in rec
    
    def test_recommend_algorithm_file(self):
        rec = cli.recommend_algorithm("file")
        
        assert rec["primary"] == "aes-gcm"
        assert "file" in rec["reason"].lower()
    
    def test_recommend_algorithm_message(self):
        rec = cli.recommend_algorithm("message")
        
        assert rec["primary"] in ["rsa", "ecc"]
        assert "asymmetric" in rec["reason"].lower()
    
    def test_recommend_algorithm_hash(self):
        rec = cli.recommend_algorithm("hash")
        
        assert rec["primary"] in ["sha256", "blake2b"]
    
    def test_recommend_algorithm_learning(self):
        rec = cli.recommend_algorithm("learning")
        
        assert rec["primary"] in ["caesar", "vigenere"]
        assert "educational" in rec["reason"].lower() or "learning" in rec["reason"].lower()


class TestSecurityAnalysis:
    def test_analyze_security_classical(self):
        analysis = cli.analyze_security("caesar")
        
        assert analysis["algorithm"] == "caesar"
        assert analysis["security_level"] in ["educational", "low"]
        assert "warning" in analysis
        assert "attacks" in analysis
    
    def test_analyze_security_modern(self):
        analysis = cli.analyze_security("aes-gcm")
        
        assert analysis["algorithm"] == "aes-gcm"
        assert analysis["security_level"] == "high"
        assert "status" in analysis
        assert "256 bits" in analysis["recommended_key_size"]
    
    def test_analyze_security_rsa(self):
        analysis = cli.analyze_security("rsa")
        
        assert "4096 bits" in analysis["recommended_key_size"]
    
    def test_analyze_security_nonexistent(self):
        analysis = cli.analyze_security("nonexistent")
        
        assert "error" in analysis


class TestAlgorithmComparison:
    def test_compare_algorithms_classical_vs_modern(self):
        comparison = cli.compare_algorithms("caesar", "aes-gcm")
        
        assert "algorithm_1" in comparison
        assert "algorithm_2" in comparison
        assert "recommendation" in comparison
        assert "more secure" in comparison["recommendation"].lower()
    
    def test_compare_algorithms_same_level(self):
        comparison = cli.compare_algorithms("aes-gcm", "chacha20")
        
        assert "similar" in comparison["recommendation"].lower()
    
    def test_compare_algorithms_invalid(self):
        comparison = cli.compare_algorithms("invalid1", "invalid2")
        
        assert "error" in comparison


class TestValidation:
    def test_validate_algorithm_for_mode_encrypt(self):
        assert cli.validate_algorithm_for_mode("aes-gcm", "encrypt") == True
        assert cli.validate_algorithm_for_mode("caesar", "encrypt") == True
        assert cli.validate_algorithm_for_mode("sha256", "encrypt") == False
    
    def test_validate_algorithm_for_mode_hash(self):
        assert cli.validate_algorithm_for_mode("sha256", "hash") == True
        assert cli.validate_algorithm_for_mode("blake2b", "hash") == True
        assert cli.validate_algorithm_for_mode("aes-gcm", "hash") == False
    
    def test_validate_algorithm_for_mode_decrypt(self):
        assert cli.validate_algorithm_for_mode("aes-gcm", "decrypt") == True
        assert cli.validate_algorithm_for_mode("rsa", "decrypt") == True
    
    def test_validate_algorithm_for_mode_sign(self):
        assert cli.validate_algorithm_for_mode("rsa", "sign") == True
        assert cli.validate_algorithm_for_mode("ecc", "sign") == True
        assert cli.validate_algorithm_for_mode("aes-gcm", "sign") == False


class TestFormattedOutput:
    def test_format_algorithm_table(self):
        table = cli.format_algorithm_table()
        
        assert isinstance(table, str)
        assert "ALGORITHM" in table
        assert "TYPE" in table
        assert "SECURITY" in table
        assert "caesar" in table.lower()
        assert "aes" in table.lower()
    
    def test_export_algorithm_list_json(self):
        result = cli.export_algorithm_list(format="json")
        
        assert isinstance(result, str)
        assert "classical" in result
        assert "modern" in result
        assert "hash" in result
    
    def test_export_algorithm_list_csv(self):
        result = cli.export_algorithm_list(format="csv")
        
        assert isinstance(result, str)
        assert "Algorithm,Name,Type,Security,Key" in result
        assert "caesar" in result.lower()