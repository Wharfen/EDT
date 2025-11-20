"""
Classical Ciphers Module
Supports: Caesar, Atbash, Vigenère, Rail Fence, Playfair, Beaufort, Autokey
"""
import re
from typing import Optional

# ============================================================================
# CAESAR CIPHER - Enhanced with custom alphabets
# ============================================================================

def caesar_encrypt(text: str, shift: int, alphabet: Optional[str] = None) -> str:
    """Enhanced Caesar cipher with optional custom alphabet"""
    if alphabet:
        return _custom_alphabet_shift(text, shift, alphabet)
    
    shift = int(shift) % 26
    return "".join(
        chr((ord(c) - 65 + shift) % 26 + 65) if c.isupper()
        else chr((ord(c) - 97 + shift) % 26 + 97) if c.islower()
        else c
        for c in text
    )

def caesar_decrypt(text: str, shift: int, alphabet: Optional[str] = None) -> str:
    return caesar_encrypt(text, -int(shift), alphabet)

def caesar_bruteforce(ciphertext: str) -> list[tuple[int, str]]:
    """Return all 26 possible Caesar decryptions"""
    return [(i, caesar_decrypt(ciphertext, i)) for i in range(26)]


# ============================================================================
# ATBASH CIPHER - Fixed and enhanced
# ============================================================================

def atbash_encrypt(text: str) -> str:
    """Mirror alphabet substitution"""
    return "".join(
        chr(90 - (ord(c) - 65)) if c.isupper()
        else chr(122 - (ord(c) - 97)) if c.islower()
        else c
        for c in text
    )

atbash_decrypt = atbash_encrypt


# ============================================================================
# VIGENÈRE CIPHER - Enhanced with extended mode
# ============================================================================

def vigenere_encrypt(text: str, keyword: str, full_ascii: bool = False) -> str:
    """Vigenère cipher with optional full ASCII mode"""
    if full_ascii:
        return _vigenere_full_ascii(text, keyword, encrypt=True)
    
    keyword = "".join(filter(str.isalpha, keyword.upper()))
    if not keyword:
        raise ValueError("Keyword cannot be empty")
    
    result = []
    ki = 0
    for c in text:
        if c.isupper():
            shift = ord(keyword[ki % len(keyword)]) - 65
            result.append(chr((ord(c) - 65 + shift) % 26 + 65))
            ki += 1
        elif c.islower():
            shift = ord(keyword[ki % len(keyword)]) - 65
            result.append(chr((ord(c) - 97 + shift) % 26 + 97))
            ki += 1
        else:
            result.append(c)
    return "".join(result)

def vigenere_decrypt(text: str, keyword: str, full_ascii: bool = False) -> str:
    """Vigenère decryption with optional full ASCII mode"""
    if full_ascii:
        return _vigenere_full_ascii(text, keyword, encrypt=False)
    
    keyword = "".join(filter(str.isalpha, keyword.upper()))
    if not keyword:
        raise ValueError("Keyword cannot be empty")
    
    result = []
    ki = 0
    for c in text:
        if c.isupper():
            shift = ord(keyword[ki % len(keyword)]) - 65
            result.append(chr((ord(c) - 65 - shift) % 26 + 65))
            ki += 1
        elif c.islower():
            shift = ord(keyword[ki % len(keyword)]) - 65
            result.append(chr((ord(c) - 97 - shift) % 26 + 97))
            ki += 1
        else:
            result.append(c)
    return "".join(result)


# ============================================================================
# RAIL FENCE (TRANSPOSITION) - Enhanced zigzag pattern
# ============================================================================

def transposition_encrypt(text: str, rails: int = 3) -> str:
    """Rail fence cipher encryption"""
    if rails < 2:
        return text
    
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    
    for char in text:
        fence[rail].append(char)
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction = -direction
    
    return "".join("".join(row) for row in fence)

def transposition_decrypt(ciphertext: str, rails: int = 3) -> str:
    """Rail fence cipher decryption"""
    if rails < 2 or not ciphertext:
        return ciphertext
    
    length = len(ciphertext)
    fence = [[None] * length for _ in range(rails)]
    
    # Mark positions
    rail = 0
    direction = 1
    for col in range(length):
        fence[rail][col] = True
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction = -direction
    
    # Fill fence with ciphertext
    idx = 0
    for row in range(rails):
        for col in range(length):
            if fence[row][col]:
                fence[row][col] = ciphertext[idx]
                idx += 1
    
    # Read zigzag
    result = []
    rail = 0
    direction = 1
    for col in range(length):
        result.append(fence[rail][col])
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction = -direction
    
    return "".join(result)


# ============================================================================
# PLAYFAIR CIPHER - NEW
# ============================================================================

def _build_playfair_matrix(key: str) -> list[list[str]]:
    """Build 5x5 Playfair key matrix"""
    key = key.upper().replace("J", "I")
    seen = set()
    matrix = []
    
    for char in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if char.isalpha() and char not in seen:
            seen.add(char)
            matrix.append(char)
    
    return [matrix[i:i+5] for i in range(0, 25, 5)]

def _find_position(matrix: list[list[str]], char: str) -> tuple[int, int]:
    """Find row, col of character in matrix"""
    for i, row in enumerate(matrix):
        if char in row:
            return i, row.index(char)
    return 0, 0

def playfair_encrypt(text: str, key: str) -> str:
    """Playfair cipher encryption"""
    matrix = _build_playfair_matrix(key)
    text = text.upper().replace("J", "I")
    text = re.sub(r'[^A-Z]', '', text)
    
    # Prepare digraphs
    digraphs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else 'X'
        if a == b:
            digraphs.append((a, 'X'))
            i += 1
        else:
            digraphs.append((a, b))
            i += 2
    
    result = []
    for a, b in digraphs:
        r1, c1 = _find_position(matrix, a)
        r2, c2 = _find_position(matrix, b)
        
        if r1 == r2:  # Same row
            result.append(matrix[r1][(c1 + 1) % 5])
            result.append(matrix[r2][(c2 + 1) % 5])
        elif c1 == c2:  # Same column
            result.append(matrix[(r1 + 1) % 5][c1])
            result.append(matrix[(r2 + 1) % 5][c2])
        else:  # Rectangle
            result.append(matrix[r1][c2])
            result.append(matrix[r2][c1])
    
    return "".join(result)

def playfair_decrypt(text: str, key: str) -> str:
    """Playfair cipher decryption"""
    matrix = _build_playfair_matrix(key)
    text = text.upper().replace("J", "I")
    text = re.sub(r'[^A-Z]', '', text)
    
    digraphs = [(text[i], text[i+1]) for i in range(0, len(text), 2)]
    
    result = []
    for a, b in digraphs:
        r1, c1 = _find_position(matrix, a)
        r2, c2 = _find_position(matrix, b)
        
        if r1 == r2:
            result.append(matrix[r1][(c1 - 1) % 5])
            result.append(matrix[r2][(c2 - 1) % 5])
        elif c1 == c2:
            result.append(matrix[(r1 - 1) % 5][c1])
            result.append(matrix[(r2 - 1) % 5][c2])
        else:
            result.append(matrix[r1][c2])
            result.append(matrix[r2][c1])
    
    return "".join(result)


# ============================================================================
# BEAUFORT CIPHER - NEW
# ============================================================================

def beaufort_encrypt(text: str, keyword: str) -> str:
    """Beaufort cipher (reciprocal like Atbash)"""
    keyword = "".join(filter(str.isalpha, keyword.upper()))
    if not keyword:
        raise ValueError("Keyword cannot be empty")
    
    result = []
    ki = 0
    for c in text:
        if c.isalpha():
            key_shift = ord(keyword[ki % len(keyword)]) - 65
            if c.isupper():
                result.append(chr((key_shift - (ord(c) - 65)) % 26 + 65))
            else:
                result.append(chr((key_shift - (ord(c) - 97)) % 26 + 97))
            ki += 1
        else:
            result.append(c)
    return "".join(result)

beaufort_decrypt = beaufort_encrypt  # Reciprocal cipher


# ============================================================================
# AUTOKEY CIPHER - NEW
# ============================================================================

def autokey_encrypt(text: str, key: str) -> str:
    """Autokey cipher - key extends with plaintext"""
    key = "".join(filter(str.isalpha, key.upper()))
    if not key:
        raise ValueError("Key cannot be empty")
    
    text_clean = "".join(filter(str.isalpha, text.upper()))
    extended_key = key + text_clean
    
    result = []
    ki = 0
    for c in text:
        if c.isalpha():
            shift = ord(extended_key[ki]) - 65
            if c.isupper():
                result.append(chr((ord(c) - 65 + shift) % 26 + 65))
            else:
                result.append(chr((ord(c) - 97 + shift) % 26 + 97))
            ki += 1
        else:
            result.append(c)
    
    return "".join(result)

def autokey_decrypt(text: str, key: str) -> str:
    """Autokey cipher decryption"""
    key = "".join(filter(str.isalpha, key.upper()))
    if not key:
        raise ValueError("Key cannot be empty")
    
    result = []
    extended_key = key
    ki = 0
    
    for c in text:
        if c.isalpha():
            shift = ord(extended_key[ki]) - 65
            if c.isupper():
                plain_char = chr((ord(c) - 65 - shift) % 26 + 65)
            else:
                plain_char = chr((ord(c) - 97 - shift) % 26 + 97)
            
            extended_key += plain_char.upper()
            result.append(plain_char)
            ki += 1
        else:
            result.append(c)
    
    return "".join(result)


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def _custom_alphabet_shift(text: str, shift: int, alphabet: str) -> str:
    """Shift within custom alphabet"""
    shift = shift % len(alphabet)
    result = []
    for c in text:
        if c in alphabet:
            idx = alphabet.index(c)
            result.append(alphabet[(idx + shift) % len(alphabet)])
        else:
            result.append(c)
    return "".join(result)

def _vigenere_full_ascii(text: str, keyword: str, encrypt: bool) -> str:
    """Vigenère for full ASCII (0-127)"""
    result = []
    for i, c in enumerate(text):
        key_char = keyword[i % len(keyword)]
        shift = ord(key_char)
        if encrypt:
            result.append(chr((ord(c) + shift) % 128))
        else:
            result.append(chr((ord(c) - shift) % 128))
    return "".join(result)


# ============================================================================
# ANALYSIS TOOLS
# ============================================================================

def frequency_analysis(text: str) -> dict[str, float]:
    """Letter frequency analysis"""
    text = "".join(filter(str.isalpha, text.upper()))
    total = len(text)
    if total == 0:
        return {}
    
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    
    return {k: (v / total) * 100 for k, v in sorted(freq.items(), key=lambda x: -x[1])}

def kasiski_examination(ciphertext: str, seq_length: int = 3) -> dict[str, list[int]]:
    """Kasiski examination for Vigenère key length"""
    text = "".join(filter(str.isalpha, ciphertext.upper()))
    sequences = {}
    
    for i in range(len(text) - seq_length + 1):
        seq = text[i:i+seq_length]
        if seq in sequences:
            sequences[seq].append(i)
        else:
            sequences[seq] = [i]
    
    # Filter repeated sequences
    repeated = {k: v for k, v in sequences.items() if len(v) > 1}
    
    # Calculate distances
    distances = {}
    for seq, positions in repeated.items():
        dists = [positions[i+1] - positions[i] for i in range(len(positions)-1)]
        distances[seq] = dists
    
    return distances
