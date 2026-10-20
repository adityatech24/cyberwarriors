"""
EvidenceShield AI - Hashing Service
"""
import hashlib
from typing import Optional


def sha256_file(path: str) -> str:
    """Calculate SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def perceptual_hash_image(path: str) -> Optional[str]:
    """Return perceptual hash string using imagehash, or None if unavailable."""
    try:
        import imagehash
        from PIL import Image
        img = Image.open(path)
        return str(imagehash.phash(img))
    except ImportError:
        pass
    except Exception:
        pass
    # Fallback: use pillow to compute a simple 8×8 average hash manually
    try:
        from PIL import Image
        img = Image.open(path).convert("L").resize((8, 8))
        pixels = list(img.getdata())
        avg = sum(pixels) / len(pixels)
        bits = "".join("1" if p >= avg else "0" for p in pixels)
        hex_hash = format(int(bits, 2), "016x")
        return f"avg:{hex_hash}"
    except Exception:
        return None


def hamming_distance(hex_a: str, hex_b: str) -> Optional[int]:
    """Hamming distance between two hex hash strings of equal length."""
    try:
        a, b = int(hex_a.replace("avg:", ""), 16), int(hex_b.replace("avg:", ""), 16)
        xor = a ^ b
        return bin(xor).count("1")
    except Exception:
        return None
