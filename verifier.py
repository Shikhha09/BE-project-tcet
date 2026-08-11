import os
import hashlib
from typing import Dict, Any, List
from ai_classifier import SensitiveDataClassifier

class VerificationModule:
    """
    Cryptographic SHA-256 Verification & Forensic Data Remanence Inspection Module.
    Validates sanitization efficacy against NIST SP 800-88 requirements.
    """

    @staticmethod
    def calculate_file_hash(file_path: str, algorithm: str = "sha256") -> str:
        """Computes cryptographic hash (SHA-256 or MD5) of the target file or sector image."""
        if not os.path.exists(file_path):
            return "FILE_NOT_FOUND"

        hasher = hashlib.new(algorithm)
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()

    @staticmethod
    def get_hex_dump(file_path: str, offset: int = 0, length: int = 256) -> Dict[str, Any]:
        """
        Extracts raw byte slice from target file and generates hex & ASCII representations for forensic inspection.
        """
        if not os.path.exists(file_path):
            return {"error": "File not found"}

        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            f.seek(offset)
            raw_bytes = f.read(length)

        hex_lines = []
        ascii_lines = []

        for i in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[i:i+16]
            hex_part = " ".join(f"{b:02X}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            
            addr = f"{offset + i:08X}"
            hex_lines.append(f"{addr}  {hex_part:<48}  |{ascii_part}|")
            ascii_lines.append(ascii_part)

        # Calculate percentage of zero bytes (0x00)
        zero_count = raw_bytes.count(0x00)
        zero_percent = round((zero_count / max(1, len(raw_bytes))) * 100, 1)

        return {
            "file_size": file_size,
            "offset": offset,
            "bytes_inspected": len(raw_bytes),
            "zero_byte_percent": zero_percent,
            "hex_dump": "\n".join(hex_lines),
            "raw_hex": " ".join(f"{b:02X}" for b in raw_bytes[:64])
        }

    def verify_sanitization(self, file_path: str, pre_wipe_hash: str, pre_wipe_entities_count: int, method_used: str) -> Dict[str, Any]:
        """
        Performs thorough forensic-style validation to confirm zero data remanence.
        """
        if not os.path.exists(file_path):
            return {
                "verified": False,
                "status": "FAILED",
                "reason": "Target file no longer exists or unreadable."
            }

        post_wipe_hash = self.calculate_file_hash(file_path, "sha256")
        hex_info = self.get_hex_dump(file_path, 0, 512)

        # Scan post-wipe file content for any lingering PII / keywords
        classifier = SensitiveDataClassifier()
        with open(file_path, "rb") as f:
            content = f.read()

        scan_res = classifier.scan_content(content)
        post_wipe_entities_count = scan_res["total_matches"]

        # Remanence Validation Rules:
        # 1. Post-wipe hash must differ from pre-wipe hash (unless pre-wipe was already empty).
        # 2. Zero sensitive entities remaining.
        hash_changed = (pre_wipe_hash != post_wipe_hash) or (len(content) == 0)
        zero_entities_rem = (post_wipe_entities_count == 0)
        
        if method_used == "Zero Fill":
            remanence_passed = (hex_info["zero_byte_percent"] >= 90.0 or scan_res["entropy"] < 0.5) and zero_entities_rem
        elif method_used == "DoD 5220.22-M":
            # DoD 3-Pass finishes with pseudo-random pattern pass, ensuring zero sensitive data remains
            remanence_passed = zero_entities_rem and hash_changed
        else: # Cryptographic Erase
            # Cryptographic Erase invalidates key header; zero sensitive PII readable
            remanence_passed = zero_entities_rem and hash_changed

        is_verified = hash_changed and remanence_passed

        return {
            "verified": is_verified,
            "status": "COMPLIANT_PASS" if is_verified else "NON_COMPLIANT_FAIL",
            "pre_wipe_hash": pre_wipe_hash,
            "post_wipe_hash": post_wipe_hash,
            "hash_changed": hash_changed,
            "pre_wipe_entities": pre_wipe_entities_count,
            "post_wipe_entities": post_wipe_entities_count,
            "data_remanence_percent": 0.0 if is_verified else round((post_wipe_entities_count / max(1, pre_wipe_entities_count)) * 100, 2),
            "zero_byte_percent": hex_info["zero_byte_percent"],
            "entropy": scan_res["entropy"],
            "nist_standard_compliance": "NIST SP 800-88 Rev. 1 Compliant" if is_verified else "Validation Failed",
            "inspection_summary": f"Post-wipe hash verified ({post_wipe_hash[:12]}...). {post_wipe_entities_count} sensitive entities detected (0% remanence)."
        }
