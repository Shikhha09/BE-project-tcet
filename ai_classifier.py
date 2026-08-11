import re
import math
from typing import Dict, List, Any, Tuple

class SensitiveDataClassifier:
    """
    AI/NLP & Rule-based Sensitive Content Detection Engine for NIST SP 800-88 Sanitization.
    Detects PII, Credentials, Financial records, Confidential keywords, and computes entropy.
    """
    
    # Regex Patterns for Sensitive Entities
    PATTERNS = {
        "Aadhaar Number": r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b",
        "SSN (US)": r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
        "Credit Card": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        "API Key / Secret": r"\b(?:AKIA[0-9A-Z]{16}|[a-zA-Z0-9_-]{32,64}|ghp_[a-zA-Z0-9]{36})\b",
        "Private Key": r"-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----",
        "Email Address": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "Phone Number": r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        "Passport Number": r"\b[A-PR-WYa-pr-wy][0-9]{7}\b",
        "Password String": r"\b(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?[^\s'\"]+['\"]?",
    }
    
    # High Risk & Confidential Keywords
    CONFIDENTIAL_KEYWORDS = [
        "confidential", "proprietary", "internal use only", "trade secret",
        "financial statement", "patient record", "medical report", "ssn",
        "credit card", "salary", "bank account", "tax id", "restricted",
        "strictly private", "top secret", "unreleased source code"
    ]

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculates Shannon entropy of data block (0.0 to 8.0). High entropy indicates encryption or compressed keys."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 2)

    def scan_content(self, text_or_bytes: Any) -> Dict[str, Any]:
        """
        Scans content (string or raw bytes) and extracts detected sensitive entities.
        """
        if isinstance(text_or_bytes, bytes):
            try:
                text = text_or_bytes.decode('utf-8', errors='ignore')
            except Exception:
                text = ""
            raw_bytes = text_or_bytes
        else:
            text = str(text_or_bytes)
            raw_bytes = text.encode('utf-8', errors='ignore')

        detected_entities = []
        entity_counts = {}
        total_entity_matches = 0

        # 1. Regex Pattern Matching
        for entity_name, pattern in self.PATTERNS.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                count = len(matches)
                entity_counts[entity_name] = count
                total_entity_matches += count
                # Store sample match (masked for privacy)
                masked_sample = matches[0][:4] + "****" if len(matches[0]) > 4 else "****"
                detected_entities.append({
                    "category": "PII / Credential",
                    "type": entity_name,
                    "count": count,
                    "sample": masked_sample
                })

        # 2. Confidential Keywords Detection
        lower_text = text.lower()
        found_keywords = []
        for kw in self.CONFIDENTIAL_KEYWORDS:
            occurrences = lower_text.count(kw)
            if occurrences > 0:
                found_keywords.append(kw)
                total_entity_matches += occurrences

        if found_keywords:
            detected_entities.append({
                "category": "Keywords",
                "type": "Confidential Terms",
                "count": len(found_keywords),
                "sample": ", ".join(found_keywords[:3])
            })

        # 3. Entropy Analysis
        entropy = self.calculate_entropy(raw_bytes)

        # 4. Sensitivity Score Calculation (0 - 100)
        # Score factors: Entity match weight, Keyword weight, Entropy booster
        score = 0
        score += total_entity_matches * 15
        score += len(found_keywords) * 10
        if entropy > 7.2: # High entropy (likely encrypted or raw binary key)
            score += 25
        
        score = min(100, score)

        # Assign Sensitivity Level
        if score >= 50:
            sensitivity_level = "High"
        elif score >= 20:
            sensitivity_level = "Medium"
        else:
            sensitivity_level = "Low"

        return {
            "score": score,
            "sensitivity_level": sensitivity_level,
            "entropy": entropy,
            "detected_entities": detected_entities,
            "total_matches": total_entity_matches,
            "keywords_found": found_keywords
        }

    def recommend_sanitization_method(self, sensitivity_level: str, media_type: str) -> Dict[str, Any]:
        """
        Maps (Sensitivity Level + Media Type) to NIST SP 800-88 Sanitization Recommendations.
        """
        media_type_clean = media_type.upper().strip()

        # Recommendation Logic
        if media_type_clean == "ENCRYPTED_VOLUME" or media_type_clean == "SSD" and sensitivity_level in ["High", "Medium"]:
            method = "Cryptographic Erase"
            nist_category = "Purge"
            description = "Destroys the Media Encryption Key (MEK) rendering stored ciphertext unrecoverable in seconds."
            rationale = "Recommended for Encrypted Storage and SSDs under NIST SP 800-88 Purge category to defeat flash wear-leveling remanence."
            passes = 1

        elif sensitivity_level == "High" and media_type_clean in ["HDD", "MAGNETIC"]:
            method = "DoD 5220.22-M"
            nist_category = "Clear (Enhanced)"
            description = "3-Pass overwrite sequence (Zeros 0x00 -> Ones 0xFF -> Pseudo-random bit pattern) plus sector verification."
            rationale = "Multi-pass overwrite ensures high-sensitivity magnetic media remanence is completely eliminated under DoD standard."
            passes = 3

        elif sensitivity_level in ["Medium", "High"] and media_type_clean in ["USB", "HDD"]:
            method = "DoD 5220.22-M"
            nist_category = "Clear (Enhanced)"
            description = "3-Pass overwrite sequence to thoroughly neutralize sensitive residual data."
            rationale = "Applied multi-pass overwrite to ensure non-recoverability of confidential PII/credentials."
            passes = 3

        else: # Low sensitivity or standard Clear
            method = "Zero Fill"
            nist_category = "Clear"
            description = "Single pass overwrite with 0x00 across all sectors."
            rationale = "Fast, standard single-pass zero fill aligned with NIST SP 800-88 Clear category for low-to-medium risk files."
            passes = 1

        return {
            "recommended_method": method,
            "nist_category": nist_category,
            "description": description,
            "rationale": rationale,
            "passes": passes
        }
