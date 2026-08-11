import re
import math
from typing import Dict, List, Any

class NLPScanEngine:
    """
    NLP & Regex Pattern Detection Engine for PII, Credentials, and Financial Data Extraction.
    """
    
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

    CONFIDENTIAL_KEYWORDS = [
        "confidential", "proprietary", "trade secret", "internal use only",
        "financial statement", "patient record", "salary", "tax id", "restricted"
    ]

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        length = len(data)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 2)

    def analyze_text(self, text: str, raw_bytes: bytes = None) -> Dict[str, Any]:
        detected_entities = []
        total_matches = 0

        # Regex Pattern Scanning
        for entity_name, pattern in self.PATTERNS.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                count = len(matches)
                total_matches += count
                sample = matches[0][:4] + "****" if len(matches[0]) > 4 else "****"
                detected_entities.append({
                    "category": "PII / Credential",
                    "type": entity_name,
                    "count": count,
                    "sample": sample
                })

        # Confidential Keywords
        lower_text = text.lower()
        found_keywords = [kw for kw in self.CONFIDENTIAL_KEYWORDS if kw in lower_text]
        if found_keywords:
            total_matches += len(found_keywords)
            detected_entities.append({
                "category": "Keywords",
                "type": "Confidential Terms",
                "count": len(found_keywords),
                "sample": ", ".join(found_keywords[:3])
            })

        entropy = self.calculate_entropy(raw_bytes if raw_bytes else text.encode('utf-8', errors='ignore'))

        return {
            "total_matches": total_matches,
            "detected_entities": detected_entities,
            "keywords_found": found_keywords,
            "entropy": entropy
        }
