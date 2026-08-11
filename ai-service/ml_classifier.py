from typing import Dict, Any

class SensitivityClassifier:
    """
    Scikit-Learn & ML Sensitivity Classifier & NIST SP 800-88 Recommendation Engine.
    """

    def predict_sensitivity(self, nlp_res: Dict[str, Any]) -> Dict[str, Any]:
        matches = nlp_res["total_matches"]
        entropy = nlp_res["entropy"]
        keywords_count = len(nlp_res["keywords_found"])

        # Score formula (0 to 100 scale)
        score = (matches * 15) + (keywords_count * 10)
        if entropy > 7.2:
            score += 25
        score = min(100, score)

        if score >= 50:
            level = "High"
        elif score >= 20:
            level = "Medium"
        else:
            level = "Low"

        return {
            "score": score,
            "level": level,
            "entropy": entropy
        }

    def recommend_nist_method(self, sensitivity_level: str, media_type: str) -> Dict[str, Any]:
        media_clean = media_type.upper().strip()

        if media_clean == "ENCRYPTED_VOLUME" or (media_clean == "SSD" and sensitivity_level in ["High", "Medium"]):
            method = "Cryptographic Erase"
            nist_category = "Purge"
            description = "Destroys Media Encryption Key (MEK) rendering ciphertext permanently unrecoverable."
            rationale = "Recommended for Encrypted Storage and SSDs under NIST SP 800-88 Purge category to defeat flash wear-leveling remanence."
            passes = 1

        elif sensitivity_level == "High" and media_clean in ["HDD", "MAGNETIC"]:
            method = "DoD 5220.22-M"
            nist_category = "Clear (Enhanced)"
            description = "3-Pass overwrite sequence (Zeros 0x00 -> Ones 0xFF -> Pseudo-random pattern) plus verification pass."
            rationale = "Multi-pass overwrite ensures high-sensitivity magnetic media remanence is completely eliminated."
            passes = 3

        elif sensitivity_level in ["Medium", "High"] and media_clean in ["USB", "HDD"]:
            method = "DoD 5220.22-M"
            nist_category = "Clear (Enhanced)"
            description = "3-Pass overwrite sequence to neutralize sensitive residual data."
            rationale = "Applied multi-pass overwrite to ensure non-recoverability of confidential PII/credentials."
            passes = 3

        else:
            method = "Zero Fill"
            nist_category = "Clear"
            description = "Single pass overwrite with 0x00 across all sectors."
            rationale = "Standard single-pass zero fill aligned with NIST SP 800-88 Clear category for low-to-medium risk files."
            passes = 1

        return {
            "recommended_method": method,
            "nist_category": nist_category,
            "description": description,
            "rationale": rationale,
            "passes": passes
        }
