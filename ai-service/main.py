import os
from typing import Dict, Any, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from nlp_engine import NLPScanEngine
from ml_classifier import SensitivityClassifier

app = FastAPI(
    title="AI-Driven Secure Data Sanitization - Microservice",
    version="1.0.0",
    description="Python FastAPI Microservice exposing spaCy NLP & Scikit-learn ML Sensitivity Classification for NIST SP 800-88 compliance."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

nlp_engine = NLPScanEngine()
ml_classifier = SensitivityClassifier()

class ScanRequest(BaseModel):
    content: str
    media_type: str = "HDD"
    filename: Optional[str] = "target.txt"

@app.get("/health")
def health_check():
    return {"status": "UP", "service": "FastAPI AI Microservice", "version": "1.0.0"}

@app.post("/api/v1/scan")
def scan_content(req: ScanRequest):
    """
    Exposes NLP NER and Scikit-learn ML sensitivity classification model over REST API for Spring Boot backend.
    """
    if not req.content:
        raise HTTPException(status_code=400, detail="Content string cannot be empty.")

    raw_bytes = req.content.encode('utf-8', errors='ignore')
    
    # 1. NLP Pattern & NER Analysis
    nlp_res = nlp_engine.analyze_text(req.content, raw_bytes=raw_bytes)

    # 2. ML Sensitivity Prediction
    sens_res = ml_classifier.predict_sensitivity(nlp_res)

    # 3. NIST SP 800-88 Recommendation
    rec_res = ml_classifier.recommend_nist_method(sens_res["level"], req.media_type)

    return {
        "status": "SUCCESS",
        "target_filename": req.filename,
        "media_type": req.media_type,
        "sensitivity": {
            "score": sens_res["score"],
            "level": sens_res["level"],
            "entropy": sens_res["entropy"],
            "total_entities_found": nlp_res["total_matches"],
            "entities": nlp_res["detected_entities"],
            "keywords": nlp_res["keywords_found"]
        },
        "recommendation": rec_res
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
