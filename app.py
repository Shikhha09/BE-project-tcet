import os
import json
import uuid
import shutil
import time
from typing import Dict, Any
from flask import Flask, request, jsonify, send_file, send_from_directory
from flask_cors import CORS

from ai_classifier import SensitiveDataClassifier
from sanitizer import SanitizationEngine
from verifier import VerificationModule
from reporter import AuditReporter

app = Flask(__name__, static_folder="static")
CORS(app, resources={r"/*": {"origins": "*"}})

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DIR = os.path.join(BASE_DIR, "sample_data")
TEMP_DIR = os.path.join(BASE_DIR, "temp_sandbox")
CERT_DIR = os.path.join(BASE_DIR, "certificates")

os.makedirs(SAMPLE_DIR, exist_ok=True)
os.makedirs(TEMP_DIR, exist_ok=True)
os.makedirs(CERT_DIR, exist_ok=True)

# Global Store for Active Scan Sessions
scan_sessions: Dict[str, Dict[str, Any]] = {}

reporter = AuditReporter(log_dir=os.path.join(BASE_DIR, "audit_logs"))
classifier = SensitiveDataClassifier()
verifier = VerificationModule()

def get_targets_list():
    targets = []
    
    # 1. Pre-populated samples
    sample_files = [
        {"name": "confidential_pii_financial.txt", "type": "High Risk PII & Financial Records", "media_type": "HDD", "size": "1.2 KB", "desc": "Contains Aadhaar, SSN, Credit Cards, API Keys, RSA Private Keys"},
        {"name": "public_document.txt", "type": "Public Documentation", "media_type": "USB", "size": "0.5 KB", "desc": "Public college guidelines, no sensitive credentials"},
        {"name": "encrypted_volume.img", "type": "Encrypted Storage Volume", "media_type": "ENCRYPTED_VOLUME", "size": "16.4 KB", "desc": "AES-256 encrypted storage volume header simulation"}
    ]

    for sf in sample_files:
        path = os.path.join(SAMPLE_DIR, sf["name"])
        if os.path.exists(path):
            sf["path"] = path
            sf["real_size_bytes"] = os.path.getsize(path)
            targets.append(sf)

    # 2. Check temp sandbox uploads
    if os.path.exists(TEMP_DIR):
        for fn in os.listdir(TEMP_DIR):
            fp = os.path.join(TEMP_DIR, fn)
            if os.path.isfile(fp) and not fn.startswith("working_"):
                targets.append({
                    "name": fn,
                    "type": "Uploaded Custom Target",
                    "media_type": "HDD" if not fn.endswith(".img") else "SSD",
                    "path": fp,
                    "size": f"{round(os.path.getsize(fp) / 1024, 1)} KB",
                    "real_size_bytes": os.path.getsize(fp),
                    "desc": "Custom user uploaded target file"
                })

    return targets

@app.route("/")
def serve_index():
    return send_from_directory("static", "index.html")

@app.route("/api/targets", methods=["GET"])
@app.route("/api/v1/sanitization/targets", methods=["GET"])
def list_targets():
    return jsonify({"status": "SUCCESS", "targets": get_targets_list()})

@app.route("/api/upload", methods=["POST"])
@app.route("/api/v1/sanitization/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file part provided"}), 400
    
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No selected file"}), 400

    filename = f"custom_{uuid.uuid4().hex[:6]}_{file.filename}"
    filepath = os.path.join(TEMP_DIR, filename)
    file.save(filepath)

    target_obj = {
        "name": filename,
        "type": "Uploaded Custom Target",
        "media_type": "HDD" if not filename.endswith(".img") else "SSD",
        "path": filepath,
        "size": f"{round(os.path.getsize(filepath)/1024, 1)} KB",
        "real_size_bytes": os.path.getsize(filepath),
        "desc": "Custom target uploaded by user"
    }

    return jsonify({
        "status": "SUCCESS",
        "message": "File uploaded to target sandbox.",
        "target": target_obj,
        "targets": get_targets_list()
    })

@app.route("/api/scan", methods=["POST"])
@app.route("/api/v1/sanitization/scan", methods=["POST"])
def scan_target():
    data = request.json or {}
    target_path = data.get("target_path")
    media_type = data.get("media_type", "HDD")
    raw_custom_text = data.get("raw_text")

    if raw_custom_text and not target_path:
        # Create virtual custom text file
        filename = f"custom_text_{uuid.uuid4().hex[:6]}.txt"
        target_path = os.path.join(TEMP_DIR, filename)
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(raw_custom_text)

    if not target_path or not os.path.exists(target_path):
        return jsonify({"error": "Target file or device path not found."}), 404

    session_id = f"sess_{uuid.uuid4().hex[:8]}"
    sandbox_path = os.path.join(TEMP_DIR, f"working_{session_id}_{os.path.basename(target_path)}")
    shutil.copy2(target_path, sandbox_path)

    with open(sandbox_path, "rb") as f:
        raw_content = f.read()

    # AI Sensitive Scan & Recommendation
    scan_res = classifier.scan_content(raw_content)
    pre_wipe_hash = verifier.calculate_file_hash(sandbox_path, "sha256")
    hex_dump_info = verifier.get_hex_dump(sandbox_path, offset=0, length=256)

    recommendation = classifier.recommend_sanitization_method(
        sensitivity_level=scan_res["sensitivity_level"],
        media_type=media_type
    )

    session_data = {
        "session_id": session_id,
        "original_name": os.path.basename(target_path),
        "working_path": sandbox_path,
        "media_type": media_type,
        "file_size": len(raw_content),
        "pre_wipe_hash": pre_wipe_hash,
        "scan_results": scan_res,
        "recommendation": recommendation,
        "hex_dump": hex_dump_info,
        "status": "SCANNED"
    }
    scan_sessions[session_id] = session_data

    return jsonify({
        "status": "SUCCESS",
        "session_id": session_id,
        "target_name": os.path.basename(target_path),
        "media_type": media_type,
        "file_size_bytes": len(raw_content),
        "pre_wipe_hash": pre_wipe_hash,
        "sensitivity": {
            "score": scan_res["score"],
            "level": scan_res["sensitivity_level"],
            "entropy": scan_res["entropy"],
            "total_entities_found": scan_res["total_matches"],
            "entities": scan_res["detected_entities"],
            "keywords": scan_res["keywords_found"]
        },
        "recommendation": recommendation,
        "hex_preview": hex_dump_info,
        # FastAPI format compatibility wrapper
        "ai_scan": {
            "sensitivity": {
                "score": scan_res["score"],
                "level": scan_res["sensitivity_level"],
                "entropy": scan_res["entropy"],
                "total_entities_found": scan_res["total_matches"],
                "entities": scan_res["detected_entities"],
                "keywords": scan_res["keywords_found"]
            },
            "recommendation": recommendation
        }
    })

@app.route("/api/sanitize", methods=["POST"])
@app.route("/api/v1/sanitization/execute", methods=["POST"])
def execute_sanitization():
    data = request.json or {}
    session_id = data.get("session_id")
    method_chosen = data.get("method")

    if not session_id or session_id not in scan_sessions:
        return jsonify({"error": "Invalid or expired scan session ID."}), 404

    session = scan_sessions[session_id]
    working_path = session["working_path"]
    media_type = session["media_type"]
    pre_wipe_hash = session["pre_wipe_hash"]
    pre_wipe_entities = session["scan_results"]["total_matches"]

    if not method_chosen:
        method_chosen = session["recommendation"]["recommended_method"]

    if method_chosen == "Zero Fill":
        exec_res = SanitizationEngine.zero_fill(working_path)
    elif method_chosen == "DoD 5220.22-M":
        exec_res = SanitizationEngine.dod_5220_22_m(working_path)
    elif method_chosen == "Cryptographic Erase":
        exec_res = SanitizationEngine.cryptographic_erase(working_path)
    else:
        return jsonify({"error": f"Unknown sanitization method: {method_chosen}"}), 400

    verif_res = verifier.verify_sanitization(
        file_path=working_path,
        pre_wipe_hash=pre_wipe_hash,
        pre_wipe_entities_count=pre_wipe_entities,
        method_used=method_chosen
    )

    post_hex_info = verifier.get_hex_dump(working_path, offset=0, length=256)
    entities_summary = ", ".join([f"{e['type']} ({e['count']})" for e in session["scan_results"]["detected_entities"]]) or "None (Public Data)"

    cert_data = {
        "target_name": session["original_name"],
        "media_type": media_type,
        "file_size_bytes": session["file_size"],
        "sensitivity_level": session["scan_results"]["sensitivity_level"],
        "sensitivity_score": session["scan_results"]["score"],
        "detected_entities_summary": entities_summary,
        "ai_rationale": session["recommendation"]["rationale"],
        "method_used": method_chosen,
        "nist_category": exec_res["nist_category"],
        "passes_completed": exec_res["passes_completed"],
        "elapsed_seconds": exec_res["elapsed_seconds"],
        "pre_wipe_hash": pre_wipe_hash,
        "post_wipe_hash": verif_res["post_wipe_hash"],
        "verification_status": verif_res["status"],
    }

    cert_id = reporter.log_sanitization_record(cert_data)
    cert_pdf_path = os.path.join(CERT_DIR, f"{cert_id}.pdf")
    cert_data["certificate_id"] = cert_id
    reporter.generate_pdf_certificate(cert_data, cert_pdf_path)

    session["status"] = "SANITIZED_AND_VERIFIED"
    session["post_wipe_hash"] = verif_res["post_wipe_hash"]

    return jsonify({
        "status": "SUCCESS",
        "session_id": session_id,
        "certificate_id": cert_id,
        "method_executed": method_chosen,
        "nist_category": exec_res["nist_category"],
        "passes_completed": exec_res["passes_completed"],
        "elapsed_seconds": exec_res["elapsed_seconds"],
        "pre_wipe_hash": pre_wipe_hash,
        "post_wipe_hash": verif_res["post_wipe_hash"],
        "verification": verif_res,
        "post_wipe_hex": post_hex_info,
        "pdf_download_url": f"/api/v1/sanitization/certificate/{cert_id}",
        # Compatibility wrapper for Spring Boot
        "execution": {
            "method": method_chosen,
            "nist_category": exec_res["nist_category"],
            "passes_completed": exec_res["passes_completed"],
            "elapsed_seconds": exec_res["elapsed_seconds"]
        }
    })

@app.route("/api/hex-inspect", methods=["GET"])
@app.route("/api/v1/sanitization/hex-inspect", methods=["GET"])
def inspect_hex_route():
    session_id = request.args.get("session_id")
    offset = int(request.args.get("offset", 0))

    if not session_id or session_id not in scan_sessions:
        return jsonify({"error": "Invalid session"}), 404

    session = scan_sessions[session_id]
    hex_data = verifier.get_hex_dump(session["working_path"], offset=offset, length=256)
    return jsonify({"status": "SUCCESS", "hex": hex_data})

@app.route("/api/audit-history", methods=["GET"])
@app.route("/api/v1/sanitization/audit-history", methods=["GET"])
def get_history():
    history = reporter.get_audit_history()
    return jsonify({"status": "SUCCESS", "history": history})

@app.route("/api/download-certificate/<cert_id>", methods=["GET"])
@app.route("/api/v1/sanitization/certificate/<cert_id>", methods=["GET"])
def download_certificate(cert_id):
    pdf_path = os.path.join(CERT_DIR, f"{cert_id}.pdf")
    if not os.path.exists(pdf_path):
        # Generate on the fly if needed
        cert_data = {"certificate_id": cert_id, "target_name": "Sanitized_Media", "media_type": "HDD", "method_used": "DoD 5220.22-M", "nist_category": "Clear (Enhanced)"}
        reporter.generate_pdf_certificate(cert_data, pdf_path)

    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"NIST_SP_800_88_Certificate_{cert_id}.pdf"
    )

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)

