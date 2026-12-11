import os
import csv
import io
import re
from flask import Flask, request, jsonify, render_template, Response
from dotenv import load_dotenv

from services.validator import validate_ioc
from services.threat_engine import analyze_ioc
from services.feed_service import fetch_open_threat_feed
from database.mongo_db import (
    get_cached_ioc,
    save_ioc_result,
    get_recent_iocs,
    get_threat_metrics,
    add_tag_to_ioc,
)

# .env variables load karo
load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev_fallback_secret")

@app.route("/", methods=["GET"])
def dashboard():
    """Main CTI Dashboard HTML page serve karta hai."""
    return render_template("index.html")

@app.route("/api/health", methods=["GET"])
def health_check():
    """Quick check ki Flask server chal raha hai ya nahi."""
    return jsonify({"status": "ok", "message": "CTI Dashboard API is running!"}), 200


@app.route("/api/lookup", methods=["POST"])
def lookup_ioc():
    """
    Main IOC Lookup Endpoint:
    1. Input validate karta hai
    2. MongoDB 24-hour cache check karta hai (unless force_refresh=True)
    3. Cache miss hone par VirusTotal + AbuseIPDB call karke DB mein save karta hai
    """
    payload = request.get_json(silent=True) or {}
    raw_ioc = payload.get("ioc", "")
    force_refresh = bool(payload.get("force_refresh", False))

    # Step 1: Input Validation
    validation = validate_ioc(raw_ioc)
    if not validation["valid"]:
        return jsonify({"success": False, "error": validation["error"]}), 400

    clean_ioc = validation["ioc"]

    # Step 2: Check MongoDB Cache (agar force_refresh False hai)
    if not force_refresh:
        cached_doc = get_cached_ioc(clean_ioc)
        if cached_doc:
            return jsonify({"success": True, "data": cached_doc}), 200

    # Step 3: Cache Miss -> Live API Enrichment
    result = analyze_ioc(clean_ioc)
    if not result["success"]:
        return jsonify(result), 400

    # Step 4: Save/Update in MongoDB & return
    saved_doc = save_ioc_result(result["data"])
    return jsonify({"success": True, "data": saved_doc}), 200


@app.route("/api/iocs", methods=["GET"])
def list_iocs():
    """Dashboard table aur charts ke liye recent scanned IOCs return karta hai."""
    iocs = get_recent_iocs(limit=50)
    return jsonify({"success": True, "count": len(iocs), "data": iocs}), 200

@app.route("/api/metrics", methods=["GET"])
def threat_metrics():
    """Chart.js visualizations ke liye aggregated threat metrics return karta hai."""
    metrics = get_threat_metrics()
    return jsonify({"success": True, "data": metrics}), 200

@app.route("/api/feeds", methods=["GET"])
def open_threat_feeds():
    """Live open-source CTI feed (Feodo Tracker Botnet C2) return karta hai."""
    feed = fetch_open_threat_feed(limit=15)
    status_code = 200 if feed["success"] else 502
    return jsonify(feed), status_code

def sanitize_csv_cell(value) -> str:
    """Security Helper: Excel CSV Formula Injection (=, +, -, @) rokta hai."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@app.route("/api/iocs/<path:ioc>/tags", methods=["POST"])
def tag_ioc(ioc):
    """IOC par custom SOC analyst tag add karta hai (e.g., phishing, malware, false-positive)."""
    payload = request.get_json(silent=True) or {}
    raw_tag = str(payload.get("tag", "")).strip().lower()

    # Input Validation: Sirf letters, numbers, aur hyphen allow karo (max 30 chars)
    if not raw_tag or not re.match(r"^[a-z0-9-]{2,30}$", raw_tag):
        return jsonify({
            "success": False,
            "error": "Invalid tag. Use 2-30 characters (letters, numbers, hyphens only)."
        }), 400

    updated_doc = add_tag_to_ioc(ioc.strip().lower(), raw_tag)
    if not updated_doc:
        return jsonify({"success": False, "error": "IOC not found in database."}), 404

    return jsonify({"success": True, "data": updated_doc}), 200


@app.route("/api/export/json", methods=["GET"])
def export_json():
    """Saare scanned IOCs ko downloadable JSON file ke roop mein export karta hai."""
    iocs = get_recent_iocs(limit=500)
    response = jsonify({"exported_count": len(iocs), "iocs": iocs})
    response.headers["Content-Disposition"] = "attachment; filename=cti_iocs_report.json"
    return response


@app.route("/api/export/csv", methods=["GET"])
def export_csv():
    """Saare scanned IOCs ko downloadable CSV file ke roop mein export karta hai."""
    iocs = get_recent_iocs(limit=500)
    output = io.StringIO()
    writer = csv.writer(output)

    # CSV Header Row
    writer.writerow(["IOC", "Type", "Threat Level", "Threat Score", "Tags", "Last Checked (UTC)"])

    for item in iocs:
        tags_str = "; ".join(item.get("tags", []))
        writer.writerow([
            sanitize_csv_cell(item.get("ioc")),
            sanitize_csv_cell(item.get("ioc_type")),
            sanitize_csv_cell(item.get("threat_level")),
            sanitize_csv_cell(item.get("threat_score")),
            sanitize_csv_cell(tags_str),
            sanitize_csv_cell(item.get("last_checked")),
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cti_iocs_report.csv"},
    )

if __name__ == "__main__":
    # Development server start karo (Port 5000 par)
    app.run(debug=True, host="127.0.0.1", port=5000)