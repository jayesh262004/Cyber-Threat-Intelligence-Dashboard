from datetime import datetime, timezone
from services.validator import validate_ioc
from services.virustotal_service import lookup_virustotal
from services.abuseipdb_service import lookup_abuseipdb


def get_threat_level(score: int) -> str:
    """0-100 score ko SOC Threat Level mein map karta hai."""
    if score >= 80:
        return "Critical"
    elif score >= 50:
        return "High"
    elif score >= 25:
        return "Medium"
    return "Low"


def analyze_ioc(raw_input: str) -> dict:
    """
    Main CTI Engine:
    1. Input validate karta hai
    2. VirusTotal (IP & Domain) aur AbuseIPDB (sirf IP) call karta hai
    3. Unified Threat Score & Threat Level calculate karta hai
    """
    # Step 1: Validate input
    validation = validate_ioc(raw_input)
    if not validation["valid"]:
        return {"success": False, "error": validation["error"]}

    ioc = validation["ioc"]
    ioc_type = validation["ioc_type"]

    # Step 2: VirusTotal lookup (IP aur Domain dono ke liye)
    vt_result = lookup_virustotal(ioc, ioc_type)
    vt_malicious = vt_result.get("malicious", 0) if "error" not in vt_result else 0
    vt_score = min(vt_malicious * 10, 100)

    # Step 3: AbuseIPDB lookup (sirf IP addresses ke liye)
    if ioc_type == "ip":
        abuse_result = lookup_abuseipdb(ioc)
        abuse_score = abuse_result.get("abuse_confidence_score", 0) if "error" not in abuse_result else 0
        final_score = max(vt_score, abuse_score)
    else:
        abuse_result = {"status": "skipped", "message": "AbuseIPDB supports IP addresses only."}
        final_score = vt_score

    threat_level = get_threat_level(final_score)

    # Step 4: Standard IOC Document return karo (Phase 1 Architecture ke according)
    return {
        "success": True,
        "data": {
            "ioc": ioc,
            "ioc_type": ioc_type,
            "threat_score": final_score,
            "threat_level": threat_level,
            "sources": {
                "virustotal": vt_result,
                "abuseipdb": abuse_result
            },
            "tags": [],
            "analyst_notes": "",
            "last_checked": datetime.now(timezone.utc).isoformat()
        }
    }