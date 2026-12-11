import os
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def lookup_abuseipdb(ip_address: str) -> dict:
    """
    AbuseIPDB v2 API se sirf IP address ka abuse reputation data fetch karta hai.
    """
    if not ABUSEIPDB_API_KEY:
        return {"error": "AbuseIPDB API key is missing in .env file."}

    # Security Best Practice: API key hamesha HTTP Header mein bhejo
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)

        if response.status_code == 200:
            data = response.json().get("data", {})
            return {
                "status": "success",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "isp": data.get("isp", "Unknown"),
                "usage_type": data.get("usageType", "Unknown"),
                "country_code": data.get("countryCode", "Unknown"),
                "domain": data.get("domain", "Unknown")
            }

        elif response.status_code == 429:
            return {"error": "AbuseIPDB daily rate limit exceeded (1,000 req/day)."}

        elif response.status_code == 401:
            return {"error": "Invalid AbuseIPDB API key. Check your .env file."}

        else:
            return {"error": f"AbuseIPDB API returned HTTP {response.status_code}."}

    except requests.exceptions.Timeout:
        return {"error": "AbuseIPDB API request timed out."}
    except requests.exceptions.RequestException as e:
        return {"error": f"Network error while contacting AbuseIPDB: {e}"}