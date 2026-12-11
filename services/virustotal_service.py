import os
import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"


def lookup_virustotal(ioc: str, ioc_type: str) -> dict:
    """
    VirusTotal v3 API se IP ya Domain ka threat intelligence data fetch karta hai.
    """
    if not VT_API_KEY:
        return {"error": "VirusTotal API key is missing in .env file."}

    # IOC type ke hisaab se endpoint select karo
    if ioc_type == "ip":
        url = f"{VT_BASE_URL}/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"{VT_BASE_URL}/domains/{ioc}"
    else:
        return {"error": f"Unsupported IOC type: {ioc_type}"}

    # Security Best Practice: API key hamesha HTTP Header mein bhejo
    headers = {
        "x-apikey": VT_API_KEY,
        "Accept": "application/json"
    }

    try:
        response = requests.get(url, headers=headers, timeout=10)

        if response.status_code == 200:
            data = response.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})

            return {
                "status": "success",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "country": data.get("country", "Unknown"),
                "as_owner": data.get("as_owner", "Unknown"),
                "reputation": data.get("reputation", 0)
            }

        elif response.status_code == 404:
            return {"status": "not_found", "malicious": 0, "suspicious": 0, "harmless": 0, "message": "IOC not found in VirusTotal."}

        elif response.status_code == 429:
            return {"error": "VirusTotal rate limit exceeded (4 req/min). Please wait a minute and try again."}

        elif response.status_code == 401:
            return {"error": "Invalid VirusTotal API key. Check your .env file."}

        else:
            return {"error": f"VirusTotal API returned HTTP {response.status_code}."}

    except requests.exceptions.Timeout:
        return {"error": "VirusTotal API request timed out."}
    except requests.exceptions.RequestException as e:
        return {"error": f"Network error while contacting VirusTotal: {e}"}