import requests

# abuse.ch Feodo Tracker: Active Botnet C2 IP Blocklist (Free, No API Key required)
FEODO_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"


def fetch_open_threat_feed(limit: int = 15) -> dict:
    """
    Open CTI feed (Feodo Tracker) se live malicious Botnet C2 IPs pull karta hai.
    """
    try:
        response = requests.get(FEODO_FEED_URL, timeout=10)

        if response.status_code == 200:
            raw_data = response.json()
            feed_items = []

            # Top 'limit' entries ko clean format mein convert karo
            for entry in raw_data[:limit]:
                feed_items.append({
                    "ip_address": entry.get("ip_address", "Unknown"),
                    "port": entry.get("port", "N/A"),
                    "status": entry.get("status", "unknown"),
                    "malware": entry.get("malware", "Unknown"),
                    "country": entry.get("country", "Unknown"),
                    "last_online": entry.get("last_online", "N/A"),
                    "source": "abuse.ch Feodo Tracker"
                })

            return {
                "success": True,
                "source": "abuse.ch Feodo Tracker (Botnet C2)",
                "count": len(feed_items),
                "data": feed_items
            }

        return {
            "success": False,
            "error": f"Threat feed returned HTTP {response.status_code}."
        }

    except requests.exceptions.Timeout:
        return {"success": False, "error": "Threat feed request timed out."}
    except requests.exceptions.RequestException as e:
        return {"success": False, "error": f"Failed to fetch open threat feed: {e}"}