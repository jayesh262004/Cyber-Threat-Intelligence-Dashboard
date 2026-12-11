import os
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from pymongo import MongoClient, DESCENDING

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "cti_dashboard")

# MongoDB Client & Collection setup
client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
db = client[MONGO_DB_NAME]
iocs_collection = db["iocs"]

# Performance & Data Integrity: 'ioc' field par unique index banao
iocs_collection.create_index("ioc", unique=True)


def get_cached_ioc(ioc: str, max_age_hours: int = 24) -> dict | None:
    """
    Check karta hai ki IOC MongoDB mein exist karta hai aur 24 ghante se fresh hai ya nahi.
    Agar fresh hai toh document return karta hai, warna None.
    """
    doc = iocs_collection.find_one({"ioc": ioc}, {"_id": 0})
    if not doc:
        return None

    last_checked_str = doc.get("last_checked")
    if not last_checked_str:
        return None

    try:
        last_checked = datetime.fromisoformat(last_checked_str)
        if datetime.now(timezone.utc) - last_checked < timedelta(hours=max_age_hours):
            doc["cached"] = True
            return doc
    except ValueError:
        return None

    return None


def save_ioc_result(ioc_data: dict) -> dict:
    """
    IOC result ko MongoDB mein save ya update (upsert) karta hai.
    Existing analyst tags aur notes ko overwrite hone se bachata hai.
    """
    ioc_key = ioc_data["ioc"]

    update_fields = {
        "ioc_type": ioc_data["ioc_type"],
        "threat_score": ioc_data["threat_score"],
        "threat_level": ioc_data["threat_level"],
        "sources": ioc_data["sources"],
        "last_checked": ioc_data["last_checked"]
    }

    # $set naya API data update karega; $setOnInsert sirf pehli baar tags/notes initialize karega
    iocs_collection.update_one(
        {"ioc": ioc_key},
        {
            "$set": update_fields,
            "$setOnInsert": {
                "tags": ioc_data.get("tags", []),
                "analyst_notes": ioc_data.get("analyst_notes", "")
            }
        },
        upsert=True
    )

    saved_doc = iocs_collection.find_one({"ioc": ioc_key}, {"_id": 0})
    saved_doc["cached"] = False
    return saved_doc


def get_recent_iocs(limit: int = 50) -> list:
    """Dashboard table aur charts ke liye recent IOCs fetch karta hai."""
    cursor = iocs_collection.find({}, {"_id": 0}).sort("last_checked", DESCENDING).limit(limit)
    return list(cursor)

def get_threat_metrics() -> dict:
    """
    Chart.js ke liye Threat Level counts aur Date-wise time-series trends calculate karta hai.
    """
    docs = list(iocs_collection.find({}, {"_id": 0, "threat_level": 1, "threat_score": 1, "last_checked": 1}))

    # 1. Threat Level Distribution
    level_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}

    # 2. Time-Series Grouping (Date-wise count)
    daily_counts = {}

    for doc in docs:
        level = doc.get("threat_level", "Low")
        if level in level_counts:
            level_counts[level] += 1

        last_checked = doc.get("last_checked", "")
        if len(last_checked) >= 10:
            date_key = last_checked[:10]  # YYYY-MM-DD
            daily_counts[date_key] = daily_counts.get(date_key, 0) + 1

    # Dates ko chronological order mein sort karo
    sorted_dates = sorted(daily_counts.keys())
    trend_counts = [daily_counts[d] for d in sorted_dates]

    return {
        "total_iocs": len(docs),
        "level_counts": level_counts,
        "trend": {
            "dates": sorted_dates,
            "counts": trend_counts
        }
    }

def add_tag_to_ioc(ioc: str, tag: str) -> dict | None:
    """
    IOC mein naya analyst tag add karta hai ($addToSet duplicates rokta hai).
    """
    result = iocs_collection.update_one(
        {"ioc": ioc},
        {"$addToSet": {"tags": tag}}
    )
    if result.matched_count == 0:
        return None
    return iocs_collection.find_one({"ioc": ioc}, {"_id": 0})