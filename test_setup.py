import os
from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ConfigurationError

# .env file se environment variables load karo
load_dotenv()

def mask_key(key):
    """Poori API key terminal mein print hone se rokta hai."""
    if not key or "your_" in key or "yahan_" in key:
        return "MISSING / NOT SET"
    return f"{key[:4]}...{key[-4:]} (Loaded)"

print("--- 1. Checking Environment Variables ---")
vt_key = os.getenv("VIRUSTOTAL_API_KEY")
abuse_key = os.getenv("ABUSEIPDB_API_KEY")
mongo_uri = os.getenv("MONGO_URI")
db_name = os.getenv("MONGO_DB_NAME", "cti_dashboard")

print(f"VirusTotal API Key : {mask_key(vt_key)}")
print(f"AbuseIPDB API Key  : {mask_key(abuse_key)}")

print("\n--- 2. Testing MongoDB Connection ---")
try:
    client = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    print(f"SUCCESS: Connected to MongoDB! Target Database: '{db_name}'")
except (ConnectionFailure, ConfigurationError) as e:
    print(f"ERROR: MongoDB connection failed -> {e}")
except Exception as e:
    print(f"UNEXPECTED ERROR: {e}")