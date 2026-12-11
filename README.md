# Cyber Threat Intelligence (CTI) Dashboard

This is a Cyber Threat Intelligence Dashboard I built to practice real-world SOC workflows. Instead of checking multiple websites manually during an alert investigation, this tool lets an analyst look up an IP address or domain in one place, see its threat score, track trends, and export reports.

## What It Does

- **IP & Domain Lookup:** Checks public IPs and domains using VirusTotal and AbuseIPDB APIs, then calculates a simple 0–100 threat score (`Low`, `Medium`, `High`, or `Critical`).
- **24-Hour Caching (MongoDB):** Saves lookup results in MongoDB so scanning the same IOC again within 24 hours loads instantly without wasting free API limits. There is also a "Force Fresh Scan" option when you need live data.
- **Visual Charts:** Uses Chart.js to show the breakdown of threat levels (Doughnut chart) and daily scan activity (Line chart).
- **Live Threat Feed:** Pulls active Botnet C2 IPs from abuse.ch Feodo Tracker. You can click "Investigate" on any IP in the feed to scan it right away.
- **Analyst Tagging & Export:** Lets you add custom tags (like `phishing`, `malware`, or `false-positive`) to any IOC and download the table as a CSV or JSON file.

## Security Practices Used

- **Private IP Blocking:** Blocks internal/private IPs (`10.x.x.x`, `192.168.x.x`, `127.0.0.1`, etc.) so internal network details are never sent to external APIs.
- **XSS Protection:** Escapes special HTML characters before showing API data on the page.
- **CSV Injection Protection:** Cleans cells starting with `=`, `+`, `-`, or `@` before exporting to CSV so Excel doesn't run them as formulas.
- **Safe API Key Handling:** All API keys and MongoDB credentials are kept in a `.env` file and excluded from Git using `.gitignore`.

## Tech Stack

- **Backend:** Python, Flask, PyMongo, Requests
- **Database:** MongoDB Atlas
- **Frontend:** HTML, CSS, JavaScript, Chart.js
- **Threat Feeds:** VirusTotal API v3, AbuseIPDB API v2, abuse.ch Feodo Tracker

## How to Run Locally

1. Clone this repository and open the folder:
   ```bash
   git clone <your-repo-url>
   cd cti-dashboard
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   .\venv\Scripts\Activate.ps1   # On Windows
   ```

3. Install the required packages:
   ```bash
   pip install -r requirements.txt
   ```

4. Copy `.env.example` to `.env` and add your own VirusTotal API key, AbuseIPDB API key, and MongoDB connection string.

5. Start the Flask server:
   ```bash
   python app.py
   ```

6. Open `http://127.0.0.1:5000` in your browser.