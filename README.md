# OfferGuard

Flask + SQLite web app for scanning job-offer and task-scam messages, generating shareable **Second Opinion** cards, maintaining a community blacklist, and drafting **1930 / Cybercrime** incident summaries.

## Run Locally

1. Open PowerShell and go to the project folder:
   `cd C:\Users\SHREYA.RAI\offerguard`
2. Start the server:
   `python app.py`
3. Open `http://127.0.0.1:5000` in your browser.

## Key Features

- **Message Scanner (`/scan`):** Regex heuristics plus SQLite blacklist matching (`0-100` risk score and `SAFE`, `SUSPICIOUS`, or `HIGH RISK` verdict).
- **Second Opinion Cards (`/second-opinion`, `/opinion/<CODE>`):** Shareable 8-character codes with persistent `PENDING`, `SCAM`, or `SAFE` status.
- **Shared Blacklist (`/report-scam`):** Adds new identifiers or increments `report_count` on duplicates.
- **1930 Draft:** Pre-formatted incident summary for cybercrime reporting.

## Project Files

- `app.py` — Flask routes, HTML templates, scanner logic, and SQLite initialization (`offerguard.db`).
- `requirements.txt` — Python dependencies (`flask`).
- `.gitignore` — Excludes `offerguard.db`, `__pycache__/`, and virtual environments.