# OfferGuard

[![Tests](https://github.com/shryyyy97-maker/offerguard/actions/workflows/tests.yml/badge.svg)](https://github.com/shryyyy97-maker/offerguard/actions/workflows/tests.yml)

OfferGuard is a Flask-based job-offer and recruiter-message fraud detection web app with SQLite storage, identifier normalization, shared blacklist reporting/CSV export, Second Opinion card tracking, and 1930 cybercrime report draft generation.

## Live Deployment

- **App URL:** https://offerguard-gv4v.onrender.com/
- **Hosting:** Render (Free Tier, Docker-based auto-deploy from `main`)

> Note: On Render's free tier, instances spin down after inactivity and `offerguard.db` resets on restarts or redeploys unless a persistent disk or external database is attached.

## Tech Stack

- **Backend:** Python, Flask
- **Database:** SQLite
- **Local WSGI Server:** Waitress
- **Production WSGI Server:** Gunicorn
- **Testing:** `unittest`

## Local Setup (Windows / PowerShell)

1. Clone the repository:

```powershell
git clone [https://github.com/shryyyy97-maker/offerguard.git](https://github.com/shryyyy97-maker/offerguard.git)
cd offerguard