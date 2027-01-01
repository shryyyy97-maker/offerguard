import csv
import io
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from flask import Flask, Response, g, redirect, render_template_string, request, url_for

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "offerguard.db")

BASE_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OfferGuard</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
    header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid #e5e7eb; padding-bottom: 0.75rem; margin-bottom: 1.5rem; }
    nav a { margin-right: 1rem; color: #2563eb; text-decoration: none; font-weight: 500; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.25rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; }
    textarea, input, select { width: 100%; box-sizing: border-box; padding: 0.6rem; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; margin-top: 0.35rem; margin-bottom: 0.75rem; }
    button, .btn { display: inline-block; background: #111827; color: #fff; border: none; border-radius: 6px; padding: 0.55rem 1rem; font: inherit; cursor: pointer; text-decoration: none; }
    .btn-secondary { background: #4b5563; }
    .btn-danger { background: #b91c1c; }
    .btn-safe { background: #15803d; }
    table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
    th, td { text-align: left; padding: 0.55rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
    pre { background: #f3f4f6; padding: 1rem; border-radius: 6px; white-space: pre-wrap; word-break: break-word; }
    .badge { display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
    .HIGH { background: #fee2e2; color: #991b1b; }
    .SUSPICIOUS { background: #fef3c7; color: #92400e; }
    .SAFE { background: #dcfce7; color: #166534; }
    .PENDING { background: #e5e7eb; color: #374151; }
    .SCAM { background: #fee2e2; color: #991b1b; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1 style="margin:0;">OfferGuard</h1>
      <small>Job-offer &amp; task-scam scanner, Second Opinion card generator, shared blacklist, and 1930 report draft.</small>
    </div>
    <nav>
      <a href="{{ url_for('index') }}">Dashboard</a>
      <a href="{{ url_for('second_opinion_new') }}">Second Opinion</a>
    </nav>
  </header>
  {% block content %}{% endblock %}
</body>
</html>
"""

INDEX_HTML = BASE_TEMPLATE.replace(
    "{% block content %}{% endblock %}",
    """
<div class="grid">
  <div class="card">
    <h2>1. Scan a Job Offer / Message</h2>
    <form method="post" action="{{ url_for('scan_message') }}">
      <label>Company Claimed (optional)</label>
      <input name="company" placeholder="e.g., Infosys">
      <label>Sender / Recruiter Contact (optional)</label>
      <input name="sender" placeholder="e.g., hr.jobs@okaxis">
      <label>Amount Asked (optional)</label>
      <input name="amount_asked" placeholder="e.g., 1500">
      <textarea name="message" rows="4" required placeholder="Paste WhatsApp, email, or Telegram recruiter message..."></textarea>
      <button type="submit">Scan Message</button>
    </form>
  </div>

  <div class="card">
    <h2>2. Check a Second Opinion Card</h2>
    <form method="get" action="{{ url_for('opinion_lookup') }}">
      <label>Share code</label>
      <input name="code" required placeholder="e.g., B605609F" style="text-transform:uppercase;">
      <button type="submit">Open Card</button>
    </form>
    <hr style="margin:1rem 0; border:none; border-top:1px solid #e5e7eb;">
    <a class="btn btn-secondary" href="{{ url_for('second_opinion_new') }}">Create New Card</a>
  </div>

  <div class="card">
    <h2>3. Report to Shared Blacklist</h2>
    <form method="post" action="{{ url_for('report_scam') }}">
      <label>Recruiter email, UPI ID, phone, or domain</label>
      <input name="identifier" required placeholder="e.g., hr.jobs@okaxis">
      <label>Scam type</label>
      <select name="scam_type">
        <option>Fake Registration Fee</option>
        <option>Spoofed Domain</option>
        <option>Task Scam</option>
        <option>Impersonation</option>
      </select>
      <button type="submit">Add / Increment Blacklist</button>
    </form>
  </div>
</div>

<div class="card">
  <h2>Recent Scan History</h2>
  <table>
    <thead><tr><th>When (UTC)</th><th>Verdict</th><th>Score</th><th>Message Excerpt</th><th>Card</th></tr></thead>
    <tbody>
      {% for row in scans %}
      <tr>
        <td>{{ row['created_utc'] }}</td>
        <td><span class="badge {{ 'HIGH' if row['verdict'] == 'HIGH RISK' else row['verdict'] }}">{{ row['verdict'] }}</span></td>
        <td>{{ row['score'] }}/100</td>
        <td>{{ row['excerpt'] }}</td>
        <td>{% if row['card_code'] %}<a href="{{ url_for('view_opinion', code=row['card_code']) }}">{{ row['card_code'] }}</a>{% else %}-{% endif %}</td>
      </tr>
      {% else %}
      <tr><td colspan="5">No scans yet.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<div class="card">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.5rem;">
    <h2 style="margin:0;">Reported Blacklist ({{ blacklist|length }})</h2>
    <a class="btn btn-secondary" href="{{ url_for('export_blacklist') }}">Export CSV</a>
  </div>
  <table>
    <thead><tr><th>Identifier</th><th>Scam Type</th><th>Reports</th></tr></thead>
    <tbody>
      {% for item in blacklist %}
      <tr>
        <td>{{ item['identifier'] }}</td>
        <td>{{ item['scam_type'] }}</td>
        <td>{{ item['report_count'] }}</td>
      </tr>
      {% else %}
      <tr><td colspan="3">No entries yet.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
""",
)

SCAN_RESULT_HTML = BASE_TEMPLATE.replace(
    "{% block content %}{% endblock %}",
    """
<div class="card">
  <h2>Scan Result</h2>
  <p><strong>Verdict:</strong> <span class="badge {{ 'HIGH' if result.verdict == 'HIGH RISK' else result.verdict }}">{{ result.verdict }}</span> ({{ result.score }}/100)</p>
  <p><strong>Second Opinion Code:</strong> <a href="{{ url_for('view_opinion', code=card_code) }}">{{ card_code }}</a></p>
  <p><strong>Red Flags:</strong> {{ " | ".join(result.flags) if result.flags else "None detected" }}</p>
</div>

<div class="card">
  <h2>1930 Cybercrime Report Draft</h2>
  <pre id="draft-text">{{ draft_text }}</pre>
  <button type="button" class="btn-secondary" onclick="navigator.clipboard.writeText(document.getElementById('draft-text').innerText); this.textContent='Copied!';">Copy Draft</button>
  <form method="post" action="{{ url_for('download_draft') }}" style="display:inline;">
    <input type="hidden" name="text" value="{{ draft_text }}">
    <button type="submit">Download 1930 Draft (.txt)</button>
  </form>
  <a class="btn btn-secondary" href="{{ url_for('index') }}">Back to Dashboard</a>
</div>
""",
)

OPINION_HTML = BASE_TEMPLATE.replace(
    "{% block content %}{% endblock %}",
    """
<div class="card">
  <h2>Second Opinion Card: {{ card['code'] }}</h2>
  <p><strong>Status:</strong> <span class="badge {{ card['status'] }}">{{ card['status'] }}</span></p>
  <p><strong>Company Claimed:</strong> {{ card['company'] or 'N/A' }}</p>
  <p><strong>Sender:</strong> {{ card['sender'] or 'N/A' }}</p>
  <p><strong>Amount Asked:</strong> {{ card['amount_asked'] or 'N/A' }}</p>
  <p><strong>Red Flags:</strong> {{ card['flags'] or 'None' }}</p>
  <p><strong>Created (UTC):</strong> {{ card['created_utc'] }}</p>
  <form method="post" action="{{ url_for('update_opinion_status', code=card['code']) }}" style="display:flex; gap:0.5rem; margin-top:1rem;">
    <button class="btn-danger" name="status" value="SCAM" type="submit">Mark as SCAM</button>
    <button class="btn-safe" name="status" value="SAFE" type="submit">Mark as SAFE</button>
    <button class="btn-secondary" name="status" value="PENDING" type="submit">Mark as PENDING</button>
    <a class="btn btn-secondary" href="{{ url_for('index') }}">Back to Scanner</a>
  </form>
</div>
""",
)

OPINION_NEW_HTML = BASE_TEMPLATE.replace(
    "{% block content %}{% endblock %}",
    """
<div class="card">
  <h2>Create Second Opinion Card</h2>
  <form method="post">
    <label>Company Claimed</label>
    <input name="company" placeholder="e.g., Infosys">
    <label>Sender / Recruiter Contact</label>
    <input name="sender" placeholder="e.g., hr.jobs@okaxis">
    <label>Amount Asked</label>
    <input name="amount_asked" placeholder="e.g., 1500">
    <label>Red Flags</label>
    <textarea name="flags" rows="3" placeholder="Summarize why this looks suspicious..."></textarea>
    <button type="submit">Generate Card</button>
    <a class="btn btn-secondary" href="{{ url_for('index') }}">Cancel</a>
  </form>
</div>
""",
)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT UNIQUE NOT NULL,
            scam_type TEXT NOT NULL,
            report_count INTEGER NOT NULL DEFAULT 1,
            updated_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS second_opinions (
            code TEXT PRIMARY KEY,
            company TEXT,
            sender TEXT,
            amount_asked TEXT,
            flags TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING',
            created_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            excerpt TEXT NOT NULL,
            score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            card_code TEXT,
            created_utc TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def normalize_identifier(raw: str) -> str:
    val = raw.strip().lower()
    val = re.sub(r"^https?://", "", val)
    val = val.split("/")[0].strip()
    if re.fullmatch(r"[\d\s+\-()]{7,}", val):
        digits = re.sub(r"\D", "", val)
        if len(digits) >= 10:
            return digits[-10:]
        return digits
    return val


def scan_job_message(message: str, company: str = "", sender: str = "", amount_asked: str = "") -> dict:
    text = message.strip()
    lower = text.lower()
    flags: list[str] = []
    score = 0

    major_companies = ("infosys", "wipro", "tcs", "accenture", "google", "amazon", "microsoft")
    free_domains = ("@gmail.", "@yahoo.", "@outlook.", "@okaxis", "@okicici", "@ybl", "@paytm")
    if any(c in lower for c in major_companies) and (
        any(d in sender.lower() for d in free_domains) or any(d in lower for d in free_domains)
    ):
        score += 25
        flags.append("Uses a free personal email or UPI handle while mentioning a major company.")

    if amount_asked.strip() or re.search(r"(₹|rs\.?|inr|\$)\s*\d+|registration\s*fee|refundable\s*deposit|processing\s*fee", lower):
        score += 30
        label = amount_asked.strip() or "registration fee"
        flags.append(f"Asks for upfront money/fee: {label}.")

    if re.search(r"(no interview|task scam|daily income|per day|earn ₹|telegram|whatsapp\s*hr)", lower):
        score += 25
        flags.append("Contains common task-scam or unrealistic daily-pay promises.")

    if re.search(r"(urgent|immediately|within\s*\d+\s*hours|last\s*chance|hurry)", lower):
        score += 20
        flags.append("Uses urgency pressure to rush your decision.")

    db = get_db()
    rows = db.execute("SELECT identifier, scam_type, report_count FROM blacklist").fetchall()
    haystack = f"{lower} {sender.lower()} {company.lower()}"
    digits_only = re.sub(r"\D", "", haystack)
    for row in rows:
        ident = row["identifier"].lower()
        is_match = ident and (
            ident in haystack or (ident.isdigit() and len(ident) >= 10 and ident in digits_only)
        )
        if is_match:
            score += 35
            flags.append(
                f"BLACKLIST MATCH: '{row['identifier']}' reported {row['report_count']} time(s) for {row['scam_type']}."
            )

    score = min(score, 100)
    if score >= 60:
        verdict = "HIGH RISK"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {"score": score, "verdict": verdict, "flags": flags}


def build_1930_draft(company: str, sender: str, amount_asked: str, result: dict, card_code: str, excerpt: str) -> str:
    flags_text = " | ".join(result["flags"]) if result["flags"] else "None"
    return (
        "NATIONAL CYBERCRIME HELPLINE (1930) - INCIDENT DRAFT\n"
        f"Generated (UTC): {utc_now()}\n"
        f"Second Opinion Card: {card_code}\n"
        f"Verdict: {result['verdict']} ({result['score']}/100)\n"
        f"Company Claimed: {company or 'Not specified'}\n"
        f"Sender / Identifier: {sender or 'Not specified'}\n"
        f"Amount Requested: {amount_asked or 'Not specified'}\n"
        f"Red Flags: {flags_text}\n"
        f"Message Excerpt: {excerpt}\n"
    )


@app.route("/")
def index():
    db = get_db()
    scans = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    blacklist = db.execute("SELECT * FROM blacklist ORDER BY report_count DESC, id DESC").fetchall()
    return render_template_string(INDEX_HTML, scans=scans, blacklist=blacklist)


@app.route("/scan", methods=["POST"])
def scan_message():
    message = request.form.get("message", "").strip()
    company = request.form.get("company", "").strip()
    sender = request.form.get("sender", "").strip()
    amount_asked = request.form.get("amount_asked", "").strip()

    if not message:
        return redirect(url_for("index"))

    result = scan_job_message(message, company=company, sender=sender, amount_asked=amount_asked)
    card_code = secrets.token_hex(4).upper()
    now = utc_now()
    excerpt = message[:120] + ("..." if len(message) > 120 else "")

    db = get_db()
    db.execute(
        """
        INSERT INTO second_opinions (code, company, sender, amount_asked, flags, status, created_utc)
        VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
        """,
        (card_code, company, sender, amount_asked, " | ".join(result["flags"]), now),
    )
    db.execute(
        """
        INSERT INTO scans (excerpt, score, verdict, card_code, created_utc)
        VALUES (?, ?, ?, ?, ?)
        """,
        (excerpt, result["score"], result["verdict"], card_code, now),
    )
    db.commit()

    draft_text = build_1930_draft(company, sender, amount_asked, result, card_code, excerpt)
    return render_template_string(SCAN_RESULT_HTML, result=result, card_code=card_code, draft_text=draft_text)


@app.route("/second-opinion", methods=["GET", "POST"])
def second_opinion_new():
    if request.method == "POST":
        code = secrets.token_hex(4).upper()
        db = get_db()
        db.execute(
            """
            INSERT INTO second_opinions (code, company, sender, amount_asked, flags, status, created_utc)
            VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (
                code,
                request.form.get("company", "").strip(),
                request.form.get("sender", "").strip(),
                request.form.get("amount_asked", "").strip(),
                request.form.get("flags", "").strip(),
                utc_now(),
            ),
        )
        db.commit()
        return redirect(url_for("view_opinion", code=code))
    return render_template_string(OPINION_NEW_HTML)


@app.route("/opinion")
def opinion_lookup():
    code = request.args.get("code", "").strip().upper()
    if not code:
        return redirect(url_for("index"))
    return redirect(url_for("view_opinion", code=code))


@app.route("/opinion/<code>")
def view_opinion(code: str):
    db = get_db()
    card = db.execute("SELECT * FROM second_opinions WHERE code = ?", (code.upper(),)).fetchone()
    if card is None:
        return "Second Opinion card not found.", 404
    return render_template_string(OPINION_HTML, card=card)


@app.route("/opinion/<code>/status", methods=["POST"])
def update_opinion_status(code: str):
    status = request.form.get("status", "PENDING").upper()
    if status not in {"PENDING", "SCAM", "SAFE"}:
        status = "PENDING"
    db = get_db()
    db.execute("UPDATE second_opinions SET status = ? WHERE code = ?", (status, code.upper()))
    db.commit()
    return redirect(url_for("view_opinion", code=code.upper()))


@app.route("/report-scam", methods=["POST"])
def report_scam():
    identifier = normalize_identifier(request.form.get("identifier", ""))
    scam_type = request.form.get("scam_type", "Fake Registration Fee").strip()
    if len(identifier) < 4:
        return redirect(url_for("index"))

    db = get_db()
    existing = db.execute("SELECT id, report_count FROM blacklist WHERE identifier = ?", (identifier,)).fetchone()
    if existing:
        db.execute(
            "UPDATE blacklist SET report_count = ?, scam_type = ?, updated_utc = ? WHERE id = ?",
            (existing["report_count"] + 1, scam_type, utc_now(), existing["id"]),
        )
    else:
        db.execute(
            "INSERT INTO blacklist (identifier, scam_type, report_count, updated_utc) VALUES (?, ?, 1, ?)",
            (identifier, scam_type, utc_now()),
        )
    db.commit()
    return redirect(url_for("index"))


@app.route("/download-draft", methods=["GET", "POST"])
def download_draft():
    draft_text = (
        request.form.get("text", "") if request.method == "POST" else request.args.get("text", "")
    ).strip() or "No 1930 draft content provided."
    return Response(
        draft_text,
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=offerguard_1930_draft.txt"},
    )


@app.route("/export-blacklist")
def export_blacklist():
    db = get_db()
    rows = db.execute(
        "SELECT identifier, scam_type, report_count, updated_utc FROM blacklist ORDER BY report_count DESC, id DESC"
    ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["identifier", "scam_type", "report_count", "updated_utc"])
    for row in rows:
        writer.writerow([row["identifier"], row["scam_type"], row["report_count"], row["updated_utc"]])

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=offerguard_blacklist.csv"},
    )


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)