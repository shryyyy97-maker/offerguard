from pathlib import Path
import re
import secrets
import sqlite3
from flask import Flask, redirect, render_template_string, request, url_for

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "offerguard.db"

app = Flask(__name__)

SHARED_STYLES = """
  <style>
    body {
      font-family: Arial, sans-serif;
      max-width: 880px;
      margin: 32px auto;
      padding: 0 16px;
      background: #f6f7f9;
      color: #1f2937;
    }
    .card {
      background: #fff;
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 20px;
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.06);
    }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    textarea, input, select {
      width: 100%;
      padding: 10px;
      margin: 6px 0 14px;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      box-sizing: border-box;
      background: #fff;
    }
    button {
      background: #111827;
      color: #fff;
      border: none;
      padding: 10px 16px;
      border-radius: 6px;
      cursor: pointer;
      margin-right: 8px;
    }
    button:hover { background: #374151; }
    button.secondary { background: #4b5563; }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-weight: bold;
      font-size: 0.85rem;
    }
    .badge-high, .badge-scam { background: #fee2e2; color: #991b1b; }
    .badge-suspicious, .badge-pending { background: #fef3c7; color: #92400e; }
    .badge-safe { background: #dcfce7; color: #166534; }
    .flash {
      background: #ecfdf5;
      border: 1px solid #6ee7b7;
      color: #065f46;
      padding: 12px 14px;
      border-radius: 8px;
      margin-bottom: 16px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.92rem;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid #e5e7eb;
      vertical-align: top;
    }
    th { color: #4b5563; font-weight: 600; }
    pre {
      background: #f1f5f9;
      padding: 12px;
      border-radius: 6px;
      white-space: pre-wrap;
    }
    a { color: #1d4ed8; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .meta-row { margin: 8px 0; }
  </style>
"""

HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OfferGuard</title>
  """ + SHARED_STYLES + """
</head>
<body>
  <h1>OfferGuard</h1>
  <p>Job-offer &amp; task-scam scanner, Second Opinion card generator, shared blacklist, and 1930 report draft.</p>

  {% if notice %}
    <div class="flash">{{ notice }}</div>
  {% endif %}

  <div class="card">
    <h2>1. Scan a Job Offer / Message</h2>
    <form method="post" action="/scan">
      <textarea name="message" rows="5" placeholder="Paste WhatsApp, email, or Telegram recruiter message..." required>{{ message or '' }}</textarea>
      <button type="submit">Scan Message</button>
    </form>

    {% if result %}
      <hr>
      {% set verdict_class = 'badge-high' if result.verdict == 'HIGH RISK' else ('badge-suspicious' if result.verdict == 'SUSPICIOUS' else 'badge-safe') %}
      <p>Verdict: <span class="badge {{ verdict_class }}">{{ result.verdict }}</span> ({{ result.risk_score }}/100)</p>
      <ul>
        {% for flag in result.flags %}
          <li>{{ flag }}</li>
        {% else %}
          <li>No major red flags detected.</li>
        {% endfor %}
      </ul>

      <h3>Create "Second Opinion" Card</h3>
      <form method="post" action="/second-opinion">
        <input type="hidden" name="red_flags" value="{{ ' | '.join(result.flags) }}">
        <div class="grid-2">
          <div>
            <label>Company claimed</label>
            <input name="company" placeholder="e.g., Infosys" required>
          </div>
          <div>
            <label>Recruiter email / UPI / phone</label>
            <input name="sender" placeholder="e.g., hr.jobs@okaxis">
          </div>
          <div>
            <label>Fee or deposit asked</label>
            <input name="amount" placeholder="e.g., ₹1,500">
          </div>
        </div>
        <button type="submit">Generate Share Code</button>
      </form>

      <h3>1930 / Cybercrime Draft</h3>
      <pre>Incident: Suspected fake job/task recruitment
Risk Verdict: {{ result.verdict }} ({{ result.risk_score }}/100)
Indicators: {{ '; '.join(result.flags) if result.flags else 'None' }}
Message Excerpt: {{ (message or '')[:300] }}</pre>
    {% endif %}
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>2. Check a Second Opinion Card</h2>
      <form method="get" action="/opinion">
        <label>Share code</label>
        <input name="code" placeholder="e.g., B605609F" required>
        <button type="submit">Open Card</button>
      </form>
    </div>

    <div class="card">
      <h2>3. Report to Shared Blacklist</h2>
      <form method="post" action="/report-scam">
        <label>Recruiter email, UPI ID, phone, or domain</label>
        <input name="identifier" placeholder="e.g., hr.jobs@okaxis" required>
        <label>Scam type</label>
        <select name="scam_type">
          <option value="Fake Registration Fee">Fake Registration Fee</option>
          <option value="Task / Crypto Scam">Task / Crypto Scam</option>
          <option value="Spoofed Domain">Spoofed Domain</option>
          <option value="Impersonation">Impersonation</option>
        </select>
        <button type="submit">Add / Increment Blacklist</button>
      </form>
    </div>
  </div>

  <div class="card">
    <h2>Recent Scan History</h2>
    <table>
      <thead>
        <tr>
          <th>When (UTC)</th>
          <th>Verdict</th>
          <th>Score</th>
          <th>Message Excerpt</th>
        </tr>
      </thead>
      <tbody>
        {% for row in scan_logs %}
          {% set v_class = 'badge-high' if row['verdict'] == 'HIGH RISK' else ('badge-suspicious' if row['verdict'] == 'SUSPICIOUS' else 'badge-safe') %}
          <tr>
            <td>{{ row['created_at'] }}</td>
            <td><span class="badge {{ v_class }}">{{ row['verdict'] }}</span></td>
            <td>{{ row['risk_score'] }}/100</td>
            <td>{{ row['input_text'][:110] }}{% if row['input_text']|length > 110 %}...{% endif %}</td>
          </tr>
        {% else %}
          <tr><td colspan="4">No scans logged yet.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Reported Blacklist ({{ blacklist|length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Identifier</th>
          <th>Scam Type</th>
          <th>Reports</th>
        </tr>
      </thead>
      <tbody>
        {% for item in blacklist %}
          <tr>
            <td><code>{{ item['identifier'] }}</code></td>
            <td>{{ item['scam_type'] }}</td>
            <td>{{ item['report_count'] }}</td>
          </tr>
        {% else %}
          <tr><td colspan="3">No entries in blacklist.</td></tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</body>
</html>
"""

OPINION_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Second Opinion {{ card['share_code'] }}</title>
  """ + SHARED_STYLES + """
</head>
<body>
  <div class="card">
    {% set s_class = 'badge-scam' if card['status'] == 'SCAM' else ('badge-safe' if card['status'] == 'SAFE' else 'badge-pending') %}
    <h2>Second Opinion Card: <code>{{ card['share_code'] }}</code></h2>
    <p class="meta-row"><strong>Status:</strong> <span class="badge {{ s_class }}">{{ card['status'] }}</span></p>
    <p class="meta-row"><strong>Company Claimed:</strong> {{ card['company_claimed'] }}</p>
    <p class="meta-row"><strong>Sender:</strong> {{ card['sender_email'] or 'N/A' }}</p>
    <p class="meta-row"><strong>Amount Asked:</strong> {{ card['amount_asked'] or 'None' }}</p>
    <p class="meta-row"><strong>Red Flags:</strong> {{ card['red_flags'] or 'None' }}</p>
    <p class="meta-row"><strong>Created (UTC):</strong> {{ card['created_at'] }}</p>

    <hr>
    <form method="post" action="/opinion/{{ card['share_code'] }}/status">
      <button name="status" value="SCAM">Mark as SCAM</button>
      <button name="status" value="SAFE" class="secondary">Mark as SAFE</button>
    </form>
    <p style="margin-top: 16px;"><a href="/">Back to Scanner</a></p>
  </div>
</body>
</html>
"""


def init_sqlite_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS reported_scams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL UNIQUE,
            scam_type TEXT NOT NULL,
            report_count INTEGER DEFAULT 1
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_text TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS second_opinions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            share_code TEXT NOT NULL UNIQUE,
            company_claimed TEXT,
            sender_email TEXT,
            amount_asked TEXT,
            red_flags TEXT,
            status TEXT DEFAULT 'PENDING',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.executemany(
        "INSERT OR IGNORE INTO reported_scams (identifier, scam_type) VALUES (?, ?)",
        [
            ("hr.jobs@okaxis", "Fake Registration Fee"),
            ("careers-infosys-hr.in", "Spoofed Domain"),
        ],
    )
    conn.commit()
    conn.close()


def scan_job_message(text):
    score = 0
    flags = []
    lower_text = text.lower()

    big_companies = ["tcs", "infosys", "wipro", "amazon", "google", "microsoft", "flipkart"]
    free_emails = re.findall(r"[\w\.-]+@(gmail|yahoo|hotmail|outlook)\.com", lower_text)
    if free_emails and any(comp in lower_text for comp in big_companies):
        score += 35
        flags.append("Uses a free personal email while mentioning a major company.")

    fee_patterns = [
        r"registration fee", r"security deposit", r"laptop charge",
        r"training fee", r"refundable fee", r"task recharge", r"slot fee",
    ]
    matched_fees = [p for p in fee_patterns if re.search(p, lower_text)]
    if matched_fees:
        score += 40
        flags.append(f"Asks for upfront money/fee: {', '.join(matched_fees)}.")

    task_patterns = [
        r"like youtube videos", r"rate hotels", r"no interview",
        r"part[- ]time.*₹\s?\d{3,4}/day", r"daily income",
    ]
    if any(re.search(p, lower_text) for p in task_patterns):
        score += 35
        flags.append("Contains common task-scam or unrealistic daily-pay promises.")

    urgency_patterns = [
        r"within \d+ hours", r"pay immediately", r"offer expires today", r"limited slots",
    ]
    if any(re.search(p, lower_text) for p in urgency_patterns):
        score += 15
        flags.append("Uses urgency pressure to rush your decision.")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT identifier, scam_type, report_count FROM reported_scams")
    for identifier, scam_type, report_count in cur.fetchall():
        if identifier.lower() in lower_text:
            score += 50
            flags.append(
                f"BLACKLIST MATCH: '{identifier}' reported {report_count} time(s) for {scam_type}."
            )

    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 60 else ("SUSPICIOUS" if score >= 30 else "SAFE")

    cur.execute(
        "INSERT INTO scan_logs (input_text, risk_score, verdict) VALUES (?, ?, ?)",
        (text, score, verdict),
    )
    conn.commit()
    conn.close()

    return {"risk_score": score, "verdict": verdict, "flags": flags}


def fetch_dashboard_data():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_logs ORDER BY id DESC LIMIT 10")
    scan_logs = cur.fetchall()
    cur.execute("SELECT * FROM reported_scams ORDER BY report_count DESC, identifier ASC")
    blacklist = cur.fetchall()
    conn.close()
    return scan_logs, blacklist


def render_home(message=None, result=None, notice=None):
    init_sqlite_db()
    scan_logs, blacklist = fetch_dashboard_data()
    return render_template_string(
        HTML_TEMPLATE,
        message=message,
        result=result,
        notice=notice,
        scan_logs=scan_logs,
        blacklist=blacklist,
    )


@app.route("/", methods=["GET"])
def home():
    notice = request.args.get("notice")
    return render_home(notice=notice)


@app.route("/scan", methods=["POST"])
def scan():
    message = request.form["message"]
    result = scan_job_message(message)
    return render_home(message=message, result=result)


@app.route("/report-scam", methods=["POST"])
def report_scam():
    init_sqlite_db()
    identifier = request.form["identifier"].strip().lower()
    scam_type = request.form.get("scam_type", "Fake Registration Fee").strip()
    if not identifier:
        return redirect(url_for("home", notice="Please enter a valid identifier."))

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT report_count FROM reported_scams WHERE identifier = ?", (identifier,))
    existing = cur.fetchone()
    if existing:
        new_count = existing[0] + 1
        cur.execute(
            "UPDATE reported_scams SET report_count = ?, scam_type = ? WHERE identifier = ?",
            (new_count, scam_type, identifier),
        )
        notice = f"Updated '{identifier}' in blacklist (report count: {new_count})."
    else:
        cur.execute(
            "INSERT INTO reported_scams (identifier, scam_type, report_count) VALUES (?, ?, 1)",
            (identifier, scam_type),
        )
        notice = f"Added '{identifier}' to shared blacklist."
    conn.commit()
    conn.close()
    return redirect(url_for("home", notice=notice))


@app.route("/second-opinion", methods=["POST"])
def create_opinion():
    init_sqlite_db()
    code = secrets.token_hex(4).upper()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO second_opinions
        (share_code, company_claimed, sender_email, amount_asked, red_flags)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            code,
            request.form["company"],
            request.form.get("sender", ""),
            request.form.get("amount", ""),
            request.form.get("red_flags", ""),
        ),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("view_opinion", code_val=code))


@app.route("/opinion", methods=["GET"])
def opinion_lookup():
    code = request.args.get("code", "").strip().upper()
    return redirect(url_for("view_opinion", code_val=code))


@app.route("/opinion/<code_val>", methods=["GET"])
def view_opinion(code_val):
    init_sqlite_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM second_opinions WHERE share_code = ?", (code_val.upper(),))
    card = cur.fetchone()
    conn.close()
    if not card:
        return "Card not found.", 404
    return render_template_string(OPINION_TEMPLATE, card=card)


@app.route("/opinion/<code_val>/status", methods=["POST"])
def update_opinion_status(code_val):
    status = request.form["status"]
    if status not in ("SAFE", "SCAM", "PENDING"):
        return "Invalid status", 400
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "UPDATE second_opinions SET status = ? WHERE share_code = ?",
        (status, code_val.upper()),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("view_opinion", code_val=code_val.upper()))


if __name__ == "__main__":
    init_sqlite_db()
    app.run(debug=True)