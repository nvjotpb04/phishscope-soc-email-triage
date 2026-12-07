"""
PhishScope - SOC email triage console
Run:  python app.py      then open http://127.0.0.1:5000
Needs phishing_detector.py in the same folder.
"""
import os
import re
import json
import sqlite3
import email
from datetime import datetime
from email import policy
from urllib.parse import quote

from flask import Flask, render_template, request, redirect, url_for, abort, Response

import phishing_detector as pdx

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "cases.db")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit

ACTIONS = {
    "high": [
        "Quarantine or purge this email from all mailboxes",
        "Block the sender domain and every URL below at the mail gateway and web proxy",
        "Check whether any user clicked the link or opened an attachment",
        "If yes: reset the user's password, revoke sessions and open an incident",
        "Escalate to Tier 2 and keep the original .eml as evidence",
    ],
    "medium": [
        "Hold the email in quarantine until it is verified",
        "Contact the supposed sender through another channel to confirm",
        "Check the URLs and sender domain on VirusTotal",
        "Monitor the recipient's account for unusual sign-ins",
    ],
    "low": [
        "No action needed. Close the ticket as benign",
        "Remind the user to report anything unexpected",
    ],
}


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute(
        "CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "ts TEXT, sender TEXT, subject TEXT, score INTEGER, level TEXT, data TEXT)"
    )
    return con


def defang(url):
    """Make a URL unclickable so nobody opens it by accident."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def mitre(items, score):
    found = {}
    for it in items:
        t = it["text"].lower()
        if "link" in t or "domain ending" in t or "subdomain" in t:
            found["T1566.002"] = ("Phishing: Spearphishing Link", "Initial Access")
            found["T1204.001"] = ("User Execution: Malicious Link", "Execution")
        if "attachment" in t or "extension" in t:
            found["T1566.001"] = ("Phishing: Spearphishing Attachment", "Initial Access")
            found["T1204.002"] = ("User Execution: Malicious File", "Execution")
        if "display name" in t:
            found["T1656"] = ("Impersonation", "Defense Evasion")
    if score >= 30 and not found:
        found["T1566"] = ("Phishing", "Initial Access")
    return [{"id": k, "name": v[0], "tactic": v[1]} for k, v in sorted(found.items())]


def build_result(data):
    msg = email.message_from_bytes(data, policy=policy.default)
    if not msg.get("From") and not msg.get("Subject"):
        return None, ("This doesn't look like an email. Upload a .eml file or paste the full "
                      "email source, including the From and Subject lines.")

    score, findings, urls = pdx.analyze(msg)
    items = []
    for f in findings:
        m = re.match(r"\[\+(\d+)\]\s*(.*)", f)
        if m:
            items.append({"points": int(m.group(1)), "text": m.group(2)})

    auth = str(msg.get("Authentication-Results", "")).lower()
    checks = []
    for name in ("spf", "dkim", "dmarc"):
        m = re.search(name + r"=(\w+)", auth)
        checks.append({"name": name.upper(), "value": m.group(1) if m else "none"})

    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    sender = str(msg.get("From", "-"))

    iocs = []
    sdom = pdx.get_domain(sender)
    if sdom:
        iocs.append({"type": "Domain", "value": sdom.replace(".", "[.]"),
                     "vt": "https://www.virustotal.com/gui/domain/" + quote(sdom, safe="")})
    for u in sorted(set(urls)):
        iocs.append({"type": "URL", "value": defang(u),
                     "vt": "https://www.virustotal.com/gui/search/" + quote(u, safe="")})

    return {
        "score": score, "level": level, "verdict": pdx.verdict(score),
        "items": items, "checks": checks, "iocs": iocs,
        "mitre": mitre(items, score), "actions": ACTIONS[level],
        "from_": sender, "reply_to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "(no subject)")),
        "offset": round(251.3 * (1 - score / 100), 1),
    }, None


def stats():
    con = db()
    rows = con.execute("SELECT level, COUNT(*) c FROM cases GROUP BY level").fetchall()
    con.close()
    s = {"high": 0, "medium": 0, "low": 0}
    for r in rows:
        s[r["level"]] = r["c"]
    s["total"] = s["high"] + s["medium"] + s["low"]
    return s


def recent(limit=None):
    con = db()
    q = "SELECT id, ts, sender, subject, score, level FROM cases ORDER BY id DESC"
    rows = con.execute(q + (f" LIMIT {int(limit)}" if limit else "")).fetchall()
    con.close()
    return rows


def render(view, **kw):
    return render_template("index.html", view=view, stats=stats(), **kw)


@app.route("/", methods=["GET", "POST"])
def index():
    error, raw = None, ""
    if request.method == "POST":
        upload = request.files.get("eml")
        raw = request.form.get("raw", "").strip()
        data = None
        try:
            if request.form.get("sample"):
                data = pdx.DEMO_PHISH.encode("utf-8")
                raw = ""
            elif upload and upload.filename:
                data = upload.read()
            elif raw:
                data = raw.encode("utf-8")
            else:
                error = "Upload a .eml file or paste the email source first."
            if data:
                result, error = build_result(data)
                if result:
                    con = db()
                    cur = con.execute(
                        "INSERT INTO cases (ts, sender, subject, score, level, data) VALUES (?,?,?,?,?,?)",
                        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), result["from_"], result["subject"],
                         result["score"], result["level"], "{}"))
                    cid = cur.lastrowid
                    result["case_id"] = f"CASE-{cid:04d}"
                    result["ts"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    con.execute("UPDATE cases SET data=? WHERE id=?", (json.dumps(result), cid))
                    con.commit()
                    con.close()
                    return redirect(url_for("case_view", cid=cid))
        except Exception:
            error = "Couldn't read that email. Try saving it again as a .eml file."
    return render("analyze", error=error, raw=raw, cases=recent(5))


def load_case(cid):
    con = db()
    row = con.execute("SELECT data FROM cases WHERE id=?", (cid,)).fetchone()
    con.close()
    if not row:
        abort(404)
    return json.loads(row["data"])


@app.route("/case/<int:cid>")
def case_view(cid):
    return render("case", result=load_case(cid), cid=cid)


@app.route("/case/<int:cid>/report")
def report(cid):
    r = load_case(cid)
    return Response(json.dumps(r, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={r['case_id']}.json"})


@app.route("/cases")
def cases():
    return render("cases", cases=recent())


if __name__ == "__main__":
    app.run(debug=False)
