"""
Phishing Email Detector - SOC Analyst Project
---------------------------------------------
Usage:
    python phishing_detector.py email.eml            # analyze one email
    python phishing_detector.py --demo               # run on built-in sample emails
    python phishing_detector.py --train data.csv     # train ML model (columns: text,label)
    python phishing_detector.py email.eml --ml       # rules + ML model together

Install:  pip install scikit-learn pandas joblib
"""

import re
import sys
import email
from email import policy
from urllib.parse import urlparse

# ----------------------------------------------------------------------
# STEP 1: Settings (the "knowledge" our rules use)
# ----------------------------------------------------------------------
URGENT_WORDS = [
    "urgent", "immediately", "verify your account", "suspended", "locked",
    "confirm your password", "act now", "final notice", "limited time",
    "unusual activity", "click here", "security alert", "update your payment",
]
DANGEROUS_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".bat", ".zip", ".iso", ".docm", ".xlsm", ".html")
URL_SHORTENERS = ("bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly")
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".gq", ".ml", ".work", ".zip")
BRANDS = ["paypal", "microsoft", "google", "amazon", "apple", "netflix", "bank", "sbi", "hdfc"]


# ----------------------------------------------------------------------
# STEP 2: Read the email and pull out useful parts
# ----------------------------------------------------------------------
def load_email(path):
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=policy.default)


def get_body(msg):
    """Return the email body as plain text (HTML kept too, so we can find links)."""
    body = ""
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                body += part.get_content() + "\n"
            except Exception:
                pass
    return body


def get_urls(text):
    return re.findall(r"https?://[^\s\"'<>)]+", text, flags=re.IGNORECASE)


def get_domain(address):
    m = re.search(r"@([\w.-]+)", address or "")
    return m.group(1).lower() if m else ""


# ----------------------------------------------------------------------
# STEP 3: The checks. Each check adds points to a risk score.
# ----------------------------------------------------------------------
def analyze(msg):
    score = 0
    findings = []

    def flag(points, text):
        nonlocal score
        score += points
        findings.append(f"[+{points}] {text}")

    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    subject = str(msg.get("Subject", ""))
    auth = str(msg.get("Authentication-Results", "")).lower()
    body = get_body(msg)
    body_lower = (subject + " " + body).lower()

    # Check 1: SPF / DKIM / DMARC (email authentication)
    if "spf=fail" in auth or "spf=softfail" in auth:
        flag(25, "SPF failed (sender server not authorized for this domain)")
    if "dkim=fail" in auth:
        flag(20, "DKIM failed (email may have been altered or forged)")
    if "dmarc=fail" in auth:
        flag(25, "DMARC failed (domain policy violated)")

    # Check 2: From domain vs Reply-To domain mismatch
    from_domain, reply_domain = get_domain(sender), get_domain(reply_to)
    if reply_domain and from_domain and from_domain != reply_domain:
        flag(20, f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")

    # Check 3: Brand name in display name but sent from a different domain
    for brand in BRANDS:
        if brand in sender.lower().split("<")[0] and brand not in from_domain:
            flag(25, f"Display name pretends to be '{brand}' but domain is {from_domain}")
            break

    # Check 4: Urgent / scary language
    hits = [w for w in URGENT_WORDS if w in body_lower]
    if hits:
        flag(min(5 * len(hits), 20), f"Urgent/threatening words found: {', '.join(hits[:5])}")

    # Check 5: Links
    urls = get_urls(body)
    for url in set(urls):
        host = (urlparse(url).hostname or "").lower()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            flag(25, f"Link uses a raw IP address: {url}")
        elif any(host == s or host.endswith("." + s) for s in URL_SHORTENERS):
            flag(10, f"Shortened link hides real destination: {url}")
        elif host.endswith(SUSPICIOUS_TLDS):
            flag(10, f"Link uses a suspicious domain ending: {host}")
        elif host.count(".") >= 4:
            flag(10, f"Link has too many subdomains: {host}")
        if "@" in url.split("//", 1)[-1].split("/")[0]:
            flag(15, f"Link contains '@' trick: {url}")
        if url.lower().startswith("http://"):
            flag(5, f"Link is not HTTPS: {url}")

    # Check 6: Link text says one site, but the real link goes elsewhere
    for real, shown in re.findall(r'<a[^>]+href=["\'](.*?)["\'][^>]*>(.*?)</a>', body, flags=re.I | re.S):
        shown_urls = get_urls(shown)
        if shown_urls:
            if urlparse(shown_urls[0]).hostname != urlparse(real).hostname:
                flag(30, f"Fake link: text shows {shown_urls[0]} but goes to {real}")

    # Check 7: Dangerous attachments
    for part in msg.walk():
        name = part.get_filename()
        if name:
            lname = name.lower()
            if lname.endswith(DANGEROUS_EXTENSIONS):
                flag(25, f"Risky attachment type: {name}")
            if lname.count(".") >= 2 and lname.endswith((".exe", ".scr", ".js")):
                flag(15, f"Double extension trick: {name}")

    score = min(score, 100)
    return score, findings, urls


def verdict(score):
    if score >= 60:
        return "PHISHING (High risk) - block & escalate"
    if score >= 30:
        return "SUSPICIOUS (Medium risk) - investigate"
    return "LIKELY SAFE (Low risk)"


# ----------------------------------------------------------------------
# STEP 4 (optional): Machine learning model
# ----------------------------------------------------------------------
def train_model(csv_path):
    import pandas as pd
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import make_pipeline
    from sklearn.metrics import classification_report

    df = pd.read_csv(csv_path).dropna(subset=["text", "label"])
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"], test_size=0.2, random_state=42, stratify=df["label"]
    )
    model = make_pipeline(
        TfidfVectorizer(stop_words="english", max_features=20000, ngram_range=(1, 2)),
        LogisticRegression(max_iter=1000),
    )
    model.fit(X_train, y_train)
    print(classification_report(y_test, model.predict(X_test)))
    joblib.dump(model, "phishing_model.pkl")
    print("Model saved as phishing_model.pkl")


def ml_probability(text):
    import joblib
    model = joblib.load("phishing_model.pkl")
    return float(model.predict_proba([text])[0][1])  # label 1 = phishing


# ----------------------------------------------------------------------
# STEP 5: Report (what the SOC analyst reads)
# ----------------------------------------------------------------------
def report(msg, use_ml=False):
    score, findings, urls = analyze(msg)
    print("=" * 60)
    print("From   :", msg.get("From"))
    print("Subject:", msg.get("Subject"))
    print("-" * 60)
    for f in findings or ["No suspicious indicators found."]:
        print(" ", f)
    if use_ml:
        p = ml_probability(str(msg.get("Subject", "")) + " " + get_body(msg))
        print(f"  ML model phishing probability: {p:.0%}")
        score = int(0.6 * score + 0.4 * p * 100)
    print("-" * 60)
    print(f"RISK SCORE: {score}/100  ->  {verdict(score)}")
    if urls:
        print("IOCs (URLs to block/check):")
        for u in sorted(set(urls)):
            print("   ", u)
    print("=" * 60)


# ----------------------------------------------------------------------
# Demo emails so you can test without real data
# ----------------------------------------------------------------------
DEMO_PHISH = """From: "PayPal Support" <security@paypa1-verify.xyz>
Reply-To: helpdesk@gmail-collect.top
Subject: URGENT: Your account is suspended
Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail
Content-Type: text/html

<html><body>Security alert! Verify your account immediately or it will be locked.
<a href="http://192.168.4.7/login">https://www.paypal.com/verify</a>
</body></html>
"""

DEMO_SAFE = """From: Priya <priya@college.edu>
Subject: Meeting notes
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain

Hi, sharing the notes from today's class. See you tomorrow.
"""


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
    elif args[0] == "--demo":
        for raw in (DEMO_PHISH, DEMO_SAFE):
            report(email.message_from_string(raw, policy=policy.default))
    elif args[0] == "--train":
        train_model(args[1])
    else:
        report(load_email(args[0]), use_ml="--ml" in args)


if __name__ == "__main__":
    main()
