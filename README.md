# PhishScope: SOC Email Triage Tool

A web tool that analyzes suspicious emails the way a Tier 1 SOC analyst would. It scores each email, explains why, extracts indicators of compromise, and logs every analysis as a case.

## Features
- Risk score (0-100) with High / Medium / Low verdict
- Checks SPF, DKIM and DMARC results
- Detects sender spoofing, fake links, risky attachments and urgent language
- Defanged IOC table with VirusTotal lookup links
- MITRE ATT&CK mapping and recommended response steps
- Case history and JSON report download
- ## Screenshots
![Home page](home.png)
![Case page](case-page.png)
![Case history](case-history.png)

## Tech stack
Python, Flask, SQLite, scikit-learn (optional ML model)

## How to run
```
git clone https://github.com/nvjotpb04/phishscope-soc-email-triage.git
cd phishscope-soc-email-triage
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 and click "Run sample phishing email".

## Command line mode
```
python phishing_detector.py --demo
python phishing_detector.py email.eml
```

## Limitations
Detection is rule-based, so a determined attacker can evade it. Links are not yet checked against live threat intelligence.

## Future work
VirusTotal API integration, domain age checks, mailbox integration, SIEM alerts.
