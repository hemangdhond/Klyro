# Klyro

### A pause between copy and paste.

Klyro is an educational desktop project that watches for suspicious cryptocurrency-related text on your clipboard. It checks copied content for scam-like phrases, risky link patterns, and wallet address signatures, then warns you so you can stop and verify.

**Copy carefully. Check twice.**

> Klyro is a prototype, not a guarantee of safety. It cannot prove that a message, link, or wallet address is trustworthy.

## What happens when you copy

```text
You copy text
     ↓
Klyro checks phrases, links, and address patterns
     ↓
Warning signs reach the configured threshold?
     ├── No  → Nothing is changed
     └── Yes → Desktop alert + event in the dashboard
                         ↓
                 Optional clipboard replacement
```

Klyro checks the clipboard about every 500 milliseconds while monitoring is on. If replacement is enabled, flagged text is replaced by a warning marker.

## What Klyro checks

| Check | What it looks for |
|---|---|
| Message language | Scam-related phrases and selected high-risk keywords |
| Links | URLs with selected suspicious domain endings |
| Wallet patterns | Text shaped like supported Bitcoin or Ethereum addresses |
| Local wallet list | Exact matches against a small demonstration blacklist |

The dashboard shows recent warning events, their detected category, and whether Klyro replaced the clipboard text. It does not retain the copied message in its event log.

## Start Klyro

### You’ll need

- Python 3.10 or later
- A desktop session with clipboard access
- A browser to view the local dashboard

### Install on Windows

Open PowerShell in the project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
streamlit run app_core.py
```

### Install on macOS or Linux

Open a terminal in the project folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app_core.py
```

When the dashboard opens, select **Start monitoring**. Monitoring continues only while the app is running. Select **Stop monitoring** when you’re finished.

## Inside the project

| File | Role |
|---|---|
| `app_core.py` | Runs the clipboard monitor, joins the checks, shows desktop alerts, and displays the dashboard. |
| `address_parser.py` | Identifies supported address formats and categorizes copied text. |
| `nlp_classifier.py` | Uses TF-IDF features, Complement Naive Bayes, and keyword rules to flag suspicious language. |
| `threat_intel.py` | Applies local URL rules and checks the demonstration wallet list. |
| `requirements.txt` | Lists the Python packages used by the app. |

## Important limits

Klyro is designed to raise warning signs, not decide whether something is safe.

- Clipboard polling can miss a paste. A warning or replacement may happen after another app has already received the text.
- The text classifier uses a small demonstration dataset; its score is not a proven or calibrated probability of fraud.
- Link checks use simple rules. A link can be dangerous even if it does not match them.
- The wallet blacklist is sample data, not a live or complete threat-intelligence service.
- Recognizing an address format does not confirm who owns that address.
- Desktop alerts depend on your operating system’s notification settings.

Always verify a cryptocurrency address through a trusted, separate channel before sending funds. Never share a wallet recovery phrase or private key.

## Project purpose

Klyro is built to demonstrate how clipboard monitoring, text classification, pattern matching, and desktop notifications can work together in a small local application. It is intended for learning and demonstration—not as a substitute for careful verification or dedicated security software.

## License

A license has not yet been added. Add one before distributing the project or accepting contributions; without a license, others do not automatically have permission to reuse the code.
