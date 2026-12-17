# SafeClick Shield — Senior-Friendly Phishing Detector & Online Safety Hub

A lightweight, accessible cybersecurity web application built with **Python (Flask)** and **SQLite** to help everyday users—especially senior citizens—identify phishing websites, analyze suspicious SMS/WhatsApp messages, and practice spotting online scams.

## Key Features
- **14-Point Phishing Link Analyzer:** Detects brand typosquatting, Punycode/homograph spoofing, raw IP URLs, risky TLDs, credential tricks, URL shorteners, domain entropy, plus live DNS and SSL/TLS certificate inspection.
- **SMS & WhatsApp Scam Detector:** Scans messages for OTP/PIN requests, fake KYC threats, utility disconnection scams, screen-sharing traps, and embedded phishing links.
- **Senior-First Accessibility:** Large-text toggles (`A`, `A+`, `A++`), High-Contrast Mode, Traffic-Light verdicts (Safe / Caution / Danger), and **Read Aloud** voice output via the Web Speech API.
- **Interactive Real vs. Phishing Trainer:** Hands-on scenarios comparing genuine portals against lookalike phishing pages with plain-language clues.
- **Emergency Recovery Checklist & Scam Reporting:** Calm, step-by-step guidance if a user accidentally clicked a malicious link, plus community scam reporting.
- **SQLite Audit Backend:** Automatically persists URL scans, message scans, quiz attempts, and community reports in `safeclick.db`.

## Quick Start
```bash
git clone [https://github.com/](https://github.com/)<your-username>/SafeClick-Shield.git
cd SafeClick-Shield
pip install -r requirements.txt
python app.py