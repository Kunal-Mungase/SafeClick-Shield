import difflib
import math
import re
import socket
import sqlite3
import ssl
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
DB_PATH = "safeclick.db"

# Trusted official domains used to detect brand impersonation / typosquatting
TRUSTED_BRANDS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "google": ["google.com", "google.co.in"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "amazon": ["amazon.in", "amazon.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "incometax": ["incometax.gov.in"],
    "uidai": ["uidai.gov.in"],
    "aadhaar": ["uidai.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "irctc": ["irctc.co.in"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com"],
}

RISKY_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".icu", ".buzz", ".work", ".loan", ".zip", ".mov", ".shop"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd",
    "cutt.ly", "shorturl.at", "ow.ly", "buff.ly"
}

PHISHING_URL_KEYWORDS = [
    "kyc", "verify", "urgent", "suspend", "blocked", "expire",
    "free-gift", "lottery", "refund", "claim-prize", "pan-update",
    "electricity", "bill-due", "secure-login", "confirm-account",
    "update-bank", "otp", "reward", "cashback"
]

SCAM_MESSAGE_PATTERNS = [
    (
        r"\b(otp|pin|cvv|mpin|upi pin)\b",
        35,
        "Asks for a secret code (OTP, PIN, or CVV). Real banks NEVER ask for these.",
    ),
    (
        r"\b(kyc|pan card|aadhaar|account).{0,25}(block|suspend|deactivat|expire|update)\b",
        30,
        "Threatens to block your bank account or KYC to create panic.",
    ),
    (
        r"\b(electricity|power|gas|water).{0,25}(disconnect|cut off|unpaid|tonight)\b",
        30,
        "Classic fake utility disconnection scam trying to rush you into paying.",
    ),
    (
        r"\b(won|winner|lottery|lucky draw|cashback|prize|congratulations)\b",
        25,
        "Promises unexpected free money, prizes, or lottery winnings.",
    ),
    (
        r"\b(digital arrest|police|cbi|customs|fedex|parcel|illegal drugs)\b",
        35,
        "Impersonates police, customs, or courier staff to frighten you.",
    ),
    (
        r"\b(immediately|within 2 hours|urgent|act now|last warning|today only)\b",
        15,
        "Uses artificial urgency so you do not stop to think or call family.",
    ),
    (
        r"\b(anydesk|teamviewer|rustdesk|quicksupport)\b",
        40,
        "Asks you to install screen-sharing software, which gives scammers full control of your phone.",
    ),
]

QUIZ_SCENARIOS = [
    {
        "id": 1,
        "title": "Bank KYC Update Link",
        "channel": "SMS Message",
        "sender": "VM-SBIALT",
        "display_url": "http://sbi-kyc-verify-account.xyz/login",
        "message": "Dear Customer, your SBI YONO account will be blocked tonight. Update KYC immediately using the link below.",
        "is_phishing": True,
        "plain_reason": "This is a SCAM. Real SBI links end in sbi.co.in or onlinesbi.sbi—never .xyz, and real banks do not use http:// without the lock icon.",
        "clues": [
            "Ends in suspicious domain '.xyz' instead of 'sbi.co.in'",
            "Missing HTTPS encryption ('http://')",
            "Creates fear by threatening account blockage tonight",
        ],
    },
    {
        "id": 2,
        "title": "Official Income Tax Portal",
        "channel": "Browser Address Bar",
        "sender": "Government Portal",
        "display_url": "https://www.incometax.gov.in/iec/foportal/",
        "message": "Official e-Filing portal for checking ITR status and tax records.",
        "is_phishing": False,
        "plain_reason": "This is REAL and SAFE. Indian government portals use the verified '.gov.in' domain with HTTPS enabled.",
        "clues": [
            "Uses official Indian government domain '.gov.in'",
            "Encrypted HTTPS connection",
            "No urgent threats or suspicious extra words in the domain",
        ],
    },
    {
        "id": 3,
        "title": "Electricity Disconnection Threat",
        "channel": "WhatsApp Message",
        "sender": "+91 98XXX XXXXX (Unknown Number)",
        "display_url": "https://bit.ly/elec-bill-pay-now",
        "message": "Your electricity will be cut at 9:30 PM because last month bill was not updated. Call our officer or click this link now.",
        "is_phishing": True,
        "plain_reason": "This is a SCAM. Electricity boards never send disconnection threats from personal mobile numbers or hidden 'bit.ly' links.",
        "clues": [
            "Sent from a random personal mobile number",
            "Uses a shortened link ('bit.ly') to hide the real website",
            "Threatens immediate power cut at night to cause panic",
        ],
    },
    {
        "id": 4,
        "title": "Lookalike Amazon Prize Page",
        "channel": "WhatsApp Forward",
        "sender": "Forwarded Many Times",
        "display_url": "https://amaz0n-festival-gifts.top/claim",
        "message": "Congratulations! You have won a free smartphone in the Festival Spin & Win. Click to claim!",
        "is_phishing": True,
        "plain_reason": "This is a SCAM. Look closely at 'amaz0n'—it uses the number zero '0' instead of the letter 'o', and ends in '.top'.",
        "clues": [
            "Typosquatting: uses 'amaz0n' (zero) instead of 'amazon'",
            "Suspicious '.top' extension instead of 'amazon.in'",
            "Too-good-to-be-true free prize offer",
        ],
    },
    {
        "id": 5,
        "title": "Official HDFC Bank Homepage",
        "channel": "Browser Address Bar",
        "sender": "Bank Website",
        "display_url": "https://www.hdfcbank.com/",
        "message": "Official bank portal typed directly into the browser address bar.",
        "is_phishing": False,
        "plain_reason": "This is REAL and SAFE. The domain is spelled accurately as 'hdfcbank.com' and uses HTTPS.",
        "clues": [
            "Exact official spelling: 'hdfcbank.com'",
            "Uses HTTPS encryption",
            "No extra deceptive words like '-kyc' or '-verify' attached",
        ],
    },
]


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS url_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            raw_url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            flags_summary TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS message_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_preview TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            flags_count INTEGER NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS reported_scams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            suspicious_item TEXT NOT NULL,
            category TEXT NOT NULL,
            notes TEXT,
            reported_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS quiz_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            score INTEGER NOT NULL,
            total INTEGER NOT NULL,
            attempted_at TEXT NOT NULL
        )
        """
    )

    # Seed initial demonstration data once so the Backend Data tab shows structured records immediately
    count = cur.execute("SELECT COUNT(*) FROM url_scans").fetchone()[0]
    if count == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur.executemany(
            """
            INSERT INTO url_scans (raw_url, hostname, risk_score, verdict, flags_summary, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "http://sbi-kyc-update-alert.xyz/verify",
                    "sbi-kyc-update-alert.xyz",
                    90,
                    "DANGER",
                    "Impersonates SBI; Uses HTTP (not secure); Suspicious .xyz domain; Urgent KYC keyword",
                    now,
                ),
                (
                    "https://www.incometax.gov.in",
                    "www.incometax.gov.in",
                    0,
                    "SAFE",
                    "Verified official domain with HTTPS",
                    now,
                ),
            ],
        )
        cur.execute(
            """
            INSERT INTO reported_scams (suspicious_item, category, notes, reported_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                "http://electricity-bill-cut-today.top/pay",
                "Fake Utility Scam",
                "Sample reported phishing link from WhatsApp",
                now,
            ),
        )

    conn.commit()
    conn.close()


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {ch: text.count(ch) for ch in set(text)}
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in freq.values()), 2)


def is_ip_address(host: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))


def get_base_domain(hostname: str) -> str:
    host = hostname.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "gov", "org", "ac", "net", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def check_live_network(hostname: str, scheme: str) -> dict:
    """Fast, non-blocking DNS and TLS certificate inspection (2-second timeout)."""
    info = {
        "dns_resolved": False,
        "ip_address": "Unavailable (offline or non-existent)",
        "ssl_valid": False,
        "ssl_issuer": "Not checked",
        "ssl_expires": "N/A",
    }
    try:
        socket.setdefaulttimeout(2.0)
        ip = socket.gethostbyname(hostname)
        info["dns_resolved"] = True
        info["ip_address"] = ip
    except Exception:
        return info

    if scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=2.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    info["ssl_valid"] = True
                    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                    info["ssl_issuer"] = issuer_dict.get("organizationName", "Verified CA")
                    info["ssl_expires"] = cert.get("notAfter", "Unknown")
        except Exception:
            info["ssl_valid"] = False
            info["ssl_issuer"] = "Invalid, expired, or unreachable SSL certificate"
    return info


def analyze_url(raw_url: str, live_check: bool = True) -> dict:
    cleaned = raw_url.strip()
    if not cleaned:
        return {"error": "Please paste a website link to check."}

    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        normalized = "http://" + cleaned
        assumed_http = True
    else:
        normalized = cleaned
        assumed_http = False

    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    if not hostname or "." not in hostname:
        return {"error": "That does not look like a complete website address. Example: sbi.co.in"}

    base_domain = get_base_domain(hostname)
    full_lower = normalized.lower()
    risk_score = 0
    plain_flags = []
    safe_signals = []

    # 1. Check if exact official trusted domain
    official_domains = {d for doms in TRUSTED_BRANDS.values() for d in doms}
    is_official = base_domain in official_domains

    if is_official:
        safe_signals.append(f"Recognized official domain ({base_domain}).")

    # 2. Scheme / HTTPS check
    if parsed.scheme != "https":
        if not assumed_http:
            risk_score += 20
            plain_flags.append(
                "This link uses 'http://' instead of 'https://'. It does not lock or protect your private information."
            )
        else:
            risk_score += 10
            plain_flags.append(
                "No 'https://' lock prefix was included. Always confirm the padlock symbol before entering details."
            )
    else:
        safe_signals.append("Uses encrypted HTTPS connection.")

    # 3. IP Address instead of domain name
    if is_ip_address(hostname):
        risk_score += 45
        plain_flags.append(
            "Uses raw numbers (an IP address) instead of a real website name. Genuine banks and companies never do this."
        )

    # 4. Punycode / Homograph spoof check
    if "xn--" in hostname:
        risk_score += 40
        plain_flags.append(
            "Uses hidden lookalike characters (Punycode) designed to imitate a famous website name."
        )

    # 5. '@' symbol credential redirection trick
    if "@" in normalized:
        risk_score += 40
        plain_flags.append(
            "Contains an '@' symbol in the link—a common trick to hide the real destination website."
        )

    # 6. URL Shortener warning
    if base_domain in URL_SHORTENERS:
        risk_score += 25
        plain_flags.append(
            f"Uses a link shortener ({base_domain}) that hides where the link actually goes. Be extra careful."
        )

    # 7. Risky TLD check
    for tld in RISKY_TLDS:
        if hostname.endswith(tld):
            risk_score += 25
            plain_flags.append(
                f"Ends with '{tld}', a cheap web ending very frequently abused by scam websites."
            )
            break

    # 8. Brand impersonation & typosquatting check
    if not is_official:
        impersonated_brand = None
        for brand, valid_list in TRUSTED_BRANDS.items():
            # Brand name embedded inside an unofficial domain
            if brand in hostname:
                impersonated_brand = (brand.upper(), valid_list[0])
                break
            # Fuzzy lookalike check (e.g., amaz0n, paypa1, hdfcbnk)
            host_label = base_domain.split(".")[0].replace("0", "o").replace("1", "l").replace("3", "e")
            similarity = difflib.SequenceMatcher(None, host_label, brand).ratio()
            if similarity >= 0.80 and len(brand) >= 4:
                impersonated_brand = (brand.upper(), valid_list[0])
                break

        if impersonated_brand:
            risk_score += 45
            plain_flags.append(
                f"Looks like it is pretending to be {impersonated_brand[0]}! The real website is '{impersonated_brand[1]}', not '{base_domain}'."
            )

    # 9. Suspicious urgency / credential keywords
    matched_kw = [kw for kw in PHISHING_URL_KEYWORDS if kw in full_lower]
    if matched_kw and not is_official:
        add_pts = min(25, 10 + 5 * len(matched_kw))
        risk_score += add_pts
        plain_flags.append(
            f"Contains common scam trigger words in the link ({', '.join(matched_kw[:3])})."
        )

    # 10. Excessive hyphens or subdomains
    if hostname.count("-") >= 2 and not is_official:
        risk_score += 15
        plain_flags.append(
            "Contains multiple dashes (-) in the web address, which is typical of fake throwaway sites."
        )

    if hostname.count(".") >= 3 and not is_official:
        risk_score += 15
        plain_flags.append(
            "Has too many sub-levels (dots) in the address to disguise the true website owner."
        )

    # 11. Long URL / high randomness entropy
    entropy = shannon_entropy(hostname)
    if len(normalized) > 85 and not is_official:
        risk_score += 10
        plain_flags.append("Unusually long link designed to hide the real website address on small screens.")
    if entropy >= 3.8 and not is_official:
        risk_score += 10
        plain_flags.append("Domain name looks randomly generated rather than a real brand.")

    # 12. Optional live DNS / SSL check
    net_info = check_live_network(hostname, parsed.scheme) if live_check else {
        "dns_resolved": False,
        "ip_address": "Skipped",
        "ssl_valid": False,
        "ssl_issuer": "Skipped",
        "ssl_expires": "N/A",
    }
    if live_check and parsed.scheme == "https" and net_info["dns_resolved"] and not net_info["ssl_valid"]:
        risk_score += 20
        plain_flags.append("The website's security certificate (SSL lock) failed verification.")
    elif live_check and net_info["ssl_valid"]:
        safe_signals.append(f"Active SSL certificate issued by {net_info['ssl_issuer']}.")

    # Clamp risk score 0-100
    risk_score = max(0, min(100, risk_score))

    if risk_score >= 50:
        verdict = "DANGER"
        headline = "STOP! Do NOT click or enter details here."
        senior_advice = (
            "This link shows strong signs of a scam or fake website. "
            "Close it right away. Do not type passwords, card numbers, or OTPs. "
            "If this claims to be your bank, call the phone number printed on the back of your bank card."
        )
    elif risk_score >= 20:
        verdict = "CAUTION"
        headline = "BE CAREFUL — Double-check before trusting."
        senior_advice = (
            "Some things about this link look unusual. Do not enter passwords or send money "
            "until you verify it with a family member or by visiting the company's official website yourself."
        )
    else:
        verdict = "SAFE"
        headline = "Looks Safe — No scam signs found."
        senior_advice = (
            "We found no phishing red flags in this address. Even on safe websites, "
            "never share an OTP or UPI PIN with anyone calling you on the phone."
        )

    return {
        "raw_url": raw_url,
        "normalized_url": normalized,
        "hostname": hostname,
        "base_domain": base_domain,
        "risk_score": risk_score,
        "verdict": verdict,
        "headline": headline,
        "senior_advice": senior_advice,
        "plain_flags": plain_flags,
        "safe_signals": safe_signals,
        "technical": {
            "scheme": parsed.scheme.upper(),
            "entropy": entropy,
            "url_length": len(normalized),
            "subdomain_depth": hostname.count("."),
            "dns_resolved": net_info["dns_resolved"],
            "ip_address": net_info["ip_address"],
            "ssl_valid": net_info["ssl_valid"],
            "ssl_issuer": net_info["ssl_issuer"],
            "ssl_expires": net_info["ssl_expires"],
        },
    }


def analyze_message(message_text: str) -> dict:
    text = message_text.strip()
    if not text:
        return {"error": "Please paste an SMS or WhatsApp message to check."}

    risk_score = 0
    flags = []

    for pattern, points, explanation in SCAM_MESSAGE_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            risk_score += points
            flags.append(explanation)

    # Extract embedded links and inspect them
    urls = re.findall(r"(?:https?://[^\s]+|\b[a-zA-Z0-9-]+\.(?:com|in|xyz|top|tk|ly|org|net|gov\.in|co\.in)(?:/[^\s]*)?)", text, re.IGNORECASE)
    checked_links = []
    for u in urls[:3]:
        res = analyze_url(u, live_check=False)
        if "error" not in res:
            checked_links.append({
                "url": u,
                "verdict": res["verdict"],
                "risk_score": res["risk_score"],
            })
            if res["verdict"] == "DANGER":
                risk_score += 40
                flags.append(f"Contains a dangerous link ({u}).")
            elif res["verdict"] == "CAUTION":
                risk_score += 20
                flags.append(f"Contains a suspicious link ({u}).")

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 45:
        verdict = "DANGER"
        headline = "HIGH CHANCE OF SCAM MESSAGE!"
        advice = "Do NOT reply, do NOT call the phone number inside this message, and do NOT click any link. Delete or block the sender."
    elif risk_score >= 20:
        verdict = "CAUTION"
        headline = "SUSPICIOUS MESSAGE — Verify first."
        advice = "Pause before acting. Call the official organization or ask a trusted family member to look at this message."
    else:
        verdict = "SAFE"
        headline = "No obvious scam tricks detected."
        advice = "This message does not match common scam patterns, though you should still stay cautious if it came from an unknown sender."

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "headline": headline,
        "advice": advice,
        "flags": flags,
        "checked_links": checked_links,
    }


# -------------------- ROUTES --------------------

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")
    result = analyze_url(raw_url, live_check=True)
    if "error" in result:
        return jsonify(result), 400

    conn = get_db()
    summary = "; ".join(result["plain_flags"][:3]) if result["plain_flags"] else "No phishing flags detected"
    conn.execute(
        """
        INSERT INTO url_scans (raw_url, hostname, risk_score, verdict, flags_summary, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            result["raw_url"],
            result["hostname"],
            result["risk_score"],
            result["verdict"],
            summary,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    conn.close()
    return jsonify(result)


@app.route("/api/scan-message", methods=["POST"])
def api_scan_message():
    data = request.get_json(silent=True) or {}
    msg = data.get("message", "")
    result = analyze_message(msg)
    if "error" in result:
        return jsonify(result), 400

    conn = get_db()
    preview = msg[:100] + ("..." if len(msg) > 100 else "")
    conn.execute(
        """
        INSERT INTO message_scans (message_preview, risk_score, verdict, flags_count, scanned_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            preview,
            result["risk_score"],
            result["verdict"],
            len(result["flags"]),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    conn.commit()
    conn.close()
    return jsonify(result)


@app.route("/api/report", methods=["POST"])
def api_report():
    data = request.get_json(silent=True) or {}
    item = (data.get("item") or "").strip()
    category = (data.get("category") or "Phishing Website").strip()
    notes = (data.get("notes") or "").strip()

    if not item:
        return jsonify({"error": "Please enter the suspicious link or number."}), 400

    conn = get_db()
    conn.execute(
        """
        INSERT INTO reported_scams (suspicious_item, category, notes, reported_at)
        VALUES (?, ?, ?, ?)
        """,
        (item, category, notes, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "saved", "message": "Thank you! Your report has been saved to protect others."})


@app.route("/api/quiz", methods=["GET"])
def api_quiz():
    return jsonify({"scenarios": QUIZ_SCENARIOS})


@app.route("/api/quiz/submit", methods=["POST"])
def api_quiz_submit():
    data = request.get_json(silent=True) or {}
    score = int(data.get("score", 0))
    total = int(data.get("total", len(QUIZ_SCENARIOS)))
    conn = get_db()
    conn.execute(
        "INSERT INTO quiz_attempts (score, total, attempted_at) VALUES (?, ?, ?)",
        (score, total, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "recorded"})


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    conn = get_db()
    url_scans = [dict(r) for r in conn.execute("SELECT * FROM url_scans ORDER BY id DESC LIMIT 20").fetchall()]
    msg_scans = [dict(r) for r in conn.execute("SELECT * FROM message_scans ORDER BY id DESC LIMIT 20").fetchall()]
    reports = [dict(r) for r in conn.execute("SELECT * FROM reported_scams ORDER BY id DESC LIMIT 20").fetchall()]
    quizzes = [dict(r) for r in conn.execute("SELECT * FROM quiz_attempts ORDER BY id DESC LIMIT 10").fetchall()]

    stats = {
        "total_url_scans": conn.execute("SELECT COUNT(*) FROM url_scans").fetchone()[0],
        "dangerous_links": conn.execute("SELECT COUNT(*) FROM url_scans WHERE verdict='DANGER'").fetchone()[0],
        "total_msg_scans": conn.execute("SELECT COUNT(*) FROM message_scans").fetchone()[0],
        "total_reports": conn.execute("SELECT COUNT(*) FROM reported_scams").fetchone()[0],
        "total_quizzes": conn.execute("SELECT COUNT(*) FROM quiz_attempts").fetchone()[0],
    }
    conn.close()
    return jsonify({
        "stats": stats,
        "url_scans": url_scans,
        "message_scans": msg_scans,
        "reported_scams": reports,
        "quiz_attempts": quizzes,
    })


if __name__ == "__main__":
    init_db()
    print("\n===================================================")
    print("  SafeClick Shield is running!")
    print("  Open in your browser: http://127.0.0.1:5000")
    print("===================================================\n")
    app.run(debug=True, host="127.0.0.1", port=5000)