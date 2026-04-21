from flask import Flask, render_template, request
from urllib.parse import urlparse, unquote
import sqlite3
import datetime
import os
import re

app = Flask(__name__)

# =====================================================
# DATABASE
# =====================================================

def init_db():
    conn = sqlite3.connect("phishing_logs.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            status TEXT,
            score INTEGER,
            scanned_at TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()


def save_log(url, status, score):
    conn = sqlite3.connect("phishing_logs.db")
    cursor = conn.cursor()

    time_now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO logs (url, status, score, scanned_at)
        VALUES (?, ?, ?, ?)
    """, (url, status, score, time_now))

    conn.commit()
    conn.close()


def get_logs():
    conn = sqlite3.connect("phishing_logs.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs ORDER BY id DESC")
    data = cursor.fetchall()

    conn.close()
    return data

# =====================================================
# BLACKLIST
# =====================================================

def load_blacklist():
    data = set()
    if os.path.exists("blacklist.txt"):
        with open("blacklist.txt", "r") as f:
            for line in f:
                domain = line.strip().lower()
                if domain:
                    data.add(domain)
    return data


def blacklist_check(domain):
    blacklist = load_blacklist()

    if domain in blacklist:
        return True

    for blocked in blacklist:
        if domain.endswith("." + blocked):
            return True

    return False

# =====================================================
# SECURITY ENGINE
# =====================================================

def check_phishing(url):
    score = 0
    reasons = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    decoded = unquote(url)
    parsed = urlparse(decoded)

    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full = decoded.lower()

    if "@" in domain:
        domain = domain.split("@")[-1]

    domain_no_port = domain.split(":")[0]

    suspicious_words = [
        "login", "verify", "secure", "update",
        "otp", "payment", "bank", "reward", "gift"
    ]

    bad_tlds = [".xyz", ".top", ".club", ".tk"]

    trusted = ["google", "amazon", "paypal", "paytm", "flipkart"]

    # Rules
    if blacklist_check(domain_no_port):
        score += 10
        reasons.append("Blacklisted domain")

    if full.startswith("http://"):
        score += 3
        reasons.append("Uses HTTP")

    if len(full) > 75:
        score += 2
        reasons.append("Long URL")

    if domain_no_port.count(".") >= 3:
        score += 2
        reasons.append("Too many subdomains")

    if "@" in full:
        score += 4
        reasons.append("@ symbol trick")

    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", domain_no_port):
        score += 5
        reasons.append("Uses IP address")

    for word in suspicious_words:
        if word in full:
            score += 2
            reasons.append(f"Keyword: {word}")

    for tld in bad_tlds:
        if domain_no_port.endswith(tld):
            score += 3
            reasons.append("Suspicious TLD")

    for brand in trusted:
        if brand in full and not domain_no_port.endswith(brand + ".com"):
            score += 5
            reasons.append(f"Brand impersonation: {brand}")

    reasons = list(dict.fromkeys(reasons))

    if score >= 14:
        status = "Highly Dangerous"
        color = "danger"
    elif score >= 8:
        status = "Suspicious"
        color = "warning"
    else:
        status = "Safe"
        color = "success"

    return status, score, reasons, color

# =====================================================
# ROUTES
# =====================================================

@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        url = request.form["url"].strip()

        if url:
            status, score, reasons, color = check_phishing(url)
            save_log(url, status, score)

            result = {
                "url": url,
                "status": status,
                "score": score,
                "reasons": reasons,
                "color": color
            }

    return render_template("index.html", result=result)


@app.route("/logs")
def logs():
    data = get_logs()
    return render_template("logs.html", logs=data)

# =====================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)