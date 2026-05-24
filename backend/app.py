# backend/app.py
import os
import re
import json
import sqlite3
import logging
from datetime import datetime
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, request, jsonify, render_template, abort
import requests
import joblib

# Optional ML
try:
    import tensorflow as tf
except Exception:
    tf = None

load_dotenv()

# ---- ENV ----
GSB_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY")  # required for GSB
PORT = int(os.getenv("PORT", "8000"))
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

DB = os.getenv("QRSD_DB_PATH", "scam_detector.db")
SK_MODEL_PATH = os.getenv("SK_MODEL_PATH", "sk_model.joblib")
TF_MODEL_PATH = os.getenv("TF_MODEL_PATH", "tf_model")

MAX_JSON_SIZE = 16 * 1024
MAX_CONTENT_LEN = 4096

# ---- FLASK ----
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_JSON_SIZE

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("qr-scam-detector")

# ---- DB ----
def init_db():
    conn = sqlite3.connect(DB)
    try:
        c = conn.cursor()
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT,
            label TEXT,
            reasons TEXT,
            created_at TEXT
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at);")
        conn.commit()
    finally:
        conn.close()

init_db()

# ---- Models ----
sk_model = None
if os.path.exists(SK_MODEL_PATH):
    try:
        sk_model = joblib.load(SK_MODEL_PATH)
        logger.info("Loaded scikit-learn model")
    except Exception as e:
        logger.exception("Failed to load scikit-learn model: %r", e)

tf_model = None
if tf is not None and os.path.exists(TF_MODEL_PATH):
    try:
        tf_model = tf.keras.models.load_model(TF_MODEL_PATH)
        logger.info("Loaded TensorFlow model")
    except Exception as e:
        logger.exception("Failed to load TensorFlow model: %r", e)

# ---- Helpers ----
RISKY_TERMS = [
    "verify", "verification", "update", "kyp", "kvc", "refund", "urgent",
    "otp", "bonus", "gift", "lottery", "bank", "support", "login", "whatsapp"
]
URL_SHORTENERS = ["bit.ly", "t.co", "tinyurl.com", "cutt.ly", "goo.gl", "rb.gy"]
RISKY_TLDS = {"zip", "mov", "rest", "top", "gq", "tk", "ml", "ga", "cf", "cc"}

VPA_RE = re.compile(r"^[a-z0-9.\-_]{2,}@[a-z][a-z0-9]{2,}$", re.I)

def looks_like_url(s: str) -> bool:
    s = (s or "").strip()
    if not s:
        return False
    if not re.match(r"^https?://", s, re.I):
        s = "http://" + s
    try:
        u = urlparse(s)
        return bool(u.netloc)
    except Exception:
        return False

def extract_host(url: str) -> str:
    try:
        s = url
        if not re.match(r"^https?://", s, re.I):
            s = "http://" + s
        u = urlparse(s)
        return (u.hostname or "").lower()
    except Exception:
        return ""

def is_punycode_or_nonascii(host: str) -> bool:
    if not host:
        return False
    return "xn--" in host or any(ord(c) > 127 for c in host)

def is_ip_literal(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))

def tld_of(host: str) -> str:
    parts = host.rsplit(".", 1)
    return parts[1].lower() if len(parts) == 2 else ""

def parse_upi(content: str):
    s = (content or "").strip()
    if s.lower().startswith("upi://"):
        qs = {}
        parts = s.split("?", 1)
        if len(parts) == 2:
            for p in parts[1].split("&"):
                if "=" in p:
                    k, v = p.split("=", 1)
                    qs[k.lower()] = v
        return qs.get("pa", ""), qs
    return s, {}

def call_safe_browsing(url: str) -> bool:
    if not GSB_API_KEY:
        raise RuntimeError("gsb_key_missing")
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
    payload = {
        "client": {"clientId": "qr-scam-detector", "clientVersion": "0.2"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    r = requests.post(endpoint, json=payload, timeout=5)
    r.raise_for_status()
    data = r.json()
    return bool(data.get("matches"))

def featurize_for_sk(text: str):
    text = text or ""
    lower = text.lower()
    return [
        len(text),
        text.count("."),
        int("http" in lower),
        int("upi" in lower or "pa=" in lower),
        sum(c.isdigit() for c in text),
    ]

# ---- API ----
@app.route("/analyze", methods=["POST"])
def analyze():
    j = request.get_json(silent=True) or {}
    content = (j.get("content", "") or "")[:MAX_CONTENT_LEN]
    reasons = []
    score = 0.0

    lower = content.lower().strip()

    # Type detection (URL vs UPI/VPA vs other)
    if lower.startswith("upi://") or "pa=" in lower or VPA_RE.match(lower or ""):
        typ = "vpa"
    elif looks_like_url(content):
        typ = "url"
    else:
        typ = "other"

    # --- Heuristics ---
    if typ == "url":
        host = extract_host(content)

        if not lower.startswith("https://"):
            reasons.append("No HTTPS")
            score += 0.3  # stronger to avoid 'always Safe'

        if is_punycode_or_nonascii(host):
            reasons.append("IDN / possible homograph")
            score += 0.25

        if is_ip_literal(host):
            reasons.append("IP address in URL")
            score += 0.15

        tld = tld_of(host)
        if tld in RISKY_TLDS:
            reasons.append(f"Uncommon / risky TLD ({tld})")
            score += 0.1

        if any(s in lower for s in RISKY_TERMS):
            reasons.append("Suspicious terms in URL")
            score += 0.1

        if any(short in host for short in URL_SHORTENERS):
            reasons.append("URL shortener domain")
            score += 0.15

        # Google Safe Browsing (URLs only)
        try:
            unsafe = call_safe_browsing(content)
            if unsafe:
                reasons.append("Flagged by Google Safe Browsing")
                score += 0.6
        except RuntimeError as e:
            reasons.append(str(e))  # "gsb_key_missing"
        except Exception as e:
            logger.warning("GSB error: %r", e)
            reasons.append("gsb_error")

    elif typ == "vpa":
        vpa, upi_params = parse_upi(content)
        if not VPA_RE.match(vpa or ""):
            reasons.append("Invalid VPA format")
            score += 0.4
        text = (upi_params.get("tn", "") + " " + content).lower()
        if any(w in text for w in RISKY_TERMS):
            reasons.append("Suspicious wording")
            score += 0.2

    # --- ML: scikit-learn ---
    ml_score = 0.3  # neutral default
    if sk_model is not None:
        feat = featurize_for_sk(content)
        try:
            if hasattr(sk_model, "predict_proba"):
                ml_score = float(sk_model.predict_proba([feat])[0][1])
            else:
                pred = sk_model.predict([feat])[0]
                ml_score = float(pred) if isinstance(pred, (int, float)) else 0.3
            reasons.append(f"ml_sklearn={ml_score:.2f}")
        except Exception as e:
            logger.warning("sklearn inference failed: %r", e)
            reasons.append("sk_infer_fail")
    else:
        reasons.append("ml_unavailable")

    # --- ML: TensorFlow (optional) ---
    if tf_model is not None:
        try:
            import numpy as np
            x = np.array([featurize_for_sk(content)], dtype=float)
            tf_pred = tf_model.predict(x, verbose=0)
            tf_score = float(tf_pred[0][0]) if hasattr(tf_pred, "__getitem__") else float(tf_pred)
            ml_score = max(ml_score, tf_score)
            reasons.append(f"ml_tf={tf_score:.2f}")
        except Exception as e:
            logger.warning("tf inference failed: %r", e)
            reasons.append("tf_infer_fail")

    # --- Combine (tuned so clear issues reach Suspicious) ---
    final = 0.6 * ml_score + 0.4 * score
    if final >= 0.65:
        label = "Dangerous"
    elif final >= 0.20:  # lower than before so No-HTTPS -> Suspicious
        label = "Suspicious"
    else:
        label = "Safe"

    resp = {"score": round(final, 3), "label": label, "reasons": reasons, "type": typ}
    return jsonify(resp)

@app.route("/report", methods=["POST"])
def report():
    j = request.get_json(silent=True) or {}
    content = (j.get("content", "") or "")[:MAX_CONTENT_LEN]
    label = j.get("label", "") or ""
    reasons = j.get("reasons", "")
    reasons_json = json.dumps(reasons) if not isinstance(reasons, str) else reasons

    conn = sqlite3.connect(DB)
    try:
        c = conn.cursor()
        c.execute(
            "INSERT INTO reports (content, label, reasons, created_at) VALUES (?, ?, ?, ?)",
            (content, label, reasons_json, datetime.utcnow().isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "ok"})

@app.route("/", methods=["GET"])
def home():
    return render_template("index.html")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=FLASK_DEBUG)
