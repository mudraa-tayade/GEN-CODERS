from flask import Flask, request, jsonify
from flask_cors import CORS
import os, re, joblib, uuid
from PyPDF2 import PdfReader
import pytesseract
from pdf2image import convert_from_path
import cv2
import numpy as np

# ===== NEW IMPORTS (ADDED ONLY) =====
import ssl, socket
import dns.resolver
from datetime import datetime
import whois

# ================= APP =================

app = Flask(__name__)
CORS(app)

dns.resolver.default_resolver = dns.resolver.Resolver(configure=False)
dns.resolver.default_resolver.nameservers = ["8.8.8.8","1.1.1.1"]

# ================= FORCE TESSERACT =================

if os.name == "nt":
    pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
else:
    pytesseract.pytesseract.tesseract_cmd = "/usr/bin/tesseract"

# ================= STORAGE =================

UPLOAD_FOLDER = "/tmp/sniftern_uploads"
TEXT_FOLDER = "/tmp/sniftern_extracted_text"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(TEXT_FOLDER, exist_ok=True)

# ================= LOAD MODELS =================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

model = joblib.load(os.path.join(BASE_DIR, "fake_job_model.pkl"))
vectorizer = joblib.load(os.path.join(BASE_DIR, "tfidf_vectorizer.pkl"))

# ================= BLACKLIST =================

BLACKLISTED_COMPANIES = {
    "encryptix": ["encryptix", "encryptix.in"],
    "internpe": ["internpe", "internpe.in"],
    "oasis infobyte": ["oasis infobyte", "oasisinfobyte.com"],
    "verzeo": ["verzeo", "verzeo.in"],
    "orbitor": ["orbitor"],
    "skolar": ["skolar", "skolar.in"],
    "coding samurai": ["coding samurai", "codingsamurai.in"],
    "codealpha": ["codealpha", "codealpha.tech"],
    "codesoft": ["codesoft", "codesoft.in"],
    "teachnook": ["teachnook", "teachnook.com", "teachscape.online"],
    "younity": ["younity", "younity.in"],
    "digitech branding": ["digitech branding"],
    "lernx": ["lernx", "lernx.in"],
    "spehre": ["spehre", "spehre.io"],
    "prodigy infotech": [
        "prodigy infotech",
        "prodigyinfotech",
        "prodigyinfotech.dev"
    ]
}

# ================= RULES =================

SCAM_RULES = {
    "Direct Money Demand": r"(pay|give|send).{0,20}(\d+|₹|rs|ru+pe+e?s?)",
    "Amount Mentioned": r"(₹|\b(rs|ru+pe+e?s?)\b)\s*\d+",
    "Training / Registration Fee": r"(training|registration|enrollment)\s*fee",
    "UPI / Wallet": r"(upi|paytm|gpay|phonepe)",
    "Telegram / WhatsApp": r"(telegram|whatsapp)",
    "Google Form": r"(google\s*form)"
}

CRITICAL_SCAMS = [
    "Direct Money Demand",
    "Amount Mentioned",
    "Training / Registration Fee",
    "UPI / Wallet"
]

# ================= HELPERS =================

def clean(text):
    text = text.lower()
    text = re.sub(r'\W', ' ', text)
    return re.sub(r'\s+', ' ', text).strip()

def get_domain(email):
    try:
        return email.split("@")[1].lower()
    except:
        return ""

def normalize_domain(d):
    if not d:
        return ""
    d = d.lower().replace("http://","").replace("https://","").replace("www.","")
    return d.split("/")[0]

def preprocess(img):
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    gray = cv2.threshold(gray, 150, 255, cv2.THRESH_BINARY)[1]
    return gray

def extract_text_from_pdf(pdf_path):
    text = ""
    reader = PdfReader(pdf_path)
    for page in reader.pages:
        try:
            t = page.extract_text()
            if t:
                text += t + "\n"
        except:
            pass
    return text.strip()

def extract_text_with_ocr(pdf_path):
    try:
        images = convert_from_path(pdf_path, dpi=300)
        text = ""
        for img in images:
            img = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
            img = preprocess(img)
            t = pytesseract.image_to_string(img)
            text += t + "\n"
        return text.strip()
    except:
        return ""

def save_text(text):
    name = f"extracted_{uuid.uuid4().hex}.txt"
    with open(os.path.join(TEXT_FOLDER, name), "w", encoding="utf8") as f:
        f.write(text)

def check_blacklist(text, sender_domain, company):
    combined = f"{text} {sender_domain} {company}".lower()
    for vals in BLACKLISTED_COMPANIES.values():
        for v in vals:
            if v in combined:
                return True
    return False

# ===== NEW HELPERS (ADDED ONLY) =====

def domain_age(domain):
    try:
        w = whois.whois(domain)
        c = w.creation_date
        if isinstance(c,list): c=c[0]
        return (datetime.now()-c).days/365
    except:
        return 0

def has_mx(domain):
    try:
        dns.resolver.resolve(domain,'MX')
        return True
    except:
        return False

def has_ssl(domain):
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((domain,443),timeout=5) as sock:
            with ctx.wrap_socket(sock,server_hostname=domain):
                return True
    except:
        return False

# ================= CORE =================

def analyze_logic(text, sender="", company=""):

    clean_text = clean(text)

    sender_domain = normalize_domain(get_domain(sender))
    company_domain = normalize_domain(company)

    try:
        vec = vectorizer.transform([clean_text])
        ml_prob = model.predict_proba(vec)[0][1]
    except:
        ml_prob = 0.5

    scam_hits = []
    for k,p in SCAM_RULES.items():
        if re.search(p, clean_text):
            scam_hits.append(k)

    critical_hit = any(c in scam_hits for c in CRITICAL_SCAMS)
    blacklisted = check_blacklist(text, sender_domain, company_domain)

    domain_match = sender_domain == company_domain and sender_domain!=""

    if blacklisted:
        status,risk,signal="High Risk",95,"red"
        scam_hits.append("BLACKLISTED COMPANY")
    elif not domain_match and sender_domain:
        status,risk,signal="Suspicious",60,"yellow"
        scam_hits.append("DOMAIN MISMATCH")
    elif critical_hit:
        status,risk,signal="High Risk",80,"red"
    elif ml_prob>0.6:
        status,risk,signal="Suspicious",45,"yellow"
    else:
        status,risk,signal="Safe",10,"green"

    return {
        "status":status,
        "risk_score":risk,
        "signal":signal,
        "blacklisted":blacklisted,
        "scam_indicators":scam_hits,
        "identity_status":"Original Company" if domain_match else "Domain Mismatch",
        "email_domain":sender_domain,
        "company_domain":company_domain
    }

# ================= ROUTES =================

@app.route("/")
def health():
    return "Backend Running"

@app.route("/analyze-text",methods=["POST"])
def analyze_text():
    d=request.json
    return jsonify(analyze_logic(d.get("text",""),d.get("sender_email",""),d.get("company_domain","")))

@app.route("/analyze-pdf",methods=["POST"])
def analyze_pdf():

    file=request.files["file"]
    sender=request.form.get("sender_email","")
    company=request.form.get("company_domain","")

    path=os.path.join(UPLOAD_FOLDER,uuid.uuid4().hex+file.filename)
    file.save(path)

    text=extract_text_from_pdf(path)
    if len(text)<10:
        text=extract_text_with_ocr(path)

    save_text(text)

    return jsonify(analyze_logic(text,sender,company))

# ===== NEW ROUTE (ADDED ONLY) =====

@app.route("/verify-recruiter",methods=["POST"])
def verify_recruiter():

    d=request.json
    linkedin=d.get("linkedin","").lower()
    email=d.get("email","")
    company=normalize_domain(d.get("company",""))

    sender_domain=normalize_domain(get_domain(email))

    indicators=[]
    score=60

    if sender_domain and (sender_domain in company or company in sender_domain):
        score+=10
    else:
        indicators.append("Email domain mismatch")

    if company.split(".")[0] in linkedin:
        score+=10
    else:
        indicators.append("LinkedIn company mismatch")

    age=domain_age(company)
    if age>2: score+=10
    else: indicators.append("Young domain")

    if has_mx(company): score+=10
    else: indicators.append("No mail server")

    if has_ssl(company): score+=10
    else: indicators.append("No SSL")

    score=max(min(score,95),15)

    if score>80: status,signal="Verified Recruiter","green"
    elif score>55: status,signal="Suspicious Recruiter","yellow"
    else: status,signal="Fake Recruiter","red"

    return jsonify({
        "status":status,
        "trust_score":score,
        "risk_score":100-score,
        "signal":signal,
        "indicators":indicators,
        "domain_age":f"{round(age,2)} yrs",
        "email_domain":sender_domain,
        "company_domain":company
    })

# ================= START =================

if __name__=="__main__":
    app.run(host="0.0.0.0",port=8080)
