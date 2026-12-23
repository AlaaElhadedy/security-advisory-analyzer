from flask import Flask, render_template, request, jsonify
import joblib, re, os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import spacy

app = Flask(__name__)

# ========== تحميل الـ Models ==========
model = vectorizer = cvss_model = label_encoder = None
if os.path.exists("severity_model.pkl"):
    model = joblib.load("severity_model.pkl")
    vectorizer = joblib.load("tfidf_vectorizer.pkl")
    if os.path.exists("cvss_model.pkl"):
        cvss_model = joblib.load("cvss_model.pkl")
    if os.path.exists("label_encoder.pkl"):
        label_encoder = joblib.load("label_encoder.pkl")
    print("✅ XGBoost Model loaded!")
else:
    print("⚠️ Models not found - run train_model.py")

# ========== spaCy NER ==========
try:
    nlp = spacy.load("en_core_web_sm")
    print("✅ spaCy NER loaded!")
except Exception as e:
    nlp = None
    print("⚠️ spaCy not available:", e)

# ========== داتا الـ CVEs ==========
cve_database = [
    {"cve_id": "CVE-2023-34362", "description": "MOVEit Transfer critical remote code execution vulnerability allows unauthenticated attackers to execute arbitrary code via SQL injection.", "severity": "CRITICAL"},
    {"cve_id": "CVE-2023-27997", "description": "Fortinet FortiOS buffer overflow vulnerability allows remote attackers to execute arbitrary code via crafted requests.", "severity": "CRITICAL"},
    {"cve_id": "CVE-2023-0669", "description": "GoAnywhere MFT pre-auth remote code execution vulnerability allows attackers to execute commands without authentication.", "severity": "CRITICAL"},
    {"cve_id": "CVE-2022-47966", "description": "IBM Aspera Faspex SQL injection vulnerability allows authenticated users to execute arbitrary SQL commands.", "severity": "HIGH"},
    {"cve_id": "CVE-2023-22515", "description": "Atlassian Confluence privilege escalation vulnerability allows attackers to gain admin access via broken access control.", "severity": "CRITICAL"},
    {"cve_id": "CVE-2023-36884", "description": "Microsoft Office HTML remote code execution vulnerability allows attackers to execute code via crafted documents.", "severity": "HIGH"},
    {"cve_id": "CVE-2023-29300", "description": "Adobe Acrobat Reader memory corruption vulnerability allows attackers to execute arbitrary code via crafted PDF files.", "severity": "HIGH"},
    {"cve_id": "CVE-2023-35078", "description": "Ivanti Connect Secure SQL injection vulnerability allows unauthenticated attackers to execute SQL commands remotely.", "severity": "CRITICAL"},
    {"cve_id": "CVE-2023-4966", "description": "Citrix NetScaler ADC information disclosure vulnerability allows attackers to access sensitive session tokens.", "severity": "HIGH"},
    {"cve_id": "CVE-2023-20198", "description": "Cisco IOS XE web UI privilege escalation vulnerability allows attackers to gain root access via crafted HTTP requests.", "severity": "CRITICAL"},
]
sim_vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
cve_vectors = sim_vectorizer.fit_transform([c["description"] for c in cve_database])
print("✅ Similarity Search ready!")

# ========== Regex NER ==========
def extract_entities_regex(text):
    cve_ids = re.findall(r"CVE-\d{4}-\d{4,}", text)
    attack_patterns = {
        "Buffer Overflow": r"buffer\s*overflow",
        "SQL Injection": r"sql\s*injection",
        "XSS": r"cross[-\s]*site\s*scripting|\bXSS\b",
        "RCE": r"remote\s*code\s*execution|arbitrary\s*code\s*execution",
        "Privilege Escalation": r"privilege\s*escalation",
        "DoS": r"denial\s*of\s*service|\bDoS\b",
        "Path Traversal": r"path\s*traversal|directory\s*traversal",
        "Auth Bypass": r"authentication\s*bypass|unauthenticated",
        "Info Disclosure": r"information\s*disclosure|sensitive\s*information",
        "CSRF": r"cross[-\s]*site\s*request\s*forgery|\bCSRF\b",
    }
    attacks = [n for n, p in attack_patterns.items() if re.search(p, text, re.IGNORECASE)]
    software = list(set(re.findall(r"(?:in|of|for)\s+([A-Z][a-zA-Z0-9]+(?:\s+[A-Z][a-zA-Z0-9]+)?)", text)))[:5]
    return {"cve_ids": cve_ids, "attack_types": attacks, "affected_software": software}

# ========== spaCy NER ==========
def extract_entities_spacy(text):
    if nlp is None:
        return {"organizations": [], "products": [], "locations": []}
    doc = nlp(text)
    entities = {"organizations": [], "products": [], "locations": []}
    for ent in doc.ents:
        if ent.label_ == "ORG": entities["organizations"].append(ent.text)
        elif ent.label_ == "PRODUCT": entities["products"].append(ent.text)
        elif ent.label_ in ("GPE", "LOC"): entities["locations"].append(ent.text)
    for k in entities: entities[k] = list(set(entities[k]))
    return entities

# ========== TextRank Summarization ==========
def summarize(text, max_sentences=2):
    try:
        from sumy.parsers.plaintext import PlaintextParser
        from sumy.nlp.tokenizers import Tokenizer
        from sumy.summarizers.text_rank import TextRankSummarizer
        parser = PlaintextParser.from_string(text, Tokenizer("english"))
        summary = TextRankSummarizer()(parser.document, max_sentences)
        return " ".join(str(s) for s in summary)
    except Exception:
        sentences = [s.strip() for s in re.split(r"[.!?]+", text) if len(s.strip()) > 20]
        return ". ".join(sentences[:max_sentences]) + "." if sentences else text[:150]

# ========== Similarity Search ==========
def find_similar(text, top_n=3):
    sims = cosine_similarity(sim_vectorizer.transform([text]), cve_vectors)[0]
    top = np.argsort(sims)[::-1][:top_n]
    return [{
        "cve_id": cve_database[i]["cve_id"],
        "description": cve_database[i]["description"][:120] + "...",
        "severity": cve_database[i]["severity"],
        "similarity": round(float(sims[i]) * 100, 2)
    } for i in top]

# ========== Routes ==========
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/evaluation")
def evaluation():
    return render_template("evaluation.html")

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    try:
        text = request.json.get("text", "").strip()
        if not text:
            return jsonify({"error": "لا يوجد نص"}), 400

        entities_regex = extract_entities_regex(text)
        entities_spacy = extract_entities_spacy(text)
        similar_cves = find_similar(text)
        summary = summarize(text)

        if model is not None:
            text_vec = vectorizer.transform([text])
            sev_encoded = int(model.predict(text_vec)[0])
            severity = label_encoder.inverse_transform([sev_encoded])[0] if label_encoder else str(sev_encoded)
            probs = model.predict_proba(text_vec)[0]
            names = list(label_encoder.classes_) if label_encoder else [str(i) for i in range(len(probs))]
            prob_dict = {n: round(float(p) * 100, 2) for n, p in zip(names, probs)}
            confidence = round(float(max(probs)) * 100, 2)
            cvss_score = round(float(cvss_model.predict(text_vec)[0]), 1) if cvss_model else None
        else:
            severity, confidence, prob_dict, cvss_score = "UNKNOWN", 0, {}, None

        return jsonify({
            "severity": severity,
            "confidence": confidence,
            "cvss_score": cvss_score,
            "probabilities": prob_dict,
            "entities_regex": entities_regex,
            "entities_spacy": entities_spacy,
            "summary": summary,
            "similar_cves": similar_cves
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)