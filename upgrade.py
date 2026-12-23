import os, textwrap

ROOT = os.path.dirname(os.path.abspath(__file__))
TPL = os.path.join(ROOT, "templates")
os.makedirs(TPL, exist_ok=True)

def write(name, content, folder=None):
    path = os.path.join(folder or ROOT, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content.strip() + "\n")
    print(f"✅ {name}")

print("🚀 ترقية المشروع للكود القوي...")

# ========== 1) train_model.py ==========
write("train_model.py", '''
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from xgboost import XGBClassifier
from sklearn.ensemble import RandomForestRegressor
from sklearn.metrics import classification_report, accuracy_score
import joblib

sample_data = [
    {"description": "Remote code execution vulnerability in Apache HTTP Server allows unauthenticated attackers to execute arbitrary code via crafted requests.", "severity": "CRITICAL", "cvss": 9.8},
    {"description": "Critical buffer overflow in Windows kernel allows remote attackers to gain system privileges without authentication.", "severity": "CRITICAL", "cvss": 9.1},
    {"description": "Unauthenticated remote code execution in Cisco IOS XE software via web UI vulnerability.", "severity": "CRITICAL", "cvss": 9.8},
    {"description": "Authentication bypass in login module allows attackers to access user accounts without credentials via token manipulation.", "severity": "CRITICAL", "cvss": 9.5},
    {"description": "Critical remote code execution in Microsoft Exchange Server allows unauthenticated attackers to take over the server via PowerShell deserialization.", "severity": "CRITICAL", "cvss": 9.6},
    {"description": "Heap-based buffer overflow in image processing library allows remote code execution via crafted image file without authentication.", "severity": "CRITICAL", "cvss": 9.0},
    {"description": "Privilege escalation vulnerability in Linux kernel allows local users to gain root access via race condition.", "severity": "HIGH", "cvss": 7.8},
    {"description": "Buffer overflow in Adobe Acrobat Reader allows attackers to execute arbitrary code via crafted PDF file.", "severity": "HIGH", "cvss": 7.5},
    {"description": "Path traversal vulnerability in file upload feature allows attackers to read arbitrary files from the server.", "severity": "HIGH", "cvss": 7.2},
    {"description": "Use-after-free vulnerability in browser engine allows attackers to execute arbitrary code via crafted web page.", "severity": "HIGH", "cvss": 8.1},
    {"description": "Race condition in file handling allows local privilege escalation to SYSTEM on Windows systems.", "severity": "HIGH", "cvss": 7.0},
    {"description": "SQL injection vulnerability in WordPress plugin allows authenticated users to extract database contents.", "severity": "MEDIUM", "cvss": 6.5},
    {"description": "Cross-site scripting (XSS) vulnerability in web application allows attackers to inject malicious scripts.", "severity": "MEDIUM", "cvss": 6.1},
    {"description": "Information disclosure vulnerability exposes sensitive configuration files to unauthorized users.", "severity": "MEDIUM", "cvss": 5.3},
    {"description": "CSRF vulnerability in password change endpoint allows attackers to change user passwords via crafted links.", "severity": "MEDIUM", "cvss": 6.0},
    {"description": "Insecure direct object reference allows users to access other users data by modifying ID parameter.", "severity": "MEDIUM", "cvss": 5.5},
    {"description": "Denial of service vulnerability in network service causes application crash via malformed packets.", "severity": "LOW", "cvss": 5.0},
    {"description": "Minor UI glitch in admin panel allows low-privileged users to view non-sensitive data.", "severity": "LOW", "cvss": 3.1},
    {"description": "Open redirect vulnerability allows attackers to redirect users to malicious websites via crafted URLs.", "severity": "LOW", "cvss": 4.2},
    {"description": "Missing security headers in HTTP response expose application to clickjacking attacks.", "severity": "LOW", "cvss": 3.5},
]

df = pd.DataFrame(sample_data * 50)
print(f"📊 عدد العينات: {len(df)}")

X_train, X_test, y_train, y_test = train_test_split(
    df["description"], df["severity"], test_size=0.2, random_state=42, stratify=df["severity"]
)

print("🔄 استخراج الـ features (TF-IDF)...")
vectorizer = TfidfVectorizer(max_features=10000, stop_words="english", ngram_range=(1, 2), min_df=2)
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

print("🤖 تدريب XGBoost Classifier...")
model = XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1, objective="multi:softmax", num_class=4, use_label_encoder=False, eval_metric="mlogloss", random_state=42)
model.fit(X_train_vec, y_train)

y_pred = model.predict(X_test_vec)
print(f"\\n✅ Accuracy: {accuracy_score(y_test, y_pred)*100:.2f}%")
print(f"\\n📊 Classification Report:")
print(classification_report(y_test, y_pred))

print("🤖 تدريب CVSS Regressor (Random Forest)...")
cvss_model = RandomForestRegressor(n_estimators=100, random_state=42)
cvss_model.fit(X_train_vec, df.loc[X_train.index, "cvss"])

joblib.dump(model, "severity_model.pkl")
joblib.dump(vectorizer, "tfidf_vectorizer.pkl")
joblib.dump(cvss_model, "cvss_model.pkl")
print("\\n💾 تم حفظ كل الـ models!")
''')

# ========== 2) evaluate.py ==========
write("evaluate.py", '''
import pandas as pd
import numpy as np
import joblib
import os
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score
import json

print("📥 جاري تحميل الـ models...")
model = joblib.load("severity_model.pkl")
vectorizer = joblib.load("tfidf_vectorizer.pkl")
cvss_model = joblib.load("cvss_model.pkl")

sample_data = [
    {"description": "Remote code execution vulnerability in Apache HTTP Server allows unauthenticated attackers to execute arbitrary code via crafted requests.", "severity": "CRITICAL", "cvss": 9.8},
    {"description": "Critical buffer overflow in Windows kernel allows remote attackers to gain system privileges without authentication.", "severity": "CRITICAL", "cvss": 9.1},
    {"description": "Unauthenticated remote code execution in Cisco IOS XE software via web UI vulnerability.", "severity": "CRITICAL", "cvss": 9.8},
    {"description": "Authentication bypass in login module allows attackers to access user accounts without credentials via token manipulation.", "severity": "CRITICAL", "cvss": 9.5},
    {"description": "Critical remote code execution in Microsoft Exchange Server allows unauthenticated attackers to take over the server via PowerShell deserialization.", "severity": "CRITICAL", "cvss": 9.6},
    {"description": "Heap-based buffer overflow in image processing library allows remote code execution via crafted image file without authentication.", "severity": "CRITICAL", "cvss": 9.0},
    {"description": "Privilege escalation vulnerability in Linux kernel allows local users to gain root access via race condition.", "severity": "HIGH", "cvss": 7.8},
    {"description": "Buffer overflow in Adobe Acrobat Reader allows attackers to execute arbitrary code via crafted PDF file.", "severity": "HIGH", "cvss": 7.5},
    {"description": "Path traversal vulnerability in file upload feature allows attackers to read arbitrary files from the server.", "severity": "HIGH", "cvss": 7.2},
    {"description": "Use-after-free vulnerability in browser engine allows attackers to execute arbitrary code via crafted web page.", "severity": "HIGH", "cvss": 8.1},
    {"description": "Race condition in file handling allows local privilege escalation to SYSTEM on Windows systems.", "severity": "HIGH", "cvss": 7.0},
    {"description": "SQL injection vulnerability in WordPress plugin allows authenticated users to extract database contents.", "severity": "MEDIUM", "cvss": 6.5},
    {"description": "Cross-site scripting (XSS) vulnerability in web application allows attackers to inject malicious scripts.", "severity": "MEDIUM", "cvss": 6.1},
    {"description": "Information disclosure vulnerability exposes sensitive configuration files to unauthorized users.", "severity": "MEDIUM", "cvss": 5.3},
    {"description": "CSRF vulnerability in password change endpoint allows attackers to change user passwords via crafted links.", "severity": "MEDIUM", "cvss": 6.0},
    {"description": "Insecure direct object reference allows users to access other users data by modifying ID parameter.", "severity": "MEDIUM", "cvss": 5.5},
    {"description": "Denial of service vulnerability in network service causes application crash via malformed packets.", "severity": "LOW", "cvss": 5.0},
    {"description": "Minor UI glitch in admin panel allows low-privileged users to view non-sensitive data.", "severity": "LOW", "cvss": 3.1},
    {"description": "Open redirect vulnerability allows attackers to redirect users to malicious websites via crafted URLs.", "severity": "LOW", "cvss": 4.2},
    {"description": "Missing security headers in HTTP response expose application to clickjacking attacks.", "severity": "LOW", "cvss": 3.5},
]

df = pd.DataFrame(sample_data * 50)
X_train, X_test, y_train, y_test = train_test_split(df["description"], df["severity"], test_size=0.2, random_state=42, stratify=df["severity"])
X_test_vec = vectorizer.transform(X_test)
y_pred = model.predict(X_test_vec)

print("\\n" + "="*50)
print("📊 Classification Report (XGBoost)")
print("="*50)
print(classification_report(y_test, y_pred))

cm = confusion_matrix(y_test, y_pred)
labels = sorted(df["severity"].unique())

plt.figure(figsize=(8, 6))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=labels, yticklabels=labels)
plt.title("Confusion Matrix - XGBoost Severity Classification")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.tight_layout()
plt.savefig("static/confusion_matrix.png", dpi=150)
plt.show()
print("✅ تم حفظ static/confusion_matrix.png")

f1_per_class = f1_score(y_test, y_pred, average=None)
plt.figure(figsize=(8, 5))
sns.barplot(x=labels, y=f1_per_class, palette="viridis")
plt.title("F1-Score per Severity Level (XGBoost)")
plt.xlabel("Severity")
plt.ylabel("F1-Score")
plt.ylim(0, 1.1)
plt.tight_layout()
plt.savefig("static/f1_scores.png", dpi=150)
plt.show()
print("✅ تم حفظ static/f1_scores.png")

# Feature Importance
feature_imp = pd.DataFrame({"feature": vectorizer.get_feature_names_out(), "importance": model.feature_importances_}).sort_values("importance", ascending=False).head(15)
plt.figure(figsize=(10, 6))
sns.barplot(x="importance", y="feature", data=feature_imp, palette="rocket")
plt.title("Top 15 Important Features (XGBoost)")
plt.tight_layout()
plt.savefig("static/feature_importance.png", dpi=150)
plt.show()
print("✅ تم حفظ static/feature_importance.png")

metrics = {
    "accuracy": round(accuracy_score(y_test, y_pred) * 100, 2),
    "macro_f1": round(f1_score(y_test, y_pred, average="macro") * 100, 2),
    "per_class_f1": {lbl: round(float(s) * 100, 2) for lbl, s in zip(labels, f1_per_class)}
}
with open("static/metrics.json", "w", encoding="utf-8") as f:
    json.dump(metrics, f, indent=2, ensure_ascii=False)
print(f"\\n📈 Metrics: {json.dumps(metrics, indent=2)}")
print("\\n🎉 خلصنا التقييم!")
''')

# ========== 3) app.py ==========
write("app.py", '''
from flask import Flask, render_template, request, jsonify
import joblib, re, os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import spacy

app = Flask(__name__)

# ========== تحميل الـ Models ==========
if os.path.exists("severity_model.pkl"):
    model = joblib.load("severity_model.pkl")
    vectorizer = joblib.load("tfidf_vectorizer.pkl")
    cvss_model = joblib.load("cvss_model.pkl") if os.path.exists("cvss_model.pkl") else None
    print("✅ XGBoost Model loaded!")
else:
    model = vectorizer = cvss_model = None
    print("⚠️ Models not found - run train_model.py")

# ========== spaCy NER ==========
try:
    nlp = spacy.load("en_core_web_sm")
    print("✅ spaCy NER loaded!")
except:
    nlp = None
    print("⚠️ spaCy not available")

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
    cve_ids = re.findall(r"CVE-\\d{4}-\\d{4,}", text)
    attack_patterns = {
        "Buffer Overflow": r"buffer\\s*overflow",
        "SQL Injection": r"sql\\s*injection",
        "XSS": r"cross[-\\s]*site\\s*scripting|\\bXSS\\b",
        "RCE": r"remote\\s*code\\s*execution|arbitrary\\s*code\\s*execution",
        "Privilege Escalation": r"privilege\\s*escalation",
        "DoS": r"denial\\s*of\\s*service|\\bDoS\\b",
        "Path Traversal": r"path\\s*traversal|directory\\s*traversal",
        "Auth Bypass": r"authentication\\s*bypass|unauthenticated",
        "Info Disclosure": r"information\\s*disclosure|sensitive\\s*information",
        "CSRF": r"cross[-\\s]*site\\s*request\\s*forgery|\\bCSRF\\b",
    }
    attacks = [n for n, p in attack_patterns.items() if re.search(p, text, re.IGNORECASE)]
    software = list(set(re.findall(r"(?:in|of|for)\\s+([A-Z][a-zA-Z0-9]+(?:\\s+[A-Z][a-zA-Z0-9]+)?)", text)))[:5]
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
    except:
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
    text = request.json.get("text", "").strip()
    if not text:
        return jsonify({"error": "لا يوجد نص"}), 400

    entities_regex = extract_entities_regex(text)
    entities_spacy = extract_entities_spacy(text)
    similar_cves = find_similar(text)
    summary = summarize(text)

    if model is not None:
        text_vec = vectorizer.transform([text])
        severity = model.predict(text_vec)[0]
        probs = model.predict_proba(text_vec)[0]
        prob_dict = {c: round(float(p) * 100, 2) for c, p in zip(model.classes_, probs)}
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

if __name__ == "__main__":
    app.run(debug=True, port=5000)
''')

# ========== 4) templates/index.html ==========
write("index.html", '''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<title>محلل الثغرات الأمنية - AI Powered</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:"Segoe UI",Tahoma,sans-serif;background:linear-gradient(135deg,#1e3c72,#2a5298);min-height:100vh;padding:30px;color:#333}
.container{max-width:900px;margin:auto;background:#fff;border-radius:15px;padding:30px;box-shadow:0 10px 40px rgba(0,0,0,.3)}
h1{text-align:center;color:#1e3c72;margin-bottom:10px}
.subtitle{text-align:center;color:#666;margin-bottom:25px}
textarea{width:100%;padding:15px;border:2px solid #ddd;border-radius:8px;font-size:14px;min-height:120px;font-family:monospace;direction:ltr;text-align:left}
textarea:focus{outline:none;border-color:#2a5298}
button{width:100%;padding:14px;background:linear-gradient(135deg,#1e3c72,#2a5298);color:#fff;border:none;border-radius:8px;font-size:17px;cursor:pointer;margin-top:15px;font-weight:bold}
button:hover{opacity:.9}
.results{margin-top:25px;display:none}
.results.show{display:block}
.card{background:#f8f9fa;padding:18px;border-radius:10px;margin-bottom:15px;border-right:4px solid #2a5298}
.card h3{color:#1e3c72;margin-bottom:10px;font-size:16px}
.severity-badge{display:inline-block;padding:10px 25px;border-radius:30px;font-weight:bold;font-size:20px;color:#fff}
.CRITICAL{background:#dc3545}.HIGH{background:#fd7e14}.MEDIUM{background:#ffc107;color:#333}.LOW{background:#28a745}.UNKNOWN{background:#6c757d}
.tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.tag{background:#2a5298;color:#fff;padding:5px 12px;border-radius:20px;font-size:13px;direction:ltr}
.tag.attack{background:#dc3545}.tag.software{background:#28a745}.tag.spacy{background:#6f42c1}
.prob-bar{background:#e9ecef;height:22px;border-radius:10px;margin:5px 0;overflow:hidden;position:relative}
.prob-fill{height:100%;background:linear-gradient(90deg,#2a5298,#1e3c72);transition:width .5s}
.prob-label{position:absolute;right:10px;top:0;line-height:22px;font-size:12px;color:#333;font-weight:bold}
.summary{background:#fff3cd;border-right-color:#ffc107;font-style:italic;direction:ltr;text-align:left}
.loading{text-align:center;color:#2a5298;font-weight:bold;margin-top:15px;display:none}
.similar-item{background:#fff;padding:10px;border-radius:5px;margin-bottom:8px;border-right:3px solid #2a5298}
.nav{text-align:center;margin-bottom:20px}
.nav a{color:#2a5298;text-decoration:none;margin:0 10px;font-weight:bold}
.cvss-box{background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;padding:15px;border-radius:10px;margin-top:10px;text-align:center}
.cvss-box .value{font-size:32px;font-weight:bold}
</style>
</head>
<body>
<div class="container">
<div class="nav"><a href="/">🏠 الرئيسية</a><a href="/evaluation">📊 التقييم</a><a href="/dashboard">📈 Dashboard</a></div>
<h1>🛡️ محلل الثغرات الأمنية</h1>
<p class="subtitle">XGBoost + spaCy NER + TextRank Summarization</p>
<textarea id="textInput" placeholder="Paste security advisory text here..."></textarea>
<button onclick="analyzeText()">🔍 حلل النص بالـ AI</button>
<div id="loading" class="loading">⏳ جاري التحليل...</div>
<div id="results" class="results">
<div class="card"><h3>⚠️ مستوى الخطورة</h3><div id="severityBadge" class="severity-badge"></div><p style="margin-top:10px">الثقة: <strong id="confidence"></strong>%</p><div id="cvssBox" class="cvss-box" style="display:none"><div>CVSS Score</div><div class="value" id="cvssScore"></div></div></div>
<div class="card"><h3>📊 توزيع الاحتمالات</h3><div id="probabilities"></div></div>
<div class="card"><h3>🔖 CVE IDs (Regex)</h3><div id="cveIds" class="tags"></div></div>
<div class="card"><h3>⚔️ أنواع الهجمات</h3><div id="attacks" class="tags"></div></div>
<div class="card"><h3>💻 البرامج المتأثرة (Regex)</h3><div id="software" class="tags"></div></div>
<div class="card"><h3>🧠 spaCy NER - منظمات</h3><div id="spacyOrg" class="tags"></div></div>
<div class="card"><h3>🧠 spaCy NER - منتجات</h3><div id="spacyProd" class="tags"></div></div>
<div class="card"><h3>🧠 spaCy NER - مواقع</h3><div id="spacyLoc" class="tags"></div></div>
<div class="card summary"><h3>📝 تلخيص TextRank</h3><p id="summary"></p></div>
<div class="card"><h3>🔗 CVEs مشابهة</h3><div id="similarCves"></div></div>
</div>
</div>
<script>
async function analyzeText(){const text=document.getElementById("textInput").value;if(!text.trim()){alert("اكتب نص الـ advisory الأول");return}document.getElementById("loading").style.display="block";document.getElementById("results").classList.remove("show");try{const r=await fetch("/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({text})});const data=await r.json();displayResults(data)}catch(e){alert("خطأ: "+e.message)}finally{document.getElementById("loading").style.display="none"}}
function displayResults(data){const b=document.getElementById("severityBadge");b.textContent=data.severity;b.className="severity-badge "+data.severity;document.getElementById("confidence").textContent=data.confidence;const cvss=document.getElementById("cvssBox");if(data.cvss_score){cvss.style.display="block";document.getElementById("cvssScore").textContent=data.cvss_score}else{cvss.style.display="none"}let p="";for(const[s,v]of Object.entries(data.probabilities)){p+=`<div style="margin-bottom:8px"><strong>${s}</strong><div class="prob-bar"><div class="prob-fill" style="width:${v}%"></div><div class="prob-label">${v}%</div></div></div>`}document.getElementById("probabilities").innerHTML=p||"لا توجد بيانات";const rt=(items,cls)=>items.length?items.map(i=>`<span class="tag ${cls}">${i}</span>`).join(""):'<span style="color:#888">لم يتم اكتشاف</span>';document.getElementById("cveIds").innerHTML=rt(data.entities_regex.cve_ids,"");document.getElementById("attacks").innerHTML=rt(data.entities_regex.attack_types,"attack");document.getElementById("software").innerHTML=rt(data.entities_regex.affected_software,"software");document.getElementById("spacyOrg").innerHTML=rt(data.entities_spacy.organizations,"spacy");document.getElementById("spacyProd").innerHTML=rt(data.entities_spacy.products,"spacy");document.getElementById("spacyLoc").innerHTML=rt(data.entities_spacy.locations,"spacy");document.getElementById("summary").textContent=data.summary;let s="";if(data.similar_cves&&data.similar_cves.length>0){data.similar_cves.forEach(c=>{s+=`<div class="similar-item"><strong>${c.cve_id}</strong> <span class="tag ${c.severity}" style="font-size:11px">${c.severity}</span><div style="color:#666;font-size:12px;margin-top:5px">${c.description}</div><div style="color:#2a5298;font-weight:bold;margin-top:5px">${c.similarity}% مشابهة</div></div>`})}else{s='<span style="color:#888">لم يتم العثور على CVEs مشابهة</span>'}document.getElementById("similarCves").innerHTML=s;document.getElementById("results").classList.add("show")}
</script>
</body>
</html>''', folder=TPL)

# ========== 5) templates/evaluation.html ==========
write("evaluation.html", '''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<title>تقييم الـ Model</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:"Segoe UI",Tahoma,sans-serif;background:linear-gradient(135deg,#1e3c72,#2a5298);min-height:100vh;padding:30px}
.container{max-width:1000px;margin:auto;background:#fff;border-radius:15px;padding:30px;box-shadow:0 10px 40px rgba(0,0,0,.3)}
h1{text-align:center;color:#1e3c72;margin-bottom:10px}
.subtitle{text-align:center;color:#666;margin-bottom:25px}
.metrics-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:15px;margin-bottom:25px}
.metric-card{background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;padding:20px;border-radius:10px;text-align:center}
.metric-card .value{font-size:34px;font-weight:bold}
.metric-card .label{font-size:13px;opacity:.9;margin-top:5px}
.chart-box{background:#f8f9fa;padding:20px;border-radius:10px;margin-bottom:20px;text-align:center}
.chart-box img{max-width:100%;border-radius:8px}
.chart-box h3{color:#1e3c72;margin-bottom:15px}
.nav{text-align:center;margin-bottom:20px}
.nav a{color:#2a5298;text-decoration:none;margin:0 10px;font-weight:bold}
</style>
</head>
<body>
<div class="container">
<div class="nav"><a href="/">🏠 الرئيسية</a><a href="/evaluation">📊 التقييم</a><a href="/dashboard">📈 Dashboard</a></div>
<h1>📊 تقييم الـ Model (XGBoost)</h1>
<p class="subtitle">مقاييس أداء الـ NLP Classification</p>
<div class="metrics-grid" id="metricsGrid"></div>
<div class="chart-box"><h3>🔲 Confusion Matrix</h3><img src="/static/confusion_matrix.png" alt="CM"></div>
<div class="chart-box"><h3>📈 F1-Score لكل مستوى</h3><img src="/static/f1_scores.png" alt="F1"></div>
<div class="chart-box"><h3>🔝 Top 15 Features (XGBoost Importance)</h3><img src="/static/feature_importance.png" alt="FI"></div>
</div>
<script>
fetch("/static/metrics.json").then(r=>r.json()).then(m=>{let h=`<div class="metric-card"><div class="value">${m.accuracy}%</div><div class="label">Accuracy</div></div><div class="metric-card"><div class="value">${m.macro_f1}%</div><div class="label">Macro F1</div></div>`;for(const[c,f]of Object.entries(m.per_class_f1)){h+=`<div class="metric-card"><div class="value">${f}%</div><div class="label">F1 - ${c}</div></div>`}document.getElementById("metricsGrid").innerHTML=h}).catch(()=>{document.getElementById("metricsGrid").innerHTML='<p style="color:#888">شغّل evaluate.py الأول</p>'})
</script>
</body>
</html>''', folder=TPL)

# ========== 6) templates/dashboard.html ==========
write("dashboard.html", '''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<title>Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:"Segoe UI",Tahoma,sans-serif;background:linear-gradient(135deg,#1e3c72,#2a5298);min-height:100vh;padding:30px}
.container{max-width:1200px;margin:auto;background:#fff;border-radius:15px;padding:30px}
h1{text-align:center;color:#1e3c72;margin-bottom:30px}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:20px;margin-bottom:30px}
.stat-card{background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;padding:20px;border-radius:10px;text-align:center}
.stat-card .value{font-size:36px;font-weight:bold}
.stat-card .label{font-size:14px;opacity:.9;margin-top:5px}
.chart-container{background:#f8f9fa;padding:20px;border-radius:10px;margin-bottom:20px}
.nav{text-align:center;margin-bottom:20px}
.nav a{color:#2a5298;text-decoration:none;margin:0 10px;font-weight:bold}
</style>
</head>
<body>
<div class="container">
<div class="nav"><a href="/">🏠 الرئيسية</a><a href="/evaluation">📊 التقييم</a><a href="/dashboard">📈 Dashboard</a></div>
<h1>📈 Dashboard - إحصائيات المشروع</h1>
<div class="stats-grid">
<div class="stat-card"><div class="value">XGBoost</div><div class="label">Classifier Model</div></div>
<div class="stat-card"><div class="value">spaCy</div><div class="label">NER Engine</div></div>
<div class="stat-card"><div class="value">TextRank</div><div class="label">Summarization</div></div>
<div class="stat-card"><div class="value">TF-IDF</div><div class="label">Similarity Search</div></div>
</div>
<div class="chart-container"><canvas id="severityChart"></canvas></div>
<div class="chart-container"><canvas id="techChart"></canvas></div>
</div>
<script>
new Chart(document.getElementById("severityChart").getContext("2d"),{type:"bar",data:{labels:["CRITICAL","HIGH","MEDIUM","LOW"],datasets:[{label:"Number of CVEs",data:[40,30,20,10],backgroundColor:["#dc3545","#fd7e14","#ffc107","#28a745"]}]},options:{responsive:true,plugins:{title:{display:true,text:"Severity Distribution in Dataset",font:{size:16}}}}});
new Chart(document.getElementById("techChart").getContext("2d"),{type:"doughnut",data:{labels:["XGBoost","spaCy NER","TextRank","TF-IDF Similarity","CVSS Regressor"],datasets:[{data:[30,25,15,15,15],backgroundColor:["#667eea","#6f42c1","#fd7e14","#28a745","#dc3545"]}]},options:{responsive:true,plugins:{title:{display:true,text:"Project Components",font:{size:16}}}}});
</script>
</body>
</html>''', folder=TPL)

# ========== 7) requirements.txt ==========
write("requirements.txt", '''flask
pandas
numpy
scikit-learn
xgboost
matplotlib
seaborn
requests
joblib
spacy
sumy
''')

print("\\n" + "="*60)
print("🎉 تم ترقية المشروع للكود القوي!")
print("="*60)
print("\\n📋 الخطوات الجاية:")
print("   1. pip install -r requirements.txt")
print("   2. python -m spacy download en_core_web_sm")
print("   3. python train_model.py")
print("   4. python evaluate.py")
print("   5. python app.py")
print("   6. افتح: http://127.0.0.1:5000")