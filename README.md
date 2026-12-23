# 🛡️ Security Advisory Analyzer

NLP-based web application that analyzes security vulnerabilities (CVEs) and predicts their severity using AI.

---

## 📚 Reference Paper

**"From Description to Score: Can LLMs Quantify Vulnerability Severity?"** (2026)
🔗 https://arxiv.org/html/2512.06781

---

## 🎯 What This Project Does

When you paste a security advisory text, the system:

1. **Predicts Severity** → Critical / High / Medium / Low (XGBoost)
2. **Predicts CVSS Score** → Number from 0 to 10 (Random Forest)
3. **Extracts CVE IDs** → e.g. CVE-2023-34362 (Regex + spaCy NER)
4. **Detects Attack Types** → SQL Injection, XSS, RCE, Buffer Overflow, etc.
5. **Identifies Affected Software** → e.g. Apache, Microsoft, Cisco
6. **Summarizes the Text** → Short 2-sentence summary (TextRank)
7. **Finds Similar CVEs** → Related known vulnerabilities (Cosine Similarity)

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.13 |
| Web Framework | Flask |
| Classifier | XGBoost |
| NER | spaCy |
| Summarization | TextRank (sumy) |
| Feature Extraction | TF-IDF |
| Similarity | Cosine Similarity |
| Frontend | HTML, CSS, JavaScript |

---

## 🚀 How to Run

```bash
pip install -r requirements.txt
python -m spacy download en_core_web_sm
python train_model.py
python evaluate.py
python app.py
