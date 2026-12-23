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

print("\n" + "="*50)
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
print(f"\n📈 Metrics: {json.dumps(metrics, indent=2)}")
print("\n🎉 خلصنا التقييم!")
