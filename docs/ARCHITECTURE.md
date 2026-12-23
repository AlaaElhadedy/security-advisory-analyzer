# 🏗️ System Architecture

## Overview

Security Advisory Analyzer is a web-based NLP application that takes security vulnerability text (CVE advisories) and returns a comprehensive analysis using multiple AI models working in parallel.

---

## 🔄 Data Flow
┌─────────────────────────────────────────────────┐
│ User pastes advisory text │
└────────────────────┬────────────────────────────┘
│
▼
┌─────────────────────────────────────────────────┐
│ Flask Backend (/analyze endpoint) │
└────────────────────┬────────────────────────────┘
│
┌────────────┼────────────┐
│ │ │
▼ ▼ ▼
┌────────┐ ┌────────┐ ┌──────────┐
│ NER │ │ TF-IDF│ │ TextRank │
│ (spaCy │ │Vector- │ │Summarize │
│+Regex) │ │ izer │ │ │
└───┬────┘ └───┬────┘ └────┬─────┘
│ │ │
│ ▼ │
│ ┌────────────┐ │
│ │ XGBoost │ │
│ │Classifier │ │
│ └─────┬──────┘ │
│ │ │
│ ┌─────▼──────┐ │
│ │ Random │ │
│ │ Forest │ │
│ │(CVSS Score)│ │
│ └─────┬──────┘ │
│ │ │
│ ┌─────▼──────┐ │
│ │ Cosine │ │
│ │ Similarity │ │
│ │(Similar CVEs)│ │
│ └─────┬──────┘ │
│ │ │
└──────────┼─────────────┘
│
▼
┌──────────────────────────────┐
│ JSON Response to Frontend │
└──────────────┬───────────────┘
│
▼
┌──────────────────────────────┐
│ Display Results on Screen │
│ • Severity Badge │
│ • CVSS Score │
│ • Entities (CVE, attacks) │
│ • Summary │
│ • Similar CVEs │
└──────────────────────────────┘
