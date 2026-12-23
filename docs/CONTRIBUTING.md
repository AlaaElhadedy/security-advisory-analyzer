# 🤝 Contributing Guide

Thank you for your interest in contributing to Security Advisory Analyzer!

---

## 🚀 Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/AlaaElhadedy/security-advisory-analyzer.git
cd security-advisory-analyzer

2 . Install dependencies
pip install -r requirements.txt
python -m spacy download en_core_web_sm
3. Train the model
python train_model.py
4. Run the app
python app.py
📝 How to Contribute
Report a Bug
Open an Issue on GitHub
Describe the bug clearly
Add steps to reproduce
Add error messages or screenshots
Suggest a Feature
Open an Issue with "Feature Request" label
Explain the use case
Describe expected behavior
Submit Code
Create a branch: git checkout -b feature/YourFeature
Make your changes
Commit: git commit -m 'Add YourFeature'
Push: git push origin feature/YourFeature
Open a Pull Request
🛠️ Code Style
Follow PEP 8 Python style guide
Use type hints for function parameters
Add docstrings to all functions
Keep functions small and focused
Example
def extract_entities(text: str) -> dict:
    """
    Extract CVE IDs, attack types, and affected software.
    
    Args:
        text: Security advisory text
        
    Returns:
        Dictionary containing extracted entities
    """
    pass
     Testing Checklist
Before submitting changes, test with:
All 4 severity levels (Critical, High, Medium, Low)
Empty input
Very long text (1000+ words)
Special characters
Arabic text
Mixed languages
📁 Adding New Features
Add New Attack Pattern
Open app.py → find attack_patterns dictionary → add:
"New Attack": r"your\s*pattern\s*here"
dd New CVE to Database
Open app.py → find cve_database list → add:
{
    "cve_id": "CVE-YYYY-NNNNN",
    "description": "Description text...",
    "severity": "CRITICAL"
}
Documentation Rules
Update README.md if you add new features
Update docs/API.md if you change endpoints
Update docs/ARCHITECTURE.md if you change the pipeline
❓ Questions?
Open an issue or contact the maintainers.
Thank you for contributing! 🎉
