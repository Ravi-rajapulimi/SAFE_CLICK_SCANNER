# 🛡️ Safe Click Scanner

> **AI-Powered Phishing & Malicious URL Detection System**  
> Team: **Quantum Defenders** | B.Tech Final Year Project | 2026

---

## 📌 Project Overview

Safe Click Scanner is a production-ready web application that uses **Machine Learning** to detect phishing websites, malware URLs, suspicious domains, and legitimate sites. Users can paste any URL and instantly receive a comprehensive security report.

### Key Highlights

| Feature | Details |
|---|---|
| **Algorithm** | Random Forest (vs. Naive Bayes & Logistic Regression) |
| **Features** | 25+ heuristic URL features extracted |
| **Accuracy** | See Dashboard after training |
| **Interface** | Modern dark/light mode cybersecurity UI |
| **API** | Full REST API with JSON responses |
| **Database** | SQLite with paginated history & CSV export |

---

## 🚀 Features

- 🤖 **AI Prediction** — Random Forest classifier with TF-IDF character n-gram vectorisation
- 🔍 **Deep Analysis** — 25+ features: HTTPS, IP detection, entropy, suspicious keywords, subdomain depth
- 📊 **Dashboard** — Real-time charts (Chart.js), daily trends, category distribution
- 📜 **History** — Full scan history with search, filter, pagination, and CSV export
- 🔒 **Security** — Rate limiting, input validation, HTML escaping, SQL injection prevention
- 🌙 **Dark / Light Mode** — Persistent theme preference
- 📡 **REST API** — `/api/predict`, `/api/history`, `/api/dashboard`, `/api/download`
- 📱 **Responsive** — Mobile-first Bootstrap 5 layout
- ✨ **Animations** — Typing effect, particle system, scroll-reveal, counter animation

---

## 📁 Project Structure

```
SAFE_CLICK_SCANNER/
├── app.py                    # Flask application entry point
├── config.py                 # Configuration constants
├── requirements.txt          # Python dependencies
├── README.md
├── .gitignore
│
├── dataset/
│   ├── generate_dataset.py   # Synthetic dataset generator
│   └── urls.csv              # Generated dataset
│
├── model/
│   ├── train_model.py        # ML training script
│   ├── url_model.pkl         # Trained model (after training)
│   ├── vectorizer.pkl        # TF-IDF vectorizer (after training)
│   └── model_meta.json       # Model metadata & accuracy
│
├── utils/
│   ├── __init__.py
│   ├── feature_extractor.py  # 25+ URL feature extraction
│   ├── url_checker.py        # URL validation & sanitisation
│   ├── database.py           # SQLite CRUD operations
│   └── logger.py             # Rotating file + console logger
│
├── static/
│   ├── css/
│   │   ├── style.css         # Main stylesheet
│   │   └── dashboard.css     # Dashboard styles
│   └── js/
│       ├── script.js         # Main frontend JS
│       └── dashboard.js      # Chart.js dashboard
│
├── templates/
│   ├── base.html             # Jinja2 base layout
│   ├── index.html            # Home page
│   ├── result.html           # Scan result page
│   ├── dashboard.html        # Analytics dashboard
│   ├── history.html          # Scan history
│   ├── about.html            # About the project
│   ├── contact.html          # Team info
│   └── error.html            # Error pages (404, 500)
│
├── database/
│   └── scanner.db            # SQLite database (auto-created)
│
├── logs/
│   └── scanner.log           # Application logs (auto-created)
│
├── screenshots/              # Add project screenshots here
└── docs/
    ├── Project_Report.md     # Full project report
    └── Presentation.md       # Presentation slide outline
```

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.10 or higher
- pip

### Step 1 — Clone the Repository
```bash
git clone https://github.com/quantum-defenders/safe-click-scanner.git
cd safe-click-scanner/SAFE_CLICK_SCANNER
```

### Step 2 — Create Virtual Environment
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

### Step 3 — Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4 — Train the ML Model
```bash
python model/train_model.py
```
This will:
1. Auto-generate `dataset/urls.csv` if not present
2. Train Random Forest, Naive Bayes, and Logistic Regression
3. Save the best model to `model/url_model.pkl`
4. Print accuracy comparison table

### Step 5 — Run the Application
```bash
python app.py
```

Open your browser at: **http://127.0.0.1:5000**

---

## 🌐 API Reference

### POST `/api/predict`
Analyse a URL with the ML model.

**Request:**
```json
{ "url": "https://example.com" }
```

**Response:**
```json
{
  "id": 42,
  "url": "https://example.com",
  "result": {
    "prediction": "safe",
    "display": "Safe",
    "confidence": 94.3,
    "risk_score": 5
  },
  "features": { "url_length": 19, "uses_https": 1, ... },
  "reasons": ["✅ No obvious suspicious patterns detected"],
  "timestamp": "2026-07-14T08:30:00"
}
```

### GET `/api/history?page=1&search=paypal&filter=phishing`
Paginated scan history.

### GET `/api/dashboard`
Dashboard statistics and chart data.

### DELETE `/api/history/<id>`
Delete a scan record by ID.

### GET `/api/download`
Download all records as CSV.

---

## 🧠 Machine Learning

| Model | Type | Notes |
|---|---|---|
| **Random Forest** | Ensemble | 200 trees, primary model |
| **Naive Bayes** | Probabilistic | Baseline comparison |
| **Logistic Regression** | Linear | Baseline comparison |
| **TF-IDF** | Vectoriser | Char n-grams (2–4), 10k features |

### Extracted Features (25+)
- URL length, HTTPS usage, number of dots/hyphens/slashes
- IP address usage, subdomain depth, TLD legitimacy
- Shannon entropy, domain length, hostname ratio
- Special character count, @ symbol, double slash, redirect detection
- Suspicious keyword count (login, verify, secure, paypal, etc.)
- Query parameter count, port specification

---

## 🔮 Future Scope

- [ ] Real-time WHOIS domain age lookup
- [ ] Google Safe Browsing API integration
- [ ] Browser extension version
- [ ] User accounts with personalised dashboards
- [ ] Email link scanner
- [ ] Mobile app (React Native)
- [ ] Threat intelligence feeds integration

---

## 👥 Contributors

**Team Quantum Defenders** — B.Tech Computer Science & Engineering

---

## 📄 License

This project is developed for educational purposes as a B.Tech Final Year Project.

© 2026 Quantum Defenders. All rights reserved.
"# Safe-Click-Scanner" 
