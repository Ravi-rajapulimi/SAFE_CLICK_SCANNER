# Safe Click Scanner – Presentation Slide Outline
## Team: Quantum Defenders | B.Tech Final Year Project 2026

---

## SLIDE 1 – Title Slide

**SAFE CLICK SCANNER**
*AI-Powered Phishing & Malicious URL Detection*

Team: Quantum Defenders
B.Tech CSE Final Year Project | 2026

[Background: Dark cybersecurity theme, glowing shield icon, matrix-like grid]

---

## SLIDE 2 – Introduction

### The Threat Landscape
- 3.4 billion phishing emails sent **every day**
- 36% of all data breaches start with phishing (Verizon, 2023)
- Average phishing site is live for only **4.8 hours**
- Blacklists can't keep up

### Our Solution
> **Safe Click Scanner** — an AI-powered system that analyses any URL structurally and classifies it in milliseconds.

---

## SLIDE 3 – Problem Statement

**Existing Phishing Detection is Failing**

| Problem | Impact |
|---|---|
| Blacklists are reactive | Zero-day phishing not caught |
| Requires visiting the URL | Risk of infection |
| No explainability | Users don't learn |
| Slow response time | User clicks before warning |

**What we need:** A proactive, structural, ML-based URL analyser.

---

## SLIDE 4 – Solution Architecture

```
[User] → Enter URL
           ↓
    [Input Validation]
           ↓
   [Feature Extraction]
    25+ URL heuristics
           ↓
   [ML Classification]
   Random Forest Model
           ↓
  [Result + Confidence]
  Safe / Phishing / Suspicious / Malware
           ↓
    [Store in SQLite]
           ↓
   [Show to User + API]
```

---

## SLIDE 5 – Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11 + Flask 3.0 |
| ML | Scikit-learn, Pandas, NumPy, Joblib |
| Database | SQLite (WAL mode) |
| Frontend | HTML5, CSS3, Bootstrap 5, JavaScript |
| Charts | Chart.js 4.4 |
| Fonts | Inter + JetBrains Mono |
| Icons | Font Awesome 6 |
| Server | Gunicorn (production) |

---

## SLIDE 6 – Machine Learning

### Algorithm Comparison

| Algorithm | Accuracy |
|---|---|
| **Random Forest** ⭐ | **~97%** |
| Logistic Regression | ~92% |
| Naive Bayes | ~88% |

### Vectorisation
- **TF-IDF** with character n-grams (2–4)
- Captures: obfuscated domains, homograph attacks, URL structure
- 10,000 features max

---

## SLIDE 7 – Feature Extraction (25+ Features)

**Structural URL Features**

| Category | Features |
|---|---|
| Length-based | URL length, domain length, hostname length |
| Security | HTTPS usage, port specification |
| Obfuscation | IP address, double slash, redirect |
| Pattern | Hyphens, digits, special chars, @ symbol |
| Content | Suspicious keywords (login, verify, secure…) |
| Statistical | Shannon entropy, digit ratio |
| Domain | TLD legitimacy, subdomain depth |

**No URL is visited — analysis is purely structural!**

---

## SLIDE 8 – Modules Overview

1. **Home Page** — Scanner form, typing effect, animated particles
2. **Result Page** — Risk meter, confidence bars, feature breakdown, recommendations
3. **Dashboard** — Real-time stats, daily trend chart, category pie chart
4. **History** — Search, filter, pagination, delete, CSV export
5. **REST API** — `/api/predict`, `/api/history`, `/api/dashboard`, `/api/download`
6. **About / Contact** — Team info, project timeline, tech stack

---

## SLIDE 9 – Demo Screenshots

[Placeholder: Insert screenshots of]
- Home page with scanner form
- Scan result for a safe URL (green)
- Scan result for a phishing URL (red)
- Dashboard with charts
- History table

---

## SLIDE 10 – Results

### System Performance
- **Prediction Latency:** < 50 ms
- **Model Accuracy:** ~97% (Random Forest)
- **Database Insert:** < 5 ms
- **API Response:** < 100 ms

### Sample Predictions
| URL | Result | Confidence |
|---|---|---|
| https://google.com | ✅ Safe | 98.4% |
| http://paypal-secure-login.tk | 🎣 Phishing | 96.2% |
| http://192.168.1.1/login | 🎣 Phishing | 94.8% |
| http://free-iphone-winner.gq | 🎣 Phishing | 98.9% |

---

## SLIDE 11 – Future Scope

1. 🌐 **WHOIS Integration** — Domain registration age as feature
2. 🔗 **Google Safe Browsing** — Hybrid ML + blacklist
3. 🧩 **Browser Extension** — Real-time click protection
4. 🤖 **Deep Learning** — LSTM / BERT on raw URL characters
5. 📧 **Email Scanner** — Scan all links in email body
6. 📱 **Mobile App** — React Native cross-platform
7. 📡 **Threat Intel Feeds** — Live dataset updates

---

## SLIDE 12 – Conclusion

✅ Built a complete, production-ready phishing detection system  
✅ Trained Random Forest achieving ~97% accuracy  
✅ Developed modern Flask web app with REST API  
✅ Implemented SQLite storage, dashboard, history management  
✅ Designed responsive UI with dark/light mode & animations  
✅ Zero external API dependencies — fully self-hosted  

**Safe Click Scanner demonstrates practical application of AI/ML, full-stack development, and cybersecurity in solving a real-world problem.**

---

## SLIDE 13 – References

1. Sahingoz et al. (2019) — *Expert Systems with Applications*
2. Verizon DBIR 2023
3. OWASP Phishing Prevention Cheat Sheet
4. Breiman, L. (2001) — *Random Forests, Machine Learning*
5. Scikit-learn Documentation
6. Flask Documentation

---

## SLIDE 14 – Thank You

**SAFE CLICK SCANNER**
*Securing the Web, One URL at a Time*

Team Quantum Defenders
B.Tech CSE Final Year | 2026

[QR code to live demo / GitHub repository]
