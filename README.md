# PhishGuard AI — Intelligent Multi-Vector Phishing Detection & Analysis Platform

PhishGuard AI is an end-to-end, full-stack cybersecurity platform that detects phishing attempts across **Emails**, **SMS messages (Smishing)**, **URLs**, and **Bulk URL CSV datasets**. It combines **Machine Learning & Neural classifiers**, **Retrieval-Augmented Generation (RAG)**, **configurable LLM security explanations** (with rule-based fallback), and a **bounded 6-Agent AI analysis workflow**.

---

## Project Summary

**PhishGuard AI** is a portfolio-grade AI cybersecurity SaaS platform designed to demonstrate practical engineering across **Machine Learning**, **NLP**, **RAG**, **Generative AI**, **bounded Agentic AI**, **REST API development**, and **full-stack web engineering**.

- **Multi-Vector Static Detection:** Analyzes **Emails**, **SMS messages**, **URLs**, and **Bulk CSV URL lists** (up to 500 rows with validation, deduplication, and CSV export) without ever visiting, crawling, or executing untrusted links.
- **ML & Neural Benchmarking:** Compares **Random Forest**, **Decision Tree**, **Gradient Boosting**, and **MLP Neural Network** models using leak-free `Pipeline`s, stratified 80/20 splits, and 5-fold stratified cross-validation—automatically selecting the best classifier per task (`Gradient Boosting` for URLs, `Random Forest` for Email & SMS).
- **HTTPS-Aware & Negation-Aware Features:** Combines `26` static lexical URL features (entropy, subdomains, suspicious TLDs, punycode, `@` trick, `RapidFuzz` brand typosquatting) with `18` behavioral text signals (including negation-aware OTP checks so warnings like *"Do NOT share this OTP"* are not misclassified).
- **Explainable RAG + LLM Analyst:** Retrieves grounded guidance from a curated 6-document (`33`-chunk) cybersecurity knowledge base using L2-normalized vector similarity search (NumPy cosine / optional FAISS), clearly separating **ML predictions** from **retrieved guidance**, with configurable OpenAI/Gemini/OpenAI-compatible LLM support and a deterministic rule-based fallback.
- **Controlled 6-Agent Pipeline:** Executes a deterministic sequence of six specialized JSON-passing agents (`Input Analysis` → `Threat Detection` → `Feature Analysis` → `Knowledge Retrieval` → `Security Explanation` → `Report Generation`) with per-agent latency tracing and strict safety boundaries.
- **Production-Style Security & Full-Stack UI:** Built with **Flask + SQLAlchemy (MySQL-ready, SQLite fallback) + JWT + Werkzeug hashing + rate limiting + privacy masking** and a 10-page **React + Vite + Tailwind + Recharts** dashboard driven entirely by live database records.
- **Verified Quality:** Backed by `11` passing `pytest` tests, live end-to-end API/proxy verification, and a clean Vite production build.

---

## Problem Statement & Objectives
Phishing remains one of the most prevalent initial-access vectors for credential theft, financial fraud, and account takeover. Users frequently rely on weak heuristics (such as trusting `https://` padlocks alone). PhishGuard AI provides:
1. Multi-vector static detection (**Email, SMS, URL, Bulk CSV**) without ever visiting or executing suspicious links.
2. Three-tier classification (**Phishing**, **Suspicious**, **Legitimate**) with calibrated `0–100` risk scores.
3. Explainable security reports combining **ML predictions**, **severity-ranked indicators**, and **RAG-retrieved cybersecurity guidance**.
4. Live dashboard analytics sourced strictly from database records.

---

## Architecture & Documentation
- System Architecture, Data Flow & Database ER Diagrams: [docs/architecture.md](docs/architecture.md)
- Complete REST API Reference: [docs/api_reference.md](docs/api_reference.md)

### Controlled 6-Agent Workflow
Every scan executes a strictly bounded sequential pipeline exchanging structured JSON (zero arbitrary commands, zero network calls to untrusted URLs):
1. **Input Analysis Agent** — validates, normalizes, classifies vector type, extracts embedded URLs/phones.
2. **Threat Detection Agent** — executes the active trained ML classifier (`url`, `email`, or `sms`).
3. **Feature Analysis Agent** — ranks lexical, behavioral, and brand-impersonation indicators (including HTTPS misconception notes).
4. **Knowledge Retrieval Agent** — queries the local RAG vector index for top-k cybersecurity guidance.
5. **Security Explanation Agent** — invokes the configured LLM provider (or deterministic rule-based fallback).
6. **Report Generation Agent** — compiles the final structured JSON report with per-agent execution timings.

---

## Technology Stack
| Layer | Technologies |
| --- | --- |
| **Frontend** | React 18, Vite 6, Tailwind CSS 3, React Router 6, Recharts, Lucide React |
| **Backend** | Python 3.13, Flask 3.1, Flask-CORS, Flask-Limiter, Flask-SQLAlchemy, PyJWT |
| **Database** | **MySQL** (`mysql+pymysql://...` via `DATABASE_URL`) with automatic local **SQLite** fallback |
| **ML & NLP** | Scikit-learn (`RandomForest`, `DecisionTree`, `GradientBoosting`, `MLPClassifier`), Pandas, NumPy, Joblib, NLTK, `tldextract`, `RapidFuzz` |
| **RAG & GenAI** | Custom heading-aware Markdown chunker, TF-IDF cosine vector store (optional FAISS `IndexFlatIP`), configurable OpenAI / Gemini / OpenAI-compatible LLM provider + offline rule-based fallback |
| **Testing** | Pytest |

---

## Actual Model Evaluation Results
All models were trained using **stratified 80/20 hold-out splits** and **5-fold stratified cross-validation**, with `TfidfVectorizer` and `StandardScaler` fit strictly inside `Pipeline` objects to prevent data leakage. Exact outputs live in `backend/trained_models/model_metrics.json`.

### URL Detection (`2,800` rows, `26` static lexical features)
| Algorithm | Accuracy | Precision | Recall | F1-Score | ROC-AUC | 5-Fold CV F1 | Status |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gradient Boosting** | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | **Active** |
| Random Forest | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 99.96% ± 0.09% | Evaluated |
| Decision Tree | 99.82% | 100.00% | 99.64% | 99.82% | 0.9982 | 99.20% ± 0.11% | Evaluated |

### Email NLP Detection (`1,500` rows, TF-IDF ≤1,800 + `18` behavioral signals)
| Algorithm | Accuracy | Precision | Recall | F1-Score | ROC-AUC | 5-Fold CV F1 | Status |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | **Active** |
| Decision Tree | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | Evaluated |
| Gradient Boosting | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | Evaluated |
| MLP Neural Network | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | Evaluated |

### SMS NLP Detection (`1,500` rows, TF-IDF ≤1,800 + `18` behavioral signals)
| Algorithm | Accuracy | Precision | Recall | F1-Score | ROC-AUC | 5-Fold CV F1 | Status |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | **Active** |
| Decision Tree | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | Evaluated |
| Gradient Boosting | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 100.00% ± 0.00% | Evaluated |
| MLP Neural Network | 100.00% | 100.00% | 100.00% | 100.00% | 1.0000 | 99.66% ± 0.49% | Evaluated |

> **Important Research Note on Metrics:** The high `99.8%–100%` scores reflect the fact that the bundled offline datasets (`backend/datasets/*.csv`) are curated synthetic-realistic benchmark sets generated for immediate reproducibility without external downloads. In real-world wild phishing corpora (e.g., PhishTank/OpenPhish + Tranco, Enron/Nazario phishing emails, UCI SMS Spam Collection), expect lower recall/precision due to novel obfuscation, adversarial wording, and distribution shift. Drop replacement CSVs matching the same column schemas into `backend/datasets/` and re-run `backend/app/ml/train_models.py` to benchmark real-world data.

---

## Project Structure
```text
phsinggurd/
├── .env.example
├── requirements.txt
├── README.md
├── docs/
│   ├── architecture.md
│   └── api_reference.md
├── backend/
│   ├── run.py
│   ├── app/
│   │   ├── __init__.py
│   │   ├── config.py
│   │   ├── extensions.py
│   │   ├── models/database.py
│   │   ├── routes/ (auth, scan, bulk, dashboard, analyst)
│   │   ├── services/ (ml_service, llm_service)
│   │   ├── agents/ (6 agents + orchestrator)
│   │   ├── ml/ (url_features, text_features, generate_datasets, train_models)
│   │   ├── rag/ (rag_engine + knowledge_base/*.md)
│   │   └── utils/security.py
│   ├── datasets/
│   ├── trained_models/
│   └── tests/test_phishguard.py
└── frontend/
    ├── package.json
    ├── vite.config.js
    └── src/
        ├── App.jsx
        ├── services/api.js
        ├── context/AuthContext.jsx
        ├── components/ (Layout, ScanResultView, ui)
        └── pages/ (Login, Dashboard, Email, SMS, URL, Bulk, Analyst, History, Analytics, Settings)
```

---

## Setup & Installation

### 1. Environment Variables
Copy `.env.example` to `.env`:
```powershell
Copy-Item .env.example .env
```

### 2. Database Configuration (MySQL or SQLite Fallback)
- **MySQL (Recommended for production):** Create a database `phishguard_ai` and set:
  ```env
  DATABASE_URL=mysql+pymysql://root:YOUR_PASSWORD@localhost:3306/phishguard_ai
  ```
- **SQLite fallback (zero-setup local dev):** Leave `DATABASE_URL=sqlite:///phishguard.db` (default when MySQL is not installed locally). Tables are created automatically on startup.

### 3. Backend Setup & Model Training
```powershell
pip install -r requirements.txt
python backend/app/ml/generate_datasets.py   # optional (CSVs already included)
python backend/app/ml/train_models.py        # optional (trained models already included)
python backend/run.py
```
Backend starts at `http://127.0.0.1:5000`.

### 4. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```
Frontend starts at `http://localhost:5173` (proxies `/api` to Flask on port `5000`).

### Demo Account
If `SEED_DEMO_USER=1` in `.env`, a demo analyst account is seeded on startup:
- **Email:** `analyst@phishguard.ai`
- **Password:** `PhishGuard@2026`

*(You can also register a new account directly from the Sign In / Register screen.)*

---

## Generative AI / LLM Configuration (Optional)
PhishGuard AI works fully offline with **RAG + rule-based fallback explanations**. To enable live LLM synthesis, add keys only in backend `.env` (never in frontend code):
```env
LLM_PROVIDER=openai            # or: gemini, openai_compatible
LLM_API_KEY=your_api_key_here
LLM_MODEL=gpt-4o-mini          # or: gemini-2.0-flash
LLM_BASE_URL=                  # required only for openai_compatible
```

---

## Running Tests
```powershell
python -m pytest backend/tests/test_phishguard.py -v
```
Latest verified run: **11 passed in 5.63s** (covers URL/text feature extraction, negation-aware OTP detection, auth & password hashing, privacy masking, ML inference, 6-agent trace, bulk CSV upload/download/dedup, dashboard stats, and RAG analyst Q&A).

---

## Screenshots
*(Add screenshots of your local Dashboard, URL Scanner, AI Security Analyst, Bulk URL Scanner, and ML Analytics screens here for your portfolio.)*

---

## Limitations & Future Enhancements
- **Benchmark datasets:** Bundled datasets are synthetic-realistic; evaluating on real-world feeds (PhishTank, Tranco, Nazario, UCI SMS Spam) is the top next step for production benchmarking.
- **Static analysis only:** No headless browser sandboxing, live WHOIS/DNS age lookups, or screenshot similarity (deliberate safety choice for local/student environments).
- **Neural model choice:** Uses scikit-learn `MLPClassifier` as the neural network comparison since PyTorch/TensorFlow are not required by default; fine-tuned transformer models (e.g., DistilBERT / DeBERTa) can be added as a future upgrade.
- **Dense embeddings:** Uses L2-normalized TF-IDF vectors with optional FAISS; sentence-transformer embeddings (`all-MiniLM-L6-v2`) can be plugged into `CybersecurityRAG` for deeper semantic recall.
- **Production hardening:** Add Docker Compose (Flask + Gunicorn + MySQL + Nginx), refresh-token rotation, email verification, and async task queues (Celery/Redis) for very large bulk CSV jobs.
