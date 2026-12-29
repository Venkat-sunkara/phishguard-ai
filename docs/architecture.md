# PhishGuard AI — System Architecture, Data Flow & ER Diagrams

## 1. High-Level System Architecture

```mermaid
flowchart TB
    User["User / Security Analyst (Browser)"]
    FE["React 18 + Vite + Tailwind CSS\n(Recharts + Lucide Icons)"]

    subgraph Backend["Flask REST API Backend (Python 3.13)"]
        Auth["Auth & Security Layer\nJWT HS256 | Werkzeug Hash | Rate Limiter"]
        Routes["Blueprints\n/auth | /scan | /bulk | /dashboard | /analyst"]

        subgraph Agents["Controlled 6-Agent Orchestrator"]
            A1["Agent 1: Input Analysis"]
            A2["Agent 2: Threat Detection"]
            A3["Agent 3: Feature Analysis"]
            A4["Agent 4: Knowledge Retrieval"]
            A5["Agent 5: Security Explanation"]
            A6["Agent 6: Report Generation"]
            A1 --> A2 --> A3 --> A4 --> A5 --> A6
        end

        ML["ML Inference Service\nURL (GB) | Email (RF) | SMS (RF)\nJoblib Pipelines"]
        RAG["RAG Engine\nMarkdown Loader -> Chunking -> TF-IDF Vectors\nFAISS / NumPy Cosine Index"]
        LLM["LLM Analyst Service\nOpenAI / Gemini / OpenAI-Compatible\n+ Rule-Based Fallback"]
    end

    DB[("MySQL (Production)\nor SQLite Fallback\nvia SQLAlchemy ORM")]
    KB[("Cybersecurity Knowledge Base\n6 Curated Markdown Docs")]

    User --> FE
    FE -->|"REST JSON + Bearer JWT"| Auth --> Routes
    Routes --> Agents
    A2 --> ML
    A4 --> RAG
    KB --> RAG
    A5 --> LLM
    Routes --> DB
```

## 2. Scan Data Flow Diagram

```mermaid
sequenceDiagram
    participant U as User (React UI)
    participant API as Flask /api/scan/*
    participant O as 6-Agent Orchestrator
    participant ML as Trained ML Model
    participant R as RAG Vector Store
    participant L as LLM / Rule Fallback
    participant DB as MySQL / SQLite

    U->>API: POST /api/scan/url|email|sms (JWT)
    API->>API: Input validation & rate limit check
    API->>O: analyze(payload)
    O->>O: Agent 1 validates & normalizes (static regex)
    O->>ML: Agent 2 predicts probability & risk score
    ML-->>O: Verdict (Phishing / Suspicious / Legitimate)
    O->>O: Agent 3 extracts severity-ranked indicators
    O->>R: Agent 4 similarity search (top-k chunks)
    R-->>O: Relevant cybersecurity guidance + scores
    O->>L: Agent 5 synthesizes explanation & precautions
    L-->>O: Structured explanation JSON
    O->>O: Agent 6 builds final report + agent trace
    O-->>API: Structured security report JSON
    API->>API: Privacy mask preview + SHA-256 hash
    API->>DB: Insert scan_history + detection_results
    API-->>U: Return scan_id + full report JSON
```

## 3. Database Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ SCAN_HISTORY : performs
    USERS ||--o{ BULK_SCAN_JOBS : launches
    SCAN_HISTORY ||--|| DETECTION_RESULTS : has_detail

    USERS {
        int id PK
        string full_name
        string email UK
        string password_hash
        string role
        bool save_raw_content
        bool privacy_mask_content
        datetime created_at
        datetime updated_at
    }

    SCAN_HISTORY {
        int id PK
        int user_id FK
        string input_type
        string input_preview
        string input_hash
        bool content_stored
        text raw_content
        string prediction
        float risk_score
        float confidence
        string model_name
        datetime created_at
    }

    DETECTION_RESULTS {
        int id PK
        int scan_id FK, UK
        text explanation_summary
        text indicators_json
        text features_json
        text rag_context_json
        text agent_trace_json
        text recommendations_json
        string llm_provider_used
        datetime created_at
    }

    MODEL_INFO {
        int id PK
        string model_key UK
        string task_type
        string algorithm_name
        string version
        bool is_active
        float accuracy
        float precision_score
        float recall_score
        float f1_score
        float roc_auc
        text confusion_matrix_json
        text metrics_json
        string artifact_path
        datetime trained_at
    }

    BULK_SCAN_JOBS {
        int id PK
        int user_id FK
        string filename
        int total_rows
        int valid_rows
        int invalid_rows
        int duplicate_rows
        int phishing_count
        int suspicious_count
        int legitimate_count
        string status
        string result_csv_path
        text summary_json
        datetime created_at
        datetime completed_at
    }
```

## 4. Security Boundaries
- **No external URL fetching**: `url_features.py` and `text_features.py` perform purely static lexical/regex analysis.
- **No arbitrary code/tool execution**: All 6 agents are bounded, sequential Python classes exchanging validated dictionaries.
- **Secret isolation**: LLM API keys and JWT secrets remain strictly in backend environment variables (`.env`).
- **Privacy by default**: `save_raw_content=False` and `privacy_mask_content=True` redact OTPs, emails, and long numeric identifiers before persisting previews.
