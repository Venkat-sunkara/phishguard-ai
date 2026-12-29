# PhishGuard AI — REST API Reference

Base URL (local development): `http://127.0.0.1:5000/api`  
Protected endpoints require header: `Authorization: Bearer <JWT_TOKEN>`

## Health

### `GET /api/health`
Returns backend status, database engine, ML readiness, RAG index stats, and LLM mode (without exposing secrets).

---

## Authentication

### `POST /api/auth/register`
Body: `{ "full_name": "Alex", "email": "alex@example.com", "password": "Password123" }`  
Returns `201`: `{ "token": "<jwt>", "user": { ... } }`

### `POST /api/auth/login`
Body: `{ "email": "analyst@phishguard.ai", "password": "PhishGuard@2026" }`  
Returns `200`: `{ "token": "<jwt>", "user": { ... } }`

### `GET /api/auth/me` *(Auth)*
Returns current authenticated user profile and privacy settings.

### `PUT /api/auth/settings` *(Auth)*
Body: `{ "full_name": "...", "save_raw_content": false, "privacy_mask_content": true }`

---

## Multi-Vector Scanning (6-Agent Pipeline)

### `POST /api/scan/url` *(Auth)*
Body: `{ "url": "https://paypal.com.verify-login.xyz/auth" }`  
Returns `200`: `{ "scan_id": 1, "scan": { ... }, "report": { "report_id", "ml_assessment", "indicators", "rag_guidance", "explanation", "agent_trace", "features" } }`

### `POST /api/scan/email` *(Auth)*
Body: `{ "subject": "...", "body": "..." }`

### `POST /api/scan/sms` *(Auth)*
Body: `{ "message": "..." }`

### `GET /api/scan/history` *(Auth)*
Query params: `page`, `per_page`, `input_type` (`email`/`sms`/`url`), `prediction` (`Phishing`/`Suspicious`/`Legitimate`), `q` (preview search).

### `GET /api/scan/history/<scan_id>` *(Auth)*
Returns a single scan record with its full `detection_result`.

### `DELETE /api/scan/history/<scan_id>` *(Auth)*
Deletes a scan record owned by the authenticated user.

---

## Bulk URL CSV Detection

### `POST /api/bulk/urls` *(Auth)*
`multipart/form-data` with field `file` (`.csv`, max 5 MB, max 500 rows).  
Handles header or single-column CSVs, skips duplicates and malformed URLs safely, persists summary job + individual scans, and saves downloadable CSV.

### `GET /api/bulk/jobs` *(Auth)*
Lists up to 30 recent bulk scan jobs for the current user.

### `GET /api/bulk/jobs/<job_id>/download` *(Auth)*
Downloads the generated `phishguard_results_<job_id>.csv`.

---

## Dashboard & ML Analytics

### `GET /api/dashboard/stats` *(Auth)*
Returns live DB totals, threat distribution, vector breakdown, 7-day scanning activity, recent scans, and recent alerts.

### `GET /api/models/metrics` *(Auth)*
Returns genuine hold-out & 5-fold CV metrics across all trained models (`model_metrics.json` + `model_info` table).

---

## AI Security Analyst & RAG

### `POST /api/analyst/ask` *(Auth)*
Body: `{ "question": "Why does HTTPS not equal safe?", "scan_id": 1 }` (`scan_id` optional).  
Returns grounded answer, retrieved RAG chunks with similarity scores, and mode (`llm` or `rule_based_fallback`).

### `GET /api/analyst/knowledge-base` *(Auth)*
Lists all indexed cybersecurity markdown documents and chunk counts.

### `GET /api/analyst/status` *(Auth)*
Returns LLM mode, RAG index status, and active database engine.
