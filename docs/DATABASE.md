# CTFForge Database Schema Draft

> **ORM & Migrations:** SQLAlchemy 2.x + Alembic  
> **Engines:** PostgreSQL 16+ (`prod`, `dev-docker`) and SQLite 3.46+ (`dev-local`, `test`)

---

## 1. Cross-Database Design Conventions

1. **Primary Keys:** UUIDv4/UUIDv7 stored via SQLAlchemy `Uuid(as_uuid=True)` (`UUID` native in PostgreSQL, `CHAR(32)`/`CHAR(36)` in SQLite).
2. **Timestamps:** Timezone-aware UTC `DateTime(timezone=True)` (`created_at`, `updated_at`), server/app standardized in UTC.
3. **Portable JSON:** `JSON().with_variant(JSONB(), "postgresql")` so structured fields work identically in SQLite and PostgreSQL.
4. **Encryption at Rest (`MultiFernet`):**
   - `flags.value_encrypted` (never stored or indexed in plaintext; `flags.value_masked` / `value_hmac` stored separately for masked UI display & duplicate detection).
   - `ai_providers.api_key_encrypted` and secret entries in `settings` (`is_secret=True`).
   - Read APIs mask flags (`CTF{***...***}`) by default and **never** return secret settings or decrypted API keys.
5. **Full-Text Search (FTS):**
   - **PostgreSQL:** `tsvector` generated/indexed columns (`GIN` index) on `challenges`, `writeups`, `findings`, `notes`, and `saved_commands`.
   - **SQLite (`dev-local` / `test`):** Query-service abstraction falling back cleanly to SQLite FTS5 virtual tables or case-insensitive `LIKE` predicates.
6. **Incremental Implementation:** Tables are created strictly when their phase begins (no unused empty tables during MVP).

---

## 2. Incremental Table Rollout

| Phase | Tables Introduced |
|---|---|
| **Phase 1 (Foundation & Auth)** | `users`, `sessions`, `settings`, `audit_log` |
| **Phase 2 (Challenges & Uploads)** | `challenges`, `challenge_hints`, `tags`, `challenge_tags`, `challenge_files`, `flags`, `timeline_events` |
| **Phase 3 (Jobs & Tool Runner)** | `jobs`, `job_artifacts` |
| **Phase 4 (File Analyzer)** | `analysis_runs`, `analysis_results` |
| **Phase 5 (Findings, Notes & Reports)** | `findings`, `notes`, `writeups` |
| **Phase 7 (Network Tools & Scopes)** | `scopes` |
| **Phase 8 (AI Assistant)** | `ai_providers`, `ai_conversations`, `ai_messages`, `ai_proposals`, `ai_consent_log` |
| **Phase 9 (Knowledge Base & Scripts)** | `techniques`, `challenge_techniques`, `saved_commands`, `scripts` |

---

## 3. Entity-Relationship Diagram

```mermaid
erDiagram
    users ||--o{ sessions : owns
    users ||--o{ challenges : creates
    users ||--o{ audit_log : triggers
    users ||--o{ ai_consent_log : approves

    challenges ||--o{ challenge_hints : has
    challenges ||--o{ challenge_tags : links
    tags ||--o{ challenge_tags : classifies
    challenges ||--o{ challenge_techniques : uses
    techniques ||--o{ challenge_techniques : documents
    challenges ||--o{ challenge_files : contains
    challenges ||--o{ flags : tracks
    challenges ||--o{ findings : records
    challenges ||--o{ notes : holds
    challenges ||--o{ timeline_events : logs
    challenges ||--o{ analysis_runs : triggers
    challenges ||--o{ jobs : runs
    challenges ||--o{ writeups : exports
    challenges ||--o{ ai_conversations : assists

    challenge_files ||--o{ analysis_runs : analyzes
    challenge_files ||--o{ jobs : inputs
    analysis_runs ||--o{ analysis_results : produces

    jobs ||--o{ job_artifacts : outputs
    scopes ||--o{ jobs : authorizes
    scripts ||--o{ jobs : executes

    ai_providers ||--o{ ai_conversations : powers
    ai_conversations ||--o{ ai_messages : contains
    ai_messages ||--o{ ai_proposals : suggests
    ai_conversations ||--o{ ai_consent_log : records
```

---

## 4. Table Definitions & Key Indexes

### 4.1 Identity, Auth, Settings & Audit (Phase 1)
- **`users`**: `id (PK)`, `username (UNIQUE, indexed)`, `email (UNIQUE, nullable)`, `password_hash` (Argon2id), `role` (`admin` | `member`), `is_active`, `failed_login_count`, `locked_until`, `last_login_at`, `created_at`, `updated_at`.
- **`sessions`**: `id (PK)`, `user_id (FK -> users.id, indexed)`, `token_hash (UNIQUE, indexed SHA-256)`, `csrf_salt`, `ip_address`, `user_agent`, `expires_at (indexed)`, `revoked_at`, `created_at`.
- **`settings`**: `id (PK)`, `key (UNIQUE, indexed)`, `value_json`, `value_encrypted (nullable)`, `is_secret (bool)`, `updated_by (FK -> users.id)`, `updated_at`.
- **`audit_log`**: `id (PK)`, `actor_user_id (FK -> users.id, nullable, indexed)`, `action (indexed)`, `target_type`, `target_id`, `metadata_json`, `ip_address`, `created_at (indexed)`.

### 4.2 Challenges, Files, Flags & Timeline (Phase 2)
- **`challenges`**: `id (PK)`, `title (indexed)`, `slug (UNIQUE, indexed)`, `category (indexed)`, `difficulty`, `points`, `event_name (indexed)`, `description`, `flag_format_regex`, `remote_info` (text-only, never auto-executed), `status (indexed)`, `time_spent_seconds`, `created_by (FK -> users.id)`, `archived_at`, `created_at (indexed)`, `updated_at`.
- **`challenge_hints`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `title`, `content`, `cost_points`, `is_unlocked`, `created_at`.
- **`tags`**: `id (PK)`, `name (UNIQUE, indexed)`, `color`.
- **`challenge_tags`**: `challenge_id (PK, FK)`, `tag_id (PK, FK)`.
- **`challenge_files`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `parent_file_id (FK -> challenge_files.id, nullable)`, `original_filename` (sanitized), `sha256 (indexed)`, `md5`, `sha1`, `size_bytes`, `detected_mime`, `magic_description`, `storage_relpath`, `is_extracted_child`, `is_notable`, `uploaded_by (FK -> users.id)`, `created_at`.
- **`flags`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `value_encrypted (Text)`, `value_hmac (indexed duplicate check)`, `value_masked`, `status` (`candidate` | `confirmed` | `rejected`), `source_type` (`manual` | `analyzer` | `job` | `lab`), `source_ref_id`, `confirmed_by (FK -> users.id, nullable)`, `confirmed_at`, `created_at`.
- **`timeline_events`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `actor_user_id (FK -> users.id, nullable)`, `event_type (indexed)`, `summary`, `details_json`, `created_at (indexed)`.

### 4.3 Background Jobs & Artifacts (Phase 3)
- **`jobs`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `file_id (FK -> challenge_files.id, nullable)`, `created_by (FK -> users.id)`, `tool_id (indexed)`, `worker_profile` (`offline` | `net`), `status (indexed)`, `params_json`, `equivalent_cli`, `exit_code`, `stdout_preview`, `stderr_preview`, `is_truncated`, `error_message`, `started_at`, `finished_at`, `created_at (indexed)` *(planned future Phase 7/9 foreign keys `scope_id`/`script_id` are not yet migrated)*.
- **`job_artifacts`**: `id (PK)`, `job_id (FK -> jobs.id, indexed)`, `challenge_id (FK -> challenges.id, indexed)`, `artifact_type` (`stdout` | `stderr` | `extracted_file` | `report` | `image`), `name`, `sha256`, `size_bytes`, `storage_relpath`, `created_at`.

### 4.4 Intelligent File Analyzer (Phase 4)
- **`analysis_runs`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `file_id (FK -> challenge_files.id, indexed)`, `job_id (FK -> jobs.id, nullable)`, `status (indexed)`, `summary_json`, `suggested_categories_json`, `notable_count`, `started_at`, `finished_at`, `created_at (indexed)`.
- **`analysis_results`**: `id (PK)`, `run_id (FK -> analysis_runs.id, indexed)`, `section (indexed)` (`hashes` | `magic` | `entropy` | `strings` | `metadata` | `embedded` | `archive` | `suggestions`), `severity` (`info` | `notable` | `warning`), `title`, `payload_json`, `created_at`.

### 4.5 Findings, Notes & Writeups (Phase 5)
- **`findings`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `file_id (FK -> challenge_files.id, nullable)`, `job_id (FK -> jobs.id, nullable)`, `created_by (FK -> users.id)`, `title`, `category`, `severity`, `confidence` (`confirmed` | `hypothesis` | `info`), `content`, `evidence_json`, `created_at (indexed)`, `updated_at`.
- **`notes`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `created_by (FK -> users.id)`, `title`, `content_markdown`, `pinned`, `created_at`, `updated_at`.
- **`writeups`**: `id (PK)`, `challenge_id (FK -> challenges.id, indexed)`, `created_by (FK -> users.id)`, `version`, `title`, `content_markdown`, `lessons_learned`, `include_flag_explicit`, `is_published_kb`, `created_at`, `updated_at`.

### 4.6 Network Authorization Scopes (Phase 7)
The installed model in migration 0007 stores one encrypted IP address, selected offline review types, confirming administrator, confirmation time, expiry and optional revocation time. The active status is derived on read. Domain and CIDR scopes, free-form authorization notes and live network grants are deferred.

### 4.7 AI Assistant & Consent Audit (Phase 8)
- **`ai_providers`**: `id (PK)`, `name`, `provider_type` (`gemini` | `groq` | `deepseek` | `openrouter` | `openai` | `ollama` | `lmstudio` | `openai_compat`), `base_url`, `model_name`, `api_key_encrypted`, `is_enabled`, `timeout_seconds`, `created_at`, `updated_at`.
- **`ai_conversations`**: `id (PK)`, `challenge_id (FK -> challenges.id, nullable, indexed)`, `provider_id (FK -> ai_providers.id)`, `user_id (FK -> users.id)`, `mode` (`explain` | `investigate` | `assist`), `title`, `created_at`, `updated_at`.
- **`ai_messages`**: `id (PK)`, `conversation_id (FK -> ai_conversations.id, indexed)`, `role` (`user` | `assistant` | `system`), `content`, `redaction_summary_json`, `token_estimate`, `created_at`.
- **`ai_proposals`**: `id (PK)`, `message_id (FK -> ai_messages.id, indexed)`, `challenge_id (FK -> challenges.id, indexed)`, `proposal_type` (`tool_run` | `script` | `lab_op` | `finding` | `writeup`), `payload_json`, `payload_sha256`, `status` (`pending` | `approved` | `rejected` | `executed`), `reviewed_by (FK -> users.id, nullable)`, `reviewed_at`, `created_at`.
- **`ai_consent_log`**: `id (PK)`, `conversation_id (FK -> ai_conversations.id, indexed)`, `user_id (FK -> users.id, indexed)`, `provider_id (FK -> ai_providers.id)`, `manifest_json` (item IDs & sizes only, never raw secrets), `payload_sha256 (indexed)`, `token_hash (UNIQUE)`, `expires_at`, `consumed_at`, `created_at`.

### 4.8 Knowledge Base & Script Runner (Phase 9)
- **`techniques`**: `id (PK)`, `name (UNIQUE, indexed)`, `category (indexed)`, `description`, `indicators_json`, `references_json`, `created_at`.
- **`challenge_techniques`**: `challenge_id (PK, FK)`, `technique_id (PK, FK)`.
- **`saved_commands`**: `id (PK)`, `tool_id (indexed)`, `name`, `description`, `params_json`, `tags_json`, `created_by (FK -> users.id)`, `created_at`.
- **`scripts`**: `id (PK)`, `challenge_id (FK -> challenges.id, nullable, indexed)`, `created_by (FK -> users.id)`, `name`, `language` (`python`), `code`, `code_sha256 (indexed)`, `is_approved`, `approved_by (FK -> users.id, nullable)`, `created_at`, `updated_at`.
