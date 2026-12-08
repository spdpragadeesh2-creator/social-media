# IntraSocial — LAN-Based Internal Social Media Platform

IntraSocial is a self-hosted, LAN-accessible internal social media and encrypted messaging platform built with Python, FastAPI, Streamlit, and modern authenticated cryptography.

## Python Architecture Highlights

- **OOP Domain Models** (`src/intrasocial/models/`): `BaseEntity`, `User`, `Post`, `Comment`, and `Message` classes with encapsulation, role checks, department-level visibility rules, and validation.
- **Decorators** (`src/intrasocial/security/decorators.py`): `@require_auth`, `@require_roles`, `@require_api_key`, `@rate_limit`, and `@audit_log` guarding login sessions, RBAC permissions, external integrations, and rate limits.
- **Generators** (`src/intrasocial/services/feed.py`): Lazy keyset-paginated generators (`stream_feed_batches`, `iter_feed_posts`, `paginate_posts_generator`) for memory-efficient feed loading.
- **Async I/O** (`src/intrasocial/api/`, `src/intrasocial/client/async_api.py`): `aiosqlite` database access, FastAPI async handlers, concurrent outbound webhook delivery (`WebhookDispatcher`), and `AsyncIntraSocialClient` using `httpx.AsyncClient` + `asyncio.gather`.
- **REST API** (`src/intrasocial/api/`): OpenAPI-documented endpoints for authentication, user profiles, posts, comments, E2EE message relay, API keys, and webhooks.
- **Streamlit UI** (`src/intrasocial/ui/`): Mobile-friendly, responsive web interface with a clean, emoji-free corporate workflow.

## Security & End-to-End Encryption

- **Passwords**: Salted `PBKDF2-HMAC-SHA256` (600,000 iterations).
- **Sessions**: Signed HMAC-SHA256 bearer tokens with expiration and server-side revocation (`POST /api/v1/auth/logout`).
- **E2EE Direct Messages**:
  - Client generates an **X25519** keypair (key agreement) and **Ed25519** keypair (message authenticity).
  - Private keys are wrapped client-side with **PBKDF2-HMAC-SHA256 + AES-256-GCM** using the user's password before storage.
  - Each direct message derives a unique 256-bit key via **X25519 ECDH + HKDF-SHA256**, encrypts with **AES-256-GCM** (with sender/recipient/timestamp AAD), and signs the envelope with **Ed25519**. The server stores only ciphertext.

## Running IntraSocial on Your LAN

```powershell
# 1. Create and activate a virtual environment (Python 3.11+)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the automated test suite
pytest -v

# 4. Start both REST API and Streamlit UI (optionally add --seed for demo users)
python run.py
```

### Optional HTTPS on LAN
```powershell
python scripts\generate_lan_cert.py
python run.py --tls-cert certs\lan-cert.pem --tls-key certs\lan-key.pem
```

### External Integration Example
Once an Admin creates an API key in the **Admin** tab, internal CI/CD or monitoring tools on the LAN can publish announcements:
```bash
curl -X POST http://<LAN-IP>:8000/api/v1/integrations/announcements \
  -H "Content-Type: application/json" \
  -H "X-API-Key: isk_your_key_here" \
  -d '{"title":"Build v2.4 Deployed","content":"All services healthy.","tags":["release"]}'
```
