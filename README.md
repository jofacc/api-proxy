# AI Proxy v1.0

Lightweight AI API proxy gateway. OpenAI-compatible protocol with multi-upstream routing, customer key management, and usage logging.

## Features

- Multi-upstream API routing (LKEAP, Ollama, any OpenAI-compatible API)
- Bearer Token and Basic Auth support
- Customer key generation with expiry control
- Usage logging with full request/response content
- SSE streaming passthrough
- Admin UI (light theme)
- Rate limiting, JWT auth

## Deploy

```bash
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --host 0.0.0.0 --port 8000
```

## API

| Path | Method | Description |
|------|--------|-------------|
| /v1/chat/completions | POST | OpenAI-compatible proxy (stream supported) |
| /admin/upstream-keys | GET/POST | Upstream config management |
| /admin/customer-keys | GET/POST | Customer key management |
| /admin/usage | GET | Usage logs |
| /admin/stats | GET | Dashboard stats |
