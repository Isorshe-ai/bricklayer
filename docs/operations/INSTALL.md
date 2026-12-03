# Installation

## Requirements

- Docker Engine
- Docker Compose
- Persistent storage for PostgreSQL
- A TLS reverse proxy for production

## Development deployment

```bash
cp .env.example .env
docker compose up --build -d
```

Open `http://localhost:5173`.

The sample values are for local use only. Set a unique PostgreSQL password and distinct owner/approver emails and passwords before exposing the deployment. Bootstrap passwords must be distinct and at least 16 characters. Use URL-safe characters in `POSTGRES_PASSWORD` because Compose places it in the database URL. Compose binds the web and API ports to loopback by default.

The bootstrap owner and approver accounts are created only when absent; changing their environment variables later does not rotate existing passwords. Password change/reset and session invalidation are not implemented yet.

## Production-facing deployment

Keep PostgreSQL private and place the API/web services behind a TLS reverse proxy. Set:

```text
BRICKLAYER_COOKIE_SECURE=true
POSTGRES_PASSWORD=<URL-safe-database-secret>
BRICKLAYER_BOOTSTRAP_EMAIL=<owner-email>
BRICKLAYER_BOOTSTRAP_PASSWORD=<strong-secret>
BRICKLAYER_APPROVER_EMAIL=<approver-email>
BRICKLAYER_APPROVER_PASSWORD=<strong-secret>
BRICKLAYER_ALLOWED_ORIGINS=https://bricklayer.example.com
```

Set `BRICKLAYER_ALLOWED_ORIGINS` to the exact browser origins serving the UI. Do not expose PostgreSQL directly to untrusted networks. Production use is not yet recommended: SSH discovery currently has a minimal Linux collector, while password lifecycle, CSRF protection, durable job processing, and several other security/reliability controls remain incomplete.
