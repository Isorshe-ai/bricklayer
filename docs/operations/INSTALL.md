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

Change the bootstrap owner and approver passwords before exposing the deployment.

## Production-facing deployment

Keep PostgreSQL private and place the API/web services behind a TLS reverse proxy. Set:

```text
BRICKLAYER_COOKIE_SECURE=true
BRICKLAYER_BOOTSTRAP_PASSWORD=<strong-secret>
BRICKLAYER_APPROVER_PASSWORD=<strong-secret>
```

Do not expose PostgreSQL directly to untrusted networks.
