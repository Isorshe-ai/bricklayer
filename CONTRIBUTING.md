# Contributing

## Development

```bash
docker compose up --build
cd backend && go test ./...
cd web && npm ci && npm run build
```

## Pull requests

- Keep changes focused and add tests for behavior changes.
- Run formatting and the relevant Go/npm test commands.
- Never commit secrets or private infrastructure credentials.
- Update the API contract and documentation for contract changes.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
