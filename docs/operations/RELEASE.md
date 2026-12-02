# Release Checklist

- `make test` passes.
- `make integration` passes against a clean stack.
- Security-sensitive environment variables are documented.
- Database migrations apply cleanly.
- Backup and restore are verified.
- Frontend and API images build reproducibly.
- OpenAPI and repository documentation match shipped endpoints.
- Default development passwords are not used in production.
