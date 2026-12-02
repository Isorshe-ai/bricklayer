# Backup and Restore

## Backup

```bash
make backup
```

Backups are stored under `backups/` with restricted file permissions and use PostgreSQL custom dump format.

## Restore

Stop API traffic before restoring:

```bash
docker compose stop api web
make restore FILE=backups/bricklayer-YYYYMMDDTHHMMSSZ.sql
docker compose start api web
```

Restore into a known-good PostgreSQL instance. Test restores periodically.
