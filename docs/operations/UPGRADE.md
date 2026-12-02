# Upgrade

1. Stop application traffic.
2. Create a database backup:

```bash
make backup
```

3. Pull the release and rebuild:

```bash
docker compose pull
docker compose build
```

4. Apply SQL migrations:

```bash
make migrate
```

5. Restart services:

```bash
docker compose up -d
```

6. Run the smoke check:

```bash
make smoke
```

Do not delete the `postgres-data` volume during upgrades.
