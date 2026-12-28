# Deployment guide

1. Install Docker, start BloodHound CE, create an API token.
2. `cp .env.example .env` and fill the required values. Set `AUTHELIA_CONFIG_PATH`
   to your real folder.
3. Optional: `cp config.example.yml config/config.yml`. Replace the sample values.
4. `docker compose up -d --build`
5. `docker compose ps` — all three services should be running.
6. `curl http://localhost:8000/readyz` returns `{"status":"ready"}`.
7. `docker compose logs app` — look for `ingest_complete` and `query_done`.

## Remote access
Keep port 8000 on localhost and put an HTTPS reverse proxy in front. Set
`UI_HTTPS=1`, `UI_SECRET` and `APP_BASE_URL`.

## Backup and restore
```bash
docker compose exec db pg_dump -U monitor --clean --if-exists -f /tmp/backup.sql monitor
docker compose cp db:/tmp/backup.sql ./backup.sql
# restore
docker compose stop app ui
docker compose cp ./backup.sql db:/tmp/backup.sql
docker compose exec db psql -U monitor -d monitor -f /tmp/backup.sql
docker compose start app ui
```
Back up `.env` separately and securely.

## Stop
`docker compose down` keeps data. `docker compose down -v` deletes it.
