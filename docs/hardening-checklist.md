# Production hardening checklist

- [ ] Strong, unique `DB_PASSWORD`, `UI_PASSWORD`, `UI_SECRET`
- [ ] `.env` readable only by the operator and group 10001 (`chgrp 10001`, `chmod 640`); never committed
- [ ] HTTPS reverse proxy for the UI, `UI_HTTPS=1`
- [ ] HTTPS to BloodHound
- [ ] Dedicated BloodHound user with the lowest role that works
- [ ] Authelia folder mounted read only; only the files needed
- [ ] BloodHound and Slack credentials rotated on a schedule and after any leak
- [ ] Git history scanned for secrets
- [ ] Database backup scheduled and a restore tested
- [ ] Container logs rotated and checked for secrets or personal data
- [ ] Dependencies audited (`pip-audit -r requirements.txt`)
- [ ] Sample Authelia files and example sensitivity values replaced
