#!/usr/bin/env bash
# Kamelizer V2 STAGING on the same VM: separate folder, separate service, separate COPY of the live database.
# The live service and live database are never modified. Listens on 127.0.0.1:8766 only (not public).
# Usage: sudo bash deploy/staging.sh [--refresh | --database <validated-schema-v8-backup.db>]
# View it from your PC (Google Cloud SSH-in-browser is not enough; use gcloud):
#   gcloud compute ssh <VM_NAME> --zone us-central1-f -- -L 8766:127.0.0.1:8766
#   then open http://127.0.0.1:8766 in your browser.
set -euo pipefail
LIVE="/opt/branch-internet-dashboard"; ST="/opt/kamelizer-staging"; SERVICE="kamelizer-staging"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DB=""
REFRESH=0
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
if [[ $# -gt 0 ]]; then
  if [[ $# -eq 1 && "$1" == "--refresh" ]]; then
    REFRESH=1
  elif [[ $# -eq 2 && "$1" == "--database" ]]; then
    SOURCE_DB="$2"
    [[ -f "$SOURCE_DB" && -r "$SOURCE_DB" ]] || { echo "Source database is not readable: $SOURCE_DB"; exit 1; }
    python3 - "$SOURCE_DB" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
try:
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "source database integrity check failed"
    assert not c.execute("PRAGMA foreign_key_check").fetchall(), "source database has foreign-key violations"
    version=c.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()
    assert version and version[0] == "8", "source database must be migrated to schema v8"
    assert c.execute("SELECT COUNT(*) FROM users WHERE role='super_admin' AND status='active'").fetchone()[0] > 0, "source database has no active Super Admin"
    print("Validated schema-v8 staging database.")
finally:
    c.close()
PY
  else
    echo "Usage: sudo bash $0 [--refresh | --database <validated-schema-v8-backup.db>]"
    exit 1
  fi
fi
[[ -f "$LIVE/internet_dashboard.db" ]] || { echo "Live DB not found at $LIVE"; exit 1; }
id branchdash >/dev/null 2>&1 || useradd --system --home-dir "$ST" --shell /usr/sbin/nologin branchdash
mkdir -p "$ST" /etc/kamelizer
for f in app.py db.py alerts.py index.html kamelizer-logo.webp backup_tool.py; do install -o branchdash -g branchdash -m 0640 "$SRC/$f" "$ST/$f"; done
# Replace staging data only on first run, --refresh, or explicit --database.
if [[ ! -f "$ST/internet_dashboard.db" || "$REFRESH" == "1" || -n "$SOURCE_DB" ]]; then
  if systemctl is-active --quiet "$SERVICE"; then systemctl stop "$SERVICE"; fi
  rm -f "$ST/internet_dashboard.db"*
  if [[ -n "$SOURCE_DB" ]]; then
    install -o branchdash -g branchdash -m 0640 "$SOURCE_DB" "$ST/internet_dashboard.db"
  else
    python3 - "$LIVE/internet_dashboard.db" "$ST/internet_dashboard.db" <<'PY'
import sqlite3,sys
s=sqlite3.connect(sys.argv[1],timeout=30); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()
PY
    chown branchdash:branchdash "$ST/internet_dashboard.db"
  fi
fi
[[ -f /etc/kamelizer/staging.env ]] || install -o root -g branchdash -m 0640 "$SRC/deploy/kamelizer.env.example" /etc/kamelizer/staging.env
cat > /etc/systemd/system/$SERVICE.service <<UNIT
[Unit]
Description=Kamelizer V2 STAGING
After=network.target
[Service]
User=branchdash
Group=branchdash
WorkingDirectory=$ST
Environment=KAMELIZER_PORT=8766
Environment=KAMELIZER_HOST=127.0.0.1
Environment=KAMELIZER_DISABLE_SCHEDULER=1
Environment=APP_HTTPS=0
EnvironmentFile=-/etc/kamelizer/staging.env
ExecStart=/usr/bin/python3 $ST/app.py
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$ST
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl enable --now "$SERVICE"; sleep 2
curl -fsS http://127.0.0.1:8766/healthz && echo " <- staging is up on 127.0.0.1:8766"
echo "Edit SMTP values in /etc/kamelizer/staging.env then: sudo systemctl restart $SERVICE"
