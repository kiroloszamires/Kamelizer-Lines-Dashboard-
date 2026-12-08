#!/usr/bin/env bash
# Kamelizer V2 STAGING on the same VM: separate folder, separate service, separate COPY of the live database.
# The live service and live database are never modified. Listens on 127.0.0.1:8766 only (not public).
# Usage: sudo bash deploy/staging.sh
# View it from your PC (Google Cloud SSH-in-browser is not enough; use gcloud):
#   gcloud compute ssh <VM_NAME> --zone us-central1-f -- -L 8766:127.0.0.1:8766
#   then open http://127.0.0.1:8766 in your browser.
set -euo pipefail
LIVE="/opt/branch-internet-dashboard"; ST="/opt/kamelizer-staging"; SERVICE="kamelizer-staging"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
[[ -f "$LIVE/internet_dashboard.db" ]] || { echo "Live DB not found at $LIVE"; exit 1; }
id branchdash >/dev/null 2>&1 || useradd --system --home-dir "$ST" --shell /usr/sbin/nologin branchdash
mkdir -p "$ST" /etc/kamelizer
for f in app.py db.py alerts.py index.html kamelizer-logo.webp backup_tool.py; do install -o branchdash -g branchdash -m 0640 "$SRC/$f" "$ST/$f"; done
# fresh consistent COPY of live data on every run (only if you pass --refresh, or first time)
if [[ ! -f "$ST/internet_dashboard.db" || "${1:-}" == "--refresh" ]]; then
  rm -f "$ST/internet_dashboard.db"*
  python3 - "$LIVE/internet_dashboard.db" "$ST/internet_dashboard.db" <<'PY'
import sqlite3,sys
s=sqlite3.connect(sys.argv[1],timeout=30); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()
PY
  chown branchdash:branchdash "$ST/internet_dashboard.db"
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
