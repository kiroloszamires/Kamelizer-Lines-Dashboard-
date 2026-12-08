#!/usr/bin/env bash
# Kamelizer V2 - in-place upgrade of the EXISTING live server, with automatic rollback.
# DO NOT RUN until the V2 staging copy has been reviewed and approved.
# Usage:  sudo bash deploy/upgrade_production.sh
set -euo pipefail
APP_DIR="/opt/branch-internet-dashboard"
SERVICE="branch-internet-dashboard"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TS="$(date +%Y%m%d_%H%M%S)"
BK="$APP_DIR/backups/pre_v2_$TS"

[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
[[ -f "$APP_DIR/internet_dashboard.db" ]] || { echo "Live database not found in $APP_DIR"; exit 1; }
for f in app.py db.py alerts.py index.html kamelizer-logo.webp backup_tool.py; do [[ -f "$SRC/$f" ]] || { echo "Missing $f in package"; exit 1; }; done

echo "== 1. Backing up current code + database to $BK"
mkdir -p "$BK"
cp -a "$APP_DIR/app.py" "$APP_DIR/index.html" "$APP_DIR/kamelizer-logo.webp" "$BK/"
python3 - "$APP_DIR/internet_dashboard.db" "$BK/internet_dashboard.db" <<'PY'
import sqlite3,sys
s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()
PY
python3 -c "import sqlite3,sys;c=sqlite3.connect('$BK/internet_dashboard.db');assert c.execute('pragma integrity_check').fetchone()[0]=='ok';print('Backup verified. Users:',c.execute('select count(*) from users').fetchone()[0])"

rollback() {
  echo "!! Upgrade failed - rolling back to the previous version"
  systemctl stop "$SERVICE" || true
  cp -a "$BK/app.py" "$BK/index.html" "$BK/kamelizer-logo.webp" "$APP_DIR/"
  rm -f "$APP_DIR/db.py" "$APP_DIR/alerts.py" "$APP_DIR/internet_dashboard.db-wal" "$APP_DIR/internet_dashboard.db-shm"
  cp -a "$BK/internet_dashboard.db" "$APP_DIR/internet_dashboard.db"
  chown -R branchdash:branchdash "$APP_DIR"
  systemctl start "$SERVICE" || true
  echo "Rolled back. Previous version restored from $BK"
  exit 1
}

echo "== 2. Stopping service"
systemctl stop "$SERVICE"
trap rollback ERR

echo "== 3. Installing V2 files"
for f in app.py db.py alerts.py index.html kamelizer-logo.webp backup_tool.py; do
  install -o branchdash -g branchdash -m 0640 "$SRC/$f" "$APP_DIR/$f"
done

echo "== 4. Mail secrets file (never in code / DB)"
mkdir -p /etc/kamelizer
if [[ ! -f /etc/kamelizer/kamelizer.env ]]; then
  install -o root -g branchdash -m 0640 "$SRC/deploy/kamelizer.env.example" /etc/kamelizer/kamelizer.env
  echo "Created /etc/kamelizer/kamelizer.env - fill in the SMTP values, then: sudo systemctl restart $SERVICE"
fi
mkdir -p "/etc/systemd/system/$SERVICE.service.d"
cat > "/etc/systemd/system/$SERVICE.service.d/v2.conf" <<UNIT
[Service]
EnvironmentFile=-/etc/kamelizer/kamelizer.env
UNIT
systemctl daemon-reload

echo "== 5. Starting V2 (database migrates automatically; a pre-migration copy is also kept in $APP_DIR/backups)"
systemctl start "$SERVICE"
for i in $(seq 1 20); do
  if curl -fsS http://127.0.0.1:8765/healthz >/dev/null 2>&1; then OK=1; break; fi; sleep 1
done
[[ "${OK:-0}" == "1" ]] || rollback
python3 - "$APP_DIR/internet_dashboard.db" <<'PY' || rollback
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
assert c.execute("select count(*) from users where role='super_admin' and status='active'").fetchone()[0]>=1, 'no active Super Admin'
print('Migration check passed. Users:',c.execute('select count(*) from users').fetchone()[0],'Lines:',c.execute('select count(*) from lines').fetchone()[0],'Invoices:',c.execute('select count(*) from invoices').fetchone()[0])
PY
trap - ERR
echo "== Done. V2 is live. Rollback: sudo bash deploy/rollback_production.sh $BK"
