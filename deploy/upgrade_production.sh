#!/usr/bin/env bash
# Kamelizer V2 - in-place upgrade of the EXISTING live server, with automatic rollback.
# DO NOT RUN until the V2 staging copy has been reviewed and approved.
# Usage:  sudo bash deploy/upgrade_production.sh
# Replace production data from a validated schema-v8 backup:
#   sudo bash deploy/upgrade_production.sh --database /path/to/kamelizer_backup_v8.db
set -euo pipefail
APP_DIR="/opt/branch-internet-dashboard"
SERVICE="branch-internet-dashboard"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TS="$(date +%Y%m%d_%H%M%S)"
BK="$APP_DIR/backups/pre_v2_$TS"
SOURCE_DB=""

[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
if [[ $# -gt 0 ]]; then
  [[ $# -eq 2 && "$1" == "--database" ]] || {
    echo "Usage: sudo bash $0 [--database <validated-schema-v8-backup.db>]"
    exit 1
  }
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
    print("Validated schema-v8 source. Users:",c.execute("SELECT COUNT(*) FROM users").fetchone()[0],
          "Lines:",c.execute("SELECT COUNT(*) FROM lines").fetchone()[0],
          "Invoices:",c.execute("SELECT COUNT(*) FROM invoices").fetchone()[0])
finally:
    c.close()
PY
fi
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
if [[ -n "$SOURCE_DB" ]]; then
  install -m 0600 "$SOURCE_DB" "$BK/imported_source_database.db"
  python3 - "$BK/imported_source_database.db" <<'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1])
try:
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "staged source database integrity check failed"
    assert not c.execute("PRAGMA foreign_key_check").fetchall(), "staged source database has foreign-key violations"
    assert c.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()[0] == "8", "staged source database schema changed"
finally:
    c.close()
PY
  echo "Imported source database retained in $BK/imported_source_database.db"
fi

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

if [[ -n "$SOURCE_DB" ]]; then
  echo "== 3. Replacing production database with the validated source backup"
  install -o branchdash -g branchdash -m 0640 "$BK/imported_source_database.db" "$APP_DIR/internet_dashboard.db"
  rm -f "$APP_DIR/internet_dashboard.db-wal" "$APP_DIR/internet_dashboard.db-shm"
fi

echo "== 4. Installing V2 files"
for f in app.py db.py alerts.py index.html kamelizer-logo.webp backup_tool.py; do
  install -o branchdash -g branchdash -m 0640 "$SRC/$f" "$APP_DIR/$f"
done

echo "== 5. Mail secrets file (never in code / DB)"
mkdir -p /etc/kamelizer
if [[ ! -f /etc/kamelizer/kamelizer.env ]]; then
  install -o root -g branchdash -m 0640 "$SRC/deploy/kamelizer.env.example" /etc/kamelizer/kamelizer.env
  echo "Created /etc/kamelizer/kamelizer.env - fill in the SMTP values, then: sudo systemctl restart $SERVICE"
fi
mkdir -p "/etc/systemd/system/$SERVICE.service.d"
cat > "/etc/systemd/system/$SERVICE.service.d/v2.conf" <<UNIT
[Service]
EnvironmentFile=-/etc/kamelizer/kamelizer.env
Environment=APP_HTTPS=1
UNIT
systemctl daemon-reload

echo "== 6. Starting V2 (database migrates automatically; a pre-migration copy is also kept in $APP_DIR/backups)"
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
