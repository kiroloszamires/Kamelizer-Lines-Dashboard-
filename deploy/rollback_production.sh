#!/usr/bin/env bash
# Return the live server to the pre-V2 version.  Usage: sudo bash deploy/rollback_production.sh /opt/branch-internet-dashboard/backups/pre_v2_YYYYMMDD_HHMMSS
# WARNING: the database goes back to its state at upgrade time; data entered after the upgrade is lost.
# (A copy of the current V2 database is saved first as v2_before_rollback_*.db).
set -euo pipefail
APP_DIR="/opt/branch-internet-dashboard"; SERVICE="branch-internet-dashboard"; BK="${1:-}"
[[ $EUID -eq 0 ]] || { echo "Run with sudo."; exit 1; }
[[ -n "$BK" && -f "$BK/app.py" && -f "$BK/internet_dashboard.db" ]] || { echo "Usage: sudo bash $0 <backup folder>"; exit 1; }
systemctl stop "$SERVICE"
mkdir -p "$APP_DIR/backups"
python3 - "$APP_DIR/internet_dashboard.db" "$APP_DIR/backups/v2_before_rollback_$(date +%Y%m%d_%H%M%S).db" <<'PY'
import sqlite3,sys
s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()
PY
cp -a "$BK/app.py" "$BK/index.html" "$BK/kamelizer-logo.webp" "$APP_DIR/"
rm -f "$APP_DIR/db.py" "$APP_DIR/alerts.py" "$APP_DIR/backup_tool.py" "$APP_DIR/internet_dashboard.db-wal" "$APP_DIR/internet_dashboard.db-shm"
cp -a "$BK/internet_dashboard.db" "$APP_DIR/internet_dashboard.db"
rm -f "/etc/systemd/system/$SERVICE.service.d/v2.conf"; systemctl daemon-reload
chown -R branchdash:branchdash "$APP_DIR"
systemctl start "$SERVICE"; sleep 2; systemctl is-active "$SERVICE" && echo "Rolled back to the previous version."
