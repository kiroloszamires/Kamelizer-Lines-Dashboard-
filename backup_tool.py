#!/usr/bin/env python3
"""Kamelizer backup / restore.
  python3 backup_tool.py backup [dest_dir]        consistent online backup (safe while the app runs)
  python3 backup_tool.py restore <backup.db>      STOP the app first. Current DB is saved as pre_restore_*.db"""
import os, sys, sqlite3, shutil
from datetime import datetime
BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get('KAMELIZER_DB', os.path.join(BASE, 'internet_dashboard.db'))
REQUIRED = {'branches', 'lines', 'users'}

def backup(dest=None):
    dest = dest or os.path.join(os.path.dirname(DB), 'backups'); os.makedirs(dest, exist_ok=True)
    out = os.path.join(dest, 'kamelizer_backup_%s.db' % datetime.now().strftime('%Y%m%d_%H%M%S'))
    s = sqlite3.connect(DB); d = sqlite3.connect(out); s.backup(d); d.close(); s.close()
    print('Backup written:', out); return out

def check(path):
    c = sqlite3.connect(path)
    try:
        if c.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise SystemExit('ERROR: integrity check failed.')
        t = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not REQUIRED <= t: raise SystemExit('ERROR: this is not a Kamelizer database (missing %s).' % sorted(REQUIRED - t))
        if c.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0: raise SystemExit('ERROR: backup has no user accounts; refusing to restore.')
    finally: c.close()

def restore(src):
    check(src)
    if os.path.exists(DB):
        keep = os.path.join(os.path.dirname(DB), 'backups'); os.makedirs(keep, exist_ok=True)
        saved = os.path.join(keep, 'pre_restore_%s.db' % datetime.now().strftime('%Y%m%d_%H%M%S'))
        s = sqlite3.connect(DB); d = sqlite3.connect(saved); s.backup(d); d.close(); s.close(); print('Current DB saved as:', saved)
    for ext in ('-wal', '-shm'):
        if os.path.exists(DB + ext): os.remove(DB + ext)
    shutil.copyfile(src, DB); print('Restored from:', src)

if __name__ == '__main__':
    if len(sys.argv) >= 2 and sys.argv[1] == 'backup': backup(sys.argv[2] if len(sys.argv) > 2 else None)
    elif len(sys.argv) == 3 and sys.argv[1] == 'restore': restore(sys.argv[2])
    else: print(__doc__)
