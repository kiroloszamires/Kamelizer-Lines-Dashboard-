"""Kamelizer V2 - database layer: schema, safe migration from V1, helpers."""
import os, sqlite3, shutil, secrets, hashlib, time
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get('KAMELIZER_DB', os.path.join(BASE, 'internet_dashboard.db'))
PBKDF2_ITERATIONS = 260000
SCHEMA_VERSION = 2

def conn():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA journal_mode=WAL')
    return c

def password_digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), PBKDF2_ITERATIONS).hex()

def hash_new(password):
    salt = secrets.token_hex(16)
    return salt, password_digest(password, salt)

DEFAULT_SETTINGS = {
    'alerts_enabled': '1',
    'alert_days_before': '5',          # comma list, e.g. "5" or "5,1"
    'alert_send_hour': '8',            # local hour (Africa/Cairo) for the daily check
    'timezone': 'Africa/Cairo',
    'dashboard_url': '',               # e.g. https://34.x.x.x  (used for links in emails)
    'smtp_host': 'smtp.gmail.com',
    'smtp_port': '587',
    'smtp_security': 'starttls',       # starttls | ssl | none
    'smtp_user': '',                   # sender mailbox (NOT a personal employee mailbox)
    'mail_from': '',                   # e.g. alerts@company.com
    'mail_from_name': 'Kamelizer Alerts',
    'last_alert_run': '',
}

def _tables(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}

def _cols(c, t):
    return {r[1] for r in c.execute(f'PRAGMA table_info({t})')}

def backup_before_migration():
    """Copy the DB aside before any schema change touches it."""
    if not os.path.exists(DB) or os.path.getsize(DB) == 0:
        return None
    c = sqlite3.connect(DB)
    try:
        if 'branches' not in _tables(c):
            return None
        if c.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone() if 'settings' in _tables(c) else None:
            return None  # already on V2
    except sqlite3.Error:
        pass
    finally:
        c.close()
    d = os.path.join(os.path.dirname(DB), 'backups'); os.makedirs(d, exist_ok=True)
    dst = os.path.join(d, 'pre_v2_migration_%s.db' % datetime.now().strftime('%Y%m%d_%H%M%S'))
    src = sqlite3.connect(DB); out = sqlite3.connect(dst)
    src.backup(out); out.close(); src.close()
    return dst

def ensure_schema():
    backup_before_migration()
    c = conn()
    try:
        c.execute('BEGIN')
        t = _tables(c)
        # ---- base V1 tables (fresh install) ----
        c.execute('CREATE TABLE IF NOT EXISTS branches(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL)')
        c.execute('''CREATE TABLE IF NOT EXISTS lines(
            id INTEGER PRIMARY KEY AUTOINCREMENT, branch_id INTEGER NOT NULL REFERENCES branches(id),
            line_name TEXT, line_number TEXT, isp TEXT, connection_type TEXT, quota TEXT,
            renewal_date TEXT, monthly_amount REAL DEFAULT 0, notes TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Not set')''')
        c.execute('''CREATE TABLE IF NOT EXISTS expenses(
            id INTEGER PRIMARY KEY AUTOINCREMENT, line_id INTEGER NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
            paid_date TEXT NOT NULL, amount REAL NOT NULL, description TEXT DEFAULT '')''')
        if 'status' not in _cols(c, 'lines'):
            c.execute("ALTER TABLE lines ADD COLUMN status TEXT NOT NULL DEFAULT 'Not set'")

        # ---- branches: details + archive ----
        bc = _cols(c, 'branches')
        for col, ddl in [('address', "TEXT DEFAULT ''"), ('contact_name', "TEXT DEFAULT ''"),
                         ('contact_phone', "TEXT DEFAULT ''"), ('notes', "TEXT DEFAULT ''"),
                         ('archived_at', 'TEXT'), ('created_at', 'TEXT')]:
            if col not in bc: c.execute(f'ALTER TABLE branches ADD COLUMN {col} {ddl}')
        # ---- lines: archive ----
        if 'archived_at' not in _cols(c, 'lines'):
            c.execute('ALTER TABLE lines ADD COLUMN archived_at TEXT')

        # ---- settings ----
        c.execute('CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        for k, v in DEFAULT_SETTINGS.items():
            c.execute('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)', (k, v))

        # ---- users: V1 had role IN (manager, employee) and no email. Rebuild preserving hashes. ----
        if 'users' not in _tables(c):
            c.execute('''CREATE TABLE users(
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL CHECK(role IN ('super_admin','employee')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        elif 'email' not in _cols(c, 'users'):
            c.execute('ALTER TABLE users RENAME TO users_v1')
            c.execute('''CREATE TABLE users(
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL CHECK(role IN ('super_admin','employee')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
            c.execute('''INSERT INTO users(id,username,email,role,status,salt,password_hash,created_at)
                SELECT id,username,'',CASE role WHEN 'manager' THEN 'super_admin' ELSE 'employee' END,'active',salt,password_hash,created_at
                FROM users_v1''')
            c.execute('DROP TABLE users_v1')

        # ---- invoices ----
        c.execute('''CREATE TABLE IF NOT EXISTS invoices(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            line_id INTEGER NOT NULL REFERENCES lines(id) ON DELETE CASCADE,
            invoice_type TEXT NOT NULL CHECK(invoice_type IN ('internet','landline')),
            amount REAL NOT NULL DEFAULT 0,
            due_date TEXT,
            status TEXT NOT NULL DEFAULT 'unpaid' CHECK(status IN ('unpaid','paid')),
            paid_at TEXT,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(line_id, invoice_type))''')
        c.execute('CREATE INDEX IF NOT EXISTS idx_invoices_due ON invoices(due_date, status)')
        if 'invoice_id' not in _cols(c, 'expenses'):
            c.execute('ALTER TABLE expenses ADD COLUMN invoice_id INTEGER REFERENCES invoices(id) ON DELETE SET NULL')
        c.execute('CREATE INDEX IF NOT EXISTS idx_lines_branch ON lines(branch_id)')

        # ---- alert recipients ----
        c.execute('''CREATE TABLE IF NOT EXISTS alert_recipients(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            email TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        c.execute('CREATE UNIQUE INDEX IF NOT EXISTS uq_recipient_user ON alert_recipients(user_id) WHERE user_id IS NOT NULL')
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_recipient_email ON alert_recipients(lower(email)) WHERE user_id IS NULL")
        c.execute('''CREATE TABLE IF NOT EXISTS alert_recipient_branches(
            recipient_id INTEGER NOT NULL REFERENCES alert_recipients(id) ON DELETE CASCADE,
            branch_id INTEGER NOT NULL REFERENCES branches(id) ON DELETE CASCADE,
            PRIMARY KEY(recipient_id, branch_id))''')

        # ---- notification log ----
        c.execute('''CREATE TABLE IF NOT EXISTS notification_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            invoice_id INTEGER REFERENCES invoices(id) ON DELETE SET NULL,
            recipient_id INTEGER REFERENCES alert_recipients(id) ON DELETE SET NULL,
            recipient_email TEXT NOT NULL,
            branch_name TEXT, line_number TEXT, invoice_type TEXT,
            due_date TEXT NOT NULL, threshold_days INTEGER NOT NULL, days_remaining INTEGER,
            amount REAL,
            status TEXT NOT NULL CHECK(status IN ('sent','failed')),
            error TEXT, kind TEXT NOT NULL DEFAULT 'renewal',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        # A renewal alert for the same invoice cycle (due_date) + recipient + threshold can be SENT only once.
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_sent
            ON notification_logs(invoice_id, due_date, lower(recipient_email), threshold_days)
            WHERE status='sent' AND kind='renewal' """)
        c.execute('CREATE INDEX IF NOT EXISTS idx_notif_created ON notification_logs(created_at)')

        # ---- one-time data migration: line renewal/amount -> internet invoice ----
        done = c.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()
        if not done:
            c.execute('''INSERT OR IGNORE INTO invoices(line_id,invoice_type,amount,due_date,status)
                SELECT id,'internet',COALESCE(monthly_amount,0),NULLIF(renewal_date,''),'unpaid'
                FROM lines WHERE COALESCE(monthly_amount,0)>0 OR COALESCE(renewal_date,'')<>'' ''')
        c.execute("INSERT INTO settings(key,value) VALUES('schema_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(SCHEMA_VERSION),))
        c.commit()
    except Exception:
        c.rollback(); raise
    finally:
        c.close()

def get_settings():
    c = conn()
    try:
        return {r['key']: r['value'] for r in c.execute('SELECT key,value FROM settings')}
    finally:
        c.close()

def set_setting(c, k, v):
    c.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, str(v)))
