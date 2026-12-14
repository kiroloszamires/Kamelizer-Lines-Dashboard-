"""Kamelizer V2 - database layer: schema, safe migration from V1, helpers."""
import os, re, sqlite3, shutil, secrets, hashlib, time
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get('KAMELIZER_DB', os.path.join(BASE, 'internet_dashboard.db'))
PBKDF2_ITERATIONS = 260000
SCHEMA_VERSION = 10

def legacy_line_capacity(connection_type, quota, bandwidth_mbps):
    quota_text = str(quota or '').strip()
    normalized_type = re.sub(r'[\s_-]+', '', str(connection_type or '').strip().lower())
    if not re.match(r'^unlimited\b', quota_text, re.IGNORECASE) and normalized_type in {'adsl', 'ftth', '4g', 'vdsl'}:
        match = re.match(r'^([\d,.]+)\s*(?:gb|g)?$', quota_text, re.IGNORECASE)
        try: amount = float(match.group(1).replace(',', '')) if match else 0
        except ValueError: amount = 0
        return amount, 'GB'
    return float(bandwidth_mbps or 0), 'Mbps'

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
        if 'settings' in _tables(c):
            version = c.execute("SELECT value FROM settings WHERE key='schema_version'").fetchone()
            if version and int(version[0]) >= SCHEMA_VERSION:
                return None
    except sqlite3.Error:
        pass
    finally:
        c.close()
    d = os.path.join(os.path.dirname(DB), 'backups'); os.makedirs(d, exist_ok=True)
    dst = os.path.join(d, 'pre_schema_migration_%s.db' % datetime.now().strftime('%Y%m%d_%H%M%S'))
    src = sqlite3.connect(DB); out = sqlite3.connect(dst)
    src.backup(out); out.close(); src.close()
    return dst

def ensure_schema():
    backup_before_migration()
    c = conn()
    try:
        # The users table gains a role and access flags; rebuilding with FK checks
        # temporarily disabled preserves existing recipient references.
        c.execute('PRAGMA foreign_keys=OFF')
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
                role TEXT NOT NULL CHECK(role IN ('super_admin','employee','mobile_lines_manager')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                internet_access INTEGER NOT NULL DEFAULT 1 CHECK(internet_access IN (0,1)),
                mobile_access INTEGER NOT NULL DEFAULT 0 CHECK(mobile_access IN (0,1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        elif 'email' not in _cols(c, 'users'):
            c.execute('ALTER TABLE users RENAME TO users_v1')
            c.execute('''CREATE TABLE users(
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL CHECK(role IN ('super_admin','employee','mobile_lines_manager')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                internet_access INTEGER NOT NULL DEFAULT 1 CHECK(internet_access IN (0,1)),
                mobile_access INTEGER NOT NULL DEFAULT 0 CHECK(mobile_access IN (0,1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
            c.execute('''INSERT INTO users(id,username,email,role,status,salt,password_hash,internet_access,mobile_access,created_at)
                SELECT id,username,'',CASE role WHEN 'manager' THEN 'super_admin' ELSE 'employee' END,'active',salt,password_hash,1,
                       CASE WHEN role='manager' THEN 1 ELSE 0 END,created_at
                FROM users_v1''')
            c.execute('DROP TABLE users_v1')
        else:
            user_sql = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'").fetchone()[0]
            user_cols = _cols(c, 'users')
            if 'mobile_lines_manager' not in user_sql or not {'internet_access', 'mobile_access'}.issubset(user_cols):
                c.execute('''CREATE TABLE users_new(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL CHECK(role IN ('super_admin','employee','mobile_lines_manager')),
                    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                    salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                    internet_access INTEGER NOT NULL DEFAULT 1 CHECK(internet_access IN (0,1)),
                    mobile_access INTEGER NOT NULL DEFAULT 0 CHECK(mobile_access IN (0,1)),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
                internet_expr = 'internet_access' if 'internet_access' in user_cols else "CASE WHEN role='mobile_lines_manager' THEN 0 ELSE 1 END"
                mobile_expr = 'mobile_access' if 'mobile_access' in user_cols else "CASE WHEN role IN ('super_admin','mobile_lines_manager') THEN 1 ELSE 0 END"
                status_expr = 'status' if 'status' in user_cols else "'active'"
                created_expr = 'created_at' if 'created_at' in user_cols else 'CURRENT_TIMESTAMP'
                c.execute('''INSERT INTO users_new(id,username,email,role,status,salt,password_hash,internet_access,mobile_access,created_at)
                    SELECT id,username,email,role,%s,salt,password_hash,%s,%s,%s FROM users''' %
                    (status_expr, internet_expr, mobile_expr, created_expr))
                c.execute('DROP TABLE users')
                c.execute('ALTER TABLE users_new RENAME TO users')

        user_cols = _cols(c, 'users')
        added_internet_edit = 'internet_edit' not in user_cols
        added_mobile_edit = 'mobile_edit' not in user_cols
        if added_internet_edit:
            c.execute('ALTER TABLE users ADD COLUMN internet_edit INTEGER NOT NULL DEFAULT 0 CHECK(internet_edit IN (0,1))')
        if added_mobile_edit:
            c.execute('ALTER TABLE users ADD COLUMN mobile_edit INTEGER NOT NULL DEFAULT 0 CHECK(mobile_edit IN (0,1))')
        c.execute("UPDATE users SET internet_access=1,internet_edit=1,mobile_access=1,mobile_edit=1 WHERE role='super_admin'")
        if added_mobile_edit:
            c.execute("UPDATE users SET mobile_access=1,mobile_edit=1 WHERE role='mobile_lines_manager'")

        # ---- independent mobile branches and lines ----
        c.execute('''CREATE TABLE IF NOT EXISTS mobile_branches(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            address TEXT NOT NULL DEFAULT '',
            contact_name TEXT NOT NULL DEFAULT '',
            contact_phone TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            archived_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        mobile_lines_exist = 'mobile_lines' in _tables(c)
        if not mobile_lines_exist:
            c.execute('''CREATE TABLE mobile_lines(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                branch_id INTEGER NOT NULL REFERENCES mobile_branches(id) ON DELETE CASCADE,
                phone_number TEXT NOT NULL UNIQUE,
                provider TEXT NOT NULL DEFAULT '',
                subscription TEXT NOT NULL DEFAULT '',
                package_details TEXT NOT NULL DEFAULT '',
                package_cost REAL NOT NULL DEFAULT 0,
                recharge_amount REAL NOT NULL DEFAULT 0,
                renewal_date TEXT,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        else:
            mobile_fks = {r[2] for r in c.execute('PRAGMA foreign_key_list(mobile_lines)')}
            mobile_cols = _cols(c, 'mobile_lines')
            if 'branches' in mobile_fks:
                # Keep existing mobile lines attached to their old branch names only when needed.
                c.execute('''INSERT OR IGNORE INTO mobile_branches(id,name,address,contact_name,contact_phone,notes,archived_at,created_at)
                    SELECT DISTINCT b.id,b.name,COALESCE(b.address,''),COALESCE(b.contact_name,''),COALESCE(b.contact_phone,''),
                           COALESCE(b.notes,''),b.archived_at,COALESCE(b.created_at,CURRENT_TIMESTAMP)
                    FROM branches b JOIN mobile_lines m ON m.branch_id=b.id''')
                c.execute('''CREATE TABLE mobile_lines_new(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    branch_id INTEGER NOT NULL REFERENCES mobile_branches(id) ON DELETE CASCADE,
                    phone_number TEXT NOT NULL UNIQUE,
                    provider TEXT NOT NULL DEFAULT '',
                    subscription TEXT NOT NULL DEFAULT '',
                    package_details TEXT NOT NULL DEFAULT '',
                    package_cost REAL NOT NULL DEFAULT 0,
                    recharge_amount REAL NOT NULL DEFAULT 0,
                    renewal_date TEXT,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
                provider_expr = 'provider' if 'provider' in mobile_cols else "''"
                c.execute(f'''INSERT INTO mobile_lines_new(id,branch_id,phone_number,provider,subscription,package_details,
                              package_cost,recharge_amount,renewal_date,notes,created_at,updated_at)
                              SELECT id,branch_id,phone_number,{provider_expr},subscription,package_details,
                                     package_cost,recharge_amount,renewal_date,notes,created_at,updated_at
                              FROM mobile_lines''')
                c.execute('DROP TABLE mobile_lines')
                c.execute('ALTER TABLE mobile_lines_new RENAME TO mobile_lines')
            elif 'provider' not in mobile_cols:
                c.execute("ALTER TABLE mobile_lines ADD COLUMN provider TEXT NOT NULL DEFAULT ''")
        c.execute('CREATE INDEX IF NOT EXISTS idx_mobile_lines_branch ON mobile_lines(branch_id)')
        # ---- name of the person who holds each mobile number ----
        if 'holder_name' not in _cols(c, 'mobile_lines'):
            c.execute("ALTER TABLE mobile_lines ADD COLUMN holder_name TEXT NOT NULL DEFAULT ''")
        # ---- audit trail of voided / refunded invoices (Super Admin only) ----
        c.execute('''CREATE TABLE IF NOT EXISTS voided_invoices(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,              -- internet | landline | mobile
            original_id INTEGER,
            branch_name TEXT NOT NULL DEFAULT '',
            line_number TEXT NOT NULL DEFAULT '',
            provider TEXT NOT NULL DEFAULT '',
            amount REAL NOT NULL DEFAULT 0,
            due_date TEXT,
            status TEXT NOT NULL DEFAULT '',
            paid_at TEXT,
            notes TEXT NOT NULL DEFAULT '',
            refunded_amount REAL NOT NULL DEFAULT 0,
            void_reason TEXT NOT NULL DEFAULT '',
            voided_by TEXT NOT NULL DEFAULT '',
            voided_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')

        # ---- single measured internet line bandwidth ----
        line_cols = _cols(c, 'lines')
        for col in ('download_mbps', 'upload_mbps'):
            if col not in line_cols:
                c.execute(f'ALTER TABLE lines ADD COLUMN {col} REAL NOT NULL DEFAULT 0')
        if 'bandwidth_mbps' not in line_cols:
            # Existing directional values are intentionally not combined or copied.
            c.execute('ALTER TABLE lines ADD COLUMN bandwidth_mbps REAL NOT NULL DEFAULT 0')
        if 'capacity_value' not in line_cols:
            c.execute('ALTER TABLE lines ADD COLUMN capacity_value REAL NOT NULL DEFAULT 0')
        if 'capacity_unit' not in line_cols:
            c.execute("ALTER TABLE lines ADD COLUMN capacity_unit TEXT NOT NULL DEFAULT 'Mbps'")
        for line in c.execute('SELECT id,connection_type,quota,bandwidth_mbps FROM lines').fetchall():
            amount, unit = legacy_line_capacity(line['connection_type'], line['quota'], line['bandwidth_mbps'])
            c.execute('UPDATE lines SET capacity_value=?,capacity_unit=? WHERE id=?', (amount, unit, line['id']))

        # ---- independent mobile billing history ----
        c.execute('''CREATE TABLE IF NOT EXISTS mobile_invoices(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mobile_line_id INTEGER NOT NULL REFERENCES mobile_lines(id) ON DELETE CASCADE,
            amount REAL NOT NULL DEFAULT 0,
            due_date TEXT,
            status TEXT NOT NULL DEFAULT 'unpaid' CHECK(status IN ('unpaid','paid')),
            paid_at TEXT,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        c.execute('CREATE INDEX IF NOT EXISTS idx_mobile_invoices_due ON mobile_invoices(due_date,status)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_mobile_invoices_line ON mobile_invoices(mobile_line_id,id)')
        c.execute('''CREATE TABLE IF NOT EXISTS mobile_payments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mobile_line_id INTEGER NOT NULL REFERENCES mobile_lines(id) ON DELETE CASCADE,
            mobile_invoice_id INTEGER REFERENCES mobile_invoices(id) ON DELETE SET NULL,
            paid_date TEXT NOT NULL,
            amount REAL NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        c.execute('CREATE INDEX IF NOT EXISTS idx_mobile_payments_date ON mobile_payments(paid_date,id)')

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
        c.execute('''CREATE TABLE IF NOT EXISTS alert_recipient_mobile_branches(
            recipient_id INTEGER NOT NULL REFERENCES alert_recipients(id) ON DELETE CASCADE,
            mobile_branch_id INTEGER NOT NULL REFERENCES mobile_branches(id) ON DELETE CASCADE,
            PRIMARY KEY(recipient_id, mobile_branch_id))''')

        # ---- notification log ----
        c.execute('''CREATE TABLE IF NOT EXISTS notification_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            invoice_id INTEGER REFERENCES invoices(id) ON DELETE SET NULL,
            mobile_invoice_id INTEGER REFERENCES mobile_invoices(id) ON DELETE SET NULL,
            recipient_id INTEGER REFERENCES alert_recipients(id) ON DELETE SET NULL,
            recipient_email TEXT NOT NULL,
            branch_name TEXT, line_number TEXT, invoice_type TEXT,
            due_date TEXT NOT NULL, threshold_days INTEGER NOT NULL, days_remaining INTEGER,
            amount REAL,
            status TEXT NOT NULL CHECK(status IN ('sent','failed')),
            error TEXT, kind TEXT NOT NULL DEFAULT 'renewal',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
        if 'mobile_invoice_id' not in _cols(c, 'notification_logs'):
            c.execute('ALTER TABLE notification_logs ADD COLUMN mobile_invoice_id INTEGER REFERENCES mobile_invoices(id) ON DELETE SET NULL')
        # A renewal alert for the same invoice cycle (due_date) + recipient + threshold can be SENT only once.
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS uq_notification_sent
            ON notification_logs(invoice_id, due_date, lower(recipient_email), threshold_days)
            WHERE status='sent' AND kind='renewal' """)
        c.execute("""CREATE UNIQUE INDEX IF NOT EXISTS uq_mobile_notification_sent
            ON notification_logs(mobile_invoice_id, due_date, lower(recipient_email), threshold_days)
            WHERE status='sent' AND kind='mobile_renewal' """)
        c.execute('CREATE INDEX IF NOT EXISTS idx_notif_created ON notification_logs(created_at)')

        # ---- account invitations: invitations are owned by email, never by an account ID ----
        c.execute('''CREATE TABLE IF NOT EXISTS account_invitations(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            email TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')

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
        c.execute('PRAGMA foreign_keys=ON')
        c.close()

def get_settings():
    c = conn()
    try:
        return {r['key']: r['value'] for r in c.execute('SELECT key,value FROM settings')}
    finally:
        c.close()

def set_setting(c, k, v):
    c.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, str(v)))
