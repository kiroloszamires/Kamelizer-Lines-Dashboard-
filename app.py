"""Kamelizer V2 - Network Dashboard server (stdlib + SQLite).
Roles: super_admin (full control) / employee (view only). Every write is enforced here, server-side."""
import json, os, re, sqlite3, secrets, hmac, time, base64, tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from http.cookies import SimpleCookie
from datetime import datetime, date, timedelta
import db, alerts

BASE = db.BASE
SESSION_COOKIE = 'branch_network_session'
SESSIONS = {}            # token -> {'id':user_id, 'exp':ts}
FAILED_LOGINS = {}       # username -> [timestamps]
EMAIL_RE = re.compile(r'^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$')
DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
LINE_STATUSES = {'Open', 'Suspended', 'Closed', 'Not set'}
INVOICE_TYPES = {'internet', 'landline'}
MAX_BODY = 1_000_000

class ApiError(Exception):
    def __init__(self, msg, status=400): super().__init__(msg); self.status = status

def s(v): return str(v if v is not None else '').strip()
def need_date(v, required=False):
    v = s(v)
    if not v:
        if required: raise ApiError('A date is required.')
        return ''
    if not DATE_RE.match(v): raise ApiError('Dates must be in YYYY-MM-DD format.')
    try: datetime.strptime(v, '%Y-%m-%d')
    except ValueError: raise ApiError('Invalid date.')
    return v
def need_amount(v):
    try: a = float(v or 0)
    except (TypeError, ValueError): raise ApiError('Amount must be a number.')
    if a < 0 or a != a or a > 1e9: raise ApiError('Amount must be zero or a positive number.')
    return a
def need_email(v, required=True):
    v = s(v).lower()
    if not v:
        if required: raise ApiError('Email is required.')
        return ''
    if not EMAIL_RE.match(v) or len(v) > 254: raise ApiError('Please enter a valid email address.')
    return v

# ---- HTML (logo injected once) ----
with open(os.path.join(BASE, 'index.html'), 'r', encoding='utf-8') as _f: HTML = _f.read()
with open(os.path.join(BASE, 'kamelizer-logo.webp'), 'rb') as _f:
    HTML = HTML.replace('__KAMELIZER_LOGO__', 'data:image/webp;base64,' + base64.b64encode(_f.read()).decode('ascii'))

def public_user(r): return {'id': r['id'], 'username': r['username'], 'email': r['email'], 'role': r['role'], 'status': r['status']}

def payload(h):
    n = int(h.headers.get('Content-Length', '0') or 0)
    if n > MAX_BODY: raise ApiError('Request too large.', 413)
    try: d = json.loads(h.rfile.read(n) or b'{}')
    except ValueError: raise ApiError('Invalid JSON.')
    if not isinstance(d, dict): raise ApiError('Invalid request body.')
    return d

def send(h, data, status=200, typ='application/json; charset=utf-8', cookie=None, headers=None):
    b = data if isinstance(data, bytes) else (json.dumps(data, ensure_ascii=False).encode() if typ.startswith('application/json') else data.encode())
    h.send_response(status); h.send_header('Content-Type', typ); h.send_header('Content-Length', str(len(b)))
    h.send_header('Cache-Control', 'no-store'); h.send_header('X-Content-Type-Options', 'nosniff'); h.send_header('X-Frame-Options', 'DENY')
    h.send_header('Referrer-Policy', 'same-origin')
    if cookie: h.send_header('Set-Cookie', cookie)
    for k, v in (headers or {}).items(): h.send_header(k, v)
    h.end_headers(); h.wfile.write(b)

def session_cookie(token, max_age=28800):
    secure = '; Secure' if os.environ.get('APP_HTTPS') == '1' else ''
    return f'{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}'

def drop_sessions_for(uid):
    for t in [t for t, v in SESSIONS.items() if v['id'] == uid]: SESSIONS.pop(t, None)

def active_admins(c, excluding=None):
    q = "SELECT COUNT(*) FROM users WHERE role='super_admin' AND status='active'"
    a = []
    if excluding: q += ' AND id<>?'; a.append(excluding)
    return c.execute(q, a).fetchone()[0]

# ------------------------------------------------------------------ handlers (POST, super_admin only)
def h_branch_save(c, u, d):
    name = s(d.get('name'))
    if not name: raise ApiError('Branch name is required.')
    f = (name, s(d.get('address')), s(d.get('contact_name')), s(d.get('contact_phone')), s(d.get('notes')))
    try:
        if d.get('id'):
            if c.execute('UPDATE branches SET name=?,address=?,contact_name=?,contact_phone=?,notes=? WHERE id=?', f + (int(d['id']),)).rowcount == 0:
                raise ApiError('Branch not found.', 404)
            return {'id': int(d['id'])}
        cur = c.execute("INSERT INTO branches(name,address,contact_name,contact_phone,notes,created_at) VALUES(?,?,?,?,?,datetime('now'))", f)
        return {'id': cur.lastrowid}
    except sqlite3.IntegrityError: raise ApiError('A branch with this name already exists.', 409)

def h_branch_archive(c, u, d):
    bid = int(d.get('id') or 0); arch = bool(d.get('archived', True))
    if c.execute("UPDATE branches SET archived_at=? WHERE id=?", (datetime.now().strftime('%Y-%m-%d %H:%M') if arch else None, bid)).rowcount == 0:
        raise ApiError('Branch not found.', 404)
    return {}

def h_branch_delete(c, u, d):
    bid = int(d.get('id') or 0)
    if not d.get('confirm'): raise ApiError('Deletion must be confirmed.')
    if not c.execute('SELECT 1 FROM branches WHERE id=?', (bid,)).fetchone(): raise ApiError('Branch not found.', 404)
    n = c.execute('SELECT COUNT(*) FROM lines WHERE branch_id=?', (bid,)).fetchone()[0]
    c.execute('DELETE FROM lines WHERE branch_id=?', (bid,))   # cascades invoices + payments
    c.execute('DELETE FROM branches WHERE id=?', (bid,))
    return {'deleted_lines': n}

SERVICE_SETS = {'internet': {'internet'}, 'landline': {'landline'}, 'both': {'internet', 'landline'}}

def apply_services(c, lid, d):
    """Create/update/remove the Internet and Landline invoices of a line in the same transaction as the line itself.
    Only runs when the request carries `services` (internet | landline | both). Each invoice has its own amount and renewal date."""
    if 'services' not in d: return
    sv = s(d.get('services')).lower()
    if sv not in SERVICE_SETS: raise ApiError('Choose the line services: Internet, Landline, or both.')
    want = SERVICE_SETS[sv]
    for t in sorted(want):
        sub = d.get(t) or {}
        if not isinstance(sub, dict): raise ApiError('Invalid %s invoice data.' % t)
        amt = need_amount(sub.get('amount')); due = need_date(sub.get('due_date')) or None
        old = c.execute('SELECT id FROM invoices WHERE line_id=? AND invoice_type=?', (lid, t)).fetchone()
        if old:
            c.execute("UPDATE invoices SET amount=?,due_date=?,updated_at=datetime('now') WHERE id=?", (amt, due, old['id']))
        else:
            c.execute("INSERT INTO invoices(line_id,invoice_type,amount,due_date,status) VALUES(?,?,?,?,'unpaid')", (lid, t, amt, due))
    for t in sorted(INVOICE_TYPES - want):
        old = c.execute('SELECT id FROM invoices WHERE line_id=? AND invoice_type=?', (lid, t)).fetchone()
        if old:
            if not d.get('confirm_remove'): raise ApiError('This line already has a %s invoice. Confirm its removal to continue.' % t, 409)
            c.execute('DELETE FROM invoices WHERE id=?', (old['id'],))

def h_line_save(c, u, d):
    bid = int(d.get('branch_id') or 0)
    b = c.execute('SELECT id,archived_at FROM branches WHERE id=?', (bid,)).fetchone()
    if not b: raise ApiError('Please choose a valid branch.')
    st = s(d.get('status')) or 'Not set'
    if st not in LINE_STATUSES: raise ApiError('Invalid line status.')
    v = (bid, s(d.get('line_name')), s(d.get('line_number')), s(d.get('isp')), s(d.get('connection_type')), s(d.get('quota')), s(d.get('notes')), st)
    if d.get('id'):
        lid = int(d['id'])
        if c.execute('UPDATE lines SET branch_id=?,line_name=?,line_number=?,isp=?,connection_type=?,quota=?,notes=?,status=? WHERE id=?', v + (lid,)).rowcount == 0:
            raise ApiError('Line not found.', 404)
    else:
        lid = c.execute('INSERT INTO lines(branch_id,line_name,line_number,isp,connection_type,quota,notes,status) VALUES(?,?,?,?,?,?,?,?)', v).lastrowid
    apply_services(c, lid, d)
    return {'id': lid}

def h_line_archive(c, u, d):
    arch = bool(d.get('archived', True))
    if c.execute('UPDATE lines SET archived_at=? WHERE id=?', (datetime.now().strftime('%Y-%m-%d %H:%M') if arch else None, int(d.get('id') or 0))).rowcount == 0:
        raise ApiError('Line not found.', 404)
    return {}

def h_line_delete(c, u, d):
    if not d.get('confirm'): raise ApiError('Deletion must be confirmed.')
    if c.execute('DELETE FROM lines WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0: raise ApiError('Line not found.', 404)
    return {}

def h_invoice_save(c, u, d):
    t = s(d.get('invoice_type')).lower()
    if t not in INVOICE_TYPES: raise ApiError('Invoice type must be Internet or Landline.')
    lid = int(d.get('line_id') or 0)
    if not c.execute('SELECT 1 FROM lines WHERE id=?', (lid,)).fetchone(): raise ApiError('Line not found.', 404)
    amt = need_amount(d.get('amount')); due = need_date(d.get('due_date')); notes = s(d.get('notes'))
    st = s(d.get('status')).lower() or 'unpaid'
    if st not in ('unpaid', 'paid'): raise ApiError('Invalid payment status.')
    paid_at = datetime.now().strftime('%Y-%m-%d') if st == 'paid' else None
    try:
        if d.get('id'):
            old = c.execute('SELECT * FROM invoices WHERE id=?', (int(d['id']),)).fetchone()
            if not old: raise ApiError('Invoice not found.', 404)
            if old['line_id'] != lid or old['invoice_type'] != t: raise ApiError('An invoice cannot be moved to another line or type. Delete and recreate it instead.')
            if old['status'] == 'paid' and st == 'paid': paid_at = old['paid_at']
            c.execute("UPDATE invoices SET amount=?,due_date=?,status=?,paid_at=?,notes=?,updated_at=datetime('now') WHERE id=?", (amt, due or None, st, paid_at, notes, old['id']))
            return {'id': old['id']}
        cur = c.execute('INSERT INTO invoices(line_id,invoice_type,amount,due_date,status,paid_at,notes) VALUES(?,?,?,?,?,?,?)', (lid, t, amt, due or None, st, paid_at, notes))
        return {'id': cur.lastrowid}
    except sqlite3.IntegrityError: raise ApiError('This line already has an %s invoice.' % t, 409)

def h_invoice_status(c, u, d):
    st = s(d.get('status')).lower()
    if st not in ('unpaid', 'paid'): raise ApiError('Invalid payment status.')
    inv = c.execute('SELECT * FROM invoices WHERE id=?', (int(d.get('id') or 0),)).fetchone()
    if not inv: raise ApiError('Invoice not found.', 404)
    c.execute("UPDATE invoices SET status=?,paid_at=?,updated_at=datetime('now') WHERE id=?", (st, datetime.now().strftime('%Y-%m-%d') if st == 'paid' else None, inv['id']))
    if st == 'paid' and d.get('record_payment') and inv['amount'] > 0 and inv['status'] != 'paid':
        c.execute('INSERT INTO expenses(line_id,paid_date,amount,description,invoice_id) VALUES(?,?,?,?,?)',
                  (inv['line_id'], datetime.now().strftime('%Y-%m-%d'), inv['amount'], '%s invoice' % inv['invoice_type'].title(), inv['id']))
    return {}

def h_invoice_renew(c, u, d):
    """Start the next billing cycle: new due date, back to unpaid. Only this invoice changes."""
    inv = c.execute('SELECT * FROM invoices WHERE id=?', (int(d.get('id') or 0),)).fetchone()
    if not inv: raise ApiError('Invoice not found.', 404)
    nd = need_date(d.get('due_date'))
    if not nd:
        if not inv['due_date']: raise ApiError('Choose the next renewal date.')
        cur = datetime.strptime(inv['due_date'], '%Y-%m-%d').date()
        m = cur.month % 12 + 1; y = cur.year + (1 if cur.month == 12 else 0)
        import calendar
        nd = date(y, m, min(cur.day, calendar.monthrange(y, m)[1])).isoformat()
    c.execute("UPDATE invoices SET due_date=?,status='unpaid',paid_at=NULL,updated_at=datetime('now') WHERE id=?", (nd, inv['id']))
    return {'due_date': nd}

def h_invoice_delete(c, u, d):
    if c.execute('DELETE FROM invoices WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0: raise ApiError('Invoice not found.', 404)
    return {}

def h_expense_save(c, u, d):
    amt = need_amount(d.get('amount')); paid = need_date(d.get('paid_date'), True)
    if amt <= 0: raise ApiError('A valid date and amount are required.')
    lid = int(d.get('line_id') or 0)
    if not c.execute('SELECT 1 FROM lines WHERE id=?', (lid,)).fetchone(): raise ApiError('Line not found.', 404)
    c.execute('INSERT INTO expenses(line_id,paid_date,amount,description) VALUES(?,?,?,?)', (lid, paid, amt, s(d.get('description'))))
    return {}

def h_user_save(c, u, d):
    username = s(d.get('username')).lower(); email = need_email(d.get('email'))
    role = s(d.get('role') or 'employee').lower(); status = s(d.get('status') or 'active').lower()
    if role not in ('super_admin', 'employee'): raise ApiError('Role must be Super Admin or Employee.')
    if status not in ('active', 'disabled'): raise ApiError('Invalid account status.')
    if len(username) < 3 or not re.match(r'^[a-z0-9._\-]+$', username): raise ApiError('Username: at least 3 characters (letters, numbers, . _ -).')
    try:
        if d.get('id'):
            uid = int(d['id']); old = c.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
            if not old: raise ApiError('User not found.', 404)
            if old['role'] == 'super_admin' and old['status'] == 'active' and (role != 'super_admin' or status != 'active') and active_admins(c, uid) == 0:
                raise ApiError('You cannot demote or disable the last active Super Admin.')
            if uid == u['id'] and (role != 'super_admin' or status != 'active'): raise ApiError('You cannot demote or disable your own account.')
            c.execute('UPDATE users SET username=?,email=?,role=?,status=? WHERE id=?', (username, email, role, status, uid))
            if old['role'] != role or status != 'active' or old['username'] != username: drop_sessions_for(uid)
            return {'id': uid}
        pw = str(d.get('password') or '')
        if len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
        salt, dig = db.hash_new(pw)
        cur = c.execute('INSERT INTO users(username,email,role,status,salt,password_hash) VALUES(?,?,?,?,?,?)', (username, email, role, status, salt, dig))
        return {'id': cur.lastrowid}
    except sqlite3.IntegrityError: raise ApiError('This username already exists.', 409)

def h_user_password(c, u, d):
    pw = str(d.get('password') or '')
    if len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
    uid = int(d.get('id') or 0)
    if not c.execute('SELECT 1 FROM users WHERE id=?', (uid,)).fetchone(): raise ApiError('User not found.', 404)
    salt, dig = db.hash_new(pw)
    c.execute('UPDATE users SET salt=?,password_hash=? WHERE id=?', (salt, dig, uid))
    if uid != u['id']: drop_sessions_for(uid)
    return {}

def h_user_delete(c, u, d):
    uid = int(d.get('id') or 0)
    old = c.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not old: raise ApiError('User not found.', 404)
    if uid == u['id']: raise ApiError('You cannot delete your own account.')
    if old['role'] == 'super_admin' and old['status'] == 'active' and active_admins(c, uid) == 0:
        raise ApiError('You cannot delete the last active Super Admin.')
    c.execute('DELETE FROM users WHERE id=?', (uid,)); drop_sessions_for(uid)
    return {}

def h_settings_save(c, u, d):
    out = {}
    if 'alerts_enabled' in d: out['alerts_enabled'] = '1' if d['alerts_enabled'] in (True, 1, '1', 'true') else '0'
    if 'alert_days_before' in d:
        th = alerts.parse_thresholds(d['alert_days_before'])
        if not th: raise ApiError('Enter at least one number of days (for example 5, or 5,2,1).')
        out['alert_days_before'] = ','.join(str(x) for x in sorted(th, reverse=True))
    if 'alert_send_hour' in d:
        try: h = int(d['alert_send_hour'])
        except (TypeError, ValueError): raise ApiError('Send hour must be 0–23.')
        if not 0 <= h <= 23: raise ApiError('Send hour must be 0–23.')
        out['alert_send_hour'] = str(h)
    if 'dashboard_url' in d:
        url = s(d['dashboard_url']).rstrip('/')
        if url and not re.match(r'^https?://[^\s]+$', url): raise ApiError('Dashboard URL must start with http:// or https://')
        out['dashboard_url'] = url
    if 'smtp_host' in d: out['smtp_host'] = s(d['smtp_host'])
    if 'smtp_port' in d:
        try: p = int(d['smtp_port'])
        except (TypeError, ValueError): raise ApiError('SMTP port must be a number.')
        if not 1 <= p <= 65535: raise ApiError('SMTP port must be between 1 and 65535.')
        out['smtp_port'] = str(p)
    if 'smtp_security' in d:
        if s(d['smtp_security']) not in ('starttls', 'ssl', 'none'): raise ApiError('Invalid SMTP security mode.')
        out['smtp_security'] = s(d['smtp_security'])
    if 'smtp_user' in d: out['smtp_user'] = need_email(d['smtp_user'], False)
    if 'mail_from' in d: out['mail_from'] = need_email(d['mail_from'], False)
    if 'mail_from_name' in d: out['mail_from_name'] = s(d['mail_from_name'])[:80] or 'Kamelizer Alerts'
    for k, v in out.items(): db.set_setting(c, k, v)
    return {}

def h_recipient_save(c, u, d):
    uid = d.get('user_id'); enabled = 1 if d.get('enabled', True) else 0
    name = s(d.get('display_name'))
    branch_ids = sorted({int(x) for x in (d.get('branch_ids') or [])})
    for b in branch_ids:
        if not c.execute('SELECT 1 FROM branches WHERE id=?', (b,)).fetchone(): raise ApiError('Unknown branch selected.')
    try:
        if d.get('id'):
            rid = int(d['id']); old = c.execute('SELECT * FROM alert_recipients WHERE id=?', (rid,)).fetchone()
            if not old: raise ApiError('Recipient not found.', 404)
            email = old['email'] if old['user_id'] else need_email(d.get('email'))
            c.execute('UPDATE alert_recipients SET email=?,display_name=?,enabled=? WHERE id=?', (email, name, enabled, rid))
        else:
            if uid:
                usr = c.execute('SELECT * FROM users WHERE id=?', (int(uid),)).fetchone()
                if not usr: raise ApiError('User not found.', 404)
                if not usr['email']: raise ApiError('This user has no email yet. Add an email to the user first.')
                cur = c.execute('INSERT INTO alert_recipients(user_id,email,display_name,enabled) VALUES(?,?,?,?)', (usr['id'], '', name or usr['username'], enabled))
            else:
                email = need_email(d.get('email'))
                cur = c.execute('INSERT INTO alert_recipients(user_id,email,display_name,enabled) VALUES(NULL,?,?,?)', (email, name or email, enabled))
            rid = cur.lastrowid
        c.execute('DELETE FROM alert_recipient_branches WHERE recipient_id=?', (rid,))
        c.executemany('INSERT INTO alert_recipient_branches(recipient_id,branch_id) VALUES(?,?)', [(rid, b) for b in branch_ids])
        return {'id': rid}
    except sqlite3.IntegrityError: raise ApiError('This user / email is already a recipient.', 409)

def h_recipient_delete(c, u, d):
    if c.execute('DELETE FROM alert_recipients WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0: raise ApiError('Recipient not found.', 404)
    return {}

POST_ROUTES = {
    '/api/branches': h_branch_save, '/api/branches/archive': h_branch_archive, '/api/branches/delete': h_branch_delete,
    '/api/lines': h_line_save, '/api/lines/archive': h_line_archive, '/api/lines/delete': h_line_delete,
    '/api/invoices': h_invoice_save, '/api/invoices/status': h_invoice_status, '/api/invoices/renew': h_invoice_renew, '/api/invoices/delete': h_invoice_delete,
    '/api/expenses': h_expense_save,
    '/api/users': h_user_save, '/api/users/password': h_user_password, '/api/users/delete': h_user_delete,
    '/api/settings': h_settings_save,
    '/api/recipients': h_recipient_save, '/api/recipients/delete': h_recipient_delete,
}

class Handler(BaseHTTPRequestHandler):
    server_version = 'Kamelizer'
    def log_message(self, *a): pass

    def current_user(self):
        jar = SimpleCookie(); jar.load(self.headers.get('Cookie', ''))
        m = jar.get(SESSION_COOKIE)
        if not m: return None
        ses = SESSIONS.get(m.value)
        if not ses: return None
        if ses['exp'] < time.time(): SESSIONS.pop(m.value, None); return None
        c = db.conn()
        try: r = c.execute('SELECT * FROM users WHERE id=?', (ses['id'],)).fetchone()
        finally: c.close()
        if not r or r['status'] != 'active': SESSIONS.pop(m.value, None); return None
        return public_user(r)   # role is always re-read from the DB: demotion applies immediately

    def need_user(self):
        u = self.current_user()
        if not u: raise ApiError('Please sign in again.', 401)
        return u
    def need_admin(self):
        u = self.need_user()
        if u['role'] != 'super_admin': raise ApiError('Employee accounts have view-only access.', 403)
        return u

    def do_GET(self):
        try: self.route_get(urlparse(self.path).path)
        except ApiError as e: send(self, {'error': str(e)}, e.status)
        except Exception as e: send(self, {'error': 'Server error: %s' % e}, 500)

    def route_get(self, path):
        if path == '/': return send(self, HTML, typ='text/html; charset=utf-8')
        if path == '/healthz': return send(self, {'ok': True})
        c = db.conn()
        try:
            if path == '/api/session':
                n = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
                return send(self, {'setup_required': n == 0, 'authenticated': bool(self.current_user()), 'user': self.current_user(), 'version': '2.0'})
            u = self.need_user()
            if path == '/api/data':
                R = lambda q, *a: [dict(r) for r in c.execute(q, a)]
                return send(self, {
                    'branches': R('SELECT * FROM branches ORDER BY (archived_at IS NOT NULL),name'),
                    'lines': R('''SELECT l.id,l.branch_id,l.line_name,l.line_number,l.isp,l.connection_type,l.quota,l.notes,l.status,l.archived_at,b.name branch
                                  FROM lines l JOIN branches b ON b.id=l.branch_id ORDER BY b.name,l.id'''),
                    'invoices': R('SELECT * FROM invoices ORDER BY invoice_type,id'),
                    'payments': R('''SELECT e.*,b.name branch,l.line_name,l.line_number,l.isp FROM expenses e JOIN lines l ON l.id=e.line_id
                                     JOIN branches b ON b.id=l.branch_id ORDER BY paid_date DESC,e.id DESC'''),
                    'today': alerts.local_now(db.get_settings().get('timezone', 'Africa/Cairo')).strftime('%Y-%m-%d'),
                })
            u = self.need_admin()   # everything below is administration
            if path == '/api/users':
                return send(self, {'users': [dict(r) for r in c.execute('SELECT id,username,email,role,status,created_at FROM users ORDER BY (role<>\'super_admin\'),username')]})
            if path == '/api/settings':
                st = db.get_settings()
                keep = ('alerts_enabled', 'alert_days_before', 'alert_send_hour', 'dashboard_url', 'smtp_host', 'smtp_port', 'smtp_security', 'smtp_user', 'mail_from', 'mail_from_name', 'last_alert_run')
                return send(self, {'settings': {k: st.get(k, '') for k in keep}, 'mail': alerts.mail_status(st)})
            if path == '/api/recipients':
                recs = []
                for r in c.execute('''SELECT ar.id,ar.user_id,ar.display_name,ar.enabled,COALESCE(NULLIF(u.email,''),ar.email) email,u.username,u.status user_status
                                      FROM alert_recipients ar LEFT JOIN users u ON u.id=ar.user_id ORDER BY ar.display_name'''):
                    d = dict(r); d['branch_ids'] = [x[0] for x in c.execute('SELECT branch_id FROM alert_recipient_branches WHERE recipient_id=?', (r['id'],))]
                    recs.append(d)
                return send(self, {'recipients': recs})
            if path == '/api/notifications':
                return send(self, {'logs': [dict(r) for r in c.execute('SELECT * FROM notification_logs ORDER BY id DESC LIMIT 500')]})
            if path == '/api/backup':
                fd, tmp = tempfile.mkstemp(suffix='.db'); os.close(fd)
                out = sqlite3.connect(tmp); c.backup(out); out.close()
                with open(tmp, 'rb') as f: data = f.read()
                os.remove(tmp)
                return send(self, data, typ='application/octet-stream', headers={'Content-Disposition': 'attachment; filename="kamelizer_backup_%s.db"' % datetime.now().strftime('%Y%m%d_%H%M%S')})
            raise ApiError('Not found', 404)
        finally: c.close()

    def do_POST(self):
        path = urlparse(self.path).path
        c = None
        try:
            d = payload(self)
            if path == '/api/setup': return self.first_run_setup(d)
            if path == '/api/login': return self.login(d)
            if path == '/api/logout':
                jar = SimpleCookie(); jar.load(self.headers.get('Cookie', '')); m = jar.get(SESSION_COOKIE)
                if m: SESSIONS.pop(m.value, None)
                return send(self, {'ok': True}, cookie=session_cookie('', 0))
            user = self.need_admin()   # ALL remaining POSTs are write/administration actions -> Super Admin only
            if path == '/api/email/test':
                to = need_email(d.get('to')); st = db.get_settings()
                it = {'invoice_id': None, 'recipient_id': None, 'email': to, 'branch_name': '—', 'line_number': '—', 'invoice_type': 'test',
                      'due_date': datetime.now().strftime('%Y-%m-%d'), 'threshold': 0, 'days_remaining': 0, 'amount': 0}
                c = db.conn()
                try:
                    alerts.send_mail(st, to, 'Kamelizer – Test Email', 'This is a test email from Kamelizer.\nIf you can read this, email alerts are working.',
                                     '<p>This is a test email from <b>Kamelizer</b>.<br>If you can read this, email alerts are working.</p>')
                    alerts.log_attempt(c, it, 'sent', kind='test'); c.commit(); return send(self, {'ok': True})
                except Exception as e:
                    alerts.log_attempt(c, it, 'failed', '%s: %s' % (type(e).__name__, e), kind='test'); c.commit()
                    return send(self, {'error': 'Sending failed: %s' % e}, 502)
            if path == '/api/alerts/run': return send(self, dict(ok=True, **alerts.run_check(dry_run=bool(d.get('dry_run')))))
            if path == '/api/notifications/retry':
                r = alerts.retry_failed(int(d.get('id') or 0))
                return send(self, r, 200 if not r.get('error') or r.get('ok') is False else 400)
            fn = POST_ROUTES.get(path)
            if not fn: raise ApiError('Not found', 404)
            c = db.conn(); c.execute('BEGIN IMMEDIATE')
            res = fn(c, user, d); c.commit()
            return send(self, dict(ok=True, **(res or {})))
        except ApiError as e:
            if c:
                try: c.rollback()
                except Exception: pass
            send(self, {'error': str(e)}, e.status)
        except (ValueError, TypeError) as e:
            if c:
                try: c.rollback()
                except Exception: pass
            send(self, {'error': 'Invalid input: %s' % e}, 400)
        except Exception as e:
            if c:
                try: c.rollback()
                except Exception: pass
            send(self, {'error': 'Server error: %s' % e}, 500)
        finally:
            if c:
                try: c.close()
                except Exception: pass

    # any other verb is refused outright
    def _no(self): send(self, {'error': 'Method not allowed'}, 405)
    do_PUT = do_PATCH = do_DELETE = _no

    def first_run_setup(self, d):
        if os.environ.get('APP_HTTPS') == '1': raise ApiError('Online first-run setup is disabled. Create the Super Admin on a trusted local copy first, then deploy its database.', 403)
        c = db.conn()
        try:
            if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]: raise ApiError('Workspace setup has already been completed.', 409)
            un = s(d.get('username')).lower(); pw = str(d.get('password') or ''); em = need_email(d.get('email'))
            if len(un) < 3: raise ApiError('Username must contain at least 3 characters.')
            if len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
            salt, dig = db.hash_new(pw)
            cur = c.execute("INSERT INTO users(username,email,role,status,salt,password_hash) VALUES(?,?,'super_admin','active',?,?)", (un, em, salt, dig)); c.commit()
            token = self.new_session(cur.lastrowid)
            return send(self, {'ok': True}, cookie=session_cookie(token))
        finally: c.close()

    def new_session(self, uid):
        t = secrets.token_urlsafe(36); SESSIONS[t] = {'id': uid, 'exp': time.time() + 28800}; return t

    def login(self, d):
        un = s(d.get('username')).lower(); pw = str(d.get('password') or '')
        now = time.time(); fails = [t for t in FAILED_LOGINS.get(un, []) if now - t < 600]
        if len(fails) >= 8: raise ApiError('Too many failed attempts. Try again in a few minutes.', 429)
        c = db.conn()
        try: row = c.execute('SELECT * FROM users WHERE username=?', (un,)).fetchone()
        finally: c.close()
        ok = bool(row) and hmac.compare_digest(db.password_digest(pw, row['salt']), row['password_hash'])
        if not ok or row['status'] != 'active':
            FAILED_LOGINS[un] = fails + [now]
            raise ApiError('Incorrect username or password.' if (not ok) else 'This account is disabled. Contact your Super Admin.', 401 if not ok else 403)
        FAILED_LOGINS.pop(un, None)
        return send(self, {'ok': True, 'user': public_user(row)}, cookie=session_cookie(self.new_session(row['id'])))

def make_server(host='127.0.0.1', port=8765):
    srv = ThreadingHTTPServer((host, port), Handler); srv.daemon_threads = True; return srv

if __name__ == '__main__':
    db.ensure_schema()
    if os.environ.get('KAMELIZER_DISABLE_SCHEDULER') != '1': alerts.start_scheduler()
    host = os.environ.get('KAMELIZER_HOST', '127.0.0.1'); port = int(os.environ.get('KAMELIZER_PORT', '8765'))
    print(f'Kamelizer Network Dashboard V2 running at http://{host}:{port}')
    print('Keep this window open while using the dashboard. Press Ctrl+C to stop.')
    make_server(host, port).serve_forever()
