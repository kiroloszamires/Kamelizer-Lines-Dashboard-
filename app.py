"""Kamelizer V2 - Network Dashboard server (stdlib + SQLite).
Roles: super_admin, employee, and mobile_lines_manager. Writes are enforced server-side."""
import json, os, re, sqlite3, secrets, hmac, time, base64, tempfile, hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, quote, parse_qs
from http.cookies import SimpleCookie
from datetime import datetime, date, timedelta
import db, alerts

BASE = db.BASE
SESSION_COOKIE = 'branch_network_session'
SESSIONS = {}            # token -> {'id':user_id, 'exp':ts, 'csrf':token}
FAILED_LOGINS = {}       # username -> [timestamps]
FAILED_LOGIN_IPS = {}    # client_ip -> [timestamps]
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

def public_user(r):
    return {'id': r['id'], 'username': r['username'], 'email': r['email'], 'role': r['role'],
            'status': r['status'], 'internet_access': bool(r['internet_access']) or r['role'] == 'super_admin',
            'internet_edit': bool(r['internet_edit']) or r['role'] == 'super_admin',
            'mobile_access': bool(r['mobile_access']) or r['role'] == 'super_admin',
            'mobile_edit': bool(r['mobile_edit']) or r['role'] == 'super_admin'}

def payload(h):
    ct = s(h.headers.get('Content-Type')).lower()
    if ct and not ct.startswith('application/json'):
        raise ApiError('Content-Type must be application/json.', 415)
    if not ct:
        raise ApiError('Content-Type must be application/json.', 415)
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
    h.send_header('Referrer-Policy', 'same-origin'); h.send_header('Cross-Origin-Opener-Policy', 'same-origin')
    h.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    h.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
    if os.environ.get('APP_HTTPS') == '1': h.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if cookie: h.send_header('Set-Cookie', cookie)
    for k, v in (headers or {}).items(): h.send_header(k, v)
    h.end_headers(); h.wfile.write(b)

def session_cookie(token, max_age=28800):
    secure = '; Secure' if os.environ.get('APP_HTTPS') == '1' else ''
    return f'{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}'

def drop_sessions_for(uid):
    for t in [t for t, v in SESSIONS.items() if v['id'] == uid]: SESSIONS.pop(t, None)

def need_super(u):
    if u['role'] != 'super_admin': raise ApiError('Only the Super Admin can do this.', 403)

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
    need_super(u)
    bid = int(d.get('id') or 0)
    if not d.get('confirm'): raise ApiError('Deletion must be confirmed.')
    if not c.execute('SELECT 1 FROM branches WHERE id=?', (bid,)).fetchone(): raise ApiError('Branch not found.', 404)
    n = c.execute('SELECT COUNT(*) FROM lines WHERE branch_id=?', (bid,)).fetchone()[0]
    c.execute('DELETE FROM lines WHERE branch_id=?', (bid,))   # cascades invoices + payments
    c.execute('DELETE FROM branches WHERE id=?', (bid,))
    return {'deleted_lines': n}

def h_mobile_branch_save(c, u, d):
    name = s(d.get('name'))
    if not name: raise ApiError('Mobile branch name is required.')
    values = (name, s(d.get('address')), s(d.get('contact_name')), s(d.get('contact_phone')), s(d.get('notes')))
    try:
        if d.get('id'):
            bid = int(d['id'])
            if c.execute('''UPDATE mobile_branches SET name=?,address=?,contact_name=?,contact_phone=?,notes=?
                            WHERE id=?''', values + (bid,)).rowcount == 0:
                raise ApiError('Mobile branch not found.', 404)
            return {'id': bid}
        cur = c.execute('''INSERT INTO mobile_branches(name,address,contact_name,contact_phone,notes,created_at)
                           VALUES(?,?,?,?,?,datetime('now'))''', values)
        return {'id': cur.lastrowid}
    except sqlite3.IntegrityError:
        raise ApiError('A mobile branch with this name already exists.', 409)

def h_mobile_branch_delete(c, u, d):
    need_super(u)
    bid = int(d.get('id') or 0)
    if not d.get('confirm'): raise ApiError('Deletion must be confirmed.')
    if not c.execute('SELECT 1 FROM mobile_branches WHERE id=?', (bid,)).fetchone():
        raise ApiError('Mobile branch not found.', 404)
    lines = c.execute('SELECT COUNT(*) FROM mobile_lines WHERE branch_id=?', (bid,)).fetchone()[0]
    c.execute('DELETE FROM mobile_branches WHERE id=?', (bid,))
    return {'deleted_mobile_lines': lines}

SERVICE_SETS = {'internet': {'internet'}, 'landline': {'landline'}, 'both': {'internet', 'landline'}}

def apply_services(c, u, lid, d):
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
            need_super(u)
            if not d.get('confirm_remove'): raise ApiError('This line already has a %s invoice. Confirm its removal to continue.' % t, 409)
            c.execute('DELETE FROM invoices WHERE id=?', (old['id'],))

def h_line_save(c, u, d):
    bid = int(d.get('branch_id') or 0)
    b = c.execute('SELECT id,archived_at FROM branches WHERE id=?', (bid,)).fetchone()
    if not b: raise ApiError('Please choose a valid branch.')
    st = s(d.get('status')) or 'Not set'
    if st not in LINE_STATUSES: raise ApiError('Invalid line status.')
    if 'capacity_unit' in d or 'capacity_value' in d:
        unit = s(d.get('capacity_unit')).upper()
        if unit not in ('GB', 'MBPS'): raise ApiError('Choose GB or Mbps as the line measurement unit.')
        unit = 'GB' if unit == 'GB' else 'Mbps'
        capacity = need_amount(d.get('capacity_value'))
        old = c.execute('SELECT bandwidth_mbps,quota FROM lines WHERE id=?', (int(d['id']),)).fetchone() if d.get('id') else None
        bandwidth = capacity if unit == 'Mbps' else (old['bandwidth_mbps'] if old else 0)
        quota = ('%g GB' % capacity) if unit == 'GB' else (old['quota'] if old and old['quota'] else 'unlimited')
    else:
        bandwidth = need_amount(d.get('bandwidth_mbps'))
        quota = s(d.get('quota'))
        capacity, unit = db.legacy_line_capacity(d.get('connection_type'), quota, bandwidth)
    v = (bid, s(d.get('line_name')), s(d.get('line_number')), s(d.get('isp')), s(d.get('connection_type')),
         quota, s(d.get('notes')), st, bandwidth, capacity, unit)
    if d.get('id'):
        lid = int(d['id'])
        if c.execute('''UPDATE lines SET branch_id=?,line_name=?,line_number=?,isp=?,connection_type=?,quota=?,notes=?,status=?,
                        bandwidth_mbps=?,capacity_value=?,capacity_unit=? WHERE id=?''', v + (lid,)).rowcount == 0:
            raise ApiError('Line not found.', 404)
    else:
        lid = c.execute('''INSERT INTO lines(branch_id,line_name,line_number,isp,connection_type,quota,notes,status,bandwidth_mbps,
                           capacity_value,capacity_unit) VALUES(?,?,?,?,?,?,?,?,?,?,?)''', v).lastrowid
    apply_services(c, u, lid, d)
    return {'id': lid}

def h_line_archive(c, u, d):
    arch = bool(d.get('archived', True))
    if c.execute('UPDATE lines SET archived_at=? WHERE id=?', (datetime.now().strftime('%Y-%m-%d %H:%M') if arch else None, int(d.get('id') or 0))).rowcount == 0:
        raise ApiError('Line not found.', 404)
    return {}

def h_line_delete(c, u, d):
    need_super(u)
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
    need_super(u)
    if c.execute('DELETE FROM invoices WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0: raise ApiError('Invoice not found.', 404)
    return {}

def h_invoice_void(c, u, d):
    """Super Admin only: cancel an invoice that was uploaded by mistake / refund it.
    The invoice and any payment recorded against it are removed from totals, reports and alerts,
    and a permanent audit row is kept in voided_invoices."""
    need_super(u)
    inv = c.execute('''SELECT i.*,l.line_number,l.line_name,b.name branch_name FROM invoices i
        JOIN lines l ON l.id=i.line_id JOIN branches b ON b.id=l.branch_id WHERE i.id=?''', (int(d.get('id') or 0),)).fetchone()
    if not inv: raise ApiError('Invoice not found.', 404)
    refunded = c.execute('SELECT COALESCE(SUM(amount),0) FROM expenses WHERE invoice_id=?', (inv['id'],)).fetchone()[0]
    c.execute('''INSERT INTO voided_invoices(kind,original_id,branch_name,line_number,amount,due_date,status,paid_at,notes,
        refunded_amount,void_reason,voided_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',
        (inv['invoice_type'], inv['id'], inv['branch_name'], inv['line_number'] or inv['line_name'] or '', inv['amount'], inv['due_date'],
         inv['status'], inv['paid_at'], inv['notes'] or '', refunded, s(d.get('reason'))[:300], u['username']))
    c.execute('DELETE FROM expenses WHERE invoice_id=?', (inv['id'],))
    c.execute('DELETE FROM invoices WHERE id=?', (inv['id'],))
    return {'refunded': refunded}

def h_mobile_invoice_void(c, u, d):
    need_super(u)
    inv = c.execute('''SELECT i.*,m.phone_number,m.provider,b.name branch_name FROM mobile_invoices i
        JOIN mobile_lines m ON m.id=i.mobile_line_id JOIN mobile_branches b ON b.id=m.branch_id WHERE i.id=?''', (int(d.get('id') or 0),)).fetchone()
    if not inv: raise ApiError('Mobile invoice not found.', 404)
    refunded = c.execute('SELECT COALESCE(SUM(amount),0) FROM mobile_payments WHERE mobile_invoice_id=?', (inv['id'],)).fetchone()[0]
    c.execute('''INSERT INTO voided_invoices(kind,original_id,branch_name,line_number,provider,amount,due_date,status,paid_at,notes,
        refunded_amount,void_reason,voided_by) VALUES('mobile',?,?,?,?,?,?,?,?,?,?,?,?)''',
        (inv['id'], inv['branch_name'], inv['phone_number'], inv['provider'], inv['amount'], inv['due_date'], inv['status'],
         inv['paid_at'], inv['notes'] or '', refunded, s(d.get('reason'))[:300], u['username']))
    c.execute('DELETE FROM mobile_payments WHERE mobile_invoice_id=?', (inv['id'],))
    c.execute('DELETE FROM mobile_invoices WHERE id=?', (inv['id'],))
    return {'refunded': refunded}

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
    if role not in ('super_admin', 'employee', 'mobile_lines_manager'): raise ApiError('Invalid user role.')
    if status not in ('active', 'disabled'): raise ApiError('Invalid account status.')
    def permission(dashboard, default):
        key = dashboard + '_permission'
        if key in d:
            mode = s(d.get(key)).lower()
            if mode not in ('none', 'view', 'edit'): raise ApiError('Choose No access, View, or Edit for each dashboard.')
            return (0, 0) if mode == 'none' else (1, 1 if mode == 'edit' else 0)
        access_value = d.get(dashboard + '_access', default[0])
        access = 1 if access_value in (True, 1, '1', 'true') else 0
        edit_value = d.get(dashboard + '_edit', default[1])
        edit = 1 if edit_value in (True, 1, '1', 'true') else 0
        return (1 if access or edit else 0), edit
    internet_access, internet_edit = permission('internet', (role != 'mobile_lines_manager', False))
    mobile_access, mobile_edit = permission('mobile', (role in ('super_admin', 'mobile_lines_manager'),
                                                         role in ('super_admin', 'mobile_lines_manager')))
    if role == 'super_admin': internet_access = internet_edit = mobile_access = mobile_edit = 1
    if len(username) < 3 or not re.match(r'^[a-z0-9._\-]+$', username): raise ApiError('Username: at least 3 characters (letters, numbers, . _ -).')
    try:
        if d.get('id'):
            uid = int(d['id']); old = c.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
            if not old: raise ApiError('User not found.', 404)
            if c.execute('SELECT 1 FROM users WHERE lower(email)=lower(?) AND id<>?', (email, uid)).fetchone():
                raise ApiError('This email address is already used by another account.', 409)
            if old['role'] == 'super_admin' and old['status'] == 'active' and (role != 'super_admin' or status != 'active') and active_admins(c, uid) == 0:
                raise ApiError('You cannot demote or disable the last active Super Admin.')
            if uid == u['id'] and (role != 'super_admin' or status != 'active'): raise ApiError('You cannot demote or disable your own account.')
            c.execute('''UPDATE users SET username=?,email=?,role=?,status=?,internet_access=?,mobile_access=?,
                         internet_edit=?,mobile_edit=? WHERE id=?''',
                      (username, email, role, status, internet_access, mobile_access, internet_edit, mobile_edit, uid))
            if old['email'].lower() != email.lower():
                c.execute("UPDATE account_invitations SET email=? WHERE user_id=? AND used_at IS NULL", (email, uid))
            if (old['role'] != role or old['internet_access'] != internet_access or old['mobile_access'] != mobile_access
                    or old['internet_edit'] != internet_edit or old['mobile_edit'] != mobile_edit
                    or status != 'active' or old['username'] != username):
                drop_sessions_for(uid)
            return {'id': uid}
        if c.execute('SELECT 1 FROM users WHERE lower(email)=lower(?)', (email,)).fetchone():
            raise ApiError('This email address is already used by an account.', 409)
        pw = str(d.get('password') or '')
        invitation = not pw
        if pw and len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
        if invitation:
            salt, dig = db.hash_new(secrets.token_urlsafe(32))
            invite_status = 'disabled'
        else:
            salt, dig = db.hash_new(pw)
            invite_status = status
        cur = c.execute('''INSERT INTO users(username,email,role,status,salt,password_hash,internet_access,mobile_access,
                           internet_edit,mobile_edit) VALUES(?,?,?,?,?,?,?,?,?,?)''',
                        (username, email, role, invite_status, salt, dig, internet_access, mobile_access, internet_edit, mobile_edit))
        uid = cur.lastrowid
        if invitation:
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
            expires_at = (datetime.now() + timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
            c.execute('INSERT INTO account_invitations(user_id,email,token_hash,expires_at) VALUES(?,?,?,?)',
                      (uid, email, token_hash, expires_at))
            base = (db.get_settings().get('dashboard_url') or '').rstrip('/')
            invitation_url = (base + '/?invite=' + quote(token, safe='')) if base else '/?invite=' + quote(token, safe='')
            return {'id': uid, 'invitation': True, 'email': email, 'username': username,
                    'role': role, 'expires_at': expires_at, 'invitation_url': invitation_url}
        return {'id': uid, 'invitation': False}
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
    mobile_branch_ids = sorted({int(x) for x in (d.get('mobile_branch_ids') or [])})
    for b in branch_ids:
        if not c.execute('SELECT 1 FROM branches WHERE id=?', (b,)).fetchone(): raise ApiError('Unknown branch selected.')
    for b in mobile_branch_ids:
        if not c.execute('SELECT 1 FROM mobile_branches WHERE id=?', (b,)).fetchone(): raise ApiError('Unknown mobile branch selected.')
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
        c.execute('DELETE FROM alert_recipient_mobile_branches WHERE recipient_id=?', (rid,))
        c.executemany('INSERT INTO alert_recipient_mobile_branches(recipient_id,mobile_branch_id) VALUES(?,?)',
                      [(rid, b) for b in mobile_branch_ids])
        return {'id': rid}
    except sqlite3.IntegrityError: raise ApiError('This user / email is already a recipient.', 409)

def h_recipient_delete(c, u, d):
    if c.execute('DELETE FROM alert_recipients WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0: raise ApiError('Recipient not found.', 404)
    return {}

def h_mobile_line_save(c, u, d):
    bid = int(d.get('branch_id') or 0)
    if not c.execute('SELECT 1 FROM mobile_branches WHERE id=?', (bid,)).fetchone():
        raise ApiError('Please choose a valid branch.')
    phone = s(d.get('phone_number'))
    if len(phone) < 5 or len(phone) > 30 or not re.match(r'^[+0-9][0-9+() \-]*$', phone):
        raise ApiError('Enter a valid mobile phone number.')
    providers = {'orange': 'Orange', 'vodafone': 'Vodafone', 'etisalat': 'Etisalat', 'we': 'WE', 'infratec': 'InfraTec'}
    provider = providers.get(s(d.get('provider')).lower())
    if not provider: raise ApiError('Choose a valid mobile provider.')
    holder = s(d.get('holder_name'))[:120]
    subscription = s(d.get('subscription'))
    if not subscription: raise ApiError('Subscription or package name is required.')
    cost = need_amount(d.get('package_cost'))
    recharge = need_amount(d.get('recharge_amount'))
    renewal = need_date(d.get('renewal_date')) or None
    values = (bid, phone, provider, subscription, s(d.get('package_details')), cost, recharge, renewal, s(d.get('notes')), holder)
    try:
        if d.get('id'):
            lid = int(d['id'])
            if c.execute('''UPDATE mobile_lines SET branch_id=?,phone_number=?,provider=?,subscription=?,package_details=?,
                            package_cost=?,recharge_amount=?,renewal_date=?,notes=?,holder_name=?,updated_at=datetime('now') WHERE id=?''',
                         values + (lid,)).rowcount == 0:
                raise ApiError('Mobile line not found.', 404)
            return {'id': lid}
        cur = c.execute('''INSERT INTO mobile_lines(branch_id,phone_number,provider,subscription,package_details,package_cost,
                           recharge_amount,renewal_date,notes,holder_name) VALUES(?,?,?,?,?,?,?,?,?,?)''', values)
        return {'id': cur.lastrowid}
    except sqlite3.IntegrityError:
        raise ApiError('This mobile phone number is already registered.', 409)

def h_mobile_line_delete(c, u, d):
    need_super(u)
    if not d.get('confirm'): raise ApiError('Deletion must be confirmed.')
    if c.execute('DELETE FROM mobile_lines WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0:
        raise ApiError('Mobile line not found.', 404)
    return {}

def h_mobile_invoice_save(c, u, d):
    line_id = int(d.get('mobile_line_id') or 0)
    if not c.execute('SELECT 1 FROM mobile_lines WHERE id=?', (line_id,)).fetchone():
        raise ApiError('Mobile line not found.', 404)
    amount = need_amount(d.get('amount'))
    due = need_date(d.get('due_date')) or None
    status = s(d.get('status') or 'unpaid').lower()
    if status not in ('paid', 'unpaid'): raise ApiError('Invalid payment status.')
    paid_at = need_date(d.get('paid_at')) if status == 'paid' and d.get('paid_at') else (
        datetime.now().strftime('%Y-%m-%d') if status == 'paid' else None)
    notes = s(d.get('notes'))
    if d.get('id'):
        invoice_id = int(d['id'])
        old = c.execute('SELECT * FROM mobile_invoices WHERE id=?', (invoice_id,)).fetchone()
        if not old: raise ApiError('Mobile invoice not found.', 404)
        if old['mobile_line_id'] != line_id: raise ApiError('An invoice cannot be moved to another mobile line.')
        if old['status'] == 'paid' and status == 'paid' and not d.get('paid_at'): paid_at = old['paid_at']
        c.execute('''UPDATE mobile_invoices SET amount=?,due_date=?,status=?,paid_at=?,notes=?,updated_at=datetime('now')
                     WHERE id=?''', (amount, due, status, paid_at, notes, invoice_id))
        if old['status'] != 'paid' and status == 'paid' and amount > 0:
            c.execute('''INSERT INTO mobile_payments(mobile_line_id,mobile_invoice_id,paid_date,amount,description)
                         VALUES(?,?,?,?,?)''',
                      (line_id, invoice_id, paid_at, amount, 'Mobile invoice'))
        return {'id': invoice_id}
    cur = c.execute('''INSERT INTO mobile_invoices(mobile_line_id,amount,due_date,status,paid_at,notes)
                       VALUES(?,?,?,?,?,?)''', (line_id, amount, due, status, paid_at, notes))
    if status == 'paid' and amount > 0:
        c.execute('''INSERT INTO mobile_payments(mobile_line_id,mobile_invoice_id,paid_date,amount,description)
                     VALUES(?,?,?,?,?)''', (line_id, cur.lastrowid, paid_at, amount, 'Mobile invoice'))
    return {'id': cur.lastrowid}

def h_mobile_invoice_status(c, u, d):
    status = s(d.get('status')).lower()
    if status not in ('paid', 'unpaid'): raise ApiError('Invalid payment status.')
    invoice = c.execute('SELECT * FROM mobile_invoices WHERE id=?', (int(d.get('id') or 0),)).fetchone()
    if not invoice: raise ApiError('Mobile invoice not found.', 404)
    paid_at = need_date(d.get('paid_at')) if status == 'paid' and d.get('paid_at') else (
        datetime.now().strftime('%Y-%m-%d') if status == 'paid' else None)
    c.execute("UPDATE mobile_invoices SET status=?,paid_at=?,updated_at=datetime('now') WHERE id=?",
              (status, paid_at, invoice['id']))
    if status == 'paid' and d.get('record_payment') and invoice['status'] != 'paid':
        amount = need_amount(d.get('payment_amount', invoice['amount']))
        if amount > 0:
            c.execute('''INSERT INTO mobile_payments(mobile_line_id,mobile_invoice_id,paid_date,amount,description)
                         VALUES(?,?,?,?,?)''',
                      (invoice['mobile_line_id'], invoice['id'], paid_at, amount, s(d.get('description')) or 'Mobile invoice'))
    return {}

def h_mobile_invoice_renew(c, u, d):
    old = c.execute('SELECT * FROM mobile_invoices WHERE id=?', (int(d.get('id') or 0),)).fetchone()
    if not old: raise ApiError('Mobile invoice not found.', 404)
    due = need_date(d.get('due_date'))
    if not due:
        if not old['due_date']: raise ApiError('Choose the next renewal date.')
        cur = datetime.strptime(old['due_date'], '%Y-%m-%d').date()
        month = cur.month % 12 + 1
        year = cur.year + (1 if cur.month == 12 else 0)
        import calendar
        due = date(year, month, min(cur.day, calendar.monthrange(year, month)[1])).isoformat()
    invoice_id = c.execute('''INSERT INTO mobile_invoices(mobile_line_id,amount,due_date,status,notes)
                              VALUES(?,?,?,'unpaid',?)''',
                           (old['mobile_line_id'], old['amount'], due, old['notes'])).lastrowid
    return {'id': invoice_id, 'due_date': due}

def h_mobile_invoice_delete(c, u, d):
    need_super(u)
    if c.execute('DELETE FROM mobile_invoices WHERE id=?', (int(d.get('id') or 0),)).rowcount == 0:
        raise ApiError('Mobile invoice not found.', 404)
    return {}

def h_mobile_payment_save(c, u, d):
    line_id = int(d.get('mobile_line_id') or 0)
    if not c.execute('SELECT 1 FROM mobile_lines WHERE id=?', (line_id,)).fetchone():
        raise ApiError('Mobile line not found.', 404)
    paid_date = need_date(d.get('paid_date'), True)
    amount = need_amount(d.get('amount'))
    if amount <= 0: raise ApiError('A payment amount must be greater than zero.')
    invoice_id = int(d.get('mobile_invoice_id') or 0) or None
    if invoice_id:
        inv = c.execute('SELECT mobile_line_id FROM mobile_invoices WHERE id=?', (invoice_id,)).fetchone()
        if not inv or inv['mobile_line_id'] != line_id:
            raise ApiError('Choose an invoice that belongs to this mobile line.')
    c.execute('''INSERT INTO mobile_payments(mobile_line_id,mobile_invoice_id,paid_date,amount,description)
                 VALUES(?,?,?,?,?)''',
              (line_id, invoice_id, paid_date, amount, s(d.get('description'))))
    return {}

POST_ROUTES = {
    '/api/branches': h_branch_save, '/api/branches/archive': h_branch_archive, '/api/branches/delete': h_branch_delete,
    '/api/lines': h_line_save, '/api/lines/archive': h_line_archive, '/api/lines/delete': h_line_delete,
    '/api/invoices': h_invoice_save, '/api/invoices/status': h_invoice_status, '/api/invoices/renew': h_invoice_renew, '/api/invoices/delete': h_invoice_delete, '/api/invoices/void': h_invoice_void,
    '/api/expenses': h_expense_save,
    '/api/users': h_user_save, '/api/users/password': h_user_password, '/api/users/delete': h_user_delete,
    '/api/settings': h_settings_save,
    '/api/recipients': h_recipient_save, '/api/recipients/delete': h_recipient_delete,
}
INTERNET_POST_ROUTES = {
    '/api/branches', '/api/branches/archive', '/api/branches/delete',
    '/api/lines', '/api/lines/archive', '/api/lines/delete',
    '/api/invoices', '/api/invoices/status', '/api/invoices/renew', '/api/invoices/delete', '/api/invoices/void',
    '/api/expenses',
}

class Handler(BaseHTTPRequestHandler):
    server_version = 'Kamelizer'
    def log_message(self, *a): pass

    def client_ip(self):
        ip = self.client_address[0]
        if ip in ('127.0.0.1', '::1'):
            forwarded = s(self.headers.get('X-Forwarded-For'))
            if forwarded:
                ip = forwarded.split(',')[0].strip()
        return ip[:45]

    def validate_origin(self):
        origin = s(self.headers.get('Origin'))
        if not origin:
            return
        origin_url = urlparse(origin)
        host = s(self.headers.get('Host')).lower()
        origin_host = (origin_url.hostname or '').lower()
        if origin_url.scheme not in ('http', 'https') or not origin_host:
            raise ApiError('Invalid Origin header.', 403)
        if origin_url.port:
            origin_host = origin_host + ':' + str(origin_url.port)
        allowed = {x.strip().lower().rstrip('/') for x in os.environ.get('KAMELIZER_ALLOWED_ORIGINS', '').split(',') if x.strip()}
        if origin_url.scheme == 'http' and origin_url.hostname not in ('127.0.0.1', 'localhost', '::1'):
            raise ApiError('HTTP Origin is not allowed.', 403)
        if host != origin_host and origin.lower().rstrip('/') not in allowed:
            raise ApiError('Cross-origin request rejected.', 403)

    def validate_csrf(self, path):
        public = path in ('/api/login', '/api/setup', '/api/invitations/accept')
        if public:
            return
        jar = SimpleCookie(); jar.load(self.headers.get('Cookie', ''))
        m = jar.get(SESSION_COOKIE)
        ses = SESSIONS.get(m.value) if m else None
        supplied = s(self.headers.get('X-CSRF-Token'))
        if not ses:
            raise ApiError('Please sign in again.', 401)
        if not supplied or not hmac.compare_digest(supplied, ses.get('csrf', '')):
            raise ApiError('Invalid CSRF token.', 403)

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
    def need_dashboard_access(self, dashboard, edit=False):
        u = self.need_user()
        if u['role'] == 'super_admin': return u
        if not u[dashboard + '_access']:
            raise ApiError('You do not have access to this dashboard.', 403)
        if edit and not u[dashboard + '_edit']:
            raise ApiError('This account has view-only access to this dashboard.', 403)
        return u
    def do_GET(self):
        try: self.route_get(urlparse(self.path).path)
        except ApiError as e: send(self, {'error': str(e)}, e.status)
        except Exception as e: send(self, {'error': 'Server error: %s' % e}, 500)

    def route_get(self, path):
        if path == '/': return send(self, HTML, typ='text/html; charset=utf-8')
        if path == '/healthz': return send(self, {'ok': True})
        if path == '/api/invitations/accept':
            token = parse_qs(urlparse(self.path).query).get('token', [''])[0]
            if not token: raise ApiError('Invitation token is required.')
            c = db.conn()
            try:
                token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
                inv = c.execute('''SELECT i.*,u.username,u.email user_email
                                   FROM account_invitations i JOIN users u ON u.id=i.user_id
                                   WHERE i.token_hash=? AND i.used_at IS NULL''', (token_hash,)).fetchone()
                if not inv: raise ApiError('This invitation is invalid or has already been used.', 404)
                if inv['expires_at'] < datetime.now().strftime('%Y-%m-%d %H:%M:%S'): raise ApiError('This invitation has expired.', 410)
                return send(self, {'email': inv['email'], 'username': inv['username']})
            finally: c.close()
        c = db.conn()
        try:
            if path == '/api/session':
                n = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
                user = self.current_user()
                csrf = ''
                if user:
                    jar = SimpleCookie(); jar.load(self.headers.get('Cookie', ''))
                    m = jar.get(SESSION_COOKIE)
                    ses = SESSIONS.get(m.value) if m else None
                    csrf = ses.get('csrf', '') if ses else ''
                return send(self, {'setup_required': n == 0, 'authenticated': bool(user), 'user': user,
                                   'csrf': csrf, 'version': '2.2'})
            u = self.need_user()
            if path == '/api/data':
                self.need_dashboard_access('internet')
                R = lambda q, *a: [dict(r) for r in c.execute(q, a)]
                return send(self, {
                    'branches': R('SELECT * FROM branches ORDER BY (archived_at IS NOT NULL),name'),
                    'lines': R('''SELECT l.id,l.branch_id,l.line_name,l.line_number,l.isp,l.connection_type,l.quota,l.notes,l.status,
                                         l.bandwidth_mbps,l.capacity_value,l.capacity_unit,l.archived_at,b.name branch
                                  FROM lines l JOIN branches b ON b.id=l.branch_id ORDER BY b.name,l.id'''),
                    'invoices': R('SELECT * FROM invoices ORDER BY invoice_type,id'),
                    'payments': R('''SELECT e.*,b.name branch,l.line_name,l.line_number,l.isp FROM expenses e JOIN lines l ON l.id=e.line_id
                                     JOIN branches b ON b.id=l.branch_id ORDER BY paid_date DESC,e.id DESC'''),
                    'today': alerts.local_now(db.get_settings().get('timezone', 'Africa/Cairo')).strftime('%Y-%m-%d'),
                })
            if path == '/api/mobile-data':
                self.need_dashboard_access('mobile')
                return send(self, {
                    'branches': [dict(r) for r in c.execute('SELECT * FROM mobile_branches ORDER BY (archived_at IS NOT NULL),name')],
                    'today': alerts.local_now(db.get_settings().get('timezone', 'Africa/Cairo')).strftime('%Y-%m-%d'),
                    'mobile_lines': [dict(r) for r in c.execute('''
                    SELECT m.*,b.name branch,b.archived_at branch_archived_at
                    FROM mobile_lines m JOIN mobile_branches b ON b.id=m.branch_id
                    ORDER BY b.name,m.phone_number''')],
                    'mobile_invoices': [dict(r) for r in c.execute('''
                    SELECT i.*,m.phone_number,m.provider,m.holder_name,m.branch_id,b.name branch
                    FROM mobile_invoices i JOIN mobile_lines m ON m.id=i.mobile_line_id
                    JOIN mobile_branches b ON b.id=m.branch_id ORDER BY i.due_date DESC,i.id DESC''')],
                    'mobile_payments': [dict(r) for r in c.execute('''
                    SELECT p.*,m.phone_number,m.provider,m.branch_id,b.name branch
                    FROM mobile_payments p JOIN mobile_lines m ON m.id=p.mobile_line_id
                    JOIN mobile_branches b ON b.id=m.branch_id ORDER BY p.paid_date DESC,p.id DESC''')]})
            if path == '/api/mobile-reports':
                self.need_dashboard_access('mobile')
                return send(self, {'branches': [dict(r) for r in c.execute('''
                    SELECT b.id branch_id,b.name branch,b.archived_at,
                           COALESCE(m.line_count,0) line_count,COALESCE(m.monthly_package_cost,0) monthly_package_cost,
                           COALESCE(m.recharge_total,0) recharge_total,
                           COALESCE(i.invoice_total,0) invoice_total,COALESCE(i.paid_total,0) paid_total,
                           COALESCE(i.unpaid_total,0) unpaid_total,COALESCE(p.payment_total,0) payment_total
                    FROM mobile_branches b
                    LEFT JOIN (SELECT branch_id,COUNT(*) line_count,SUM(package_cost) monthly_package_cost,SUM(recharge_amount) recharge_total
                               FROM mobile_lines GROUP BY branch_id) m ON m.branch_id=b.id
                    LEFT JOIN (SELECT m.branch_id,SUM(i.amount) invoice_total,
                                      SUM(CASE WHEN i.status='paid' THEN i.amount ELSE 0 END) paid_total,
                                      SUM(CASE WHEN i.status='unpaid' THEN i.amount ELSE 0 END) unpaid_total
                               FROM mobile_invoices i JOIN mobile_lines m ON m.id=i.mobile_line_id
                               GROUP BY m.branch_id) i ON i.branch_id=b.id
                    LEFT JOIN (SELECT m.branch_id,SUM(p.amount) payment_total
                               FROM mobile_payments p JOIN mobile_lines m ON m.id=p.mobile_line_id
                               GROUP BY m.branch_id) p ON p.branch_id=b.id
                    ORDER BY b.name''')]})
            u = self.need_admin()   # everything below is administration
            if path == '/api/users':
                return send(self, {'users': [dict(r) for r in c.execute('''SELECT id,username,email,role,status,internet_access,mobile_access,
                    internet_edit,mobile_edit,created_at,
                    EXISTS(SELECT 1 FROM account_invitations ai
                           WHERE ai.user_id=users.id AND ai.used_at IS NULL
                             AND ai.expires_at >= datetime('now','localtime')) AS invitation_pending
                    FROM users ORDER BY (role<>'super_admin'),username''')]})
            if path == '/api/settings':
                st = db.get_settings()
                keep = ('alerts_enabled', 'alert_days_before', 'alert_send_hour', 'dashboard_url', 'smtp_host', 'smtp_port', 'smtp_security', 'smtp_user', 'mail_from', 'mail_from_name', 'last_alert_run')
                return send(self, {'settings': {k: st.get(k, '') for k in keep}, 'mail': alerts.mail_status(st)})
            if path == '/api/recipients':
                recs = []
                for r in c.execute('''SELECT ar.id,ar.user_id,ar.display_name,ar.enabled,COALESCE(NULLIF(u.email,''),ar.email) email,u.username,u.status user_status
                                      FROM alert_recipients ar LEFT JOIN users u ON u.id=ar.user_id ORDER BY ar.display_name'''):
                    d = dict(r); d['branch_ids'] = [x[0] for x in c.execute('SELECT branch_id FROM alert_recipient_branches WHERE recipient_id=?', (r['id'],))]
                    d['mobile_branch_ids'] = [x[0] for x in c.execute('SELECT mobile_branch_id FROM alert_recipient_mobile_branches WHERE recipient_id=?', (r['id'],))]
                    recs.append(d)
                return send(self, {'recipients': recs})
            if path == '/api/voided-invoices':
                return send(self, {'voided': [dict(r) for r in c.execute('SELECT * FROM voided_invoices ORDER BY id DESC LIMIT 500')]})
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
            self.validate_origin()
            d = payload(self)
            self.validate_csrf(path)
            if path == '/api/invitations/accept':
                token = s(d.get('token'))
                pw = str(d.get('password') or '')
                username = s(d.get('username')).lower()
                email = need_email(d.get('email'))
                if not token: raise ApiError('Invitation token is required.')
                if len(username) < 3 or not re.match(r'^[a-z0-9._\-]+$', username):
                    raise ApiError('Username: at least 3 characters (letters, numbers, . _ -).')
                if len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
                c = db.conn(); c.execute('BEGIN IMMEDIATE')
                token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
                inv = c.execute('''SELECT i.*,u.id user_id
                                   FROM account_invitations i JOIN users u ON u.id=i.user_id
                                   WHERE i.token_hash=? AND i.used_at IS NULL''', (token_hash,)).fetchone()
                if not inv: raise ApiError('This invitation is invalid or has already been used.', 404)
                if inv['expires_at'] < datetime.now().strftime('%Y-%m-%d %H:%M:%S'): raise ApiError('This invitation has expired.', 410)
                if email.lower() != inv['email'].lower(): raise ApiError('The invited email address does not match.')
                if c.execute('SELECT 1 FROM users WHERE lower(email)=lower(?) AND id<>?', (email, inv['user_id'])).fetchone():
                    raise ApiError('This email address is already used by another account.', 409)
                if c.execute('SELECT 1 FROM users WHERE username=? AND id<>?', (username, inv['user_id'])).fetchone():
                    raise ApiError('This username already exists.', 409)
                salt, dig = db.hash_new(pw)
                c.execute('UPDATE users SET username=?,email=?,status=?,salt=?,password_hash=? WHERE id=?',
                          (username, email, 'active', salt, dig, inv['user_id']))
                c.execute("UPDATE account_invitations SET used_at=datetime('now') WHERE id=?", (inv['id'],))
                c.commit()
                row = c.execute('SELECT * FROM users WHERE id=?', (inv['user_id'],)).fetchone()
                token_session = self.new_session(row['id'])
                c.close(); c = None
                return send(self, {'ok': True, 'user': public_user(row), 'csrf': SESSIONS[token_session]['csrf']}, cookie=session_cookie(token_session))
            if path == '/api/setup': return self.first_run_setup(d)
            if path == '/api/login': return self.login(d)
            if path == '/api/logout':
                jar = SimpleCookie(); jar.load(self.headers.get('Cookie', '')); m = jar.get(SESSION_COOKIE)
                if m: SESSIONS.pop(m.value, None)
                return send(self, {'ok': True}, cookie=session_cookie('', 0))
            if path == '/api/invitations/resend':
                user = self.need_admin()
                uid = int(d.get('user_id') or 0)
                c = db.conn(); c.execute('BEGIN IMMEDIATE')
                row = c.execute('SELECT id,username,email,status,role FROM users WHERE id=?', (uid,)).fetchone()
                if not row: raise ApiError('User not found.', 404)
                email = need_email(row['email'])
                base = (db.get_settings().get('dashboard_url') or '').rstrip('/')
                if not base: raise ApiError('Set the dashboard URL in settings before sending invitations.', 409)
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
                expires_at = (datetime.now() + timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
                invitation_url = base + '/?invite=' + quote(token, safe='')
                st = db.get_settings()
                try:
                    text, html = alerts.build_account_invitation(st, invitation_url, email, row['username'], row['role'], expires_at)
                    alerts.send_mail(st, email, 'Invitation to Kamelizer', text, html)
                except Exception as e:
                    raise ApiError('Invitation could not be emailed: %s' % e, 502)
                c.execute("UPDATE account_invitations SET used_at=datetime('now') WHERE user_id=? AND used_at IS NULL", (uid,))
                c.execute('INSERT INTO account_invitations(user_id,email,token_hash,expires_at) VALUES(?,?,?,?)',
                          (uid, email, token_hash, expires_at))
                c.commit()
                return send(self, {'ok': True, 'email': email})
            if path.startswith('/api/mobile-branches'):
                user = self.need_dashboard_access('mobile', edit=True)
                fn = {'/api/mobile-branches': h_mobile_branch_save,
                      '/api/mobile-branches/delete': h_mobile_branch_delete}.get(path)
                if not fn: raise ApiError('Not found', 404)
                c = db.conn(); c.execute('BEGIN IMMEDIATE')
                res = fn(c, user, d); c.commit()
                response = dict(ok=True, **(res or {}))
                if path == '/api/users' and (res or {}).get('invitation'):
                    st = db.get_settings()
                    invitation_url = res['invitation_url']
                    if invitation_url.startswith('/'):
                        base = (st.get('dashboard_url') or '').rstrip('/')
                        invitation_url = base + invitation_url if base else invitation_url
                    try:
                        text, html = alerts.build_account_invitation(st, invitation_url, res['email'], res['username'], res['role'], res['expires_at'])
                        alerts.send_mail(st, res['email'], 'You are invited to Kamelizer', text, html)
                        response['invitation_sent'] = True
                    except Exception as e:
                        response['invitation_sent'] = False
                        response['invitation_error'] = str(e)
                return send(self, response)
            if path.startswith('/api/mobile-lines'):
                user = self.need_dashboard_access('mobile', edit=True)
                fn = {'/api/mobile-lines': h_mobile_line_save, '/api/mobile-lines/delete': h_mobile_line_delete}.get(path)
                if not fn: raise ApiError('Not found', 404)
                c = db.conn(); c.execute('BEGIN IMMEDIATE')
                res = fn(c, user, d); c.commit()
                return send(self, dict(ok=True, **(res or {})))
            if path.startswith('/api/mobile-invoices') or path == '/api/mobile-payments':
                user = self.need_dashboard_access('mobile', edit=True)
                routes = {'/api/mobile-invoices': h_mobile_invoice_save,
                          '/api/mobile-invoices/status': h_mobile_invoice_status,
                          '/api/mobile-invoices/renew': h_mobile_invoice_renew,
                          '/api/mobile-invoices/delete': h_mobile_invoice_delete,
                          '/api/mobile-invoices/void': h_mobile_invoice_void,
                          '/api/mobile-payments': h_mobile_payment_save}
                fn = routes.get(path)
                if not fn: raise ApiError('Not found', 404)
                c = db.conn(); c.execute('BEGIN IMMEDIATE')
                res = fn(c, user, d); c.commit()
                return send(self, dict(ok=True, **(res or {})))
            user = self.need_dashboard_access('internet', edit=True) if path in INTERNET_POST_ROUTES else self.need_admin()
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
        if self.client_address[0] not in ('127.0.0.1', '::1', 'localhost'): raise ApiError('First-run setup is only allowed from the trusted local machine.', 403)
        c = db.conn()
        try:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]: raise ApiError('Workspace setup has already been completed.', 409)
            bootstrap = os.environ.get('KAMELIZER_BOOTSTRAP_TOKEN', '')
            if bootstrap and not hmac.compare_digest(s(d.get('bootstrap_token')), bootstrap):
                raise ApiError('Invalid bootstrap token.', 403)
            un = s(d.get('username')).lower(); pw = str(d.get('password') or ''); em = need_email(d.get('email'))
            if len(un) < 3: raise ApiError('Username must contain at least 3 characters.')
            if len(pw) < 10: raise ApiError('Password must be at least 10 characters.')
            salt, dig = db.hash_new(pw)
            cur = c.execute("""INSERT INTO users(username,email,role,status,salt,password_hash,internet_access,mobile_access,
                               internet_edit,mobile_edit)
                               VALUES(?,?,'super_admin','active',?,?,1,1,1,1)""", (un, em, salt, dig)); c.commit()
            token = self.new_session(cur.lastrowid)
            return send(self, {'ok': True, 'csrf': SESSIONS[token]['csrf']}, cookie=session_cookie(token))
        finally: c.close()

    def new_session(self, uid):
        t = secrets.token_urlsafe(36)
        csrf = secrets.token_urlsafe(32)
        SESSIONS[t] = {'id': uid, 'exp': time.time() + 28800, 'csrf': csrf}
        return t

    def login(self, d):
        un = s(d.get('username')).lower(); pw = str(d.get('password') or '')
        now = time.time()
        ip = self.client_ip()
        ip_fails = [t for t in FAILED_LOGIN_IPS.get(ip, []) if now - t < 600]
        user_fails = [t for t in FAILED_LOGINS.get(un, []) if now - t < 600]
        if len(ip_fails) >= 20 or len(user_fails) >= 8:
            raise ApiError('Too many failed attempts. Try again in a few minutes.', 429)
        c = db.conn()
        try: row = c.execute('SELECT * FROM users WHERE username=? OR lower(email)=lower(?) ORDER BY CASE WHEN username=? THEN 0 ELSE 1 END LIMIT 1', (un, un, un)).fetchone()
        finally: c.close()
        ok = bool(row) and hmac.compare_digest(db.password_digest(pw, row['salt']), row['password_hash'])
        if not ok or row['status'] != 'active':
            FAILED_LOGINS[un] = user_fails + [now]
            FAILED_LOGIN_IPS[ip] = ip_fails + [now]
            raise ApiError('Incorrect username or password.' if (not ok) else 'This account is disabled. Contact your Super Admin.', 401 if not ok else 403)
        FAILED_LOGINS.pop(un, None)
        FAILED_LOGIN_IPS.pop(ip, None)
        token = self.new_session(row['id'])
        return send(self, {'ok': True, 'user': public_user(row), 'csrf': SESSIONS[token]['csrf']}, cookie=session_cookie(token))

def make_server(host='127.0.0.1', port=8765):
    srv = ThreadingHTTPServer((host, port), Handler); srv.daemon_threads = True; return srv

if __name__ == '__main__':
    db.ensure_schema()
    if os.environ.get('KAMELIZER_DISABLE_SCHEDULER') != '1': alerts.start_scheduler()
    host = os.environ.get('KAMELIZER_HOST', '127.0.0.1'); port = int(os.environ.get('KAMELIZER_PORT', '8765'))
    print(f'Kamelizer Network Dashboard V2.2 running at http://{host}:{port}')
    print('Keep this window open while using the dashboard. Press Ctrl+C to stop.')
    make_server(host, port).serve_forever()
