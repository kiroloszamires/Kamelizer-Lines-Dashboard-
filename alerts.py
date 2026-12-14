"""Kamelizer V2 - renewal alert engine + SMTP mailer (stdlib only)."""
import os, ssl, smtplib, threading, time, sqlite3, html
from datetime import datetime, date, timedelta
from email.message import EmailMessage
from email.utils import formataddr
import db

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

RUN_LOCK = threading.Lock()

def local_now(tz='Africa/Cairo'):
    if ZoneInfo:
        try: return datetime.now(ZoneInfo(tz))
        except Exception: pass
    return datetime.now()

def parse_thresholds(raw):
    out = set()
    for p in str(raw or '').replace(';', ',').split(','):
        p = p.strip()
        if p.isdigit() and 0 <= int(p) <= 365: out.add(int(p))
    return sorted(out)

# ---------------- mail ----------------
def mail_config(settings):
    """Secrets come ONLY from environment variables (never stored in code or DB)."""
    return {
        'host': os.environ.get('KAMELIZER_SMTP_HOST') or settings.get('smtp_host', ''),
        'port': int(os.environ.get('KAMELIZER_SMTP_PORT') or settings.get('smtp_port') or 587),
        'security': (os.environ.get('KAMELIZER_SMTP_SECURITY') or settings.get('smtp_security') or 'starttls').lower(),
        'user': os.environ.get('KAMELIZER_SMTP_USER') or settings.get('smtp_user', ''),
        'password': os.environ.get('KAMELIZER_SMTP_PASSWORD', ''),
        'from_addr': os.environ.get('KAMELIZER_MAIL_FROM') or settings.get('mail_from', '') or settings.get('smtp_user', ''),
        'from_name': settings.get('mail_from_name', 'Kamelizer Alerts'),
    }

def mail_status(settings):
    cfg = mail_config(settings)
    return {'host': cfg['host'], 'port': cfg['port'], 'security': cfg['security'], 'user': cfg['user'],
            'from_addr': cfg['from_addr'], 'from_name': cfg['from_name'],
            'password_set': bool(cfg['password']),
            'configured': bool(cfg['host'] and cfg['from_addr'])}

def build_account_invitation(settings, invitation_url, email, username, role, expires_at):
    role_names = {
        'super_admin': 'Super Admin',
        'employee': 'Employee',
        'mobile_lines_manager': 'Mobile Lines Manager',
    }
    role_name = role_names.get(role, role)
    safe_email = html.escape(email)
    safe_username = html.escape(username)
    safe_role = html.escape(role_name)
    safe_expiry = html.escape(expires_at)
    safe_url = html.escape(invitation_url, quote=True)
    text = (
        'Kamelizer account invitation\n\n'
        f'Email: {email}\n'
        f'Username: {username}\n'
        f'Role: {role_name}\n'
        f'Invitation expires: {expires_at}\n\n'
        f'Accept invitation: {invitation_url}\n'
    )
    body = f'''
<div style="background:#edf2ee;padding:32px 12px;font-family:Segoe UI,Arial,sans-serif;color:#202d2a">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:620px;margin:auto">
    <tr><td style="background:#17332f;border-radius:18px 18px 0 0;padding:24px 28px;color:#ffffff">
      <div style="font-size:22px;font-weight:800;letter-spacing:-.4px">kamelizer</div>
    </td></tr>
    <tr><td style="background:#ffffff;padding:30px 28px;border:1px solid #e2eae4;border-top:0;border-radius:0 0 18px 18px">
      <div style="font-size:11px;font-weight:800;text-transform:uppercase;letter-spacing:1.5px;color:#c95e48">Account invitation</div>
      <h1 style="font-size:24px;line-height:1.25;margin:10px 0 12px;color:#1f342d">Create your Kamelizer account</h1>
      <p style="font-size:14px;line-height:1.65;color:#66756f;margin:0 0 22px">
        You have been invited to access the Kamelizer portal. Use this invitation to set your username and password.
      </p>
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f8faf8;border:1px solid #e7ece8;border-radius:12px">
        <tr><td style="padding:10px 14px;font-size:12px;color:#75817d;border-bottom:1px solid #e7ece8">Email</td><td style="padding:10px 14px;font-size:12px;font-weight:700;color:#20312c;border-bottom:1px solid #e7ece8">{safe_email}</td></tr>
        <tr><td style="padding:10px 14px;font-size:12px;color:#75817d;border-bottom:1px solid #e7ece8">Username</td><td style="padding:10px 14px;font-size:12px;font-weight:700;color:#20312c;border-bottom:1px solid #e7ece8">{safe_username}</td></tr>
        <tr><td style="padding:10px 14px;font-size:12px;color:#75817d;border-bottom:1px solid #e7ece8">Role</td><td style="padding:10px 14px;font-size:12px;font-weight:700;color:#20312c;border-bottom:1px solid #e7ece8">{safe_role}</td></tr>
        <tr><td style="padding:10px 14px;font-size:12px;color:#75817d">Expires</td><td style="padding:10px 14px;font-size:12px;font-weight:700;color:#20312c">{safe_expiry}</td></tr>
      </table>
      <p style="margin:24px 0 18px">
        <a href="{safe_url}" style="display:inline-block;background:#e4775f;color:#ffffff;text-decoration:none;border-radius:10px;padding:13px 18px;font-size:13px;font-weight:800">Accept invitation</a>
      </p>
      <p style="font-size:11px;line-height:1.6;color:#87948d;margin:0">
        This invitation is valid for 7 days and can only be used once. If you did not expect this email, you can ignore it.
      </p>
    </td></tr>
  </table>
</div>'''
    return text, body

def send_mail(settings, to_addr, subject, text_body, html_body=None):
    cfg = mail_config(settings)
    if not cfg['host'] or not cfg['from_addr']:
        raise RuntimeError('Email is not configured (SMTP host / sender address missing).')
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = formataddr((cfg['from_name'], cfg['from_addr']))
    msg['To'] = to_addr
    msg.set_content(text_body)
    if html_body: msg.add_alternative(html_body, subtype='html')
    ctx = ssl.create_default_context()
    if cfg['security'] == 'ssl':
        s = smtplib.SMTP_SSL(cfg['host'], cfg['port'], timeout=30, context=ctx)
    else:
        s = smtplib.SMTP(cfg['host'], cfg['port'], timeout=30)
    try:
        s.ehlo()
        if cfg['security'] == 'starttls':
            s.starttls(context=ctx); s.ehlo()
        if cfg['user'] and cfg['password']:
            s.login(cfg['user'], cfg['password'])
        s.send_message(msg)
    finally:
        try: s.quit()
        except Exception: pass

TYPE_LABEL = {'internet': 'Internet', 'landline': 'Landline', 'mobile': 'Mobile subscription'}

def build_message(item, settings):
    days = item['days_remaining']
    amt = ('%s EGP' % ('{:,.2f}'.format(item['amount']).rstrip('0').rstrip('.'))) if item['amount'] else 'Not recorded'
    d = datetime.strptime(item['due_date'], '%Y-%m-%d')
    pretty = '%d %s %d' % (d.day, d.strftime('%B'), d.year)
    base = (settings.get('dashboard_url') or '').rstrip('/')
    if item.get('mobile_invoice_id'):
        link = f'{base}/#mobile-invoices' if base else ''
    else:
        link = f"{base}/#line-{item['line_id']}" if base else ''
    dr = 'Today' if days == 0 else ('%d Day%s' % (days, '' if days == 1 else 's'))
    rows = [('Branch', item['branch_name']), ('Line Number', item['line_number'] or '—'),
            ('Invoice Type', TYPE_LABEL.get(item['invoice_type'], item['invoice_type'])),
            ('Renewal Date', pretty), ('Days Remaining', dr), ('Invoice Amount', amt)]
    if item.get('mobile_invoice_id'):
        rows.insert(2, ('Provider', item.get('provider') or '—'))
        if item.get('holder_name'): rows.insert(3, ('Holder', item['holder_name']))
    text = 'Kamelizer – Upcoming Renewal Alert\n\n' + '\n'.join(f'{k}: {v}' for k, v in rows)
    if link: text += f'\n\nOpen in dashboard (sign-in required): {link}'
    tr = ''.join(f'<tr><td style="padding:6px 14px 6px 0;color:#75817d">{html.escape(k)}</td><td style="padding:6px 0;font-weight:600">{html.escape(str(v))}</td></tr>' for k, v in rows)
    btn = f'<p><a href="{html.escape(link)}" style="background:#e4775f;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none">Open in dashboard</a></p>' if link else ''
    h = f'<div style="font-family:Segoe UI,Arial,sans-serif;color:#202d2a"><h2 style="color:#1d6a62">Kamelizer – Upcoming Renewal Alert</h2><table>{tr}</table>{btn}</div>'
    return 'Kamelizer – Upcoming Renewal Alert', text, h

# ---------------- evaluation ----------------
def pending_alerts(c, settings, today=None):
    """Return the list of alerts that SHOULD be sent now and have not been sent yet."""
    th = parse_thresholds(settings.get('alert_days_before'))
    if settings.get('alerts_enabled') != '1' or not th: return []
    if today is None: today = local_now(settings.get('timezone', 'Africa/Cairo')).date()
    mx = max(th)
    rows = c.execute('''SELECT i.id invoice_id,i.invoice_type,i.amount,i.due_date,i.line_id,l.line_number,l.line_name,
            b.id branch_id,b.name branch_name
        FROM invoices i JOIN lines l ON l.id=i.line_id JOIN branches b ON b.id=l.branch_id
        WHERE i.status='unpaid' AND COALESCE(i.due_date,'')<>'' AND l.archived_at IS NULL AND b.archived_at IS NULL''').fetchall()
    out = []
    for r in rows:
        try: due = datetime.strptime(r['due_date'], '%Y-%m-%d').date()
        except ValueError: continue
        days = (due - today).days
        if days < 0 or days > mx: continue
        thr = min(t for t in th if t >= days)  # tightest window we are inside
        recips = c.execute('''SELECT ar.id rid, COALESCE(NULLIF(u.email,''),ar.email) email
            FROM alert_recipients ar
            JOIN alert_recipient_branches arb ON arb.recipient_id=ar.id AND arb.branch_id=?
            LEFT JOIN users u ON u.id=ar.user_id
            WHERE ar.enabled=1 AND (ar.user_id IS NULL OR u.status='active')''', (r['branch_id'],)).fetchall()
        for rc in recips:
            email = (rc['email'] or '').strip()
            if not email: continue
            sent = c.execute('''SELECT 1 FROM notification_logs WHERE kind='renewal' AND status='sent'
                AND invoice_id=? AND due_date=? AND lower(recipient_email)=lower(?) AND threshold_days=?''',
                (r['invoice_id'], r['due_date'], email, thr)).fetchone()
            if sent: continue
            it = dict(r); it.update(recipient_id=rc['rid'], email=email, threshold=thr, days_remaining=days)
            out.append(it)
    mobile_rows = c.execute('''SELECT i.id mobile_invoice_id,i.mobile_line_id,m.phone_number line_number,m.provider,m.holder_name,
            i.amount,i.due_date,b.id branch_id,b.name branch_name
        FROM mobile_invoices i JOIN mobile_lines m ON m.id=i.mobile_line_id
        JOIN mobile_branches b ON b.id=m.branch_id
        WHERE i.status='unpaid' AND COALESCE(i.due_date,'')<>'' AND b.archived_at IS NULL''').fetchall()
    for r in mobile_rows:
        try: due = datetime.strptime(r['due_date'], '%Y-%m-%d').date()
        except ValueError: continue
        days = (due - today).days
        if days < 0 or days > mx: continue
        thr = min(t for t in th if t >= days)
        recips = c.execute('''SELECT ar.id rid, COALESCE(NULLIF(u.email,''),ar.email) email
            FROM alert_recipients ar
            JOIN alert_recipient_mobile_branches armb
              ON armb.recipient_id=ar.id AND armb.mobile_branch_id=?
            LEFT JOIN users u ON u.id=ar.user_id
            WHERE ar.enabled=1 AND (ar.user_id IS NULL OR u.status='active')''', (r['branch_id'],)).fetchall()
        for rc in recips:
            email = (rc['email'] or '').strip()
            if not email: continue
            sent = c.execute('''SELECT 1 FROM notification_logs
                WHERE kind='mobile_renewal' AND status='sent' AND mobile_invoice_id=? AND due_date=?
                  AND lower(recipient_email)=lower(?) AND threshold_days=?''',
                (r['mobile_invoice_id'], r['due_date'], email, thr)).fetchone()
            if sent: continue
            it = dict(r); it.update(invoice_id=None, line_id=None, invoice_type='mobile', recipient_id=rc['rid'],
                                   email=email, threshold=thr, days_remaining=days)
            out.append(it)
    return out

def log_attempt(c, it, status, error=None, kind='renewal'):
    if it.get('mobile_invoice_id') is not None:
        kind = 'mobile_renewal'
    c.execute('''INSERT INTO notification_logs(invoice_id,mobile_invoice_id,recipient_id,recipient_email,branch_name,line_number,invoice_type,
        due_date,threshold_days,days_remaining,amount,status,error,kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
        (it.get('invoice_id'), it.get('mobile_invoice_id'), it.get('recipient_id'), it['email'], it.get('branch_name'), it.get('line_number'),
         it.get('invoice_type'), it['due_date'], it['threshold'], it.get('days_remaining'), it.get('amount'),
         status, (error or '')[:500] or None, kind))

def run_check(dry_run=False, sender=None):
    """Evaluate and send. Idempotent: a successfully sent alert is never sent twice."""
    sender = sender or send_mail
    if not RUN_LOCK.acquire(blocking=False):
        return {'busy': True, 'sent': 0, 'failed': 0, 'pending': 0}
    try:
        settings = db.get_settings()
        c = db.conn()
        try:
            items = pending_alerts(c, settings)
            if dry_run:
                return {'dry_run': True, 'pending': len(items), 'sent': 0, 'failed': 0,
                        'items': [{k: it[k] for k in ('branch_name', 'line_number', 'invoice_type', 'due_date', 'days_remaining', 'email', 'threshold')} for it in items]}
            sent = failed = 0
            for it in items:
                subj, text, h = build_message(it, settings)
                try:
                    sender(settings, it['email'], subj, text, h)
                except Exception as e:
                    log_attempt(c, it, 'failed', '%s: %s' % (type(e).__name__, e)); failed += 1
                else:
                    try: log_attempt(c, it, 'sent'); sent += 1
                    except sqlite3.IntegrityError: pass
                c.commit()
            db.set_setting(c, 'last_alert_run', local_now(settings.get('timezone', 'Africa/Cairo')).strftime('%Y-%m-%d %H:%M'))
            c.commit()
            return {'sent': sent, 'failed': failed, 'pending': len(items)}
        finally:
            c.close()
    finally:
        RUN_LOCK.release()

def retry_failed(log_id, sender=None):
    """Retry one failed log row. Safe: refuses if the same alert was already sent."""
    sender = sender or send_mail
    settings = db.get_settings()
    c = db.conn()
    try:
        r = c.execute('SELECT * FROM notification_logs WHERE id=?', (log_id,)).fetchone()
        if not r: return {'error': 'Log entry not found.'}
        if r['status'] != 'failed': return {'error': 'Only failed notifications can be retried.'}
        if r['kind'] == 'mobile_renewal':
            dup = c.execute("""SELECT 1 FROM notification_logs WHERE kind='mobile_renewal' AND status='sent'
                AND mobile_invoice_id=? AND due_date=? AND lower(recipient_email)=lower(?) AND threshold_days=?""",
                (r['mobile_invoice_id'], r['due_date'], r['recipient_email'], r['threshold_days'])).fetchone()
            if dup: return {'error': 'This alert was already delivered successfully.'}
            inv = c.execute('''SELECT i.*,m.id mobile_line_id,m.phone_number,m.provider,m.holder_name,b.name branch_name
                FROM mobile_invoices i JOIN mobile_lines m ON m.id=i.mobile_line_id
                JOIN mobile_branches b ON b.id=m.branch_id WHERE i.id=?''', (r['mobile_invoice_id'],)).fetchone()
            if not inv or inv['status'] == 'paid' or inv['due_date'] != r['due_date']:
                return {'error': 'Invoice was paid or its renewal date changed; alert no longer needed.'}
            today = local_now(settings.get('timezone', 'Africa/Cairo')).date()
            days = (datetime.strptime(inv['due_date'], '%Y-%m-%d').date() - today).days
            it = {'invoice_id': None, 'mobile_invoice_id': inv['id'], 'mobile_line_id': inv['mobile_line_id'],
                  'line_id': None, 'recipient_id': r['recipient_id'], 'email': r['recipient_email'],
                  'branch_name': inv['branch_name'], 'line_number': inv['phone_number'], 'provider': inv['provider'], 'holder_name': inv['holder_name'],
                  'invoice_type': 'mobile', 'due_date': inv['due_date'], 'threshold': r['threshold_days'],
                  'days_remaining': days, 'amount': inv['amount']}
            subj, text, h = build_message(it, settings)
            try: sender(settings, it['email'], subj, text, h)
            except Exception as e:
                c.execute('UPDATE notification_logs SET error=?,created_at=CURRENT_TIMESTAMP WHERE id=?', (('%s: %s' % (type(e).__name__, e))[:500], log_id)); c.commit()
                return {'ok': False, 'error': str(e)}
            c.execute("UPDATE notification_logs SET status='sent',error=NULL,days_remaining=?,created_at=CURRENT_TIMESTAMP WHERE id=?", (days, log_id)); c.commit()
            return {'ok': True}
        if r['kind'] == 'renewal':
            dup = c.execute("SELECT 1 FROM notification_logs WHERE kind='renewal' AND status='sent' AND invoice_id IS ? AND due_date=? AND lower(recipient_email)=lower(?) AND threshold_days=?",
                            (r['invoice_id'], r['due_date'], r['recipient_email'], r['threshold_days'])).fetchone()
            if dup: return {'error': 'This alert was already delivered successfully.'}
            inv = c.execute('''SELECT i.*,l.line_number,b.name branch_name FROM invoices i JOIN lines l ON l.id=i.line_id JOIN branches b ON b.id=l.branch_id WHERE i.id=?''', (r['invoice_id'],)).fetchone()
            if not inv or inv['status'] == 'paid' or inv['due_date'] != r['due_date']:
                return {'error': 'Invoice was paid or its renewal date changed; alert no longer needed.'}
            today = local_now(settings.get('timezone', 'Africa/Cairo')).date()
            days = (datetime.strptime(inv['due_date'], '%Y-%m-%d').date() - today).days
            it = {'invoice_id': inv['id'], 'line_id': inv['line_id'], 'recipient_id': r['recipient_id'], 'email': r['recipient_email'],
                  'branch_name': inv['branch_name'], 'line_number': inv['line_number'], 'invoice_type': inv['invoice_type'],
                  'due_date': inv['due_date'], 'threshold': r['threshold_days'], 'days_remaining': days, 'amount': inv['amount']}
            subj, text, h = build_message(it, settings)
            try: sender(settings, it['email'], subj, text, h)
            except Exception as e:
                c.execute('UPDATE notification_logs SET error=?,created_at=CURRENT_TIMESTAMP WHERE id=?', (('%s: %s' % (type(e).__name__, e))[:500], log_id)); c.commit()
                return {'ok': False, 'error': str(e)}
            c.execute("UPDATE notification_logs SET status='sent',error=NULL,days_remaining=?,created_at=CURRENT_TIMESTAMP WHERE id=?", (days, log_id)); c.commit()
            return {'ok': True}
        return {'error': 'Unsupported log kind.'}
    finally:
        c.close()

# ---------------- scheduler ----------------
_state = {'day': None, 'attempts': 0, 'last': 0.0, 'clean': False}

def _loop():
    while True:
        try:
            s = db.get_settings()
            now = local_now(s.get('timezone', 'Africa/Cairo'))
            today = now.strftime('%Y-%m-%d')
            if _state['day'] != today:
                _state.update(day=today, attempts=0, clean=s.get('last_alert_run', '').startswith(today) and False, last=0.0)
            hour = int(s.get('alert_send_hour') or 8)
            if (s.get('alerts_enabled') == '1' and now.hour >= hour and not _state['clean']
                    and _state['attempts'] < 3 and time.time() - _state['last'] >= 3600):
                res = run_check()
                _state['attempts'] += 1; _state['last'] = time.time()
                if not res.get('busy') and res.get('failed', 0) == 0: _state['clean'] = True
        except Exception as e:
            print('[alerts] scheduler error:', e)
        time.sleep(60)

def start_scheduler():
    t = threading.Thread(target=_loop, name='alert-scheduler', daemon=True)
    t.start(); return t
