import os, sys, json, threading, time, sqlite3, http.client
import tempfile, shutil
_tmp = tempfile.mkdtemp(); shutil.copy(sys.argv[1], os.path.join(_tmp, 'internet_dashboard.db'))   # never touches the original
os.environ['KAMELIZER_DB'] = os.path.join(_tmp, 'internet_dashboard.db')
os.environ['KAMELIZER_DISABLE_SCHEDULER'] = '1'
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import db, app, alerts
before = sqlite3.connect(os.environ['KAMELIZER_DB'])
old_users = before.execute('select id,username,role,salt,password_hash from users').fetchall()
initial_user_count = len(old_users)
old_lines = before.execute('select count(*) from lines').fetchone()[0]
old_branches = before.execute('select count(*) from branches').fetchone()[0]
old_line_cols = {row[1] for row in before.execute('pragma table_info(lines)')}
old_line_data = before.execute('select id,connection_type,quota,%s from lines' %
                               ('bandwidth_mbps' if 'bandwidth_mbps' in old_line_cols else '0')).fetchall()
old_tables = {row[0] for row in before.execute("select name from sqlite_master where type='table'")}
old_mobile_lines = before.execute('select count(*) from mobile_lines').fetchone()[0] if 'mobile_lines' in old_tables else 0
old_mobile_invoices = before.execute('select count(*) from mobile_invoices').fetchone()[0] if 'mobile_invoices' in old_tables else 0
old_mobile_payments = before.execute('select count(*) from mobile_payments').fetchone()[0] if 'mobile_payments' in old_tables else 0
legacy_mobile_seed = None
mobile_line_fks = {row[2] for row in before.execute('pragma foreign_key_list(mobile_lines)')} if 'mobile_lines' in old_tables else set()
if old_mobile_lines == 0 and 'branches' in mobile_line_fks and {'mobile_lines','mobile_invoices','mobile_payments'}.issubset(old_tables):
    branch = before.execute('select id,name from branches order by id limit 1').fetchone()
    if branch:
        cur = before.execute('''INSERT INTO mobile_lines(branch_id,phone_number,subscription,package_cost)
                                VALUES(?,?,?,?)''', (branch[0], '+201099999999', 'Migration test', 100))
        seed_id = cur.lastrowid
        inv_id = before.execute('''INSERT INTO mobile_invoices(mobile_line_id,amount,due_date,status)
                                   VALUES(?,?,?,'paid')''', (seed_id, 100, '2026-12-01')).lastrowid
        before.execute('''INSERT INTO mobile_payments(mobile_line_id,mobile_invoice_id,paid_date,amount,description)
                          VALUES(?,?,?,?,?)''', (seed_id, inv_id, '2026-12-01', 100, 'Migration test'))
        before.commit()
        legacy_mobile_seed = (seed_id, branch[0], branch[1], inv_id)
before.close()
db.ensure_schema(); db.ensure_schema()   # twice: must be idempotent
c = db.conn()
if 'bandwidth_mbps' not in old_line_cols:
    assert c.execute('select count(*) from lines where bandwidth_mbps<>0').fetchone()[0]==0, 'new bandwidth should start at zero'
new_users = c.execute('select id,username,role,salt,password_hash,status,email,internet_access,mobile_access,internet_edit,mobile_edit from users').fetchall()
assert [(u['id'],u['username'],u['salt'],u['password_hash']) for u in new_users]==[(a,b,d,e) for a,b,cc,d,e in old_users], 'hash/login preserved'
expected_roles = ['super_admin' if u[2]=='manager' else u[2] for u in old_users]
assert [u['role'] for u in new_users]==expected_roles, [u['role'] for u in new_users]
for u in new_users:
    assert u['internet_access']==1 and u['mobile_access']==(1 if u['role'] in ('super_admin','mobile_lines_manager') else 0), (u['username'],u['internet_access'],u['mobile_access'])
    assert u['internet_edit']==(1 if u['role']=='super_admin' else 0), (u['username'],u['internet_edit'])
    assert u['mobile_edit']==(1 if u['role'] in ('super_admin','mobile_lines_manager') else 0), (u['username'],u['mobile_edit'])
assert c.execute('select count(*) from lines').fetchone()[0]==old_lines and c.execute('select count(*) from branches').fetchone()[0]==old_branches
assert c.execute('select count(*) from mobile_lines').fetchone()[0]==old_mobile_lines+(1 if legacy_mobile_seed else 0)
assert c.execute('select count(*) from mobile_invoices').fetchone()[0]==old_mobile_invoices+(1 if legacy_mobile_seed else 0)
assert c.execute('select count(*) from mobile_payments').fetchone()[0]==old_mobile_payments+(1 if legacy_mobile_seed else 0)
assert 'provider' in {row['name'] for row in c.execute('pragma table_info(mobile_lines)')}
assert 'holder_name' in {row['name'] for row in c.execute('pragma table_info(mobile_lines)')}
assert 'voided_invoices' in {row[0] for row in c.execute("select name from sqlite_master where type='table'")}
assert c.execute("select value from settings where key='schema_version'").fetchone()[0]=='10'
for line_id,connection_type,quota,bandwidth in old_line_data:
    expected_capacity,expected_unit=db.legacy_line_capacity(connection_type,quota,bandwidth)
    migrated=c.execute('select capacity_value,capacity_unit from lines where id=?',(line_id,)).fetchone()
    assert migrated['capacity_value']==expected_capacity and migrated['capacity_unit']==expected_unit,(line_id,tuple(migrated))
if legacy_mobile_seed:
    seed_id, old_branch_id, old_branch_name, inv_id = legacy_mobile_seed
    migrated_branch = c.execute('select id,name from mobile_branches where id=?', (old_branch_id,)).fetchone()
    migrated_line = c.execute('select branch_id,provider from mobile_lines where id=?', (seed_id,)).fetchone()
    assert tuple(migrated_branch)==(old_branch_id,old_branch_name)
    assert migrated_line['branch_id']==old_branch_id and migrated_line['provider']==''
    assert c.execute('select count(*) from mobile_invoices where id=? and mobile_line_id=?', (inv_id,seed_id)).fetchone()[0]==1
    assert c.execute('select count(*) from mobile_payments where mobile_line_id=?', (seed_id,)).fetchone()[0]==1
    assert c.execute('pragma foreign_key_check').fetchall()==[]
    assert c.execute('select count(*) from mobile_branches where id=?', (old_branch_id,)).fetchone()[0]==1
c.execute('delete from mobile_lines')
c.execute('delete from mobile_branches')
c.commit()
assert c.execute('select count(*) from mobile_invoices').fetchone()[0]==0
assert c.execute('select count(*) from mobile_payments').fetchone()[0]==0
assert c.execute('select count(*) from mobile_branches').fetchone()[0]==0, 'mobile test fixture should be clean and independent'
inv = c.execute('select count(*) from invoices').fetchone()[0]
print('migrated users OK; lines',old_lines,'branches',old_branches,'invoices created',inv)
backup_dir=os.path.join(_tmp,'backups')
print('pre-migration backups:', os.listdir(backup_dir) if os.path.isdir(backup_dir) else [])
# give accounts known passwords for API tests (test copy only)
for name,pw in [('zamires','AdminPass12345'),('ahmed','EmployeePass123')]:
    s_,d_=db.hash_new(pw); c.execute('update users set salt=?,password_hash=?,email=? where username=?',(s_,d_,name+'@example.com',name))
c.commit(); c.close()

srv = app.make_server('127.0.0.1', 0); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
class Client:
    def __init__(s): s.cookie=None; s.csrf=None
    def req(s, m, p, body=None):
        h = http.client.HTTPConnection('127.0.0.1', port); hd={'Content-Type':'application/json'}
        if s.cookie: hd['Cookie']=s.cookie
        if s.csrf and m=='POST': hd['X-CSRF-Token']=s.csrf
        h.request(m, p, json.dumps(body) if body is not None else None, hd); r=h.getresponse(); raw=r.read()
        sc=r.getheader('Set-Cookie')
        if sc and 'Max-Age=0' not in sc: s.cookie=sc.split(';')[0]
        try:
            result=json.loads(raw)
            if p=='/api/session' and isinstance(result,dict): s.csrf=result.get('csrf')
            if isinstance(result,dict) and result.get('csrf'): s.csrf=result['csrf']
            return r.status, result
        except Exception: return r.status, raw
admin, emp = Client(), Client()
assert admin.req('POST','/api/login',{'username':'zamires','password':'AdminPass12345'})[0]==200
assert emp.req('POST','/api/login',{'username':'ahmed','password':'EmployeePass123'})[0]==200
assert Client().req('POST','/api/login',{'username':'zamires','password':'wrong'})[0]==401
# ---- employee: can read, can NOT write anything (direct requests) ----
st,d = emp.req('GET','/api/data'); assert st==200 and len(d['lines'])==old_lines
for path,body in [('/api/branches',{'name':'X'}),('/api/branches/delete',{'id':1,'confirm':True}),('/api/lines',{'branch_id':1}),('/api/lines/delete',{'id':1,'confirm':True}),
                  ('/api/invoices',{'line_id':1,'invoice_type':'internet'}),('/api/invoices/status',{'id':1,'status':'paid'}),('/api/expenses',{'line_id':1,'amount':5,'paid_date':'2026-12-01'}),
                  ('/api/mobile-branches',{'name':'Employee branch'}),('/api/mobile-branches/delete',{'id':1,'confirm':True}),
                  ('/api/mobile-lines',{'branch_id':1,'phone_number':'+201000000000','provider':'Orange','subscription':'Data'}),('/api/mobile-lines/delete',{'id':1,'confirm':True}),
                  ('/api/users',{'username':'hack','password':'x'*12,'email':'a@b.co'}),('/api/users/password',{'id':1,'password':'x'*12}),('/api/settings',{'alert_days_before':'1'}),
                  ('/api/recipients',{'email':'a@b.co'}),('/api/email/test',{'to':'a@b.co'}),('/api/alerts/run',{}),('/api/notifications/retry',{'id':1})]:
    st,_=emp.req('POST',path,body); assert st==403,(path,st)
for path in ['/api/users','/api/settings','/api/recipients','/api/notifications','/api/backup']:
    assert emp.req('GET',path)[0]==403,path
assert emp.req('PUT','/api/lines',{})[0]==405 and emp.req('DELETE','/api/lines')[0]==405
assert Client().req('GET','/api/data')[0]==401 and Client().req('POST','/api/branches',{'name':'x'})[0]==401
print('employee view-only enforced on server: OK')
# ---- branches ----
st,r=admin.req('POST','/api/branches',{'name':'Nasr City','address':'Abbas El Akkad'}); assert st==200; nasr=r['id']
assert admin.req('POST','/api/branches',{'name':'Nasr City'})[0]==409
st,r=admin.req('POST','/api/branches',{'name':'Maadi'}); maadi=r['id']
st,r=admin.req('POST','/api/branches',{'name':'Tagamoa'}); tag=r['id']
st,r=admin.req('POST','/api/lines',{'branch_id':nasr,'line_name':'WAN1','line_number':'0221111111','isp':'WE','connection_type':'FTTH','quota':'300 GB','status':'Open','bandwidth_mbps':100,'notes':'ISP contract contact'}); l1=r['id']
st,r=admin.req('POST','/api/lines',{'branch_id':maadi,'line_name':'WAN1','line_number':'0222222222','isp':'WE','connection_type':'Leasedline','quota':'unlimited','status':'Open','bandwidth_mbps':200}); l2=r['id']
assert next(l for l in admin.req('GET','/api/data')[1]['lines'] if l['id']==l1)['bandwidth_mbps']==100
st,_=admin.req('POST','/api/lines',{'id':l1,'branch_id':nasr,'line_name':'WAN1','line_number':'0221111111','isp':'WE','connection_type':'FTTH','quota':'350 GB','status':'Open','bandwidth_mbps':150,'notes':'ISP contract contact'}); assert st==200
employee_lines=emp.req('GET','/api/data')[1]['lines']
assert next(l for l in employee_lines if l['id']==l1)['notes']=='ISP contract contact'
assert next(l for l in employee_lines if l['id']==l1)['bandwidth_mbps']==150
assert next(l for l in employee_lines if l['id']==l1)['quota']=='350 GB'
assert next(l for l in employee_lines if l['id']==l2)['bandwidth_mbps']==200
print('employee notes and single line bandwidth are visible: OK')
# ---- mobile dashboard permissions and independent line management ----
st,r=admin.req('POST','/api/users',{'username':'mobilemgr','password':'MobilePassword99','email':'mobile@company.com','role':'mobile_lines_manager'}); mobilemgr=r['id']
mobile=Client(); assert mobile.req('POST','/api/login',{'username':'mobilemgr','password':'MobilePassword99'})[0]==200
assert mobile.req('GET','/api/data')[0]==403
mobile_data=mobile.req('GET','/api/mobile-data')[1]
assert mobile_data['branches']==[] and mobile_data['mobile_lines']==[]
internet_branch_count=len(admin.req('GET','/api/data')[1]['branches'])
st,r=mobile.req('POST','/api/mobile-branches',{'name':'Nasr City'}); assert st==200; mobile_branch=r['id']
assert len(admin.req('GET','/api/data')[1]['branches'])==internet_branch_count
assert mobile.req('POST','/api/lines',{'branch_id':nasr,'line_number':'should-not-write'})[0]==403
assert mobile.req('POST','/api/mobile-lines',{'branch_id':nasr,'phone_number':'+201000000010','provider':'Orange','subscription':'Data'})[0]==400
st,r=mobile.req('POST','/api/mobile-lines',{'branch_id':mobile_branch,'phone_number':'+201000000000','provider':'Orange','subscription':'Business 20GB','package_details':'20 GB data','package_cost':450,'recharge_amount':500,'renewal_date':'2026-12-30','holder_name':'Ahmed Ali'})
assert st==200; mid=r['id']
mobile.req('POST','/api/mobile-lines',{'id':mid,'branch_id':mobile_branch,'phone_number':'+201000000000','provider':'WE','subscription':'Business 30GB','package_cost':600,'recharge_amount':650,'renewal_date':'2027-01-30','holder_name':'Ahmed Ali'})
mlines=mobile.req('GET','/api/mobile-data')[1]['mobile_lines']
assert len(mlines)==1 and mlines[0]['branch_id']==mobile_branch and mlines[0]['package_cost']==600 and mlines[0]['provider']=='WE' and mlines[0]['holder_name']=='Ahmed Ali'
st,_=mobile.req('POST','/api/mobile-lines',{'id':mid,'branch_id':mobile_branch,'phone_number':'+201000000000','provider':'InfraTec','subscription':'Business 30GB','package_cost':600,'recharge_amount':650,'renewal_date':'2027-01-30'})
assert st==200 and next(l for l in mobile.req('GET','/api/mobile-data')[1]['mobile_lines'] if l['id']==mid)['provider']=='InfraTec'
assert mobile.req('POST','/api/mobile-lines',{'branch_id':mobile_branch,'phone_number':'+201000000003','provider':'T-Mobile','subscription':'Data'})[0]==400
assert mobile.req('POST','/api/mobile-lines',{'branch_id':mobile_branch,'phone_number':'bad','provider':'Orange','subscription':'Data'})[0]==400
assert emp.req('GET','/api/mobile-data')[0]==403
before_mobile_billing=admin.req('GET','/api/data')[1]
st,r=mobile.req('POST','/api/mobile-invoices',{'mobile_line_id':mid,'amount':600,'due_date':'2027-01-30','notes':'Jan plan'}); mi=r['id']
mobile.req('POST','/api/mobile-invoices/status',{'id':mi,'status':'paid','record_payment':True})
mobile.req('POST','/api/mobile-invoices/renew',{'id':mi,'due_date':'2027-02-28'})
md=mobile.req('GET','/api/mobile-data')[1]
assert len(md['mobile_invoices'])==2 and len(md['mobile_payments'])==1
after_mobile_billing=admin.req('GET','/api/data')[1]
assert len(after_mobile_billing['invoices'])==len(before_mobile_billing['invoices'])
assert len(after_mobile_billing['payments'])==len(before_mobile_billing['payments'])
mr=mobile.req('GET','/api/mobile-reports')[1]['branches']
mobile_branch_report=next(b for b in mr if b['branch_id']==mobile_branch)
assert mobile_branch_report['invoice_total']==1200 and mobile_branch_report['paid_total']==600 and mobile_branch_report['unpaid_total']==600 and mobile_branch_report['payment_total']==600 and mobile_branch_report['recharge_total']==650, mobile_branch_report
assert admin.req('POST','/api/mobile-branches/delete',{'id':mobile_branch,'confirm':False})[0]==400
assert admin.req('POST','/api/mobile-branches/delete',{'id':mobile_branch,'confirm':True})[0]==200
md=mobile.req('GET','/api/mobile-data')[1]
assert md['branches']==[] and md['mobile_lines']==[] and md['mobile_invoices']==[] and md['mobile_payments']==[]
assert len(admin.req('GET','/api/data')[1]['branches'])==internet_branch_count
print('mobile dashboard access, billing history and branch reports: OK')
admin.req('POST','/api/users',{'username':'mobileboth','password':'MobilePassword99','email':'both@company.com','role':'mobile_lines_manager','internet_access':True})
mobileboth=Client(); assert mobileboth.req('POST','/api/login',{'username':'mobileboth','password':'MobilePassword99'})[0]==200
assert mobileboth.req('GET','/api/data')[0]==200 and mobileboth.req('GET','/api/mobile-data')[0]==200
assert mobileboth.req('POST','/api/lines',{'branch_id':nasr,'line_number':'must-not-write'})[0]==403
st,r=mobileboth.req('POST','/api/mobile-branches',{'name':'Mobile only'}); assert st==200
assert mobileboth.req('POST','/api/mobile-lines',{'branch_id':r['id'],'phone_number':'+201000000002','provider':'Etisalat','subscription':'Data'})[0]==200
print('mobile manager can view Internet and manage mobile only: OK')
admin.req('POST','/api/users',{'username':'internetedit','password':'InternetPassword99','email':'internet@company.com','role':'mobile_lines_manager','internet_permission':'edit','mobile_permission':'view'})
internetedit=Client(); assert internetedit.req('POST','/api/login',{'username':'internetedit','password':'InternetPassword99'})[0]==200
assert internetedit.req('GET','/api/data')[0]==200 and internetedit.req('GET','/api/mobile-data')[0]==200
st,r=internetedit.req('POST','/api/lines',{'branch_id':nasr,'line_name':'Capacity test','capacity_value':75,'capacity_unit':'GB','status':'Open'})
assert st==200
capacity_line=next(l for l in internetedit.req('GET','/api/data')[1]['lines'] if l['id']==r['id'])
assert capacity_line['capacity_value']==75 and capacity_line['capacity_unit']=='GB'
assert internetedit.req('POST','/api/mobile-branches',{'name':'Must be denied'})[0]==403
assert internetedit.req('POST','/api/mobile-lines',{'branch_id':mobile_branch,'phone_number':'+201000000004','provider':'WE','subscription':'Data'})[0]==403
admin.req('POST','/api/users',{'username':'mobileedit','password':'MobileEditPassword99','email':'mobileedit@company.com','role':'employee','internet_permission':'view','mobile_permission':'edit'})
mobileedit=Client(); assert mobileedit.req('POST','/api/login',{'username':'mobileedit','password':'MobileEditPassword99'})[0]==200
assert mobileedit.req('GET','/api/data')[0]==200 and mobileedit.req('GET','/api/mobile-data')[0]==200
assert mobileedit.req('POST','/api/branches',{'name':'Internet edit denied'})[0]==403
assert mobileedit.req('POST','/api/mobile-branches',{'name':'Employee mobile edit'})[0]==200
print('per-dashboard edit/view permissions and explicit GB capacity: OK')
admin.req('POST','/api/users',{'username':'mobileview','password':'ViewerPassword99','email':'viewer@company.com','role':'employee','internet_access':False,'mobile_access':True})
viewer=Client(); assert viewer.req('POST','/api/login',{'username':'mobileview','password':'ViewerPassword99'})[0]==200
assert viewer.req('GET','/api/data')[0]==403 and viewer.req('GET','/api/mobile-data')[0]==200
assert viewer.req('POST','/api/mobile-lines',{'branch_id':nasr,'phone_number':'+201000000001','subscription':'Data'})[0]==403
print('per-user dashboard access flags: OK')
# ---- two independent invoices on one line ----
today = alerts.local_now().date()
due5 = (today+__import__('datetime').timedelta(days=5)).isoformat()
st,r=admin.req('POST','/api/invoices',{'line_id':l1,'invoice_type':'internet','amount':500,'due_date':due5}); inet=r['id']
st,r=admin.req('POST','/api/invoices',{'line_id':l1,'invoice_type':'landline','amount':120,'due_date':(today+__import__('datetime').timedelta(days=9)).isoformat()}); land=r['id']
assert admin.req('POST','/api/invoices',{'line_id':l1,'invoice_type':'internet','amount':1})[0]==409
admin.req('POST','/api/invoices/status',{'id':inet,'status':'paid'})
inv={i['id']:i for i in admin.req('GET','/api/data')[1]['invoices']}
assert inv[inet]['status']=='paid' and inv[land]['status']=='unpaid' and inv[land]['amount']==120
admin.req('POST','/api/invoices',{'id':land,'line_id':l1,'invoice_type':'landline','amount':130,'due_date':inv[land]['due_date'],'status':'unpaid'})
inv={i['id']:i for i in admin.req('GET','/api/data')[1]['invoices']}
assert inv[inet]['amount']==500 and inv[inet]['status']=='paid' and inv[land]['amount']==130
admin.req('POST','/api/invoices',{'id':inet,'line_id':l1,'invoice_type':'internet','amount':500,'due_date':due5,'status':'unpaid'})
print('independent invoices: OK')
# ---- users ----
st,r=admin.req('POST','/api/users',{'username':'sara','password':'SaraPassword99','email':'sara@company.com','role':'employee'}); assert st==200; sara=r['id']
# account invitations are email-based and do not require an account-ID login flow
st,r=admin.req('POST','/api/users',{'username':'invitee','email':'invitee@company.com','role':'employee'}); assert st==200 and r['invitation'] and r['email']=='invitee@company.com'
invited=r['id']
_ic=sqlite3.connect(os.environ['KAMELIZER_DB'])
invite_row=_ic.execute('select token_hash,expires_at from account_invitations where user_id=?',(invited,)).fetchone()
assert invite_row and invite_row[1]
raw_hash=invite_row[0]; _ic.close()
assert raw_hash
invitation_token=r['invitation_url'].split('invite=',1)[1]
invite_client=Client()
info_status,info=invite_client.req('GET','/api/invitations/accept?token='+invitation_token)
assert info_status==200 and info['email']=='invitee@company.com'
st,_=invite_client.req('POST','/api/invitations/accept',{'token':invitation_token,'email':'wrong@company.com','username':'invitee','password':'InvitePass123'})
assert st==400
st,_=invite_client.req('POST','/api/invitations/accept',{'token':invitation_token,'email':'invitee@company.com','username':'invitee','password':'InvitePass123'})
assert st==200
assert Client().req('POST','/api/login',{'username':'invitee@company.com','password':'InvitePass123'})[0]==200
assert admin.req('POST','/api/users',{'username':'bad','password':'short','email':'x@y.com'})[0]==400
assert admin.req('POST','/api/users',{'username':'bad2','password':'LongEnoughPw1','email':'nope'})[0]==400
_rc=sqlite3.connect(os.environ['KAMELIZER_DB']); raw=_rc.execute("select password_hash,salt from users where username='sara'").fetchone(); _rc.close()
assert 'SaraPassword99' not in raw[0] and len(raw[0])==64
# last super admin protection
assert admin.req('POST','/api/users/delete',{'id':1})[0]==400
assert admin.req('POST','/api/users',{'id':1,'username':'zamires','email':'z@x.co','role':'employee','status':'active'})[0]==400
# disable: sara cannot log in and live session dies
sc=Client(); assert sc.req('POST','/api/login',{'username':'sara','password':'SaraPassword99'})[0]==200
admin.req('POST','/api/users',{'id':sara,'username':'sara','email':'sara@company.com','role':'employee','status':'disabled'})
assert sc.req('GET','/api/data')[0]==401 and Client().req('POST','/api/login',{'username':'sara','password':'SaraPassword99'})[0]==403
admin.req('POST','/api/users',{'id':sara,'username':'sara','email':'sara@company.com','role':'employee','status':'active'})
print('users/security: OK')
# ---- recipients & alert filtering ----
st,r=admin.req('POST','/api/recipients',{'email':'ahmed@company.com','display_name':'Ahmed','branch_ids':[nasr]}); r1=r['id']
st,r=admin.req('POST','/api/recipients',{'user_id':sara,'branch_ids':[maadi,tag]}); r2=r['id']
st,r=admin.req('POST','/api/recipients',{'email':'off@company.com','branch_ids':[nasr],'enabled':False}); r3=r['id']
assert admin.req('POST','/api/recipients',{'email':'ahmed@company.com','branch_ids':[]})[0]==409
admin.req('POST','/api/settings',{'alert_days_before':'5','alerts_enabled':True})
sent_log=[]
def fake(settings,to,subj,text,html):
    sent_log.append((to,subj,text))
res=alerts.run_check(dry_run=True); print('dry run:',res['pending'])
assert res['pending']==1 and res['items'][0]['email']=='ahmed@company.com'   # nasr only; maadi has no invoice; disabled recipient skipped
res=alerts.run_check(sender=fake); assert res['sent']==1 and sent_log[0][0]=='ahmed@company.com'
body=sent_log[0][2]; assert 'Branch: Nasr City' in body and 'Internet' in body and 'Days Remaining: 5 Days' in body and '500 EGP' in body, body
res=alerts.run_check(sender=fake); assert res['sent']==0 and len(sent_log)==1
print('no duplicates: OK'); print(body)
# maadi invoice -> sara only
admin.req('POST','/api/invoices',{'line_id':l2,'invoice_type':'landline','amount':99,'due_date':due5})
res=alerts.run_check(sender=fake); assert res['sent']==1 and sent_log[-1][0]=='sara@company.com'
# changing renewal date -> new cycle re-evaluated; paid -> not sent
admin.req('POST','/api/invoices',{'id':inet,'line_id':l1,'invoice_type':'internet','amount':500,'due_date':(today+__import__('datetime').timedelta(days=3)).isoformat(),'status':'unpaid'})
res=alerts.run_check(sender=fake); assert res['sent']==1, res
admin.req('POST','/api/invoices/status',{'id':land,'status':'paid'})
admin.req('POST','/api/invoices',{'id':land,'line_id':l1,'invoice_type':'landline','amount':130,'due_date':due5,'status':'unpaid'})
# failure path + retry without duplicates
def boom(*a): raise RuntimeError('SMTP down')
admin.req('POST','/api/invoices',{'id':land,'line_id':l1,'invoice_type':'landline','amount':130,'due_date':due5,'status':'unpaid'})
res=alerts.run_check(sender=boom); assert res['failed']>=1 and res['sent']==0, res
logs=admin.req('GET','/api/notifications')[1]['logs']; failed=[l for l in logs if l['status']=='failed']; assert failed and 'SMTP down' in failed[0]['error']
r=alerts.retry_failed(failed[0]['id'], sender=fake); assert r.get('ok'), r
assert alerts.retry_failed(failed[0]['id'], sender=fake).get('error')     # already sent -> refuse
n=len(sent_log); res=alerts.run_check(sender=fake); assert res['sent']==0 and len(sent_log)==n
# deactivate user-recipient's account -> no alerts to them
print('alerts/logging/retry: OK')
# employee who is a recipient stays view-only
assert emp.req('POST','/api/branches',{'name':'zz'})[0]==403
# archive / delete flow
assert admin.req('POST','/api/branches/delete',{'id':nasr})[0]==400
admin.req('POST','/api/branches/archive',{'id':nasr,'archived':True})
res=alerts.run_check(dry_run=True); assert all(i['branch_name']!='Nasr City' for i in res.get('items',[]))
# ---- mobile renewal alerts use independent mobile-branch assignments ----
import time as _time
mobile_branch_name='Alert Mobile '+str(int(_time.time()))
alert_phone='+2010%08d' % (int(_time.time()) % 100000000)
st,r=admin.req('POST','/api/mobile-branches',{'name':mobile_branch_name}); assert st==200; alert_mbid=r['id']
st,r=admin.req('POST','/api/mobile-lines',{'branch_id':alert_mbid,'phone_number':alert_phone,'provider':'Orange','subscription':'Business Data'}); assert st==200; alert_mid=r['id']
st,r=admin.req('POST','/api/mobile-invoices',{'mobile_line_id':alert_mid,'amount':250,'due_date':due5}); assert st==200; alert_mii=r['id']
st,r=admin.req('POST','/api/recipients',{'email':'mobile-alert@company.com','display_name':'Mobile alert only',
    'branch_ids':[],'mobile_branch_ids':[alert_mbid]}); assert st==200; mobile_rc=r['id']
recipients=admin.req('GET','/api/recipients')[1]['recipients']
assert next(x for x in recipients if x['id']==mobile_rc)['mobile_branch_ids']==[alert_mbid]
res=alerts.run_check(dry_run=True)
assert res['pending']==1 and res['items'][0]['email']=='mobile-alert@company.com' and res['items'][0]['invoice_type']=='mobile',res
res=alerts.run_check(sender=fake); assert res['sent']==1 and sent_log[-1][0]=='mobile-alert@company.com'
assert 'Mobile subscription' in sent_log[-1][2] and 'Provider: Orange' in sent_log[-1][2] and 'Line Number: '+alert_phone in sent_log[-1][2]
assert alerts.run_check(sender=fake)['sent']==0
admin.req('POST','/api/mobile-invoices',{'id':alert_mii,'mobile_line_id':alert_mid,'amount':250,
    'due_date':(today+__import__('datetime').timedelta(days=4)).isoformat(),'status':'unpaid'})
res=alerts.run_check(sender=boom); assert res['failed']==1 and res['sent']==0,res
mobile_failed=next(l for l in admin.req('GET','/api/notifications')[1]['logs'] if l['kind']=='mobile_renewal' and l['status']=='failed')
assert mobile_failed['mobile_invoice_id']==alert_mii
assert alerts.retry_failed(mobile_failed['id'],sender=fake).get('ok')
assert alerts.retry_failed(mobile_failed['id'],sender=fake).get('error')
print('mobile renewal alerts, independent recipients, logging and retry: OK')
st,raw=admin.req('GET','/api/backup'); assert st==200
# backup -> restore round trip keeps everything
import backup_tool
bk=backup_tool.backup(os.path.join(_tmp,'bk'))
n_before=sqlite3.connect(bk).execute('select count(*) from invoices').fetchone()[0]
admin.req('POST','/api/branches/delete',{'id':maadi,'confirm':True})
import gc; gc.collect()   # the real procedure stops the service first: no open handles during restore
backup_tool.restore(bk)
chk=sqlite3.connect(os.environ['KAMELIZER_DB'])
assert chk.execute('select count(*) from invoices').fetchone()[0]==n_before and chk.execute("select count(*) from branches where name='Maadi'").fetchone()[0]==1
assert chk.execute('select count(*) from users').fetchone()[0]==initial_user_count+7
print('backup/restore round-trip: OK')
print('ALL BACKEND TESTS PASSED')
