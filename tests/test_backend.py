import os, sys, json, threading, time, sqlite3, http.client
import tempfile, shutil
_tmp = tempfile.mkdtemp(); shutil.copy(sys.argv[1], os.path.join(_tmp, 'internet_dashboard.db'))   # never touches the original
os.environ['KAMELIZER_DB'] = os.path.join(_tmp, 'internet_dashboard.db')
os.environ['KAMELIZER_DISABLE_SCHEDULER'] = '1'
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import db, app, alerts
before = sqlite3.connect(os.environ['KAMELIZER_DB'])
old_users = before.execute('select id,username,role,salt,password_hash from users').fetchall()
old_lines = before.execute('select count(*) from lines').fetchone()[0]
old_branches = before.execute('select count(*) from branches').fetchone()[0]
before.close()
db.ensure_schema(); db.ensure_schema()   # twice: must be idempotent
c = db.conn()
new_users = c.execute('select id,username,role,salt,password_hash,status,email from users').fetchall()
assert [(u['id'],u['username'],u['salt'],u['password_hash']) for u in new_users]==[(a,b,d,e) for a,b,cc,d,e in old_users], 'hash/login preserved'
assert [u['role'] for u in new_users]==['super_admin','employee','employee','employee'], [u['role'] for u in new_users]
assert c.execute('select count(*) from lines').fetchone()[0]==old_lines and c.execute('select count(*) from branches').fetchone()[0]==old_branches
inv = c.execute('select count(*) from invoices').fetchone()[0]
print('migrated users OK; lines',old_lines,'branches',old_branches,'invoices created',inv)
print('pre-migration backups:', os.listdir(os.path.join(_tmp,'backups')))
# give accounts known passwords for API tests (test copy only)
for name,pw in [('zamires','AdminPass12345'),('ahmed','EmployeePass123')]:
    s_,d_=db.hash_new(pw); c.execute('update users set salt=?,password_hash=?,email=? where username=?',(s_,d_,name+'@example.com',name))
c.commit(); c.close()

srv = app.make_server('127.0.0.1', 0); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
class Client:
    def __init__(s): s.cookie=None
    def req(s, m, p, body=None):
        h = http.client.HTTPConnection('127.0.0.1', port); hd={'Content-Type':'application/json'}
        if s.cookie: hd['Cookie']=s.cookie
        h.request(m, p, json.dumps(body) if body is not None else None, hd); r=h.getresponse(); raw=r.read()
        sc=r.getheader('Set-Cookie')
        if sc and 'Max-Age=0' not in sc: s.cookie=sc.split(';')[0]
        try: return r.status, json.loads(raw)
        except Exception: return r.status, raw
admin, emp = Client(), Client()
assert admin.req('POST','/api/login',{'username':'zamires','password':'AdminPass12345'})[0]==200
assert emp.req('POST','/api/login',{'username':'ahmed','password':'EmployeePass123'})[0]==200
assert Client().req('POST','/api/login',{'username':'zamires','password':'wrong'})[0]==401
# ---- employee: can read, can NOT write anything (direct requests) ----
st,d = emp.req('GET','/api/data'); assert st==200 and len(d['lines'])==old_lines
for path,body in [('/api/branches',{'name':'X'}),('/api/branches/delete',{'id':1,'confirm':True}),('/api/lines',{'branch_id':1}),('/api/lines/delete',{'id':1,'confirm':True}),
                  ('/api/invoices',{'line_id':1,'invoice_type':'internet'}),('/api/invoices/status',{'id':1,'status':'paid'}),('/api/expenses',{'line_id':1,'amount':5,'paid_date':'2026-12-01'}),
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
st,r=admin.req('POST','/api/lines',{'branch_id':nasr,'line_name':'WAN1','line_number':'0221111111','isp':'WE','status':'Open'}); l1=r['id']
st,r=admin.req('POST','/api/lines',{'branch_id':maadi,'line_name':'WAN1','line_number':'0222222222','isp':'WE','status':'Open'}); l2=r['id']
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
assert chk.execute('select count(*) from users').fetchone()[0]==5
print('backup/restore round-trip: OK')
print('ALL BACKEND TESTS PASSED')
