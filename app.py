import os,sqlite3,io,csv,zipfile,base64,hashlib,time,threading,xml.etree.ElementTree as ET,requests
from functools import wraps
from datetime import datetime
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import load_der_private_key
from cryptography.fernet import Fernet,InvalidToken
from flask import Flask,request,session,redirect,render_template,send_file,jsonify
from datetime import date,datetime,timedelta
from werkzeug.security import generate_password_hash,check_password_hash
app=Flask(__name__);app.secret_key=os.getenv('CFDI_SECRET','change-me');app.config['SESSION_PERMANENT']=True;app.config['PERMANENT_SESSION_LIFETIME']=timedelta(days=365);app.config['SESSION_REFRESH_EACH_REQUEST']=True;app.config['SESSION_COOKIE_HTTPONLY']=True;app.config['SESSION_COOKIE_SAMESITE']='Lax';app.config['SESSION_COOKIE_SECURE']=os.getenv('COOKIE_SECURE','1')=='1'
BASE=Path(__file__).resolve().parent
DB=str(BASE/'cfdi_auditor.db')
SUPABASE_URL=os.getenv('SUPABASE_URL','https://sfeewhvdsxaurmwutjrr.supabase.co').rstrip('/')
SUPABASE_KEY=os.getenv('SUPABASE_KEY','')
CERT_DIR=BASE/'private_efirma';CERT_DIR.mkdir(exist_ok=True)
EFIRMA_TTL=900
MONITORS=set(); MONITORS_LOCK=threading.Lock(); SAT_ZIPS={}; SAT_ZIPS_LOCK=threading.Lock()
def vault():
 return Fernet(base64.urlsafe_b64encode(hashlib.sha256(os.getenv('CFDI_SECRET','change-me').encode()).digest()))
def purge_efirma():
 for p in CERT_DIR.glob('*.enc'):
  try:
   if time.time()-p.stat().st_mtime>EFIRMA_TTL: p.unlink()
  except FileNotFoundError: pass
def active_company_id(): return int(session.get('company_id',1))
def company_dir():
 p=CERT_DIR/f'company_{active_company_id()}';p.mkdir(exist_ok=True);return p
def stored_efirma():
 purge_efirma(); p=company_dir(); return p/'cert.cer.enc',p/'private.key.enc'
def stored_password():
 purge_efirma(); return company_dir()/'efirma.password.enc'
def read_efirma_password():
 p=stored_password()
 if not p.exists(): raise FileNotFoundError('La sesión de e.firma expiró; vuelve a validarla.')
 return vault().decrypt(p.read_bytes()).decode()
def read_efirma():
 cer,key=stored_efirma()
 if not cer.exists() or not key.exists(): raise FileNotFoundError('La e.firma expiró por inactividad; vuelve a cargarla.')
 return vault().decrypt(cer.read_bytes()),vault().decrypt(key.read_bytes())
def db():
 c=sqlite3.connect(DB,timeout=20);c.execute('PRAGMA busy_timeout=20000');c.row_factory=sqlite3.Row;return c
def cloud_request(table,method='GET',payload=None,query=''):
 if not SUPABASE_KEY:return []
 r=requests.request(method,f'{SUPABASE_URL}/rest/v1/{table}{query}',headers={'apikey':SUPABASE_KEY,'Authorization':f'Bearer {SUPABASE_KEY}','Content-Type':'application/json','Prefer':'return=representation'},json=payload,timeout=15);r.raise_for_status();return r.json() if r.content else []
def cloud_requests():
 try:return [dict(r,start=r.get('start_date'),end=r.get('end_date')) for r in cloud_request('fiscalia_sat_requests',query='?select=*&order=created_at.desc&limit=50')]
 except Exception:return []
def sync_cloud_history():
 try:
  c=db()
  for r in cloud_requests():
   if not r.get('folio'): continue
   c.execute('INSERT OR IGNORE INTO sat_requests(folio,mode,start,end,state,created_at,updated_at,company_id) VALUES(?,?,?,?,?,?,?,?)',(r['folio'],r.get('mode','received'),r.get('start') or r.get('start_date',''),r.get('end') or r.get('end_date',''),str(r.get('state','')),r.get('created_at',''),r.get('updated_at',''),active_company_id()))
  invoices=cloud_request('fiscalia_invoices',query='?select=*&order=fecha.desc&limit=1000')
  for r in invoices:
   if not r.get('uuid'): continue
   c.execute('INSERT OR IGNORE INTO invoices(uuid,fecha,emisor,receptor,total,risk,estado,xml_content,xml_source,company_id) VALUES(?,?,?,?,?,?,?,?,?,?)',(r['uuid'],r.get('fecha',''),r.get('emisor',''),r.get('receptor',''),float(r.get('total') or 0),r.get('risk','Normal'),r.get('estado','Pendiente'),r.get('xml_content',''),r.get('xml_source','Supabase'),active_company_id()))
  c.commit();c.close()
 except Exception as e: audit('cloud_history_sync_error',str(e))
def cloud_save_request(folio,mode,start,end,state,created,updated):
 try:cloud_request('fiscalia_sat_requests','POST',{'folio':folio,'mode':mode,'start_date':start,'end_date':end,'state':state,'created_at':created,'updated_at':updated})
 except Exception:pass
def cloud_update_request(folio,state,updated):
 try:cloud_request('fiscalia_sat_requests','PATCH',{'state':state,'updated_at':updated},f'?folio=eq.{folio}')
 except Exception:pass
def cloud_save_invoice(uuid,fecha,emisor,receptor,total,risk,estado,xml_content='',source=''):
 if not SUPABASE_KEY:return
 payload={'uuid':uuid,'fecha':fecha,'emisor':emisor,'receptor':receptor,'total':total,'risk':risk,'estado':estado,'xml_content':xml_content,'xml_source':source}
 try: cloud_request('fiscalia_invoices','POST',payload)
 except Exception:
  try: cloud_request('fiscalia_invoices','POST',{k:v for k,v in payload.items() if k not in ('xml_content','xml_source')})
  except Exception: pass
def init():
 c=db();c.execute('CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY,password TEXT,role TEXT DEFAULT "admin")');
 try:c.execute('ALTER TABLE users ADD COLUMN role TEXT DEFAULT "user"')
 except sqlite3.OperationalError:pass
 c.execute('CREATE TABLE IF NOT EXISTS invoices(uuid TEXT PRIMARY KEY,fecha TEXT,emisor TEXT,receptor TEXT,rfc_emisor TEXT DEFAULT "",rfc_receptor TEXT DEFAULT "",total REAL,risk TEXT,estado TEXT DEFAULT "Pendiente")');
 for col in ('rfc_emisor','rfc_receptor','estado','xml_content','xml_source','validation_status','validation_detail','sat_status'):
  try: c.execute(f'ALTER TABLE invoices ADD COLUMN {col} TEXT DEFAULT ""')
  except sqlite3.OperationalError: pass
 c.execute('CREATE TABLE IF NOT EXISTS companies(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,name TEXT,rfc TEXT,created_at TEXT)');c.execute('INSERT OR IGNORE INTO companies(id,username,name,rfc,created_at) VALUES(1,?,?,?,?)',('admin','Empresa principal','',datetime.utcnow().isoformat()))
 c.execute('CREATE TABLE IF NOT EXISTS efos(rfc TEXT PRIMARY KEY,nombre TEXT,estatus TEXT DEFAULT "Definitivo",updated_at TEXT)');c.execute('CREATE TABLE IF NOT EXISTS complements(id INTEGER PRIMARY KEY AUTOINCREMENT,uuid TEXT,kind TEXT,version TEXT,related_uuid TEXT,amount REAL,company_id INTEGER DEFAULT 1)');c.execute('CREATE TABLE IF NOT EXISTS sat_requests(id INTEGER PRIMARY KEY AUTOINCREMENT,folio TEXT,mode TEXT,start TEXT,end TEXT,state TEXT,created_at TEXT,updated_at TEXT,company_id INTEGER DEFAULT 1,package_count INTEGER DEFAULT 0,downloaded_count INTEGER DEFAULT 0,last_error TEXT,package_ids TEXT DEFAULT "")');c.execute('INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,?)',('admin',generate_password_hash('admin123'),'admin'))
 try:c.execute('ALTER TABLE sat_requests ADD COLUMN package_ids TEXT DEFAULT ""')
 except sqlite3.OperationalError:pass
 for table in ('invoices','sat_requests'):
  try:c.execute(f'ALTER TABLE {table} ADD COLUMN company_id INTEGER DEFAULT 1')
  except sqlite3.OperationalError:pass
 for col in ('estatus','updated_at'):
  try:c.execute(f'ALTER TABLE efos ADD COLUMN {col} TEXT')
  except sqlite3.OperationalError:pass
 c.commit()
 c.execute('CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,action TEXT,detail TEXT,created_at TEXT)');c.commit();c.close()
def audit(action,detail=''):
 try:
  c=db();c.execute('INSERT INTO audit_log(username,action,detail,created_at) VALUES(?,?,?,?)',(session.get('u','system'),action,detail,datetime.utcnow().isoformat()));c.commit();c.close()
 except Exception: pass
def auth(f):
 @wraps(f)
 def w(*a,**k): return f(*a,**k) if session.get('u') else redirect('/login')
 return w
def admin_only(f):
 @wraps(f)
 def w(*a,**k):
  row=db().execute('SELECT role FROM users WHERE username=?',(session.get('u',''),)).fetchone()
  return f(*a,**k) if row and row['role']=='admin' else ('No autorizado',403)
 return w
def import_xml(data,source):
 r=ET.fromstring(data);a=r.attrib;uuid='';em='';re='';er='';rr=''
 for n in r.iter():
  t=n.tag.rsplit('}',1)[-1];x=n.attrib
  if t=='TimbreFiscalDigital': uuid=x.get('UUID','')
  elif t=='Emisor': em=x.get('Nombre',x.get('Rfc',''));er=x.get('Rfc','')
  elif t=='Receptor': re=x.get('Nombre',x.get('Rfc',''));rr=x.get('Rfc','')
 if not uuid: raise ValueError('El XML no contiene UUID de Timbre Fiscal Digital')
 total=float(a.get('Total',0) or 0); fecha=a.get('Fecha',''); xml=data.decode('utf-8','replace')
 checks=[]
 if not a.get('Version'): checks.append('Falta Version')
 if not a.get('Fecha'): checks.append('Falta Fecha')
 if not er or not rr: checks.append('Falta RFC emisor/receptor')
 if not any(n.tag.rsplit('}',1)[-1]=='TimbreFiscalDigital' for n in r.iter()): checks.append('Falta timbrado fiscal')
 validation='Con observaciones' if checks else 'Válido estructuralmente'
 risk='Alto' if db().execute('SELECT 1 FROM efos WHERE rfc=?',(er,)).fetchone() else 'Normal'
 c=db(); existed=c.execute('SELECT 1 FROM invoices WHERE uuid=?',(uuid,)).fetchone()
 c.execute('INSERT OR REPLACE INTO invoices(uuid,fecha,emisor,receptor,rfc_emisor,rfc_receptor,total,risk,estado,xml_content,xml_source,company_id,validation_status,validation_detail,sat_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(uuid,fecha,em,re,er,rr,total,('Alto' if checks else risk),'Pendiente',xml,source,active_company_id(),validation,'; '.join(checks),'No consultado'))
 for n in r.iter():
  if n.tag.rsplit('}',1)[-1]=='Pago':
   amount=float(n.attrib.get('Monto','0') or 0); rel=next((x.attrib.get('IdDocumento','') for x in r.iter() if x.tag.rsplit('}',1)[-1]=='DoctoRelacionado'),'')
   c.execute('INSERT INTO complements(uuid,kind,version,related_uuid,amount,company_id) VALUES(?,?,?,?,?,?)',(uuid,'Pago',n.attrib.get('Version','2.0'),rel,amount,active_company_id()))
 c.commit();c.close();cloud_save_invoice(uuid,fecha,em,re,total,risk,'Pendiente',xml,source);audit('xml_import',f'{uuid} | {source} | '+('duplicado actualizado' if existed else 'nuevo'))
def xml_payloads(upload):
 data=upload.read();name=(upload.filename or '').lower()
 if name.endswith('.zip'):
  with zipfile.ZipFile(io.BytesIO(data)) as z:
   for member in z.namelist():
    if member.lower().endswith('.xml') and not member.endswith('/'):
     yield z.read(member),member
 elif name.endswith('.xml'): yield data,upload.filename
def sat_client(password):
 from satcfdi.models import Signer
 from satcfdi.pacs.sat import SAT
 cer,key=read_efirma(); password=password or read_efirma_password()
 return SAT(signer=Signer.load(certificate=cer,key=key,password=password))
def download_sat_packages(sat,status):
 total=0
 for pid in status.get('IdsPaquetes',[]):
  last=None
  for attempt in range(3):
   try:
    _, raw=sat.recover_comprobante_download(id_paquete=pid);data=base64.b64decode(raw)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
     for name in z.namelist():
      if name.lower().endswith('.xml'):
       import_xml(z.read(name),name);total+=1
    last=None;break
   except Exception as e:
    last=str(e);time.sleep(2*(attempt+1))
  if last: audit('sat_package_error',f'{pid}: {last}')
 return total
def build_sat_zip(sat,status,request_id):
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as master:
  seen=set()
  for pid in status.get('IdsPaquetes',[]):
   _,raw=sat.recover_comprobante_download(id_paquete=pid); data=base64.b64decode(raw)
   with zipfile.ZipFile(io.BytesIO(data)) as source:
    for name in source.namelist():
     if name.lower().endswith('.xml') and name not in seen:
      master.writestr(name,source.read(name)); seen.add(name)
 out.seek(0)
 with SAT_ZIPS_LOCK: SAT_ZIPS[request_id]=out.getvalue()
 return len(seen)
def start_sat_monitor(request_id):
 with MONITORS_LOCK:
  if request_id in MONITORS:return
  MONITORS.add(request_id)
 def worker():
  try:
   from satcfdi.pacs.sat import EstadoSolicitud
   for _ in range(180):
    try:
     sat=sat_client(''); status=sat.recover_comprobante_status(request_id); state=status.get('EstadoSolicitud'); updated=datetime.utcnow().isoformat(); conn=db(); conn.execute('UPDATE sat_requests SET state=?,updated_at=?,package_ids=?,package_count=? WHERE folio=?',(str(state),updated,json.dumps(status.get('IdsPaquetes',[])),len(status.get('IdsPaquetes',[])),request_id)); conn.commit(); conn.close(); cloud_update_request(request_id,str(state),updated)
     if state==EstadoSolicitud.TERMINADA: download_sat_packages(sat,status); break
     if state in (EstadoSolicitud.ERROR,EstadoSolicitud.RECHAZADA,EstadoSolicitud.VENCIDA): break
    except Exception: pass
    time.sleep(60)
  finally:
   with MONITORS_LOCK: MONITORS.discard(request_id)
 threading.Thread(target=worker,daemon=True,name='sat-monitor-'+request_id[:8]).start()
def recover_existing_sat_requests():
 try:
  sat=sat_client(''); c=db(); rows=c.execute('SELECT folio FROM sat_requests WHERE company_id=? ORDER BY created_at DESC LIMIT 50',(active_company_id(),)).fetchall()
  for row in rows:
   folio=row['folio']
   try:
    status=sat.recover_comprobante_status(folio); state=status.get('EstadoSolicitud'); ids=status.get('IdsPaquetes',[]); updated=datetime.utcnow().isoformat(); c.execute('UPDATE sat_requests SET state=?,updated_at=?,package_ids=?,package_count=? WHERE folio=?',(str(state),updated,json.dumps(ids),len(ids),folio));
    if state==3 and ids: build_sat_zip(sat,status,folio)
    elif state in (1,2): start_sat_monitor(folio)
   except Exception as e: audit('sat_recovery_error',f'{folio}: {e}')
  c.commit(); c.close()
 except Exception: pass
@app.before_request
def ready():
 init(); purge_efirma()
 if session.get('u'):
  if not session.get('company_id'): session['company_id']=1
  session.permanent=True
  try:
   for row in db().execute("SELECT folio,state FROM sat_requests WHERE state IN ('1','2') AND company_id=?",(active_company_id(),)):
    start_sat_monitor(row['folio'])
  except Exception: pass
@app.after_request
def security_headers(response):
 response.headers['X-Content-Type-Options']='nosniff';response.headers['X-Frame-Options']='DENY';response.headers['Referrer-Policy']='same-origin';response.headers['Cache-Control']='no-store'
 return response
@app.route('/login',methods=['GET','POST'])
def login():
 if request.method=='POST' and (u:=db().execute('SELECT * FROM users WHERE username=?',(request.form['username'],)).fetchone()) and check_password_hash(u['password'],request.form['password']): session['u']=u['username'];return redirect('/')
 return render_template('login.html')
@app.route('/',methods=['GET','POST'])
@auth
def home():
 sync_cloud_history()
 c=db()
 if request.method=='POST':
  for f in request.files.getlist('files'):
   for raw,source in xml_payloads(f):
    try:
     r=ET.fromstring(raw);a=r.attrib;uuid='';em='';re=''
     for n in r.iter():
      t=n.tag.rsplit('}',1)[-1];x=n.attrib
      if t=='TimbreFiscalDigital':uuid=x.get('UUID','')
      if t=='Emisor':em=x.get('Nombre',x.get('Rfc',''))
      if t=='Receptor':re=x.get('Nombre',x.get('Rfc',''))
     er=rr=''
     for n in r.iter():
      if n.tag.rsplit('}',1)[-1]=='Emisor': er=n.attrib.get('Rfc','')
      if n.tag.rsplit('}',1)[-1]=='Receptor': rr=n.attrib.get('Rfc','')
     risk='Alto' if c.execute('SELECT 1 FROM efos WHERE rfc=?',(er,)).fetchone() else 'Normal'
     c.execute('INSERT OR REPLACE INTO invoices(uuid,fecha,emisor,receptor,rfc_emisor,rfc_receptor,total,risk,estado,xml_content,xml_source,company_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(uuid,a.get('Fecha',''),em,re,er,rr,float(a.get('Total',0) or 0),risk,'Pendiente',raw.decode('utf-8','replace'),source,active_company_id())); cloud_save_invoice(uuid,a.get('Fecha',''),em,re,float(a.get('Total',0) or 0),risk,'Pendiente',raw.decode('utf-8','replace'),source)
    except Exception: pass
  c.commit()
 q=request.args.get('q','').strip(); risk=request.args.get('risk','')
 sql='SELECT * FROM invoices WHERE company_id=?'; params=[active_company_id()]
 if q: sql+=' AND (uuid LIKE ? OR emisor LIKE ? OR receptor LIKE ?)';params += [f'%{q}%']*3
 if risk: sql+=' AND risk=?';params.append(risk)
 sql+=' ORDER BY fecha DESC'; rows=c.execute(sql,params).fetchall();stats=c.execute('SELECT COUNT(*) n,COALESCE(SUM(total),0) total,SUM(risk="Alto") high FROM invoices WHERE company_id=?',(active_company_id(),)).fetchone();requests=c.execute('SELECT * FROM sat_requests WHERE company_id=? ORDER BY created_at DESC LIMIT 10',(active_company_id(),)).fetchall()
 if not requests:
  requests=[dict(r,start=r.get('start') or r.get('start_date',''),end=r.get('end') or r.get('end_date','')) for r in cloud_requests()]
 if not rows:
  try:
   rows=cloud_request('fiscalia_invoices',query='?select=*&order=fecha.desc&limit=1000'); total=sum(float(r.get('total') or 0) for r in rows); high=sum(1 for r in rows if r.get('risk')=='Alto'); stats={'n':len(rows),'total':total,'high':high}
  except Exception: pass
 efirma_ok=False
 try: read_efirma(); efirma_ok=True
 except (FileNotFoundError,InvalidToken): pass
 return render_template('dashboard.html',rows=rows,stats=stats,q=q,risk=risk,requests=requests,efirma_ok=efirma_ok)
@app.get('/logout')
def logout():
 for p in CERT_DIR.glob('*.enc'):
  try:p.unlink()
  except FileNotFoundError:pass
 session.clear(); return redirect('/login')
@app.route('/sat-download',methods=['GET','POST'])
@auth
def sat_download():
 msg=''; result=''
 if request.method=='POST':
  try:
   from satcfdi.pacs.sat import SAT,TipoDescargaMasivaTerceros,EstadoSolicitud,EstadoComprobante
   password=request.form.get('password',''); sat=sat_client(password); start=date.fromisoformat(request.form['start']); end=date.fromisoformat(request.form['end']); mode=request.form.get('mode','received')
   if mode=='issued': response=sat.recover_comprobante_emitted_request(fecha_inicial=start,fecha_final=end,rfc_emisor=sat.signer.rfc,tipo_solicitud=TipoDescargaMasivaTerceros.CFDI,estado_comprobante=EstadoComprobante.VIGENTE)
   else: response=sat.recover_comprobante_received_request(fecha_inicial=start,fecha_final=end,rfc_receptor=sat.signer.rfc,tipo_solicitud=TipoDescargaMasivaTerceros.CFDI,estado_comprobante=EstadoComprobante.VIGENTE)
   status=sat.recover_comprobante_status(response['IdSolicitud']); now=datetime.utcnow().isoformat(); state=status.get('EstadoSolicitud'); folio=response['IdSolicitud']
   conn=db(); conn.execute('INSERT INTO sat_requests(folio,mode,start,end,state,created_at,updated_at,company_id) VALUES(?,?,?,?,?,?,?,?)',(folio,mode,start.isoformat(),end.isoformat(),str(state),now,now,active_company_id())); conn.commit(); conn.close(); cloud_save_request(folio,mode,start.isoformat(),end.isoformat(),str(state),now,now)
   session['sat_last_request']=folio
   start_sat_monitor(folio)
   result=f"Solicitud creada: {folio} · Estado: {state}"
   if state==EstadoSolicitud.TERMINADA: result += f" · XML importados: {download_sat_packages(sat,status)}"
   else: result += ' · La app consultará automáticamente hasta que termine.'
  except Exception as e: msg=f'Error SAT: {e}'
 html=render_template('sat_download.html',msg=msg,result=result)
 html=html.replace("status.textContent=d.message+(d.state===3?' · XML importados: '+d.imported:'');", "status.textContent=d.message+(d.state===3?' · XML importados: '+d.imported:'');if(d.state===3&&d.download_url)window.location.href=d.download_url;")
 return html
@app.post('/api/sat/solicitar')
@auth
def api_sat_solicitar():
 try:
  from satcfdi.pacs.sat import TipoDescargaMasivaTerceros,EstadoComprobante
  data=request.get_json(silent=True) or {}; start=date.fromisoformat(data['fecha_inicio']); end=date.fromisoformat(data['fecha_fin']); mode=data.get('tipo','received'); sat=sat_client(data.get('password',''))
  if mode=='issued': response=sat.recover_comprobante_emitted_request(fecha_inicial=start,fecha_final=end,rfc_emisor=sat.signer.rfc,tipo_solicitud=TipoDescargaMasivaTerceros.CFDI,estado_comprobante=EstadoComprobante.VIGENTE)
  else: response=sat.recover_comprobante_received_request(fecha_inicial=start,fecha_final=end,rfc_receptor=sat.signer.rfc,tipo_solicitud=TipoDescargaMasivaTerceros.CFDI,estado_comprobante=EstadoComprobante.VIGENTE)
  folio=response['IdSolicitud']; state=sat.recover_comprobante_status(folio).get('EstadoSolicitud'); now=datetime.utcnow().isoformat(); c=db(); c.execute('INSERT INTO sat_requests(folio,mode,start,end,state,created_at,updated_at,company_id) VALUES(?,?,?,?,?,?,?,?)',(folio,mode,start.isoformat(),end.isoformat(),str(state),now,now,active_company_id())); c.commit(); c.close(); cloud_save_request(folio,mode,start.isoformat(),end.isoformat(),str(state),now,now); start_sat_monitor(folio)
  return jsonify(ok=True,id_solicitud=folio,estado=str(state))
 except Exception as e: return jsonify(ok=False,mensaje=str(e)),400
@app.get('/api/sat/status/<request_id>')
@auth
def api_sat_status(request_id):
 try:
  from satcfdi.pacs.sat import EstadoSolicitud
  sat=sat_client(''); status=sat.recover_comprobante_status(request_id); state=status.get('EstadoSolicitud'); updated=datetime.utcnow().isoformat(); c=db(); row=c.execute('SELECT 1 FROM sat_requests WHERE folio=? AND company_id=?',(request_id,active_company_id())).fetchone();
  if not row:return jsonify(ok=False,mensaje='Solicitud no pertenece a la empresa activa'),404
  c.execute('UPDATE sat_requests SET state=?,updated_at=?,package_ids=?,package_count=? WHERE folio=?',(str(state),updated,json.dumps(status.get('IdsPaquetes',[])),len(status.get('IdsPaquetes',[])),request_id)); c.commit(); c.close(); cloud_update_request(request_id,str(state),updated); payload={'ok':True,'estado':{1:'ACEPTADA',2:'EN_PROCESO',3:'TERMINADA',4:'ERROR',5:'RECHAZADA',6:'VENCIDA'}.get(state,str(state)),'mensaje':'Estado recuperado del SAT; no se creó una solicitud nueva.'}
  if state==EstadoSolicitud.TERMINADA:
   with SAT_ZIPS_LOCK: ready=request_id in SAT_ZIPS
   if not ready: payload['total_cfdis']=build_sat_zip(sat,status,request_id)
   payload['download_url']='/api/sat/bajar/'+request_id
  return jsonify(payload)
 except Exception as e:return jsonify(ok=False,mensaje=str(e)),400
@app.get('/api/sat/bajar/<request_id>')
@auth
def api_sat_bajar(request_id):
 with SAT_ZIPS_LOCK: data=SAT_ZIPS.get(request_id)
 if not data:return jsonify(ok=False,mensaje='El paquete todavía no está listo'),409
 return send_file(io.BytesIO(data),mimetype='application/zip',as_attachment=True,download_name=f'XML_{request_id}.zip')
@app.post('/sat-status')
@auth
def sat_status():
 try:
  from satcfdi.pacs.sat import EstadoSolicitud
  request_id=request.form.get('request_id','').strip(); password=request.form.get('password','')
  if not request_id: return jsonify(ok=False,error='El folio es obligatorio.'),400
  sat=sat_client(password); status=sat.recover_comprobante_status(request_id); state=status.get('EstadoSolicitud')
  updated=datetime.utcnow().isoformat(); conn=db(); conn.execute('UPDATE sat_requests SET state=?,updated_at=? WHERE folio=?',(str(state),updated,request_id)); conn.commit(); conn.close(); cloud_update_request(request_id,str(state),updated)
  payload={'ok':True,'state':state,'message':{1:'Aceptada',2:'En proceso',3:'Terminada',4:'Error',5:'Rechazada',6:'Vencida'}.get(state,str(state))}
  if state==EstadoSolicitud.TERMINADA:
   with SAT_ZIPS_LOCK: ready=request_id in SAT_ZIPS
   if not ready: build_sat_zip(sat,status,request_id)
   payload['download_url']='/api/sat/bajar/'+request_id
  if state==EstadoSolicitud.TERMINADA: payload['imported']=download_sat_packages(sat,status)
  elif state in (EstadoSolicitud.ACEPTADA,EstadoSolicitud.EN_PROCESO): start_sat_monitor(request_id)
  return jsonify(payload)
 except Exception as e: return jsonify(ok=False,error=str(e)),400
@app.get('/sat-history')
@auth
def sat_history():
 c=db(); requests=c.execute('SELECT * FROM sat_requests WHERE company_id=? ORDER BY created_at DESC',(active_company_id(),)).fetchall(); return render_template('sat_history.html',requests=requests)
@app.get('/health')
def health():
 result={'ok':True,'service':'fiscalia','sat_library':False,'supabase':False,'efirma':False}
 try:
  import satcfdi; result['sat_library']=True
 except Exception: pass
 try:
  result['supabase']=bool(SUPABASE_KEY and cloud_request('fiscalia_sat_requests',query='?select=folio&limit=1') is not None)
 except Exception: pass
 try: read_efirma(); result['efirma']=True
 except Exception: pass
 return jsonify(result)
@app.route('/users',methods=['GET','POST'])
@auth
@admin_only
def users():
 c=db();msg=''
 if request.method=='POST':
  u=request.form.get('username','').strip();p=request.form.get('password','');role=request.form.get('role','user')
  if u and p:c.execute('INSERT OR REPLACE INTO users(username,password,role) VALUES(?,?,?)',(u,generate_password_hash(p),role));c.commit();audit('user_save',u);msg='Usuario guardado.'
 rows=c.execute('SELECT username,role FROM users ORDER BY username').fetchall();return render_template('users.html',rows=rows,msg=msg)
@app.get('/reports')
@auth
def reports():
 c=db();cid=active_company_id();summary=c.execute('SELECT COUNT(*) n,COALESCE(SUM(total),0) total,COALESCE(SUM(CASE WHEN risk="Alto" THEN 1 ELSE 0 END),0) high FROM invoices WHERE company_id=?',(cid,)).fetchone();by_month=c.execute("SELECT substr(fecha,1,7) month,COUNT(*) count,COALESCE(SUM(total),0) total FROM invoices WHERE company_id=? GROUP BY substr(fecha,1,7) ORDER BY month DESC",(cid,)).fetchall();return render_template('reports.html',summary=summary,months=by_month)
@app.get('/api/summary')
@auth
def api_summary():
 r=db().execute('SELECT COUNT(*) n,COALESCE(SUM(total),0) total,COALESCE(SUM(CASE WHEN risk="Alto" THEN 1 ELSE 0 END),0) high FROM invoices WHERE company_id=?',(active_company_id(),)).fetchone();return jsonify(dict(r))
@app.route('/companies',methods=['GET','POST'])
@auth
def companies():
 c=db();msg=''
 if request.method=='POST':
  name=request.form.get('name','').strip();rfc=request.form.get('rfc','').strip().upper()
  if name and rfc:
   c.execute('INSERT INTO companies(username,name,rfc,created_at) VALUES(?,?,?,?)',(session['u'],name,rfc,datetime.utcnow().isoformat()));c.commit();msg='Empresa agregada. Selecciónala para cargar su e.firma.'
  else: msg='Captura nombre y RFC.'
 rows=c.execute('SELECT * FROM companies WHERE username=? ORDER BY id',(session['u'],)).fetchall();return render_template('companies.html',companies=rows,active=active_company_id(),msg=msg)
@app.post('/companies/select')
@auth
def select_company():
 cid=int(request.form['company_id']);
 if db().execute('SELECT 1 FROM companies WHERE id=? AND username=?',(cid,session['u'])).fetchone(): session['company_id']=cid
 return redirect(request.form.get('next') or '/')
@app.get('/api/sat-requests')
@auth
def api_sat_requests():
 rows=cloud_requests()
 if not rows:
  rows=[dict(r) for r in db().execute('SELECT * FROM sat_requests ORDER BY created_at DESC LIMIT 50')]
 return jsonify({'ok':True,'requests':rows})
@app.get('/api/invoices/<uuid>')
@auth
def api_invoice(uuid):
 row=db().execute('SELECT uuid,fecha,emisor,receptor,rfc_emisor,rfc_receptor,total,risk,estado,xml_source FROM invoices WHERE uuid=?',(uuid,)).fetchone()
 return jsonify(dict(row)) if row else (jsonify({'ok':False,'error':'CFDI no encontrado'}),404)
@app.get('/audit-log')
@auth
def audit_log():
 return render_template('module.html',title='Bitácora',desc='Registro de operaciones de la aplicación.',msg='',rows=db().execute('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 200').fetchall(),upload=False)
@app.get('/xml/<uuid>')
@auth
def view_xml(uuid):
 row=db().execute('SELECT uuid,xml_content,xml_source FROM invoices WHERE uuid=?',(uuid,)).fetchone()
 if not row or not row['xml_content']: return 'XML no disponible',404
 if request.args.get('download')=='1': return send_file(io.BytesIO(row['xml_content'].encode('utf-8')),as_attachment=True,download_name=f"{row['uuid']}.xml",mimetype='application/xml')
 return render_template('xml_viewer.html',uuid=row['uuid'],source=row['xml_source'] or 'XML',xml=row['xml_content'])
@app.route('/efirma',methods=['GET','POST'])
@auth
def efirma():
 msg='';info='No se ha cargado un certificado.'; next_url=request.args.get('next') or request.form.get('next')
 try:
  cert_bytes,_=read_efirma()
  try:
   cert=x509.load_der_x509_certificate(cert_bytes,default_backend());subject=cert.subject.rfc4514_string();info=f'Certificado detectado · vence {cert.not_valid_after_utc.strftime("%Y-%m-%d")} · {subject}'
  except Exception: info='El certificado guardado no pudo leerse.'
 except (FileNotFoundError,InvalidToken): pass
 if request.method=='POST':
  cer=request.files.get('cer');key=request.files.get('key');password=request.form.get('password','')
  if not cer or not key or not password: msg='Selecciona .cer, .key y contraseña.'
  else:
   try:
    cert_bytes=cer.read(); key_bytes=key.read(); cert=x509.load_der_x509_certificate(cert_bytes,default_backend()); load_der_private_key(key_bytes,password.encode(),default_backend()); enc=vault(); company_dir().joinpath('cert.cer.enc').write_bytes(enc.encrypt(cert_bytes)); company_dir().joinpath('private.key.enc').write_bytes(enc.encrypt(key_bytes)); stored_password().write_bytes(enc.encrypt(password.encode())); sync_cloud_history(); recover_existing_sat_requests(); msg='e.firma validada localmente y cifrada. Solicitudes y CFDI anteriores recuperados; la sesión queda activa hasta 15 minutos de inactividad.'
    if next_url == '/': return redirect('/')
   except Exception as e: msg=f'No se pudo validar el certificado: {e}'
 return render_template('efirma.html',msg=msg,info=info,stored=all(p.exists() for p in stored_efirma()))
@app.route('/efos',methods=['GET','POST'])
@auth
def efos():
 c=db();msg=request.args.get('msg','')
 if request.method=='POST':
  f=request.files.get('catalogo')
  if f:
   for line in f.stream.read().decode('utf-8-sig',errors='ignore').splitlines():
    p=[x.strip() for x in line.replace(';',',').split(',')]
    if p and p[0] and p[0].upper() not in ('RFC','R.F.C.'): c.execute('INSERT OR REPLACE INTO efos(rfc,nombre,estatus,updated_at) VALUES(?,?,?,?)',(p[0],p[1] if len(p)>1 else '','Definitivo',datetime.utcnow().isoformat()))
   c.commit();c.execute('UPDATE invoices SET risk="Alto" WHERE rfc_emisor IN (SELECT rfc FROM efos)');c.commit();msg='Catálogo EFOS importado y cruzado.'
 return render_template('module.html',title='EFOS / 69-B',desc='Cruce de RFC contra catálogo importado.',msg=msg,rows=c.execute('SELECT i.* FROM invoices i JOIN efos e ON e.rfc=i.rfc_emisor').fetchall(),upload=True)
@app.post('/efos/sync')
@auth
def efos_sync():
 url=os.getenv('EFOS_SOURCE_URL','').strip()
 if not url:return redirect('/efos?msg=Configura EFOS_SOURCE_URL con la fuente oficial del SAT')
 try:
  raw=requests.get(url,timeout=30).content;c=db();count=0
  for line in raw.decode('utf-8-sig',errors='ignore').splitlines():
   p=[x.strip() for x in line.replace(';',',').split(',')]
   if p and p[0] and p[0].upper() not in ('RFC','R.F.C.'):
    c.execute('INSERT OR REPLACE INTO efos(rfc,nombre,estatus,updated_at) VALUES(?,?,?,?)',(p[0],p[1] if len(p)>1 else '','Definitivo',datetime.utcnow().isoformat()));count+=1
  c.execute('UPDATE invoices SET risk="Alto" WHERE company_id=? AND rfc_emisor IN (SELECT rfc FROM efos)',(active_company_id(),));c.commit();audit('efos_sync',str(count));return redirect(f'/efos?msg=Catálogo actualizado: {count} RFC')
 except Exception as e:return redirect('/efos?msg='+str(e))
@app.route('/cancellations',methods=['GET','POST'])
@auth
def cancellations():
 c=db();msg=''
 if request.method=='POST':
  uuid=request.form.get('uuid','').strip();row=c.execute('SELECT xml_content FROM invoices WHERE uuid=? AND company_id=?',(uuid,active_company_id())).fetchone()
  try:
   if not row or not row['xml_content']: raise ValueError('CFDI no encontrado para la empresa activa')
   from satcfdi.cfdi import CFDI
   sat=sat_client(''); checker=getattr(sat,'status',None)
   if not checker: raise RuntimeError('La versión instalada no expone consulta SAT de estatus')
   result=checker(CFDI.from_string(row['xml_content'])); status=str(result)
   c.execute('UPDATE invoices SET sat_status=? WHERE uuid=? AND company_id=?',(status,uuid,active_company_id()));c.commit();audit('sat_status',uuid);msg=f'Estatus SAT consultado: {status}'
  except Exception as e: msg=f'No se pudo consultar el SAT: {e}'
 rows=c.execute('SELECT * FROM invoices WHERE company_id=? ORDER BY fecha DESC',(active_company_id(),)).fetchall()
 return render_template('cancellations.html',msg=msg,rows=rows)
@app.get('/payments')
@auth
def payments(): return render_template('payments.html',rows=db().execute('SELECT c.*,i.emisor,i.receptor FROM complements c LEFT JOIN invoices i ON i.uuid=c.uuid WHERE c.company_id=? ORDER BY c.id DESC',(active_company_id(),)).fetchall())
@app.get('/export.csv')
@auth
def export():
 s=io.StringIO();w=csv.writer(s);w.writerow(['UUID','Fecha','Emisor','Receptor','Total','Riesgo']);[w.writerow(tuple(r)) for r in db().execute('SELECT uuid,fecha,emisor,receptor,total,risk FROM invoices ORDER BY fecha DESC')];return send_file(io.BytesIO(s.getvalue().encode()),as_attachment=True,download_name='cfdi.csv',mimetype='text/csv')
@app.get('/export.xlsx')
@auth
def export_xlsx():
 import xlsxwriter
 out=io.BytesIO();book=xlsxwriter.Workbook(out,{'in_memory':True});sheet=book.add_worksheet('CFDI');headers=['UUID','Fecha','Emisor','Receptor','Total','Riesgo'];
 for col,h in enumerate(headers): sheet.write(0,col,h)
 for row,r in enumerate(db().execute('SELECT uuid,fecha,emisor,receptor,total,risk FROM invoices'),1):
  for col,value in enumerate(r): sheet.write(row,col,value)
 book.close();out.seek(0);return send_file(out,as_attachment=True,download_name='cfdi.xlsx',mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
if __name__=='__main__':app.run('0.0.0.0',int(os.getenv('PORT','5000')))
