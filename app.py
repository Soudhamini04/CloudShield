import os, sqlite3, time, secrets, hmac, re
from functools import wraps
from datetime import datetime, timezone
import bcrypt, jwt
from flask import Flask, request, jsonify, render_template, g, make_response
app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=16384
SECRET=os.environ.get('JWT_SECRET') or secrets.token_hex(32)
CLOUD=os.environ.get('RENDER')=='true' or os.environ.get('COOKIE_SECURE')=='1'
DB=os.environ.get('DATABASE_PATH','cloudshield.db')
ISS='cloudshield'; AUD='cloudshield-web'
def db():
    if 'db' not in g:
        g.db=sqlite3.connect(DB,timeout=10); g.db.row_factory=sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(e):
    if 'db' in g: g.db.close()
def init():
    with app.app_context():
        d=db(); d.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password BLOB, role TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, event TEXT); CREATE TABLE IF NOT EXISTS attempts(k TEXT, ts REAL); CREATE INDEX IF NOT EXISTS attempts_idx ON attempts(k,ts); CREATE TABLE IF NOT EXISTS revoked(jti TEXT PRIMARY KEY, exp INTEGER);''')
        name=os.getenv('ADMIN_USERNAME','admin').lower(); pw=os.getenv('ADMIN_PASSWORD')
        if pw and not d.execute('SELECT 1 FROM users WHERE username=?',(name,)).fetchone():
            if not 12<=len(pw.encode())<=72: raise ValueError('ADMIN_PASSWORD must be 12–72 UTF-8 bytes')
            d.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)',(name,bcrypt.hashpw(pw.encode(),bcrypt.gensalt()),'admin'))
        d.commit()
def audit(actor,event):
    db().execute('INSERT INTO audit(ts,actor,event) VALUES(?,?,?)',(datetime.now(timezone.utc).isoformat(timespec='seconds'),actor,event)); db().commit()
def limit(key,n,window):
    d=db(); now=time.time(); d.execute('BEGIN IMMEDIATE'); d.execute('DELETE FROM attempts WHERE ts<?',(now-900,)); count=d.execute('SELECT count(*) FROM attempts WHERE k=? AND ts>?',(key,now-window)).fetchone()[0]
    if count<n: d.execute('INSERT INTO attempts VALUES(?,?)',(key,now))
    d.commit(); return count<n
def error(msg,status): return jsonify(error=msg),status
@app.after_request
def headers(r):
    r.headers.update({'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Cache-Control':'no-store'})
    if CLOUD: r.headers['Strict-Transport-Security']='max-age=31536000'
    return r
@app.before_request
def protect():
    if request.method in ('POST','PUT','DELETE','PATCH'):
        if not request.is_json or request.headers.get('X-CloudShield')!='1': return error('JSON and CSRF protection header required',403)
        if request.headers.get('Sec-Fetch-Site')=='cross-site': return error('Cross-site request blocked',403)
def auth(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapped(*a,**kw):
            try:
                p=jwt.decode(request.cookies.get('access',''),SECRET,algorithms=['HS256'],issuer=ISS,audience=AUD,options={'require':['exp','iat','sub','jti']})
                if db().execute('SELECT 1 FROM revoked WHERE jti=?',(p['jti'],)).fetchone(): raise ValueError()
                u=db().execute('SELECT id,username,role FROM users WHERE id=?',(p['sub'],)).fetchone()
                if not u: raise ValueError()
            except (jwt.PyJWTError,ValueError): return error('Sign in required',401)
            g.user=dict(u); g.token=p
            if role and u['role']!=role:
                audit(u['username'],'Access denied: admin resource'); return error('Administrator permission required',403)
            return fn(*a,**kw)
        return wrapped
    return deco
@app.get('/')
def home(): return render_template('index.html')
@app.get('/health')
def health(): return jsonify(status='ok')
def credentials():
    data=request.get_json(silent=True); data=data if isinstance(data,dict) else {}; name=data.get('username',''); pw=data.get('password','')
    if not isinstance(name,str) or not isinstance(pw,str): return '', ''
    return name.strip().lower(),pw
@app.post('/api/register')
def register():
    if not limit('register-global',30,900): return error('Registration rate limit reached',429)
    name,pw=credentials()
    if not re.fullmatch(r'[a-z0-9_]{3,32}',name) or not 12<=len(pw.encode())<=72: return error('Use 3–32 letters/digits/underscore and password of 12–72 UTF-8 bytes',400)
    try:
        db().execute('INSERT INTO users(username,password,role) VALUES(?,?,?)',(name,bcrypt.hashpw(pw.encode(),bcrypt.gensalt()),'user')); db().commit()
    except sqlite3.IntegrityError: return error('Registration unavailable for this username',409)
    audit(name,'Account registered'); return jsonify(message='Account created'),201
DUMMY=bcrypt.hashpw(b'not-a-real-password',bcrypt.gensalt())
@app.post('/api/login')
def login():
    name,pw=credentials()
    if not limit('login-global',120,60) or not limit('login:'+name[:32],5,60): return error('Too many attempts; retry in 60 seconds',429)
    u=db().execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
    valid=bcrypt.checkpw(pw.encode() if len(pw.encode())<=72 else b'',u['password'] if u else DUMMY)
    if not u or not valid: audit(name[:32],'Login failed'); return error('Invalid credentials',401)
    now=int(time.time()); token=jwt.encode({'sub':str(u['id']),'iat':now,'exp':now+900,'jti':secrets.token_hex(16),'iss':ISS,'aud':AUD},SECRET,algorithm='HS256')
    audit(name,'Login successful'); r=make_response(jsonify(message='Signed in')); r.set_cookie('access',token,httponly=True,secure=CLOUD,samesite='Strict',max_age=900,path='/'); return r
@app.get('/api/me')
@auth()
def me(): return jsonify(g.user)
@app.get('/api/audit')
@auth('admin')
def logs(): return jsonify([dict(r) for r in db().execute('SELECT ts,actor,event FROM audit ORDER BY id DESC LIMIT 100')])
@app.post('/api/logout')
@auth()
def logout():
    db().execute('DELETE FROM revoked WHERE exp<?',(int(time.time()),)); db().execute('INSERT OR IGNORE INTO revoked VALUES(?,?)',(g.token['jti'],g.token['exp'])); db().commit(); audit(g.user['username'],'Logout'); r=make_response(jsonify(message='Signed out')); r.delete_cookie('access',secure=CLOUD,httponly=True,samesite='Strict'); return r
init()
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
