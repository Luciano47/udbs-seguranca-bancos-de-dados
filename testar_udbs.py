import os, sys, tempfile
os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, '.')
from cryptography.fernet import Fernet
os.environ['UDBS_SECRET_KEY'] = Fernet.generate_key().decode()
os.environ['UDBS_ADMIN_USER'] = 'admin'
os.environ['UDBS_ADMIN_PASSWORD'] = 'senha-teste-forte'
os.environ['UDBS_SESSION_SECRET'] = 'segredo-sessao-teste'
os.environ['UDBS_META_DATABASE_URL'] = 'sqlite:///' + tempfile.mkdtemp() + '/udbs.db'
os.environ['UDBS_SECURE_COOKIES']='false'
os.environ['UDBS_ALLOWED_HOSTS']='testserver,localhost,127.0.0.1'
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app, raise_server_exceptions=False)
checks = []
r = c.get('/health'); checks.append(('health', r.status_code == 200, r.text[:80]))
r = c.get('/login'); checks.append(('pagina login', r.status_code == 200, ''))
r = c.get('/', follow_redirects=False); checks.append(('dashboard exige login', r.status_code in (302,303,307,401), str(r.status_code)))
r = c.post('/login', data={'username':'admin','password':'errada'}, follow_redirects=False)
checks.append(('senha errada recusada', r.status_code != 303 or 'login' in r.headers.get('location',''), str(r.status_code)))
r = c.post('/login', data={'username':'admin','password':'senha-teste-forte'}, follow_redirects=False)
checks.append(('login correto', r.status_code in (302,303), str(r.status_code)+' '+r.headers.get('location','')))
r = c.get('/'); checks.append(('dashboard logado', r.status_code == 200, str(r.status_code)))
for rota in ['/connections','/findings','/audit']:
    r = c.get(rota); checks.append((rota, r.status_code == 200, str(r.status_code)))
for nome, ok, extra in checks: print(('ok - ' if ok else 'FALHOU - ')+nome, extra)
aprovadas=sum(o for _,o,_ in checks)
print(f"OK - {aprovadas}/{len(checks)} verificacoes aprovadas")
raise SystemExit(0 if aprovadas==len(checks) else 1)
