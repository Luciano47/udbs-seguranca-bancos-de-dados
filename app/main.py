from fastapi import FastAPI, Request, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select, func
from pathlib import Path
import logging, html, time
from collections import defaultdict
from .config import settings
from .db import Base, engine, get_db
from .models import ConnectionProfile, Finding, AuditEvent
from .security import verify_admin, sign, unsign, encrypt, decrypt
from .connectors import test_connection, scan_connection

logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
log = logging.getLogger("udbs")
Base.metadata.create_all(bind=engine)
app = FastAPI(title="UDBS", version="1.0.0")
app.add_middleware(SessionMiddleware, secret_key=settings.session_secret or "invalid-dev-secret", https_only=settings.secure_cookies, same_site="strict")
if settings.allowed_hosts:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# Limite de tentativas de login por IP (anti-forca-bruta): 5 falhas / 5 min
_falhas_login = defaultdict(list)
def _login_bloqueado(ip):
    agora = time.time()
    _falhas_login[ip] = [t for t in _falhas_login[ip] if agora - t < 300]
    return len(_falhas_login[ip]) >= 5

KINDS = ["mysql","mariadb","postgresql","sqlserver","oracle","sqlite","mongodb","redis","firebird","db2"]

def current_user(request: Request):
    token = request.cookies.get("udbs_auth")
    user = unsign(token) if token else None
    if not user: raise HTTPException(status_code=401, detail="Autenticação necessária")
    return user

def audit(db, actor, action, detail):
    db.add(AuditEvent(actor=actor, action=action, detail=detail[:2000]))
    db.commit()

def page(request, name, **kwargs):
    return templates.TemplateResponse(request=request, name=name, context=kwargs)

@app.get("/health")
def health():
    return {"status":"ok","service":"UDBS","version":"1.0.0"}

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return page(request, "login.html", error="")

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = request.client.host if request.client else "desconhecido"
    if _login_bloqueado(ip):
        log.warning("Login bloqueado por excesso de tentativas")
        return page(request, "login.html", error="Muitas tentativas. Aguarde 5 minutos.")
    if not verify_admin(username, password):
        _falhas_login[ip].append(time.time())
        log.warning("Falha de autenticação no painel")
        return page(request, "login.html", error="Credenciais inválidas.")
    response = RedirectResponse("/", status_code=303)
    response.set_cookie("udbs_auth", sign(username), httponly=True, secure=settings.secure_cookies, samesite="strict", max_age=3600, path="/")
    return response

@app.post("/logout")
def logout():
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie("udbs_auth", path="/")
    return response

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user=Depends(current_user), db: Session=Depends(get_db)):
    counts = {s: db.scalar(select(func.count()).select_from(Finding).where(Finding.severity==s)) or 0 for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]}
    return page(request, "dashboard.html", user=user, connections=db.scalars(select(ConnectionProfile).order_by(ConnectionProfile.id.desc())).all(), findings=db.scalars(select(Finding).order_by(Finding.id.desc()).limit(12)).all(), counts=counts)

@app.get("/connections", response_class=HTMLResponse)
def connections_page(request: Request, user=Depends(current_user), db: Session=Depends(get_db)):
    return page(request, "connections.html", user=user, connections=db.scalars(select(ConnectionProfile).order_by(ConnectionProfile.id.desc())).all(), kinds=KINDS, message="")

@app.post("/connections")
def add_connection(request: Request, name: str=Form(...), kind: str=Form(...), uri: str=Form(...), user=Depends(current_user), db: Session=Depends(get_db)):
    if kind not in KINDS or len(name)>120 or len(uri)>4000 or not uri.strip():
        raise HTTPException(400, "Dados inválidos")
    profile = ConnectionProfile(name=name.strip(), kind=kind, uri_encrypted=encrypt(uri.strip()))
    db.add(profile); db.commit(); db.refresh(profile)
    audit(db, user, "connection.created", f"id={profile.id}; kind={kind}; name={name[:100]}")
    return RedirectResponse("/connections", status_code=303)

@app.post("/connections/{cid}/test")
def test(cid: int, user=Depends(current_user), db: Session=Depends(get_db)):
    p = db.get(ConnectionProfile, cid)
    if not p: raise HTTPException(404, "Conexão não encontrada")
    try: result = test_connection(p.kind, decrypt(p.uri_encrypted))
    except Exception as e: result = {"ok":False,"message":f"Falha: {type(e).__name__}. Verifique driver e configuração."}
    audit(db, user, "connection.tested", f"id={cid}; ok={result['ok']}")
    return PlainTextResponse(result["message"], status_code=200 if result["ok"] else 400)

@app.post("/connections/{cid}/scan")
def scan(cid: int, user=Depends(current_user), db: Session=Depends(get_db)):
    p = db.get(ConnectionProfile, cid)
    if not p: raise HTTPException(404, "Conexão não encontrada")
    try: results = scan_connection(p.kind, decrypt(p.uri_encrypted))
    except Exception as e:
        results = [{"severity":"HIGH","title":"Falha ao varrer conexão",
                    "detail":f"{type(e).__name__}: verifique driver e configuração.",
                    "remediation":"Corrija a URI/driver e tente novamente."}]
    for f in results:
        db.add(Finding(connection_id=cid, severity=f["severity"], title=f["title"], detail=f["detail"], remediation=f["remediation"]))
    db.commit()
    audit(db, user, "connection.scanned", f"id={cid}; findings={len(results)}")
    return RedirectResponse("/", status_code=303)

@app.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, user=Depends(current_user), db: Session=Depends(get_db)):
    rows = db.scalars(select(Finding).order_by(Finding.id.desc()).limit(500)).all()
    return page(request, "findings.html", user=user, findings=rows)

@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, user=Depends(current_user), db: Session=Depends(get_db)):
    rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(500)).all()
    return page(request, "audit.html", user=user, events=rows)

@app.get("/docs/api")
def api_info(user=Depends(current_user)):
    return {"service":"UDBS","version":"1.0.0","connectors":KINDS,"endpoints":["/health","/connections","/findings","/audit"]}
