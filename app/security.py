from cryptography.fernet import Fernet, InvalidToken
from passlib.context import CryptContext
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from .config import settings

pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

def cipher():
    if not settings.secret_key or settings.secret_key.startswith("REPLACE"):
        raise RuntimeError("Configure UDBS_SECRET_KEY with a valid Fernet key.")
    return Fernet(settings.secret_key.encode())

def encrypt(value: str) -> str:
    return cipher().encrypt(value.encode()).decode()

def decrypt(value: str) -> str:
    return cipher().decrypt(value.encode()).decode()

def verify_admin(username: str, password: str) -> bool:
    # The admin password is supplied through environment; compare without storing it in the DB.
    import hmac
    return hmac.compare_digest(username, settings.admin_user) and bool(settings.admin_password) and hmac.compare_digest(password, settings.admin_password)

def sign(value: str) -> str:
    if not settings.session_secret or settings.session_secret.startswith("REPLACE"):
        raise RuntimeError("Configure UDBS_SESSION_SECRET.")
    return URLSafeTimedSerializer(settings.session_secret, salt="udbs-session").dumps(value)

def unsign(token: str):
    try:
        return URLSafeTimedSerializer(settings.session_secret, salt="udbs-session").loads(token, max_age=3600)
    except (BadSignature, SignatureExpired):
        return None
