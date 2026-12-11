import os
from dataclasses import dataclass

@dataclass(frozen=True)
class Settings:
    secret_key: str = os.getenv("UDBS_SECRET_KEY", "")
    admin_user: str = os.getenv("UDBS_ADMIN_USER", "admin")
    admin_password: str = os.getenv("UDBS_ADMIN_PASSWORD", "")
    session_secret: str = os.getenv("UDBS_SESSION_SECRET", "")
    meta_url: str = os.getenv("UDBS_META_DATABASE_URL", "sqlite:///./udbs.db")
    secure_cookies: bool = os.getenv("UDBS_SECURE_COOKIES", "true").lower() == "true"
    allowed_hosts: tuple = tuple(x.strip() for x in os.getenv("UDBS_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if x.strip())
    log_level: str = os.getenv("UDBS_LOG_LEVEL", "INFO")

settings = Settings()
