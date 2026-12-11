from sqlalchemy import create_engine, text
from pymongo import MongoClient
import redis

SQL_KINDS = {"mysql","mariadb","postgresql","sqlserver","oracle","sqlite","firebird","db2"}

def test_connection(kind: str, uri: str) -> dict:
    kind = kind.lower()
    if kind in SQL_KINDS:
        engine = create_engine(uri, pool_pre_ping=True, connect_args={"timeout": 5} if kind == "sqlite" else {})
        try:
            with engine.connect() as conn:
                value = conn.execute(text("SELECT 1")).scalar()
                return {"ok": value == 1, "message": "Conexão SQL estabelecida; consulta somente leitura executada."}
        finally:
            engine.dispose()
    if kind == "mongodb":
        client = MongoClient(uri, serverSelectionTimeoutMS=5000)
        try:
            client.admin.command("ping")
            return {"ok": True, "message": "MongoDB respondeu ao ping."}
        finally:
            client.close()
    if kind == "redis":
        client = redis.Redis.from_url(uri, socket_connect_timeout=5, socket_timeout=5)
        try:
            return {"ok": client.ping() is True, "message": "Redis respondeu ao PING."}
        finally:
            client.close()
    raise ValueError("Tipo de banco não suportado.")

def scan_connection(kind: str, uri: str) -> list[dict]:
    # Safe baseline checks only; no exploit payloads, writes, schema changes or account changes.
    findings = []
    kind = kind.lower()
    try:
        if kind in SQL_KINDS:
            engine = create_engine(uri, pool_pre_ping=True)
            try:
                with engine.connect() as c:
                    version = c.execute(text("SELECT 1")).scalar()
                    if version == 1:
                        findings.append({
                            "severity":"INFO", "title":"Conectividade confirmada",
                            "detail":"A conexão foi validada com uma consulta inofensiva SELECT 1.",
                            "remediation":"Mantenha a conta de monitoramento com privilégios mínimos."
                        })
                    if kind in {"postgresql"}:
                        try:
                            rows = c.execute(text("SELECT name, setting FROM pg_settings WHERE name IN ('ssl','log_statement','password_encryption')")).fetchall()
                            vals = {r[0]:r[1] for r in rows}
                            if vals.get("ssl") == "off":
                                findings.append({"severity":"HIGH","title":"TLS do PostgreSQL desativado","detail":"A configuração ssl aparece desativada no servidor.","remediation":"Habilite TLS, configure certificados e force conexões criptografadas."})
                            if vals.get("log_statement") == "none":
                                findings.append({"severity":"MEDIUM","title":"Auditoria de comandos limitada","detail":"log_statement está configurado como none; isso não registra comandos SQL por essa configuração.","remediation":"Avalie pgAudit ou logging seletivo, considerando privacidade e volume."})
                        except Exception:
                            pass
                    if kind in {"mysql","mariadb"}:
                        try:
                            rows = c.execute(text("SHOW VARIABLES WHERE Variable_name IN ('require_secure_transport','local_infile')")).fetchall()
                            vals = {r[0]:str(r[1]).lower() for r in rows}
                            if vals.get("require_secure_transport") in {"off","0"}:
                                findings.append({"severity":"MEDIUM","title":"Transporte seguro não obrigatório","detail":"require_secure_transport não está habilitado ou não foi confirmado.","remediation":"Habilite TLS e exija transporte seguro para conexões remotas."})
                            if vals.get("local_infile") == "on":
                                findings.append({"severity":"MEDIUM","title":"LOCAL INFILE habilitado","detail":"A opção local_infile está habilitada.","remediation":"Desative se não for estritamente necessária."})
                        except Exception:
                            pass
            finally:
                engine.dispose()
        elif kind == "mongodb":
            client = MongoClient(uri, serverSelectionTimeoutMS=5000)
            try:
                info = client.admin.command("buildInfo")
                findings.append({"severity":"INFO","title":"MongoDB acessível","detail":f"Servidor respondeu; versão {info.get('version','não informada')}.","remediation":"Mantenha autenticação, TLS e controle de rede habilitados."})
            finally: client.close()
        elif kind == "redis":
            client = redis.Redis.from_url(uri, socket_connect_timeout=5, socket_timeout=5)
            try:
                info = client.info("server")
                findings.append({"severity":"INFO","title":"Redis acessível","detail":f"Servidor respondeu; versão {info.get('redis_version','não informada')}.","remediation":"Use ACL, TLS, rede privada e desative comandos administrativos desnecessários."})
            finally: client.close()
        return findings
    except Exception as exc:
        return [{"severity":"HIGH","title":"Falha na verificação","detail":f"Não foi possível concluir a verificação: {type(exc).__name__}. Detalhes sensíveis foram omitidos.","remediation":"Verifique conectividade, driver, permissões e logs locais do servidor UDBS."}]
