# Conectores e URIs

O campo URI usa o formato do driver. Codifique caracteres especiais da senha em percent-encoding. Não inclua `?` ou `&` crus na senha.

| Produto | `kind` | Exemplo de URI |
|---|---|---|
| MySQL | `mysql` | `mysql+pymysql://udbs_ro:senha@host:3306/base` |
| MariaDB | `mariadb` | `mariadb+pymysql://udbs_ro:senha@host:3306/base` |
| PostgreSQL | `postgresql` | `postgresql+psycopg://udbs_ro:senha@host:5432/base` |
| SQL Server | `sqlserver` | `mssql+pyodbc://user:pass@host/base?driver=ODBC+Driver+18+for+SQL+Server` |
| Oracle | `oracle` | `oracle+oracledb://user:pass@host:1521/?service_name=ORCLPDB1` |
| SQLite | `sqlite` | `sqlite:////caminho/absoluto/banco.db` |
| Firebird | `firebird` | `firebird+firebird://user:pass@host:3050//caminho/base.fdb` |
| IBM Db2 | `db2` | `db2+ibm_db://user:pass@host:50000/BASE` |
| MongoDB | `mongodb` | `mongodb://user:pass@host:27017/admin?authSource=admin` |
| Redis | `redis` | `redis://:senha@host:6379/0` ou `rediss://...` |

Driver support varies by operating system and vendor client. SQLAlchemy dialect URI names may differ between driver versions. Confirm the dialect documentation before production use.

## Least-privilege setup

Create a separate monitoring identity. Grant only metadata/catalog visibility and the ability to execute harmless read-only health checks. Do not grant schema modification, data modification, superuser, `SYSDBA`, `root`, `db_owner`, or Redis administrative permissions.

For MongoDB, use a custom role with only the required `listDatabases` / metadata privileges for your environment. For Redis, use an ACL user limited to `PING` and only approved `INFO` sections. Some checks may return partial findings when the account cannot inspect settings; that is preferable to granting broad permissions.
