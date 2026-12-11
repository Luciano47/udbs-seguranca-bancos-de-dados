# Instalação em servidor Linux

## 1. Preparar segredos

Gere uma chave Fernet:
```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Gere uma senha forte e um segredo de sessão aleatório. Preencha `.env`; não reutilize senhas de bancos.

## 2. Docker

```bash
git clone SEU_REPOSITORIO udbs
cd udbs
cp .env.example .env
nano .env
docker compose up --build -d
docker compose logs -f udbs
```

O Compose vincula a porta 8080 ao localhost. Configure Caddy ou Nginx como proxy HTTPS e encaminhe para `127.0.0.1:8080`.

## 3. Reverse proxy (exemplo Nginx)

```nginx
server {
    listen 443 ssl http2;
    server_name udbs.seudominio.com;
    # Configure ssl_certificate e ssl_certificate_key via Let's Encrypt.
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Configure `UDBS_ALLOWED_HOSTS=udbs.seudominio.com` e `UDBS_SECURE_COOKIES=true`.

## 4. Verificação

- `curl http://127.0.0.1:8080/health`
- Acesse o domínio HTTPS e autentique.
- Cadastre primeiro um banco de teste, não produção.
- Execute Testar e depois Scanner.
- Confirme que os privilégios da conta de monitoramento são somente leitura.

## 5. Atualização e backup

Faça backup consistente do volume `udbs_data` e guarde a chave Fernet separadamente em cofre seguro. Atualize imagens após ler changelog e testar em homologação.
