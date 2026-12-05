# Módulo `demo-app/` (Responsável: P4)

Aplicação-alvo de demonstração local do **AppHardener**, com dois modos explícitos para evidenciar o diagnóstico **antes** (`vulnerable`) e **depois** (`hardened`) do processo de *hardening*.

> **Princípio de segurança**: a aplicação é estritamente didática, não contém segredos no repositório e escuta exclusivamente em `127.0.0.1` (porta padrão `8001`, para não conflitar com a API principal em `127.0.0.1:8000`).

---

## 1. Estrutura do Módulo

```text
demo-app/
├── app.py               # Fábrica `create_app(mode)` com versões vulnerable e hardened
├── static/
│   └── style.css        # Folha de estilo externa (compatível com CSP restritivo)
├── tests/
│   └── test_demo_app.py # Testes dos modos vulnerable e hardened
└── README.md
```

---

## 2. Comparação dos Modos (Fases 1 a 3)

| Controle / Item | Modo `vulnerable` (Antes) | Modo `hardened` (Depois) |
| :--- | :--- | :--- |
| `Content-Security-Policy` (`HDR-01`) | Ausente | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` |
| `X-Frame-Options` (`HDR-02`) | Ausente | `DENY` |
| `Strict-Transport-Security` (`HDR-03`) | Ausente | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` (`HDR-04`) | Ausente | `nosniff` |
| `Referrer-Policy` (`HDR-05`) | Ausente | `strict-origin-when-cross-origin` |
| `Permissions-Policy` (`HDR-06`) | Ausente | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| Cookie `demo_session` (`AUTH-03`) | Sem `HttpOnly`, `Secure` e `SameSite` | `HttpOnly`, `Secure` e `SameSite=Strict` |
| Banner do servidor (`NET-01`) | Expõe `Server` e `X-Powered-By` | Suprimido (`server_header=False`) |
| Arquivos sensíveis (`EXP-01`) | Expõe `/.git/HEAD` e `/.env` didático sem credenciais reais | Bloqueados (`HTTP 404`) |
| Painel `/admin` e docs (`EXP-02`) | `/admin`, `/docs`, `/redoc` e `/openapi.json` acessíveis | Desabilitados / bloqueados (`HTTP 404`) |
| Páginas de erro (`ERR-01`) | Simulam `Traceback` e erro `sqlite3` de debug | Resposta JSON genérica sem stack trace |

---

## 3. Como Executar Localmente

Na raiz do repositório (`AppHardener/`):

```bash
# Modo vulnerável (padrão — "antes do hardening")
.venv/bin/python demo-app/app.py --mode vulnerable --port 8001

# Modo endurecido ("depois do hardening")
.venv/bin/python demo-app/app.py --mode hardened --port 8001
```

Também é possível executar diretamente com `uvicorn`:

```bash
# Vulnerável
.venv/bin/uvicorn app:vulnerable_app --app-dir demo-app --host 127.0.0.1 --port 8001

# Endurecido (sem cabeçalho Server do uvicorn)
.venv/bin/uvicorn app:hardened_app --app-dir demo-app --host 127.0.0.1 --port 8001 --no-server-header
```

Com a aplicação rodando em `http://127.0.0.1:8001`, o scanner passivo pode ser testado imediatamente em outro terminal:

```bash
.venv/bin/python -m scanner http://127.0.0.1:8001
```

---

## 4. Como Executar os Testes

```bash
.venv/bin/pytest demo-app/tests -v
```
