# Módulo `demo-app/` (responsável: P4)

Aplicação-alvo de demonstração local, banco SQLite de exemplo e scripts do ambiente reprodutível do **AppHardener**, com dois modos explícitos para evidenciar o diagnóstico **antes** (`vulnerable`) e **depois** (`hardened`) do processo de *hardening*.

> **Princípio de segurança**: a aplicação é estritamente didática, não contém segredos no repositório e escuta exclusivamente em `127.0.0.1` (porta padrão `8001`, para não conflitar com a API principal em `127.0.0.1:8000`).

---

## 1. Estrutura do módulo

```text
demo-app/
├── app.py                 # Fábrica create_app(mode) com versões vulnerable e hardened
├── seed_db.py             # Gerador determinístico do banco SQLite de exemplo
├── example.db             # Banco de exemplo pronto com cenários antes e depois do hardening
├── run_demo_env.py        # Inicializador integrado (AppHardener + demo-app em 127.0.0.1)
├── static/
│   └── style.css          # Folha de estilo externa (compatível com CSP restritivo)
├── tests/
│   ├── test_demo_app.py   # Testes dos modos vulnerable, hardened e integração com scanner
│   └── test_final_qa.py   # Testes finais de QA (example.db, máquina limpa, launcher e CI)
└── README.md
```

---

## 2. Comparação dos modos (Fases 1 a 4)

| Controle / item | Modo `vulnerable` (antes) | Modo `hardened` (depois) |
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

## 3. Banco de exemplo (`demo-app/example.db`)

O arquivo [`example.db`](./example.db) é versionado (exceção `!demo-app/*.db` em `.gitignore`) e gerado de forma determinística por [`seed_db.py`](./seed_db.py) usando os módulos reais do projeto (`backend`, `engine`, `scanner` e `demo-app`). Ele traz duas aplicações prontas para exploração imediata no dashboard e no relatório:

1. **Portal Acadêmico Demo (antes do hardening)**: 39/39 itens avaliados nas 9 categorias (combinando os 11 checks passivos do modo `vulnerable` com controles manuais), achados em todas as 4 severidades (`critica`, `alta`, `media`, `baixa`) e nos 3 status (`aberto`, `em_correcao`, `corrigido`), histórico de transições e um achado manual complementar.
2. **Portal Acadêmico Demo (após hardening)**: mesma aplicação reavaliada com o scanner no modo `hardened` e controles manuais remediados (`97.3%` atendido), mantendo apenas `DATA-01` aberto pela execução em HTTP local sem terminação TLS e registrando o histórico completo `aberto` → `em_correcao` → `corrigido`.

Para subir o AppHardener diretamente com o banco de exemplo (a partir da raiz `AppHardener/`):

```bash
APPHARDENER_DB_PATH=demo-app/example.db .venv/bin/python -m backend.main
```

Para regenerar `demo-app/example.db` do zero:

```bash
.venv/bin/python demo-app/seed_db.py --force
```

---

## 4. Ambiente integrado de demonstração (`run_demo_env.py`)

Para subir o **AppHardener** (`http://127.0.0.1:8000`) e o **`demo-app`** (`http://127.0.0.1:8001`) juntos em um único comando (usando uma cópia temporária de `demo-app/example.db` por padrão, sem alterar o arquivo versionado):

```bash
# Ambiente pronto com banco de exemplo e alvo no modo vulnerável
.venv/bin/python demo-app/run_demo_env.py --mode vulnerable --db example

# Ambiente com banco limpo do zero e alvo no modo endurecido
.venv/bin/python demo-app/run_demo_env.py --mode hardened --db fresh

# Verificação rápida de subida em máquina limpa (sobe, valida /health e cabeçalhos e encerra)
.venv/bin/python demo-app/run_demo_env.py --check-only
```

---

## 5. Executar apenas o `demo-app` isoladamente

Na raiz do repositório (`AppHardener/`):

```bash
# Modo vulnerável (padrão, antes do hardening)
.venv/bin/python demo-app/app.py --mode vulnerable --port 8001

# Modo endurecido (depois do hardening)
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

## 6. Como executar os testes

```bash
# Testes do demo-app, banco de exemplo, ambiente de demo e QA final
.venv/bin/pytest demo-app/tests -v

# Suíte completa do projeto
.venv/bin/pytest -v
```
