# Módulo `backend/` (responsável: P1)

API FastAPI, persistência em SQLite, validação de dados (`Application`, `ChecklistItem`, `Answer`, `Finding`, `Summary`) e integração fim a fim com `engine/` (P2), `frontend/` (P3) e `scanner/` (P4) para o **AppHardener**.

> Para instruções completas de execução em máquina limpa e diagramas de arquitetura, consulte [`README.md`](../README.md) e [`docs/arquitetura.md`](../docs/arquitetura.md).

---

## 1. Estrutura do módulo

```text
backend/
├── __init__.py
├── config.py              # Bind local (127.0.0.1:8000), caminho do SQLite e diretório frontend/
├── database.py            # Conexão SQLite, PRAGMA foreign_keys = ON e criação de tabelas/índices
├── schemas.py             # Modelos Pydantic alinhados ao contrato em contracts/
├── repositories.py        # Consultas SQL parametrizadas, integração com engine/ e resumo consolidado
├── main.py                # Aplicação FastAPI, headers de segurança e serving do frontend/
├── routers/
│   ├── apps.py            # CRUD de aplicações, respostas (com avaliação via engine/) e resumo
│   ├── checklist.py       # Exposição do checklist YAML via engine.load_checklist()
│   ├── findings.py        # Listagem, filtros, atualização de status e histórico de achados
│   └── scan.py            # Execução de verificações passivas via scanner.run_checks()
└── tests/
    └── test_api.py        # Testes de integração fim a fim (API + engine + scanner + frontend + contracts)
```

---

## 2. Endpoints implementados (Fases 1 a 3)

| Método | Rota | Descrição |
| :--- | :--- | :--- |
| `GET` | `/` | Serve a interface web estática (`frontend/index.html`) com os mesmos cabeçalhos de segurança |
| `GET` | `/health` | Verifica disponibilidade da API e cabeçalhos de segurança |
| `GET` | `/api/checklist` | Retorna os 39 itens do checklist em 9 categorias carregados via `engine.load_checklist()` (filtro opcional: `categoria`) |
| `GET` | `/api/apps` | Lista aplicações cadastradas |
| `POST` | `/api/apps` | Cadastra nova aplicação no SQLite |
| `GET` | `/api/apps/{app_id}` | Obtém detalhes de uma aplicação |
| `PATCH` | `/api/apps/{app_id}` | Atualiza dados de uma aplicação |
| `DELETE` | `/api/apps/{app_id}` | Remove aplicação e seus achados/respostas em cascata |
| `GET` | `/api/apps/{app_id}/answers` | Lista respostas registradas do checklist para a aplicação |
| `PUT` | `/api/apps/{app_id}/answers` | Salva respostas do checklist (lote máximo de 200 itens) e gera/sincroniza achados automaticamente via `engine.evaluate()` |
| `POST` | `/api/apps/{app_id}/scan` | Executa verificações passivas na URL cadastrada via `scanner.run_checks()` (parâmetro opcional `persist=true`) |
| `GET` | `/api/apps/{app_id}/findings` | Lista achados da aplicação ordenados por urgência (filtros: `severidade`, `status`, `item_id`, `categoria`) |
| `POST` | `/api/apps/{app_id}/findings` | Registra achado manual adicional no SQLite |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}` | Obtém detalhes de um achado específico |
| `PATCH` | `/api/apps/{app_id}/findings/{finding_id}` | Atualiza o `status` (`aberto`, `em_correcao`, `corrigido`) e grava histórico; reflete dinamicamente em `GET /summary` |
| `DELETE` | `/api/apps/{app_id}/findings/{finding_id}` | Remove um achado específico |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}/history` | Lista o histórico de transições de status do achado |
| `GET` | `/api/apps/{app_id}/summary` | Retorna o resumo consolidado conforme `contracts/summary.json`, sincronizando `percentual_atendido` e `por_categoria` (39 itens / 9 categorias) com o status atual dos achados vinculados |

---

## 3. Controles de segurança aplicados na própria API (revisão R4)

- **Bind exclusivo local validado**: `APPHARDENER_HOST` validado para aceitar apenas endereços loopback (`127.0.0.1`, `localhost`, `::1`, padrão `127.0.0.1`) e `APPHARDENER_PORT` validada no intervalo `1..65535` (padrão `8000`).
- **Validação estrita de entrada e limites defensivos (Pydantic + FastAPI)**: validação de URLs (`http`/`https` via `AnyHttpUrl`), limites de tamanho, rejeição de campos extras, validação por `Literal` de severidades, respostas e status, além de limite defensivo de lote (`MAX_ANSWERS_BATCH = 200`) em `PUT /api/apps/{app_id}/answers`.
- **Prevenção de SQL Injection**: todas as operações no SQLite utilizam exclusivamente consultas parametrizadas (`?`) e `CHECK` constraints no schema.
- **Cabeçalhos de segurança HTTP completos**: middleware e handler de erro aplicam `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store` e `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()` (`HDR-06`).
- **Documentação interativa desabilitada por padrão**: `/docs`, `/redoc` e `/openapi.json` ficam desabilitados (`404`) por padrão para evitar exposição desnecessária e conflitos com `CSP: default-src 'self'`, podendo ser habilitados explicitamente via `APPHARDENER_ENABLE_DOCS=true`.
- **Supressão de cabeçalhos de servidor/tecnologia**: execução via `server_header=False` (`--no-server-header` na CLI do `uvicorn`) e remoção ativa de `Server`, `X-Powered-By`, `X-AspNet-Version` e `X-AspNetMvc-Version` no middleware.
- **Tratamento seguro de exceções inesperadas**: exception handler global registra o erro internamente via `logging` e retorna HTTP `500` com JSON genérico (`{"detail": "Erro interno do servidor."}`) sem vazar stack traces, queries SQL ou caminhos internos, preservando os cabeçalhos de segurança.
- **Uso ético do scanner**: `POST /api/apps/{app_id}/scan` consulta exclusivamente a URL previamente cadastrada na aplicação (nunca URLs arbitrárias enviadas no corpo da requisição).
- **Serving estático restrito**: apenas `index.html` e diretórios públicos de assets (`css/`, `js/`) de `frontend/` são expostos.

---

## 4. Variáveis de ambiente

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `APPHARDENER_HOST` | `127.0.0.1` | Host de bind validado (apenas loopback: `127.0.0.1`, `localhost`, `::1`) |
| `APPHARDENER_PORT` | `8000` | Porta TCP (`1..65535`) |
| `APPHARDENER_DB_PATH` | `backend/apphardener.db` | Caminho do banco SQLite (criado automaticamente se ausente) |
| `APPHARDENER_ENABLE_DOCS` | `false` | `true` habilita `/docs`, `/redoc` e `/openapi.json` |

---

## 5. Como executar e testar

Na raiz do repositório (`AppHardener/`):

```bash
# Executar toda a suíte de testes (backend, engine, scanner, frontend e demo-app)
.venv/bin/pytest -v

# Iniciar a aplicação completa (API + frontend) em http://127.0.0.1:8000 sem expor cabeçalho Server
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header

# Alternativa direta via módulo Python (já aplica server_header=False e valida HOST/PORT)
.venv/bin/python -m backend.main
```
