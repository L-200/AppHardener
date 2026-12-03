# Módulo `backend/` (Responsável: P1)

API FastAPI, persistência em SQLite, validação de dados (`Application`, `ChecklistItem`, `Answer`, `Finding`, `Summary`) e integração fim a fim com `engine/` (P2), `frontend/` (P3) e `scanner/` (P4) para o **AppHardener**.

---

## 1. Estrutura do Módulo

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

## 2. Endpoints Implementados (Fases 1 e 2)

| Método | Rota | Descrição |
| :--- | :--- | :--- |
| `GET` | `/` | Serve a interface web estática (`frontend/index.html`) com os mesmos cabeçalhos de segurança |
| `GET` | `/health` | Verifica disponibilidade da API e cabeçalhos de segurança |
| `GET` | `/api/checklist` | Retorna os itens do checklist de segurança carregados via `engine.load_checklist()` (filtro opcional: `categoria`) |
| `GET` | `/api/apps` | Lista aplicações cadastradas |
| `POST` | `/api/apps` | Cadastra nova aplicação no SQLite |
| `GET` | `/api/apps/{app_id}` | Obtém detalhes de uma aplicação |
| `PATCH` | `/api/apps/{app_id}` | Atualiza dados de uma aplicação |
| `DELETE` | `/api/apps/{app_id}` | Remove aplicação e seus achados/respostas em cascata |
| `GET` | `/api/apps/{app_id}/answers` | Lista respostas registradas do checklist para a aplicação |
| `PUT` | `/api/apps/{app_id}/answers` | Salva respostas do checklist e gera/sincroniza achados automaticamente via `engine.evaluate()` |
| `POST` | `/api/apps/{app_id}/scan` | Executa verificações passivas na URL cadastrada via `scanner.run_checks()` (parâmetro opcional `persist=true`) |
| `GET` | `/api/apps/{app_id}/findings` | Lista achados da aplicação ordenados por urgência (filtros: `severidade`, `status`, `item_id`, `categoria`) |
| `POST` | `/api/apps/{app_id}/findings` | Registra achado manual adicional no SQLite |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}` | Obtém detalhes de um achado específico |
| `PATCH` | `/api/apps/{app_id}/findings/{finding_id}` | Atualiza o `status` (`aberto`, `em_correcao`, `corrigido`) e grava histórico |
| `DELETE` | `/api/apps/{app_id}/findings/{finding_id}` | Remove um achado específico |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}/history` | Lista o histórico de transições de status do achado |
| `GET` | `/api/apps/{app_id}/summary` | Retorna o resumo consolidado conforme `contracts/summary.json`, com categorias reais de `engine/` |

---

## 3. Controles de Segurança Aplicados na Própria API

- **Bind exclusivo local**: Configurado por padrão em `127.0.0.1:8000`.
- **Validação estrita de entrada (Pydantic)**: Validação de URLs (`http`/`https` via `AnyHttpUrl`), limites de tamanho, rejeição de campos extras e validação por `Literal` de severidades, respostas e status.
- **Prevenção de SQL Injection**: Todas as operações no SQLite utilizam exclusivamente consultas parametrizadas (`?`) e `CHECK` constraints no schema.
- **Cabeçalhos de segurança HTTP**: Middleware adiciona `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, `Referrer-Policy: strict-origin-when-cross-origin` e `Cache-Control: no-store`.
- **Uso ético do scanner**: `POST /api/apps/{app_id}/scan` consulta exclusivamente a URL previamente cadastrada na aplicação (nunca URLs arbitrárias enviadas no corpo da requisição).
- **Serving estático restrito**: Apenas `index.html` e diretórios públicos de assets (`css/`, `js/`) de `frontend/` são expostos.

---

## 4. Como Executar e Testar

Na raiz do repositório (`AppHardener/`):

```bash
# Executar toda a suíte de testes (backend, engine, scanner e demo-app)
.venv/bin/pytest -v

# Iniciar a aplicação completa (API + Frontend) em http://127.0.0.1:8000
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
