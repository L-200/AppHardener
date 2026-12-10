# Arquitetura do AppHardener

Documentação técnica da arquitetura do **AppHardener** (Projeto Integrador, Trilha 1, ICC330, UFAM), consolidada na Fase 4 pelo módulo de backend e dados (P1).

> Para visão geral e guia rápido de instalação, consulte [`README.md`](../README.md). Para o guia passo a passo de operação da interface web, demonstração e CLI, consulte [`docs/manual-de-uso.md`](./manual-de-uso.md). Para a metodologia de avaliação e priorização, consulte [`docs/metodologia.md`](./metodologia.md).

---

## 1. Princípios arquiteturais

A arquitetura do AppHardener foi desenhada em torno de cinco premissas do plano de desenvolvimento e do enunciado da Trilha 1:

1. **Execução local simples e autocontida**: um único processo Python (`python -m backend.main`) inicia a API FastAPI, inicializa o banco SQLite e serve a interface web em `http://127.0.0.1:8000`, sem etapa de *build* frontend, sem banco externo e sem dependência de Node.js em tempo de execução.
2. **Isolamento por contratos de dados**: os quatro módulos (`backend/`, `engine/`, `frontend/`, `scanner/`) acoplam-se exclusivamente por cinco entidades JSON padronizadas em [`contracts/`](../contracts/README.md) (`Application`, `ChecklistItem`, `Answer`, `Finding`, `Summary`), permitindo desenvolvimento e testes independentes.
3. **Núcleo de regras desacoplado da camada web**: `engine/` (P2) e `scanner/` (P4) são bibliotecas Python puras que não dependem de FastAPI nem SQLite; `backend/` (P1) faz a orquestração HTTP, validação de entrada e persistência.
4. **Segurança por projeto ("aplicar o que prega")**: a própria ferramenta implementa controles de *hardening* (bind estrito em loopback, consultas SQL parametrizadas, validação Pydantic, cabeçalhos HTTP defensivos, CSP restritiva, supressão de banners e erros genéricos).
5. **Uso ético e passivo por construção**: `POST /api/apps/{id}/scan` consulta exclusivamente a URL previamente registrada na aplicação cadastrada e executa apenas requisições `GET` passivas com limites rígidos de redirecionamento e tamanho de corpo.

---

## 2. Arquitetura em camadas e fronteiras de confiança

```mermaid
flowchart LR
    subgraph Browser["Fronteira 1: navegador local"]
        SPA["SPA hash router (frontend/js/app.js)"]
        Client["Cliente HTTP (frontend/js/api.js)"]
        SVG["Gráficos SVG e relatório @media print"]
        SPA --> Client
        SPA --> SVG
    end

    subgraph Process["Fronteira 2: processo local Python (127.0.0.1:8000)"]
        subgraph WebLayer["Camada HTTP e defesa (backend/)"]
            MW["Middleware de headers, CORS loopback e handler 500"]
            Static["Serving estático restrito (index.html, css/, js/)"]
            Routers["Routers FastAPI (apps, checklist, findings, scan)"]
            Pyd["Validação Pydantic (backend/schemas.py)"]
        end

        subgraph DomainLayer["Camada de persistência e domínio"]
            Repo["Repositório transacional (backend/repositories.py)"]
            Engine["Motor de checklist e prioridade (engine/)"]
            Scanner["Scanner HTTP passivo (scanner/)"]
        end

        subgraph Storage["Armazenamento local"]
            SQLite[("SQLite (backend/apphardener.db)")]
            YAML[("Checklist (engine/checklist.yaml)")]
        end
    end

    subgraph ExternalTarget["Fronteira 3: aplicação-alvo autorizada"]
        Target["Alvo HTTP/HTTPS (ex.: demo-app em 127.0.0.1:8001)"]
    end

    Client -->|"HTTP JSON (mesma origem)"| MW
    MW --> Static
    MW --> Routers
    Routers --> Pyd
    Pyd --> Repo
    Repo -->|"SQL parametrizado + PRAGMA FK"| SQLite
    Routers -->|"load_checklist()"| Engine
    Repo -->|"evaluate(answers)"| Engine
    Engine -->|"yaml.safe_load"| YAML
    Routers -->|"run_checks(app.url)"| Scanner
    Scanner -->|"10 GETs passivos, máx. 64 KB"| Target
```

### Responsabilidade de cada módulo

| Módulo | Responsável | Interface exposta | Dependências internas |
| :--- | :---: | :--- | :--- |
| `contracts/` | P1 (conduz) / Todos | Fixtures JSON (`applications`, `checklist`, `answers`, `findings`, `summary`) | Nenhuma |
| `backend/` | P1 | API REST HTTP + serving estático de `frontend/` | Importa `engine` e `scanner` como bibliotecas Python |
| `engine/` | P2 | `load_checklist() -> list[dict]` e `evaluate(answers) -> list[dict]` | Nenhuma (Python puro + PyYAML) |
| `frontend/` | P3 | SPA estática consumida no navegador (`#/apps`, `#/apps/{id}/dashboard`, `checklist`, `findings`, `report`) | Consome exclusivamente HTTP + JSON da API (`API_BASE_URL = ''`) |
| `scanner/` | P4 | `run_checks(url, *, app_id=None, timeout=...) -> list[dict]` e CLI `python -m scanner` | Nenhuma (Python puro + `httpx`) |
| `demo-app/` | P4 | Servidor local didático (`vulnerable` e `hardened`) em `127.0.0.1:8001` | Independente da API principal |

---

## 3. Modelo de dados e persistência (SQLite)

A persistência é gerenciada por [`backend/database.py`](../backend/database.py) com inicialização automática no ciclo de vida da aplicação (`lifespan` → `init_db()`), `PRAGMA foreign_keys = ON` em toda conexão e restrições `CHECK` no nível do banco.

```mermaid
erDiagram
    applications {
        INTEGER id PK
        TEXT nome "NOT NULL"
        TEXT url "NOT NULL"
        TEXT descricao "DEFAULT ''"
        TEXT stack "DEFAULT ''"
        TEXT criada_em "UTC ISO-8601"
    }

    answers {
        INTEGER id PK
        INTEGER app_id FK "ON DELETE CASCADE"
        TEXT item_id "UNIQUE com app_id"
        TEXT resposta "ok | falha | nao_se_aplica | nao_verificado"
        TEXT origem "manual | scanner"
        TEXT evidencia "DEFAULT ''"
        TEXT atualizado_em "UTC ISO-8601"
    }

    findings {
        INTEGER id PK
        INTEGER app_id FK "ON DELETE CASCADE"
        TEXT item_id "NULL permitido p/ achado manual avulso"
        TEXT titulo "NOT NULL"
        TEXT descricao "DEFAULT ''"
        TEXT severidade "critica | alta | media | baixa"
        INTEGER prioridade "CHECK >= 1"
        TEXT status "aberto | em_correcao | corrigido"
        TEXT recomendacao "NOT NULL"
        TEXT criado_em "UTC ISO-8601"
        TEXT atualizado_em "UTC ISO-8601"
    }

    finding_status_history {
        INTEGER id PK
        INTEGER finding_id FK "ON DELETE CASCADE"
        TEXT status_anterior "NULL na criação"
        TEXT status_novo "aberto | em_correcao | corrigido"
        TEXT alterado_em "UTC ISO-8601"
    }

    applications ||--o{ answers : "possui"
    applications ||--o{ findings : "acumula"
    findings ||--o{ finding_status_history : "registra histórico"
```

### Índices e integridade

- **Chaves estrangeiras em cascata**: remover uma aplicação (`DELETE /api/apps/{app_id}`) remove automaticamente suas respostas, achados e histórico de status.
- **Unicidade de resposta por item**: `UNIQUE (app_id, item_id)` em `answers` garante upsert idempotente (`ON CONFLICT(app_id, item_id) DO UPDATE`).
- **Índices**: `idx_answers_app_id`, `idx_findings_app_id`, `idx_findings_status` e `idx_findings_severidade` otimizam filtros e consolidação do painel.
- **Caminho configurável**: por padrão o banco é criado em `backend/apphardener.db`, podendo ser redirecionado via `APPHARDENER_DB_PATH` (útil para bancos de exemplo e isolamento em testes).

---

## 4. Regras de integração e sincronização de estado

A lógica de orquestração em [`backend/repositories.py`](../backend/repositories.py) garante consistência entre respostas do checklist, achados e indicadores consolidados:

### 4.1 Persistência de respostas e geração de achados (`PUT /api/apps/{app_id}/answers`)

1. **Validação prévia sem efeito colateral**: o lote (máximo `MAX_ANSWERS_BATCH = 200`) é validado via Pydantic (`AnswerIn`) e submetido a `engine.evaluate()` **antes** de abrir mutações no SQLite; qualquer `item_id` desconhecido aborta a operação com `HTTP 422`.
2. **Transação atômica**: o upsert em `answers` e a sincronização em `findings` + `finding_status_history` ocorrem em uma única transação (`commit` ao final ou `rollback` integral em caso de falha).
3. **Regras de transição automática de achados**:
   - **Resposta `"falha"` sem achado existente**: cria achado com `status = "aberto"`, prioridade calculada pelo `engine/` e entrada inicial no histórico (`status_anterior = NULL → "aberto"`).
   - **Resposta `"falha"` com achado já existente**: atualiza título, descrição/evidência, severidade, prioridade e recomendação. Se o achado estava `"corrigido"`, só é reaberto para `"aberto"` em caso de regressão (resposta anterior diferente de `"falha"`) ou nova evidência, evitando reaberturas indevidas ao reenviar o formulário inalterado.
   - **Resposta alterada para `"ok"`**: achados vinculados ainda abertos ou em correção são encerrados automaticamente para `"corrigido"` com registro no histórico.
   - **Resposta alterada para `"nao_se_aplica"`** (ou de `"falha"` para `"nao_verificado"`): achados vinculados são removidos para não distorcer a fila de risco.

### 4.2 Cálculo dinâmico do resumo (`GET /api/apps/{app_id}/summary`)

Para manter o dashboard sincronizado quando o usuário corrige achados diretamente na tela de achados (`PATCH /api/apps/{app_id}/findings/{finding_id}`), `get_app_summary()` calcula o estado efetivo de cada item respondido via `_effective_answer_status()`:

- Um item respondido como `"falha"` passa a contar como efetivamente `"ok"` quando **todos** os achados vinculados a esse `item_id` estão com `status == "corrigido"`.
- Um item respondido como `"ok"` é rebaixado para `"falha"` se existir qualquer achado vinculado (por exemplo, registrado manualmente) ainda não corrigido.
- `total_itens_avaliados` exclui respostas `"nao_se_aplica"`; `percentual_atendido` representa `(itens efetivamente ok / total_itens_avaliados) * 100` arredondado para 1 casa decimal.
- Caso uma aplicação possua apenas achados manuais (sem respostas no checklist), o cálculo utiliza o percentual de achados com `status == "corrigido"`.

---

## 5. Mapeamento completo de endpoints HTTP

| Método | Rota | Entrada e filtros | Retorno | Erros esperados |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` e `/index.html` | - | `text/html` (`frontend/index.html`) | `404` se arquivo ausente |
| `GET` | `/css/*`, `/js/*` | Assets públicos de `frontend/` | CSS / JS estático | `404` para demais arquivos (ex.: `README.md`) |
| `GET` | `/health` | - | `{"status": "ok"}` | - |
| `GET` | `/api/checklist` | `?categoria=` (opcional) | `list[ChecklistItemOut]` (39 itens) | `500` se falha ao ler YAML |
| `GET` | `/api/apps` | - | `list[ApplicationOut]` | - |
| `POST` | `/api/apps` | `ApplicationCreate` (`extra="forbid"`) | `201` `ApplicationOut` | `422` validação (URL/nome) |
| `GET` | `/api/apps/{app_id}` | - | `ApplicationOut` | `404` app inexistente |
| `PATCH` | `/api/apps/{app_id}` | `ApplicationUpdate` (`extra="forbid"`) | `ApplicationOut` | `404`, `422` |
| `DELETE` | `/api/apps/{app_id}` | - | `204 No Content` | `404` |
| `GET` | `/api/apps/{app_id}/answers` | - | `list[AnswerOut]` | `404` |
| `PUT` | `/api/apps/{app_id}/answers` | `list[AnswerIn]` (máx. 200 itens) | `list[AnswerOut]` | `404`, `422` (lote ou `item_id` inválido) |
| `POST` | `/api/apps/{app_id}/scan` | `?persist=false\|true` | `list[AnswerOut]` (11 checks) | `404`, `422`, `502` erro rede, `504` timeout |
| `GET` | `/api/apps/{app_id}/findings` | `?severidade=`, `?status=`, `?categoria=`, `?item_id=` | `list[FindingOut]` (ordenados por urgência) | `404`, `422` |
| `POST` | `/api/apps/{app_id}/findings` | `FindingCreate` | `201` `FindingOut` | `404`, `422` |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}` | - | `FindingOut` | `404` |
| `PATCH` | `/api/apps/{app_id}/findings/{finding_id}` | `FindingStatusUpdate` (`extra="forbid"`) | `FindingOut` | `404`, `422` |
| `DELETE` | `/api/apps/{app_id}/findings/{finding_id}` | - | `204 No Content` | `404` |
| `GET` | `/api/apps/{app_id}/findings/{finding_id}/history` | - | `list[FindingHistoryOut]` | `404` |
| `GET` | `/api/apps/{app_id}/summary` | - | `AppSummaryOut` | `404` |

---

## 6. Arquitetura de segurança da própria ferramenta

| Vetor ou risco | Controle implementado | Localização |
| :--- | :--- | :--- |
| Exposição indevida na rede local/externa | Validação estrita de `APPHARDENER_HOST` aceitando somente loopback (`127.0.0.1`, `localhost`, `::1`) e CORS restrito à origem local | [`backend/config.py`](../backend/config.py), [`backend/main.py`](../backend/main.py) |
| SQL Injection | Consultas 100% estáticas e parametrizadas (`?`) + `CHECK` constraints no schema | [`backend/repositories.py`](../backend/repositories.py), [`backend/database.py`](../backend/database.py) |
| XSS / injeção no DOM | Renderização exclusiva com `textContent`/`createTextNode` (zero `innerHTML`) e `Content-Security-Policy: default-src 'self'` sem scripts/estilos inline | [`frontend/js/app.js`](../frontend/js/app.js), [`backend/main.py`](../backend/main.py) |
| Clickjacking, MIME sniffing e vazamento de referrer/permissões | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store`, `Permissions-Policy` | [`backend/main.py`](../backend/main.py) |
| Fingerprinting e exposição de docs | `server_header=False`, remoção de `Server`/`X-Powered-By`/`X-AspNet-*` e `/docs`, `/redoc`, `/openapi.json` desabilitados por padrão (`404`) | [`backend/main.py`](../backend/main.py), [`backend/config.py`](../backend/config.py) |
| Vazamento de *stack trace* / SQL em erros | Exception handler global registra erro internamente e devolve `HTTP 500` genérico preservando os cabeçalhos de segurança | [`backend/main.py`](../backend/main.py) |
| Abuso de scanner / SSRF arbitrário | `POST /api/apps/{id}/scan` usa somente a URL persistida da aplicação (validada via `AnyHttpUrl`), com teto de requisições, redirecionamentos e leitura de 64 KB | [`backend/routers/scan.py`](../backend/routers/scan.py), [`scanner/http_client.py`](../scanner/http_client.py) |
| DoS por lote excessivo | Limite defensivo `MAX_ANSWERS_BATCH = 200` validado na assinatura FastAPI e no corpo do handler | [`backend/routers/apps.py`](../backend/routers/apps.py) |
| Vazamento de segredos e regressões | `.gitignore` para `.db`/`.env`, `pre-commit` + CI com `gitleaks` (histórico completo), `Semgrep` (SAST) e `pip-audit` (SCA) | [`.pre-commit-config.yaml`](../.pre-commit-config.yaml), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

### Verificação prática (autodiagnóstico)

Quando o scanner passivo do próprio AppHardener avalia `http://127.0.0.1:8000` em execução local:

- **Aprovados (`ok`)**: `HDR-01` (CSP), `HDR-02` (X-Frame-Options), `HDR-04` (X-Content-Type-Options), `HDR-05` (Referrer-Policy), `NET-01` (banner suprimido), `EXP-01` (arquivos sensíveis), `EXP-02` (admin/docs bloqueados) e `ERR-01` (respostas de erro sem vazamento).
- **Não aplicável / não verificado**: `AUTH-03` (`nao_verificado`, pois a ferramenta local monousuário não emite cookies de sessão).
- **Dependentes de terminação TLS externa**: `HDR-03` (HSTS) e `DATA-01` (HTTPS), esperados apenas atrás de proxy reverso HTTPS em implantação não local.

---

## 7. Decisões arquiteturais (resumo)

1. **FastAPI + SQLite em vez de banco externo**: reduz atrito de execução em máquina limpa para um único comando, mantendo integridade relacional via `PRAGMA foreign_keys = ON` e migração simples via `APPHARDENER_DB_PATH`.
2. **HTML/CSS/JS puro com gráficos SVG em vez de bundler Node ou biblioteca externa**: elimina cadeia de build, remove dependências de terceiros no frontend e viabiliza `Content-Security-Policy: default-src 'self'` sem `'unsafe-inline'` nem CDNs.
3. **Checklist declarativo em YAML (`engine/checklist.yaml`)**: facilita auditoria acadêmica, manutenção dos 39 controles e evolução futura sem alterar código da API ou do frontend.
4. **Contrato compartilhado em `contracts/`**: evitou quebras de integração entre as quatro frentes de trabalho durante as Fases 1, 2 e 3, sendo validado continuamente por testes automatizados de contrato.
