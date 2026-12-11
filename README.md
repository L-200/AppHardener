# AppHardener

Ferramenta local voltada ao diagnóstico de segurança e ao fortalecimento gradual (_hardening_) de aplicações web, desenvolvida para o Projeto Integrador (Trilha 1) da disciplina ICC330 (Fundamentos de Cibersegurança e Desenvolvimento Seguro, UFAM).

> **Aviso de uso ético**: o AppHardener e seu módulo de verificação passiva devem ser utilizados **exclusivamente** em sistemas próprios, locais ou para os quais haja autorização explícita de teste. O scanner passivo consulta apenas URLs previamente cadastradas na aplicação.

> **Documentação principal**:
>
> - **[Manual de Uso (`docs/manual-de-uso.md`)](./docs/manual-de-uso.md)** — guia passo a passo de instalação, todas as 5 telas da interface web, roteiro "antes e depois", banco de exemplo, CLI e FAQ.
> - **[Arquitetura e API (`docs/arquitetura.md`)](./docs/arquitetura.md)** — camadas, modelo SQLite, contratos de endpoints e controles de segurança.
> - **[Metodologia OWASP/CWE (`docs/metodologia.md`)](./docs/metodologia.md)** — critérios dos 39 controles, mapeamento OWASP Top 10:2021 / CWE e fórmula de severidade e prioridade.

> **Equipe**:
>
> - Lucas de Souza Cerveira Pereira
> - Mikaelle Costa de Santana
> - Josué Brito Moura
> - Sven Maximilian Kalisch

---

## 1. Visão geral e escopo

Em equipes pequenas, laboratórios acadêmicos ou projetos em desenvolvimento, aplicações web frequentemente entram em operação sem visibilidade clara sobre quais controles de segurança já foram implementados, quais riscos têm maior prioridade e quais correções devem ser executadas primeiro.

O **AppHardener** atua como um assistente guiado de diagnóstico e _hardening_ que roda localmente com um único comando em `http://127.0.0.1:8000` e permite:

1. **Cadastrar aplicações web** (nome, URL, descrição e stack).
2. **Aplicar um checklist estruturado de 39 controles** em 9 categorias, mapeado para **OWASP Top 10:2021** e **CWE**.
3. **Executar verificações HTTP passivas** (11 checks) contra a URL cadastrada para pré-preencher evidências reais de cabeçalhos, cookies, exposição de caminhos e mensagens de erro.
4. **Gerar e priorizar achados automaticamente**, com severidade (`critica`, `alta`, `media`, `baixa`), prioridade (`1` a `4`) e recomendações passo a passo de correção.
5. **Acompanhar a evolução do _hardening_** via atualização de status (`aberto` → `em_correcao` → `corrigido`), histórico auditável de transições e recálculo dinâmico do percentual atendido.
6. **Visualizar o painel consolidado e gerar relatório imprimível** (pronto para salvar em PDF pelo navegador).

### O que a ferramenta não é

Alinhado ao enunciado da Trilha 1, o AppHardener **não** tem como objetivo substituir ferramentas industriais: não é um scanner profissional de vulnerabilidades, não executa _crawling_ avançado, não realiza exploração ativa (_pentest_) e não é um DAST completo.

---

## 2. Alinhamento aos requisitos da trilha e disciplinas

| Requisito (Trilha 1)                          | Módulos                            | Disciplina do módulo                | Como é atendido                                                                                                    |
| :-------------------------------------------- | :--------------------------------- | :---------------------------------- | :----------------------------------------------------------------------------------------------------------------- |
| **Cadastro de aplicação ou projeto**          | `backend/` (P1) + `frontend/` (P3) | Segurança de Redes                  | CRUD completo em SQLite (`/api/apps`) com validação de URL `http`/`https` e registro da superfície-alvo            |
| **Checklist de análise de segurança**         | `engine/` (P2) + `frontend/` (P3)  | Código Seguro e Aplicações Web      | 39 itens em 9 categorias (`engine/checklist.yaml`), cobrindo OWASP Top 10:2021 (`A01` a `A10`) e CWE               |
| **Registro de achados**                       | `backend/` (P1) + `engine/` (P2)   | Aplicações Web                      | Geração automática a partir de respostas `"falha"`, registro manual, status e histórico de correção                |
| **Indicação de severidade e prioridade**      | `engine/` (P2)                     | Fundamentos / Código Seguro         | Severidade padronizada e prioridade (`1` a `4`) combinando severidade, impacto, esforço e _guardrails_             |
| **Recomendação de correção**                  | `engine/` (P2)                     | Código Seguro                       | Recomendações técnicas detalhadas em 3 a 4 passos objetivos de _hardening_ e verificação                           |
| **Visualização consolidada e relatório**      | `frontend/` (P3) + `backend/` (P1) | Todas                               | Painel com gráficos SVG por severidade/status/categoria, `% de hardening` dinâmico e relatório `@media print`      |
| **Diferencial: verificações passivas e demo** | `scanner/` + `demo-app/` (P4)      | Segurança de Redes e Aplicações Web | 11 checks HTTP passivos (headers, cookies, banner, HTTPS, caminhos expostos, erros) + alvo `vulnerable`/`hardened` |

---

## 3. Arquitetura da solução

O sistema segue uma arquitetura modular local com **isolamento por contratos de dados** (`contracts/*.json`). A API FastAPI (`backend/`) atua como ponto único de entrada: serve a interface estática (`frontend/`), persiste os dados em SQLite e consome `engine/` e `scanner/` diretamente como bibliotecas Python.

Para o detalhamento completo (modelo entidade-relacionamento do SQLite, tabela integral de endpoints, fronteiras de segurança e decisões arquiteturais), consulte [`docs/arquitetura.md`](./docs/arquitetura.md).

### 3.1 Diagrama de componentes e fluxo de dados

```mermaid
flowchart TB
    User["Usuário / navegador web"]

    subgraph LocalHost["Ambiente local (127.0.0.1:8000)"]
        Frontend["frontend/ (P3): HTML/CSS/JS puro e gráficos SVG"]

        subgraph Backend["backend/ (P1): API FastAPI e middleware de segurança"]
            Main["main.py: StaticFiles, headers HTTP e handler 500"]
            Routers["routers/: apps, checklist, findings e scan"]
            Schemas["schemas.py: validação Pydantic estrita"]
            Repo["repositories.py: SQL parametrizado e resumo"]
        end

        Engine["engine/ (P2): load_checklist e evaluate"]
        YAML[("engine/checklist.yaml: 39 itens OWASP/CWE")]
        Scanner["scanner/ (P4): run_checks passivo"]
        DB[("SQLite: backend/apphardener.db")]
        Contracts[("contracts/*.json: contrato de dados")]
    end

    subgraph TargetHost["Alvo autorizado (ex.: 127.0.0.1:8001)"]
        DemoApp["Aplicação-alvo / demo-app (vulnerable ou hardened)"]
    end

    User -->|"GET / (HTTP local)"| Main
    Main -->|"Serve index.html, css e js"| Frontend
    Frontend -->|"REST JSON (/api/*)"| Routers
    Routers --> Schemas
    Schemas --> Repo
    Repo -->|"SQL parametrizado + FK"| DB
    Routers -->|"load_checklist()"| Engine
    Repo -->|"evaluate(answers)"| Engine
    Engine --> YAML
    Routers -->|"run_checks(url)"| Scanner
    Scanner -->|"10 GETs passivos, limite 64 KB"| DemoApp
    Contracts -.->|"Padroniza entidades"| Backend
    Contracts -.->|"Padroniza entidades"| Engine
    Contracts -.->|"Padroniza entidades"| Frontend
    Contracts -.->|"Padroniza entidades"| Scanner
```

### 3.2 Fluxo principal de diagnóstico e hardening

```mermaid
sequenceDiagram
    actor U as Usuário
    participant F as Frontend (P3)
    participant B as Backend FastAPI (P1)
    participant S as Scanner passivo (P4)
    participant E as Engine YAML (P2)
    participant DB as SQLite (P1)
    participant T as Alvo / demo-app

    U->>F: 1. Cadastra aplicação (nome, URL, stack)
    F->>B: POST /api/apps
    B->>DB: INSERT applications
    B-->>F: 201 Created (Application)

    U->>F: 2. Abre tela de checklist
    F->>B: GET /api/checklist
    B->>E: load_checklist()
    E-->>B: 39 itens (9 categorias)
    B-->>F: 200 OK (ChecklistItem[])

    U->>F: 3. Aciona verificação passiva
    F->>B: POST /api/apps/{id}/scan
    B->>S: run_checks(app.url, app_id)
    S->>T: Requisições GET passivas (11 checks)
    T-->>S: Cabeçalhos, cookies e respostas HTTP
    S-->>B: Answer[] (origem="scanner")
    B-->>F: 200 OK (respostas pré-preenchidas)

    U->>F: 4. Complementa respostas e salva
    F->>B: PUT /api/apps/{id}/answers
    B->>E: evaluate(answers)
    E-->>B: Finding[] priorizados (1 a 4)
    B->>DB: Transação atômica (answers + findings + history)
    B-->>F: 200 OK (Answer[])

    U->>F: 5. Aplica correção e atualiza status
    F->>B: PATCH /api/apps/{id}/findings/{finding_id}
    B->>DB: UPDATE findings + INSERT finding_status_history
    B-->>F: 200 OK (Finding)

    U->>F: 6. Consulta painel e relatório PDF
    F->>B: GET /api/apps/{id}/summary
    B->>DB: Agrega achados e conformidade efetiva
    B-->>F: 200 OK (Summary atualizado)
```

---

## 4. Estrutura do repositório

Cada integrante é responsável por seu módulo e respectiva documentação interna:

```text
AppHardener/
├── README.md                    # Visão geral, instruções de execução e arquitetura (P1)
├── docs/
│   ├── manual-de-uso.md         # Manual completo de uso (interface web, demo, CLI e FAQ)
│   ├── arquitetura.md           # Especificação detalhada de arquitetura, ER SQLite e segurança (P1)
│   └── metodologia.md           # Critérios do checklist, mapeamento OWASP/CWE e modelo de severidade (P2)
├── contracts/                   # Contrato de integração e fixtures JSON oficiais (P1 conduz)
├── backend/                     # API FastAPI, SQLite, Pydantic, segurança da API e integração (P1)
├── engine/                      # Checklist YAML (39 itens), OWASP/CWE e motor de prioridade (P2)
├── frontend/                    # SPA HTML/CSS/JS puro, gráficos SVG e relatório imprimível (P3)
├── scanner/                     # Scanner HTTP passivo (11 checks) e CLI isolada (P4)
├── demo-app/                    # Alvo didático (vulnerable/hardened), example.db, seed_db.py e run_demo_env.py (P4)
├── .github/workflows/           # Pipeline CI: pytest, YAML/JSON/JS, gitleaks, Semgrep e pip-audit (P4)
├── .pre-commit-config.yaml      # Hooks locais de segurança (gitleaks, detect-private-key, YAML/JSON)
└── requirements.txt             # Dependências Python do projeto
```

Documentação específica de cada módulo:

- **Manual completo de uso**: [`docs/manual-de-uso.md`](./docs/manual-de-uso.md)
- **Arquitetura detalhada**: [`docs/arquitetura.md`](./docs/arquitetura.md)
- **Metodologia e priorização**: [`docs/metodologia.md`](./docs/metodologia.md)
- **Contrato de dados**: [`contracts/README.md`](./contracts/README.md)
- **Backend e dados (P1)**: [`backend/README.md`](./backend/README.md)
- **Checklist, metodologia e motor de severidade (P2)**: [`engine/README.md`](./engine/README.md)
- **Frontend e dashboard (P3)**: [`frontend/README.md`](./frontend/README.md)
- **Scanner passivo (P4)**: [`scanner/README.md`](./scanner/README.md)
- **Aplicação-alvo de demonstração (P4)**: [`demo-app/README.md`](./demo-app/README.md)
- **Pipeline de CI seguro (P4)**: [`.github/workflows/README.md`](./.github/workflows/README.md)

---

## 5. Instruções de execução em máquina limpa

### 5.1 Pré-requisitos

- **Python 3.12+** (com `venv` e `pip`)
- **Git**
- Navegador web moderno (Chrome, Firefox ou Edge)

> **Sem Node.js ou etapa de build**: o frontend é composto por HTML, CSS e JavaScript puro servido pela própria API FastAPI. Node.js 20 é opcional e usado apenas para checagem de sintaxe (`node --check`) no CI.

### 5.2 Instalação do ambiente

No terminal, clone o repositório e configure o ambiente virtual dentro da pasta `AppHardener/`:

**Linux / macOS:**

```bash
# 1. Clonar o repositório e acessar a pasta raiz
git clone https://github.com/L-200/AppHardener.git
cd AppHardener

# 2. Criar e ativar o ambiente virtual
python3 -m venv .venv
source .venv/bin/activate

# 3. Instalar dependências
python3 -m pip install -r requirements.txt

# 4. (Opcional para desenvolvimento) Ativar hooks locais de segurança
pre-commit install
```

**Windows (PowerShell):**

```powershell
# 1. Clonar o repositório e acessar a pasta raiz
git clone https://github.com/L-200/AppHardener.git
cd AppHardener

# 2. Criar e ativar o ambiente virtual
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Instalar dependências
python -m pip install -r requirements.txt
```

> **Dica no Linux / WSL (Ubuntu/Debian)**: se `python3 -m venv .venv` falhar por ausência do `ensurepip`, instale o pacote do sistema (`sudo apt update && sudo apt install -y python3-venv`), remova a pasta `.venv` incompleta e repita o passo 2. No WSL, prefira clonar o repositório no sistema de arquivos Linux (`~`) em vez de `/mnt/c/...` e confirme que o prompt exibe `(.venv)` antes de instalar as dependências.

### 5.3 Iniciar o AppHardener (1 comando)

Com o ambiente virtual ativado, execute na raiz `AppHardener/`:

```bash
python -m backend.main
```

Alternativas equivalentes (todas escutando em `127.0.0.1:8000` sem expor cabeçalho `Server`):

```bash
python backend/main.py
# ou via Uvicorn:
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

Abra no navegador: **`http://127.0.0.1:8000`**

- O servidor escuta **exclusivamente** em interface local (`127.0.0.1:8000`).
- O banco SQLite (`backend/apphardener.db`) é criado e inicializado automaticamente na primeira execução (`lifespan` → `init_db()`).
- Verifique a saúde da API em `http://127.0.0.1:8000/health` (retorna `{"status": "ok"}`).

### 5.4 Ambiente de demonstração integrado, banco de exemplo e `demo-app`

O repositório traz uma aplicação-alvo didática (`demo-app/`) e um banco SQLite pré-populado (`demo-app/example.db`) com cenários **antes** (`45,9%` atendido) e **após** (`97,3%` atendido) o _hardening_.

#### Opção A — Subir AppHardener + `demo-app` juntos em 1 comando (recomendado para testar rapidamente)

```bash
# Sobe AppHardener (127.0.0.1:8000) com cópia temporária de example.db + demo-app vulnerable (127.0.0.1:8001)
python demo-app/run_demo_env.py

# Ou iniciar com banco vazio do zero + demo-app endurecido:
python demo-app/run_demo_env.py --mode hardened --db fresh

# Validação rápida de inicialização (sobe, valida /health e cabeçalhos e encerra):
python demo-app/run_demo_env.py --check-only
```

#### Opção B — Abrir diretamente o banco de exemplo (`demo-app/example.db`)

**Linux / macOS:**

```bash
APPHARDENER_DB_PATH=demo-app/example.db python -m backend.main
```

**Windows (PowerShell):**

```powershell
$env:APPHARDENER_DB_PATH="demo-app/example.db"
python -m backend.main
```

Para regenerar `demo-app/example.db` de forma determinística a partir do zero:

```bash
python demo-app/seed_db.py --force
```

#### Opção C — Executar o `demo-app` separadamente para o fluxo "antes e depois" ao vivo

Em um **segundo terminal** (com o mesmo `.venv` ativado) na raiz `AppHardener/`:

```bash
# 1. Antes do hardening (modo vulnerável, padrão na porta 8001)
python demo-app/app.py --mode vulnerable --port 8001
```

Após diagnosticar a aplicação no AppHardener, encerre o processo (`Ctrl+C`) e suba a versão endurecida na mesma porta:

```bash
# 2. Depois do hardening (modo endurecido, na mesma URL http://127.0.0.1:8001)
python demo-app/app.py --mode hardened --port 8001
```

> **Nota sobre execução local HTTP**: em `http://127.0.0.1:8001` (sem proxy TLS), os 11 checks passivos evoluem de **0/11 ok (0,0%)** no modo `vulnerable` para **10/11 ok (90,9%)** no modo `hardened`; apenas `DATA-01` permanece pendente por não haver terminação HTTPS em loopback local.

### 5.5 Fluxo rápido de uso na interface web

> Para o **guia detalhado tela a tela** (filtros combinados, semântica das 4 respostas, registro de achado manual, exportação em PDF, roteiro completo "antes e depois" e opções da CLI), consulte o [**Manual de Uso (`docs/manual-de-uso.md`)**](./docs/manual-de-uso.md).

1. **Aplicações (`#/apps`)**: cadastre a aplicação informando, por exemplo, nome `Portal Demo`, URL `http://127.0.0.1:8001` e stack `Python / FastAPI` (também é possível editar ou excluir aplicações cadastradas).
2. **Checklist (`#/apps/{id}/checklist`)**: clique em **Rodar verificação passiva** (preenche automaticamente os 11 controles verificáveis via HTTP), responda controles manuais desejados e clique em **Salvar e gerar achados**.
3. **Achados (`#/apps/{id}/findings`)**: filtre por severidade, status, categoria ou busca textual, consulte **Como corrigir** (passos numerados), atualize o status (`Aberto` → `Em correção` → `Corrigido`) acompanhando o **Histórico de status** ou registre achados manuais fora do checklist.
4. **Painel (`#/apps/{id}/dashboard`)**: visualize o percentual atendido (atualizado em tempo real conforme achados são corrigidos) e os gráficos SVG por severidade, status e categoria.
5. **Relatório (`#/apps/{id}/report`)**: abra a visão consolidada e clique em **Imprimir ou salvar em PDF** (`Ctrl+P` / salvar como PDF).

### 5.6 Executar o scanner passivo via CLI (opcional)

O módulo `scanner/` também pode ser executado de forma independente pela linha de comando:

```bash
python -m scanner http://127.0.0.1:8001
```

O aviso de uso ético é exibido em `stderr` e a lista JSON no formato `contracts/answers.json` é impressa em `stdout`.

### 5.7 Variáveis de ambiente

| Variável                  | Padrão                   | Valores permitidos e descrição                                                                                 |
| :------------------------ | :----------------------- | :------------------------------------------------------------------------------------------------------------- |
| `APPHARDENER_HOST`        | `127.0.0.1`              | Apenas endereços loopback (`127.0.0.1`, `localhost`, `::1`); qualquer outro valor é rejeitado na inicialização |
| `APPHARDENER_PORT`        | `8000`                   | Porta TCP inteira entre `1` e `65535`                                                                          |
| `APPHARDENER_DB_PATH`     | `backend/apphardener.db` | Caminho alternativo para o banco SQLite (útil para bancos de exemplo ou testes isolados)                       |
| `APPHARDENER_ENABLE_DOCS` | `false`                  | `true` / `1` habilita `/docs`, `/redoc` e `/openapi.json` (desativados por padrão por segurança)               |
| `DEMO_APP_MODE`           | `vulnerable`             | Modo padrão do `demo-app` (`vulnerable` ou `hardened`)                                                         |

Exemplo usando banco de dados alternativo e porta customizada:

**Linux / macOS:**

```bash
APPHARDENER_DB_PATH=/tmp/apphardener_demo.db APPHARDENER_PORT=8080 python -m backend.main
```

**Windows (PowerShell):**

```powershell
$env:APPHARDENER_DB_PATH="$env:TEMP\apphardener_demo.db"
$env:APPHARDENER_PORT="8080"
python -m backend.main
```

### 5.8 Solução de problemas comuns

- **Erro ao abrir `frontend/index.html` direto no navegador (`file://`)**: a interface depende da API local na mesma origem; inicie `python -m backend.main` e acesse `http://127.0.0.1:8000`.
- **Porta `8000` ou `8001` já em uso**: altere a porta com `APPHARDENER_PORT=8080 python -m backend.main` ou `python demo-app/app.py --port 8002`.
- **`ValueError` ao definir `APPHARDENER_HOST=0.0.0.0`**: comportamento esperado, pois o backend bloqueia bind fora de loopback por política de segurança.
- **Reiniciar o ambiente com banco zerado**: encerre o servidor e remova `backend/apphardener.db` (ou aponte `APPHARDENER_DB_PATH` para um novo caminho). O schema é recriado automaticamente na próxima subida.

---

## 6. Resumo da API REST

Todos os payloads seguem o contrato definido em [`contracts/README.md`](./contracts/README.md) e são documentados em detalhes em [`backend/README.md`](./backend/README.md) e [`docs/arquitetura.md`](./docs/arquitetura.md).

| Método                     | Endpoint                                           | Função                                                                                                        |
| :------------------------- | :------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ |
| `GET`                      | `/`                                                | Interface web SPA (`frontend/index.html`)                                                                     |
| `GET`                      | `/health`                                          | Verificação de disponibilidade da API                                                                         |
| `GET`                      | `/api/checklist`                                   | Lista os 39 itens do checklist (`?categoria=...` opcional)                                                    |
| `GET` / `POST`             | `/api/apps`                                        | Lista ou cadastra aplicações                                                                                  |
| `GET` / `PATCH` / `DELETE` | `/api/apps/{app_id}`                               | Consulta, atualiza ou remove aplicação (cascata em respostas e achados)                                       |
| `GET` / `PUT`              | `/api/apps/{app_id}/answers`                       | Lista ou salva respostas (máx. 200 por lote) e sincroniza achados via `engine.evaluate()`                     |
| `POST`                     | `/api/apps/{app_id}/scan`                          | Executa as 11 verificações passivas na URL cadastrada (`?persist=true` opcional)                              |
| `GET` / `POST`             | `/api/apps/{app_id}/findings`                      | Lista achados priorizados (filtros: `severidade`, `status`, `categoria`, `item_id`) ou registra achado manual |
| `GET` / `PATCH` / `DELETE` | `/api/apps/{app_id}/findings/{finding_id}`         | Consulta, atualiza `status` (com histórico) ou remove um achado                                               |
| `GET`                      | `/api/apps/{app_id}/findings/{finding_id}/history` | Histórico cronológico das transições de status do achado                                                      |
| `GET`                      | `/api/apps/{app_id}/summary`                       | Resumo consolidado (`percentual_atendido`, severidade, status e categorias)                                   |

---

## 7. Metodologia de avaliação e priorização

A metodologia do módulo **`engine/` (P2)** combina um checklist curado em YAML com uma regra transparente e auditável de priorização de risco. A especificação completa (incluindo a matriz dos 39 controles, cobertura CWE por item e análise de limitações) está em [`docs/metodologia.md`](./docs/metodologia.md) e na referência técnica de [`engine/README.md`](./engine/README.md).

### 7.1 Critérios do checklist (39 controles em 9 categorias)

- **Escopo orientado a _hardening_**: os 39 controles cobrem as 9 áreas do enunciado da Trilha 1 (autenticação, autorização, credenciais e segredos, validação de entrada, headers de segurança, exposição de endpoints, mensagens de erro, dados sensíveis e superfície de rede), sem buscar substituir um DAST ou _pentest_ corporativo.
- **Verificabilidade e correção guiada**: 11 itens podem ser verificados passivamente pelo `scanner/` e 28 são inspecionados manualmente; todos trazem recomendações em 3 a 4 passos objetivos (correção, boas práticas e verificação).
- **Semântica das respostas**: apenas respostas `"falha"` geram achados (`aberto`); `"nao_se_aplica"` é excluído do denominador de `percentual_atendido`; `"nao_verificado"` entra no denominador para evitar inflar o indicador de conformidade.

### 7.2 Cobertura OWASP Top 10:2021 e CWE

Todos os 10 grupos do **OWASP Top 10:2021** (`A01:2021` a `A10:2021`) são cobertos com referência explícita de **CWE**:

| Grupo OWASP Top 10:2021                                 | Qtd. | Itens mapeados                                                         |
| :------------------------------------------------------ | :--: | :--------------------------------------------------------------------- |
| `A01:2021` (Broken Access Control)                      |  5   | `AUTHZ-01` a `AUTHZ-04`, `VAL-05`                                      |
| `A02:2021` (Cryptographic Failures)                     |  6   | `SEC-01`, `SEC-03`, `SEC-04`, `DATA-01` a `DATA-03`                    |
| `A03:2021` (Injection)                                  |  4   | `VAL-01` a `VAL-04`                                                    |
| `A04:2021` (Insecure Design)                            |  1   | `NET-04`                                                               |
| `A05:2021` (Security Misconfiguration)                  |  12  | `HDR-01` a `HDR-06`, `EXP-01` a `EXP-03`, `ERR-01`, `NET-01`, `NET-02` |
| `A06:2021` (Vulnerable and Outdated Components)         |  1   | `NET-03`                                                               |
| `A07:2021` (Identification and Authentication Failures) |  7   | `AUTH-01` a `AUTH-05`, `SEC-02`, `ERR-02`                              |
| `A08:2021` (Software and Data Integrity Failures)       |  1   | `VAL-07`                                                               |
| `A09:2021` (Security Logging and Monitoring Failures)   |  1   | `ERR-03`                                                               |
| `A10:2021` (Server-Side Request Forgery)                |  1   | `VAL-06`                                                               |

### 7.3 Justificativa da severidade e regra de prioridade

O motor separa **severidade intrínseca** (`critica`: 6 itens, `alta`: 16, `media`: 11, `baixa`: 6, inspirada em critérios CVSS/OWASP) de **prioridade de remediação** (`1` imediata a `4` baixa), calculada pela fórmula composta:

```text
score = (peso_severidade * 2) + peso_impacto + ajuste_esforco
```

- **Pesos**: severidade (`critica=4`, `alta=3`, `media=2`, `baixa=1`, multiplicada por `2` para permanecer dominante), impacto (`alto=3`, `medio=2`, `baixo=1`) e esforço (`baixo=+1` para destacar _quick wins_, `medio=0`, `alto=-1`).
- **Faixas**: `score >= 10` → Prioridade 1 (imediata, 9 itens); `7 a 9` → Prioridade 2 (alta, 21 itens); `4 a 6` → Prioridade 3 (média, 7 itens); `<= 3` → Prioridade 4 (baixa, 2 itens).
- **Salvaguardas (_guardrails_)**: falhas críticas com impacto médio/alto permanecem sempre em Prioridade 1 (e nunca caem abaixo de Prioridade 2), impedindo rebaixamento por esforço alto; falhas de severidade baixa têm teto em Prioridade 3.
- **Desempate determinístico**: prioridade → severidade → score → origem confirmada pelo `scanner` antes de `manual` → menor esforço (_quick win_) → `item_id` e `app_id`.

---

## 8. Segurança da própria ferramenta ("aplicar o que prega")

O AppHardener aplica em seu próprio código os controles recomendados pelo checklist:

- **Bind estritamente local**: validação explícita de `APPHARDENER_HOST` (somente `127.0.0.1`, `localhost`, `::1`) e CORS restrito à origem local.
- **Cabeçalhos de segurança HTTP em todas as respostas** (incluindo erros `500` e assets estáticos): `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store` e `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`.
- **Redução de superfície de ataque**: `server_header=False` + remoção de `Server`/`X-Powered-By`, `/docs`, `/redoc` e `/openapi.json` desabilitados por padrão, serving estático restrito a `index.html`, `css/` e `js/` (arquivos internos como `README.md` retornam `404`).
- **Prevenção de SQL Injection e validação estrita**: consultas 100% parametrizadas (`?`) em SQLite, `PRAGMA foreign_keys = ON`, `CHECK` constraints no schema, modelos Pydantic com `extra="forbid"` onde aplicável, validação de URL (`AnyHttpUrl`) e teto de lote (`MAX_ANSWERS_BATCH = 200`).
- **Tratamento seguro de erros**: handler global retorna `HTTP 500` genérico (`{"detail": "Erro interno do servidor."}`) sem expor _stack traces_, SQL ou caminhos internos.
- **Frontend resistente a XSS e compatível com CSP estrita**: zero uso de `innerHTML` (apenas `textContent`/`createTextNode`), zero script/estilo inline e zero dependência de CDN externo.
- **Higiene do motor, scanner e repositório**: `yaml.safe_load`, scanner exclusivamente passivo com teto de requisições e leitura de 64 KB, `.gitignore` bloqueando `.env` e bancos `.db` locais (com exceção explícita `!demo-app/*.db` apenas para o banco didático `demo-app/example.db`), hooks `pre-commit` e varredura contínua no CI.

---

## 9. Testes e pipeline de CI seguro

### Executar testes localmente

Na raiz do repositório (`AppHardener/`), com `.venv` ativado:

```bash
# Suíte completa (backend, engine, frontend, scanner e demo-app)
pytest -v

# Por módulo individual
pytest backend/tests -v
pytest engine/tests -v
pytest frontend/tests -v
pytest scanner/tests -v
pytest demo-app/tests -v
```

Validações auxiliares equivalentes às executadas no CI:

```bash
# Validar sintaxe de YAML e JSON de contrato
python -c "import json, pathlib, yaml; [yaml.safe_load(pathlib.Path(p).read_text(encoding='utf-8')) for p in ('engine/checklist.yaml', '.pre-commit-config.yaml', '.github/workflows/ci.yml')]; [json.loads(p.read_text(encoding='utf-8')) for p in pathlib.Path('contracts').glob('*.json')]"

# (Opcional, requer Node.js) Validar sintaxe do frontend JavaScript
node --check frontend/js/api.js && node --check frontend/js/app.js
```

### Pipeline GitHub Actions (`.github/workflows/ci.yml`)

A cada `push` (`main`, `feat/**`, `fix/**`, `docs/**`, `test/**`) e `pull_request` para `main`, o pipeline executa 4 jobs independentes com `permissions: contents: read`:

1. **`tests`**: Python 3.12 + Node 20, checagem de YAML/JSON, `node --check` e `python -m pytest -v`.
2. **`gitleaks`**: varredura de segredos em todo o histórico Git (`fetch-depth: 0`).
3. **`semgrep`**: análise estática SAST (`p/python` e `p/javascript`) sobre os cinco módulos de código.
4. **`pip-audit`**: auditoria SCA de vulnerabilidades conhecidas nas dependências de `requirements.txt`.

---

## 10. Fluxo de desenvolvimento e evolução futura

### Regras de trabalho da equipe

1. **Isolamento por módulo**: cada integrante é dono de sua pasta e evolui por contratos definidos em [`contracts/`](./contracts/README.md).
2. **Branches e pull requests curtos**: trabalho em branch dedicado por fase ou tarefa, validado pelo pipeline de CI antes do merge em `main`.
3. **Sem segredos nem bancos locais versionados**: nunca commitar credenciais, arquivos `.env` ou bancos `.db` pessoais (protegido por `.gitignore`, `pre-commit` e `gitleaks`; a única exceção controlada em `.gitignore` é `!demo-app/*.db` para o banco didático determinístico `demo-app/example.db`).

### Evolução futura

Funcionalidades fora do escopo do protótipo da disciplina (mantidas como próximos passos):

- Perfis de checklist adaptáveis por tipo de stack (API REST, SPA, monolito server-side).
- Exportação direta de relatórios em formatos estruturados adicionais (JSON/SARIF/CSV) além do PDF imprimível.
- Autenticação multiusuário e trilha de auditoria por responsável caso a ferramenta evolua de assistente local para uso em servidor compartilhado por equipe.
- Suporte a terminação TLS local / proxy reverso documentado para validação completa de HSTS e HTTPS (`HDR-03` e `DATA-01`) no ambiente de demonstração.
