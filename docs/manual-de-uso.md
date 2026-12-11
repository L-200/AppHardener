# Manual de Uso do AppHardener

Guia prático passo a passo para instalar, iniciar e utilizar todas as funcionalidades do **AppHardener** — tanto pela interface web quanto pela linha de comando e pelo ambiente integrado de demonstração.

> **Aviso de uso ético**: utilize o AppHardener e seu módulo de verificação passiva **exclusivamente** em sistemas próprios, ambientes locais ou aplicações para as quais haja autorização explícita de teste. O scanner passivo consulta apenas URLs previamente cadastradas na ferramenta.

> **Documentação complementar**: para visão geral do projeto consulte [`README.md`](../README.md); para detalhes técnicos e API REST consulte [`docs/arquitetura.md`](./arquitetura.md); para critérios do checklist, mapeamento OWASP/CWE e fórmula de prioridade consulte [`docs/metodologia.md`](./metodologia.md).

---

## Sumário

1. [Pré-requisitos e instalação em máquina limpa](#1-pré-requisitos-e-instalação-em-máquina-limpa)
2. [Formas de iniciar o AppHardener](#2-formas-de-iniciar-o-apphardener)
3. [Guia das 5 telas da interface web](#3-guia-das-5-telas-da-interface-web)
   - [3.1 Aplicações (`#/apps`)](#31-aplicações-apps)
   - [3.2 Checklist e verificação passiva (`#/apps/{id}/checklist`)](#32-checklist-e-verificação-passiva-appsidchecklist)
   - [3.3 Achados, correções e histórico (`#/apps/{id}/findings`)](#33-achados-correções-e-histórico-appsidfindings)
   - [3.4 Painel consolidado (`#/apps/{id}/dashboard`)](#34-painel-consolidado-appsiddashboard)
   - [3.5 Relatório imprimível e exportação em PDF (`#/apps/{id}/report`)](#35-relatório-imprimível-e-exportação-em-pdf-appsidreport)
4. [Roteiro prático: diagnóstico "antes e depois" do hardening](#4-roteiro-prático-diagnóstico-antes-e-depois-do-hardening)
5. [Uso do scanner passivo pela linha de comando (CLI)](#5-uso-do-scanner-passivo-pela-linha-de-comando-cli)
6. [Variáveis de ambiente e gerenciamento do banco SQLite](#6-variáveis-de-ambiente-e-gerenciamento-do-banco-sqlite)
7. [Perguntas frequentes e solução de problemas](#7-perguntas-frequentes-e-solução-de-problemas)

---

## 1. Pré-requisitos e instalação em máquina limpa

### Requisitos

- **Python 3.12 ou superior** (com `venv` e `pip`)
- **Git**
- **Navegador web moderno** (Chrome, Firefox ou Edge)

> **Não é necessário instalar Node.js nem executar etapa de build**: o frontend usa HTML, CSS e JavaScript puro servidos diretamente pelo backend FastAPI.

### Passo a passo de instalação

#### Linux / macOS

```bash
# 1. Clonar o repositório e entrar na pasta do projeto
git clone https://github.com/L-200/AppHardener.git
cd AppHardener

# 2. Criar e ativar o ambiente virtual Python
python3 -m venv .venv
source .venv/bin/activate

# 3. Instalar as dependências
python3 -m pip install -r requirements.txt
```

#### Windows (PowerShell)

```powershell
# 1. Clonar o repositório e entrar na pasta do projeto
git clone https://github.com/L-200/AppHardener.git
cd AppHardener

# 2. Criar e ativar o ambiente virtual Python
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Instalar as dependências
python -m pip install -r requirements.txt
```

> **Dica no Linux / WSL (Ubuntu/Debian)**: se `python3 -m venv .venv` falhar por falta de `ensurepip`, instale o suporte a ambientes virtuais (`sudo apt update && sudo apt install -y python3-venv`), remova a pasta `.venv` incompleta e repita o passo 2. No WSL, prefira clonar o projeto no sistema de arquivos Linux (`~`) em vez de `/mnt/c/...` e confirme que `(.venv)` aparece no prompt.

> **Dica no Windows**: se o PowerShell bloquear a execução de scripts locais ao rodar `Activate.ps1`, execute uma vez `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` ou chame o Python diretamente por `.\.venv\Scripts\python.exe`.

---

## 2. Formas de iniciar o AppHardener

Com o ambiente virtual `.venv` ativado na raiz `AppHardener/`, escolha o modo adequado ao seu objetivo:

### Modo A — Uso padrão (banco local vazio para avaliar sua própria aplicação)

```bash
python -m backend.main
```

Acesse **`http://127.0.0.1:8000`** no navegador.

- O banco SQLite `backend/apphardener.db` é criado automaticamente na primeira inicialização.
- O servidor escuta **apenas** em interface local (`127.0.0.1:8000`) e suprime o cabeçalho HTTP `Server`.
- Alternativas equivalentes:
  - `python backend/main.py`
  - `python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header`

### Modo B — Ambiente completo de demonstração em 1 comando (recomendado para teste rápido)

Sobe simultaneamente o **AppHardener** (`http://127.0.0.1:8000`) e a aplicação-alvo didática **`demo-app`** (`http://127.0.0.1:8001`), usando por padrão uma **cópia temporária** do banco de exemplo (`demo-app/example.db`) para não modificar o arquivo versionado:

```bash
# Sobe AppHardener (com dados de exemplo) + demo-app no modo vulnerável
python demo-app/run_demo_env.py
```

Outras combinações úteis do inicializador integrado:

```bash
# Banco limpo do zero + demo-app no modo vulnerável
python demo-app/run_demo_env.py --mode vulnerable --db fresh

# Banco limpo do zero + demo-app no modo endurecido
python demo-app/run_demo_env.py --mode hardened --db fresh

# Portas personalizadas
python demo-app/run_demo_env.py --api-port 8080 --demo-port 8081

# Teste rápido de inicialização (sobe, valida /health e headers e encerra)
python demo-app/run_demo_env.py --check-only
```

Encerre ambos os serviços a qualquer momento com `Ctrl+C`.

### Modo C — Explorar apenas o banco de exemplo pronto (`demo-app/example.db`)

O repositório já inclui um banco SQLite determinístico (`demo-app/example.db`) contendo dois cenários prontos de uma mesma aplicação (**antes** e **após** o *hardening*, com todos os 39 controles avaliados, achados em todas as severidades e histórico de transições):

**Linux / macOS:**

```bash
APPHARDENER_DB_PATH=demo-app/example.db python -m backend.main
```

**Windows (PowerShell):**

```powershell
$env:APPHARDENER_DB_PATH="demo-app/example.db"
python -m backend.main
```

> **Dica**: se quiser explorar sem alterar `demo-app/example.db`, prefira o **Modo B** (`python demo-app/run_demo_env.py`), que trabalha automaticamente em uma cópia temporária, ou copie o arquivo antes de abrir. Caso deseje restaurar o arquivo original, execute `python demo-app/seed_db.py --force`.

---

## 3. Guia das 5 telas da interface web

Ao abrir `http://127.0.0.1:8000`, a barra superior exibe o nome **AppHardener**, o atalho **Aplicações** e o indicador de conexão **`API local conectada`** (verde quando `/health` responde `200 OK`, vermelho `API indisponível` se o servidor estiver parado).

Dentro de qualquer aplicação selecionada, quatro abas ficam disponíveis no cabeçalho: **Painel**, **Checklist**, **Achados** e **Relatório**.

### 3.1 Aplicações (`#/apps`)

Tela inicial para gerenciar os sistemas sob análise.

- **Lista de aplicações cadastradas (coluna esquerda)**: cada cartão exibe nome, URL, stack, data de cadastro, descrição e atalhos diretos para **Painel**, **Checklist**, **Achados**, **Relatório**, **Editar** e **Excluir**.
- **Cadastrar nova aplicação (coluna direita)**:
  1. Preencha **Nome** (mínimo 2 caracteres, obrigatório).
  2. Preencha **URL** com esquema `http://` ou `https://` (obrigatório, ex.: `http://127.0.0.1:8001`).
  3. Opcionalmente informe **Stack** (ex.: `Python / FastAPI / SQLite`) e **Descrição**.
  4. Clique em **Cadastrar e iniciar checklist**. A aplicação é persistida no SQLite e o navegador abre diretamente a tela de **Checklist**.
- **Editar aplicação**: clique em **Editar** no cartão da aplicação para abrir o formulário inline e clique em **Salvar alterações**.
- **Excluir aplicação**: exige confirmação em dois cliques (**Excluir** → **Confirmar exclusão**). A exclusão remove em cascata todas as respostas, achados e histórico de status associados.

### 3.2 Checklist e verificação passiva (`#/apps/{id}/checklist`)

Tela principal de diagnóstico, organizada nas **9 categorias** e **39 controles** de segurança (mapeados para OWASP Top 10:2021 e CWE).

#### Botões e indicadores no topo

- **Rodar verificação passiva**: dispara 10 requisições `GET` passivas controladas (leitura limitada a 64 KB) exclusivamente contra a URL cadastrada da aplicação e pré-preenche automaticamente **11 controles**:
  - Headers de segurança: `HDR-01` (CSP), `HDR-02` (X-Frame-Options), `HDR-03` (HSTS), `HDR-04` (X-Content-Type-Options), `HDR-05` (Referrer-Policy)
  - Autenticação: `AUTH-03` (flags `HttpOnly`, `Secure` e `SameSite` em `Set-Cookie`)
  - Superfície de rede: `NET-01` (exposição de banner `Server` / `X-Powered-By`)
  - Dados sensíveis: `DATA-01` (HTTPS ou redirecionamento HTTP → HTTPS)
  - Exposição de endpoints: `EXP-01` (`/.git/HEAD`, `/.env`, `/backup.sql`, `/database.db`) e `EXP-02` (`/admin`, `/docs`, `/redoc`, `/openapi.json`)
  - Mensagens de erro: `ERR-01` (vazamento de *stack traces*, erros SQL ou modo debug em respostas de erro)
  - Os itens preenchidos pelo scanner recebem destaque visual, a tag **`scanner`** e a evidência técnica observada. Os filtros ativos são limpos automaticamente para exibir todos os resultados.
  - **Importante**: a verificação passiva apenas preenche o formulário para revisão; clique em **Salvar e gerar achados** para persistir no banco e criar/atualizar os achados.
- **Salvar e gerar achados** (disponível no topo e no rodapé): salva no SQLite os itens preenchidos/alterados e invoca o motor `engine/` para gerar, atualizar ou encerrar achados automaticamente. Ao concluir, abre a tela **Achados**.
- **Barra de progresso**: mostra `X de 39 itens respondidos (atendidos · falhas · não se aplica)` e exibe o selo **`Alterações não salvas`** sempre que há modificações pendentes.

#### Filtros e busca

Combine livremente os filtros **Categoria**, **Resposta**, **Severidade** e o campo **Buscar** (insensível a maiúsculas e acentos; pesquisa em ID, pergunta, referência OWASP/CWE e categoria). Use **Limpar filtros** para restaurar a lista completa.

#### Significado das 4 opções de resposta

| Resposta | Quando usar | Efeito nos achados e no `% atendido` |
| :--- | :--- | :--- |
| **Atendido** (`ok`) | Controle implementado e confirmado | Não gera achado; se havia achado anterior para o item, marca-o automaticamente como `Corrigido`. Conta positivamente no `% atendido`. |
| **Falha** (`falha`) | Controle ausente, incompleto ou inseguro | Gera (ou atualiza) um achado `Aberto` com severidade, prioridade (`P1`–`P4`) e recomendação passo a passo. Reduz o `% atendido`. |
| **Não se aplica** (`nao_se_aplica`) | Controle fora do escopo do sistema (ex.: `VAL-05` sem upload de arquivos) | Não gera achado (remove achado anterior do item) e é **excluído** do denominador de `% atendido`. |
| **Não verificado** (`nao_verificado`) | Item ainda pendente de análise | Não gera achado. Itens nunca tocados nem salvos não entram no resumo; itens explicitamente salvos como `Não verificado` entram no denominador para evitar inflar o percentual. |

> **Dica**: o campo **Evidência (opcional)** aceita até 2000 caracteres e aparece destacado dentro do achado correspondente e no relatório final.

### 3.3 Achados, correções e histórico (`#/apps/{id}/findings`)

Fila priorizada de vulnerabilidades e pendências de *hardening* da aplicação.

- **Indicadores no topo (KPIs)**: mostram em tempo real **Total de achados**, **Abertos**, **Em correção** e **Corrigidos**.
- **Filtros combinados**: filtre por **Severidade** (`Crítica`, `Alta`, `Média`, `Baixa`), **Status** (`Aberto`, `Em correção`, `Corrigido`), **Categoria** (as 9 categorias + `Manual`) e **Buscar** (título, ID, descrição, categoria ou recomendação). Clique em **Limpar filtros** para limpar tudo.
- **Ordenação automática**: os achados aparecem ordenados por **Prioridade (`P1` → `P4`)** e depois por **Severidade (`Crítica` → `Baixa`)**. Passe o cursor sobre a pílula `P1`–`P4` para ver o rótulo (`Imediata`, `Alta`, `Média`, `Baixa`).
- **Consultar recomendações passo a passo**: clique em **`Como corrigir`** dentro de qualquer achado para expandir a lista numerada de 3 a 4 etapas técnicas de remediação e verificação.
- **Atualizar status e acompanhar progresso**: altere o seletor na coluna **Status** entre **`Aberto`**, **`Em correção`** e **`Corrigido`**. A mudança é gravada imediatamente no SQLite, atualiza os KPIs e reflete automaticamente no percentual do **Painel**.
- **Consultar histórico auditável**: clique em **`Histórico de status`** dentro do achado para visualizar todas as transições com data e hora (ex.: `Registrado como Aberto` → `Aberto → Em correção` → `Em correção → Corrigido`).
- **Registrar achado manual fora do checklist**: na base da página, expanda **`+ Registrar achado manual fora do checklist`**, preencha **Título**, **Severidade**, **Descrição / evidência** e **Recomendação de correção** e clique em **Registrar achado**.

### 3.4 Painel consolidado (`#/apps/{id}/dashboard`)

Visão executiva da postura de segurança da aplicação.

- **Percentual de conformidade (`%`)**: indica a proporção de itens avaliados que estão efetivamente atendidos.
  - Um item marcado como `Falha` no checklist passa a contar como **Atendido** assim que todos os achados vinculados a ele recebem status **`Corrigido`** na tela de Achados (e volta a contar como `Falha` caso o achado seja reaberto).
- **Resumo de cobertura**: exibe quantos dos **39 itens** do checklist foram avaliados e a distribuição dos achados por status (`aberto`, `em correção`, `corrigido`).
- **Gráficos SVG**:
  - **Achados por severidade** (`Crítica`, `Alta`, `Média`, `Baixa`).
  - **Achados por status** (`Aberto`, `Em correção`, `Corrigido`).
  - **Postura por categoria**: barras empilhadas para cada categoria avaliada mostrando `Atendido` (verde), `Falha` (vermelho) e `Não verificado` (cinza), além do contador `N/A` quando houver itens marcados como `Não se aplica`.

### 3.5 Relatório imprimível e exportação em PDF (`#/apps/{id}/report`)

Consolida o diagnóstico em um documento pronto para entrega ou arquivamento:

- Metadados da aplicação (**Aplicação**, **URL alvo**, **Stack**, **Gerado em** e descrição).
- **Resumo executivo** (percentual de conformidade, totais por severidade e por status).
- **Resumo por categoria** em tabela estruturada.
- **Achados e recomendações de hardening** ordenados por prioridade, com evidências e passos de correção expandidos.

#### Como salvar em PDF

1. Na aba **Relatório**, clique em **Imprimir ou salvar em PDF** (ou pressione `Ctrl+P` / `Cmd+P`).
2. No diálogo de impressão do navegador, selecione **Destino: Salvar como PDF** (*Save as PDF*).
3. Os menus de navegação e botões são ocultados automaticamente pela folha `@media print`. Caso deseje preservar os fundos coloridos dos badges de severidade, mantenha habilitada a opção **Gráficos de segundo plano** (*Background graphics*).

---

## 4. Roteiro prático: diagnóstico "antes e depois" do hardening

Este roteiro permite validar na prática todo o ciclo da ferramenta usando a aplicação-alvo didática (`demo-app/`) incluída no repositório.

### Opção 1 — Exploração imediata com o banco de exemplo (`example.db`)

1. Execute em um terminal:

   ```bash
   python demo-app/run_demo_env.py --mode vulnerable --db example
   ```

2. Abra `http://127.0.0.1:8000`:
   - **`Portal Acadêmico Demo (antes do hardening)`**: apresenta **45,9%** de conformidade (`37` itens avaliáveis + `2` N/A, `22` achados em todas as severidades e nos 3 status, histórico de transições e 1 achado manual).
   - **`Portal Acadêmico Demo (após hardening)`**: apresenta **97,3%** de conformidade (`20` achados corrigidos com histórico completo `Aberto → Em correção → Corrigido`, restando apenas `DATA-01` aberto devido à execução local em HTTP sem TLS).
3. Abra as abas **Painel**, **Achados** e **Relatório** de cada aplicação para comparar visualmente o antes e o depois.

### Opção 2 — Executar o fluxo completo do zero ao vivo

1. **Terminal 1** — suba o AppHardener com banco limpo:

   ```bash
   python -m backend.main
   ```

2. **Terminal 2** — suba o `demo-app` no modo vulnerável (`http://127.0.0.1:8001`):

   ```bash
   python demo-app/app.py --mode vulnerable --port 8001
   ```

3. No navegador (`http://127.0.0.1:8000`):
   - Cadastre a aplicação **Portal Demo**, URL `http://127.0.0.1:8001`, Stack `Python / FastAPI`.
   - Na tela **Checklist**, clique em **Rodar verificação passiva** → os **11 checks** retornam como **`Falha`** (headers ausentes, cookie inseguro, banner exposto, `/.git/HEAD`, `/.env`, `/admin`, `/docs` e *traceback* em erros).
   - Clique em **Salvar e gerar achados** → **11 achados** são gerados; no **Painel**, a conformidade inicia em **0%**.
   - Na tela **Achados**, consulte `Como corrigir`, mude um achado para **`Em correção`** e depois **`Corrigido`**, e veja o **Histórico de status** e a subida imediata no **Painel** (de `0%` para `9,1%`).
4. **Simule o hardening no Terminal 2**: encerre o `demo-app` (`Ctrl+C`) e inicie a versão endurecida na mesma porta:

   ```bash
   python demo-app/app.py --mode hardened --port 8001
   ```

5. Volte ao **Checklist** da aplicação no AppHardener:
   - Clique novamente em **Rodar verificação passiva** → **10 de 11 checks** passam para **`Atendido`** (`ok`).
   - Clique em **Salvar e gerar achados** → os 10 achados correspondentes são encerrados automaticamente como **`Corrigido`** com registro no histórico.
   - Abra o **Painel** → conformidade evolui para **90,9%** (`10/11`). Apenas `DATA-01` (HTTPS) permanece aberto, pois a execução local em `http://127.0.0.1:8001` não possui proxy TLS.
   - Abra o **Relatório** e salve o PDF final.

---

## 5. Uso do scanner passivo pela linha de comando (CLI)

O módulo `scanner/` pode ser usado diretamente no terminal sem precisar subir a interface web:

```bash
python -m scanner http://127.0.0.1:8001
```

### Opções disponíveis

| Argumento / flag | Padrão | Descrição |
| :--- | :--- | :--- |
| `url` | *(obrigatório)* | URL alvo `http://` ou `https://` própria ou autorizada |
| `--app-id ID` | `None` | Preenche o campo `app_id` em cada objeto do JSON de saída |
| `--timeout SEGUNDOS` | `5.0` | Timeout por requisição HTTP passiva |
| `--insecure` | desativado | Ignora validação de certificado TLS (apenas para laboratórios locais com certificado autoassinado) |

Exemplo com opções:

```bash
python -m scanner http://127.0.0.1:8001 --app-id 1 --timeout 8
```

O aviso de uso ético é impresso em `stderr` e a lista JSON no formato de [`contracts/answers.json`](../contracts/answers.json) é exibida em `stdout`, permitindo redirecionamento para arquivo (`> resultado.json`):

```json
[
  {
    "app_id": 1,
    "item_id": "HDR-01",
    "resposta": "falha",
    "origem": "scanner",
    "evidencia": "Header Content-Security-Policy ausente na resposta de GET /."
  }
]
```

---

## 6. Variáveis de ambiente e gerenciamento do banco SQLite

| Variável | Padrão | Valores permitidos e finalidade |
| :--- | :--- | :--- |
| `APPHARDENER_HOST` | `127.0.0.1` | Apenas endereços loopback (`127.0.0.1`, `localhost`, `::1`). Qualquer outro host é rejeitado na subida por política de segurança. |
| `APPHARDENER_PORT` | `8000` | Porta TCP inteira entre `1` e `65535`. |
| `APPHARDENER_DB_PATH` | `backend/apphardener.db` | Caminho do arquivo SQLite (criado automaticamente caso não exista). |
| `APPHARDENER_ENABLE_DOCS` | `false` | `true` / `1` habilita `/docs`, `/redoc` e `/openapi.json` (desativados por padrão por segurança). |
| `DEMO_APP_MODE` | `vulnerable` | Modo padrão do `demo-app` (`vulnerable` ou `hardened`). |

### Exemplos de execução com variáveis personalizadas

**Linux / macOS:**

```bash
APPHARDENER_DB_PATH=/tmp/teste_apphardener.db APPHARDENER_PORT=8080 python -m backend.main
```

**Windows (PowerShell):**

```powershell
$env:APPHARDENER_DB_PATH="$env:TEMP\teste_apphardener.db"
$env:APPHARDENER_PORT="8080"
python -m backend.main
```

### Resetar o banco de dados

- **Banco local padrão**: encerre o servidor (`Ctrl+C`) e apague `backend/apphardener.db`. Na próxima execução de `python -m backend.main`, um banco vazio é criado automaticamente.
- **Regenerar o banco de exemplo**: execute `python demo-app/seed_db.py --force`.

---

## 7. Perguntas frequentes e solução de problemas

### Abri `frontend/index.html` diretamente pelo explorador de arquivos (`file://`) e deu erro
A interface depende da API FastAPI na mesma origem. Inicie `python -m backend.main` e acesse **`http://127.0.0.1:8000`** no navegador.

### Erro "Address already in use" na porta `8000` ou `8001`
Outro processo está usando a porta. Altere a porta na inicialização:
- AppHardener: `APPHARDENER_PORT=8080 python -m backend.main` (ou `$env:APPHARDENER_PORT="8080"; python -m backend.main` no PowerShell).
- Demo-app: `python demo-app/app.py --mode vulnerable --port 8002`.
- Ambiente integrado: `python demo-app/run_demo_env.py --api-port 8080 --demo-port 8081`.

### A verificação passiva falhou com erro de conexão (`502`) ou timeout (`504`)
Verifique se a URL cadastrada na aplicação está em execução e acessível a partir da sua máquina (por exemplo, se o `demo-app` foi iniciado em `http://127.0.0.1:8001`).

### Por que o item `DATA-01` continua como "Falha" mesmo no `demo-app` endurecido?
Porque o `demo-app` local roda em `http://127.0.0.1:8001` (HTTP simples sem terminação TLS/HTTPS). Em um ambiente com proxy reverso HTTPS, `DATA-01` também é aprovado (`100%` dos 11 checks).

### Por que o AppHardener rejeita `APPHARDENER_HOST=0.0.0.0`?
É uma proteção deliberada ("aplicar o que prega"): como ferramenta local de diagnóstico sem autenticação multiusuário, o backend bloqueia bind fora de loopback (`127.0.0.1`, `localhost`, `::1`) para evitar exposição acidental na rede.

### Como validar que a instalação está íntegra?
Execute a suíte de testes automatizados na raiz `AppHardener/`:

```bash
pytest -v
```

E, opcionalmente, valide a subida integrada do AppHardener + `demo-app` em um comando:

```bash
python demo-app/run_demo_env.py --check-only
```
