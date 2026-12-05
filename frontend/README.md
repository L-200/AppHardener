# Módulo `frontend/` (Responsável: P3)

Interface web do **AppHardener** em HTML/CSS/JS puro (sem build e sem Node), integrada à API FastAPI local (`http://127.0.0.1:8000`), com gráficos SVG puros compatíveis com CSP restritiva (`default-src 'self'`) e relatório imprimível (`@media print`).

## Estrutura

```text
frontend/
├── index.html             # Casca principal e carregamento dos assets locais
├── css/
│   └── style.css          # Estilos responsivos, gráficos SVG e folha de impressão
├── js/
│   ├── api.js             # Cliente HTTP integrado à API REST (sem fixtures simulados)
│   └── app.js             # Telas, roteamento por hash e renderização segura (sem innerHTML)
└── tests/
    ├── __init__.py
    └── test_frontend.py   # Testes de integração, contrato, sintaxe JS e conformidade CSP/XSS
```

## Telas e rotas

- `#/apps`: listagem, cadastro, edição e exclusão de aplicações (com validação de URL `http`/`https` e aviso de uso ético).
- `#/apps/{id}/dashboard`: painel consolidado (`percentual_atendido` com evolução quando achados vinculados são marcados como `corrigido`, cobertura sobre os 39 itens do checklist real e gráficos SVG por severidade, status e nas 9 categorias).
- `#/apps/{id}/checklist`: formulário completo carregado de `GET /api/checklist` (39 itens agrupados nas 9 categorias, filtros combinados por categoria, resposta, severidade e busca textual leve + `Limpar filtros`, contador de progresso, evidências e acionamento do scanner passivo com suporte dinâmico aos 11 checks passivos).
- `#/apps/{id}/findings`: lista de achados com indicadores de status, filtros combinados (severidade, status, categoria e busca textual leve + `Limpar filtros`), recomendação passo a passo de 3–4 etapas (`<ol class="rec-list">`), histórico de alterações de status, atualização de status e registro de achado manual.
- `#/apps/{id}/report`: relatório consolidado (metadados, resumo executivo, tabela por categoria e achados priorizados) com folha `@media print` otimizada para impressão ou salvamento em PDF pelo navegador.

## Fechamento da Fase 3 (M2)

- **Checklist completo (39 itens / 9 categorias)**: o painel, os filtros e os gráficos SVG consomem dinamicamente as 9 categorias e 39 controles de P2 (incluindo rótulos longos como `"Credenciais e Segredos"` e `"Exposição de Endpoints"`).
- **Evolução de hardening**: ao atualizar o status de achados para `corrigido` (ou reabrir para `aberto`), a tela `#/apps/{id}/dashboard` reflete imediatamente o novo `percentual_atendido` e os totais por categoria sem cache obsoleto (`cache: 'no-store'`).
- **Filtros combinados e busca leve**: `#/apps/{id}/checklist` e `#/apps/{id}/findings` oferecem busca textual leve (insensível a maiúsculas e acentos) combinada com os filtros de seleção e botão `Limpar filtros`.
- **Relatório imprimível (`@media print`)**: margens `@page`, repetição de cabeçalho de tabela (`thead`), proteção contra quebra no meio de linhas/itens (`break-inside: avoid`) e alto contraste em fundo branco.
- **Compatibilidade com verificação passiva ampliada**: `Rodar verificação passiva` mapeia dinamicamente os retornos do scanner (incluindo os 11 checks da Fase 3: `HDR-01..05`, `AUTH-03`, `NET-01`, `DATA-01`, `EXP-01`, `EXP-02`, `ERR-01`) e limpa os filtros ativos para destacar os itens avaliados.

## Integração fim a fim (Fase 2)

Na Fase 2, os fixtures simulados da Fase 1 foram removidos de `js/api.js` e substituídos pelo consumo direto da API real do FastAPI:

- `GET /health`
- `GET /api/apps`, `POST /api/apps`, `GET /api/apps/{id}`, `PATCH /api/apps/{id}`, `DELETE /api/apps/{id}`
- `GET /api/checklist`
- `GET /api/apps/{id}/answers` e `PUT /api/apps/{id}/answers`
- `GET /api/apps/{id}/findings`, `POST /api/apps/{id}/findings`, `PATCH /api/apps/{id}/findings/{finding_id}` e `GET /api/apps/{id}/findings/{finding_id}/history`
- `POST /api/apps/{id}/scan`
- `GET /api/apps/{id}/summary`

Por padrão, `API_BASE_URL` em `frontend/js/api.js` é vazio (`''`) para consumir a mesma origem servida pelo FastAPI. Para apontar para outra origem local, altere apenas essa constante.

## Como executar no ambiente integrado

A partir da raiz do repositório `AppHardener/`:

```bash
# 1. Subir a API + Frontend integrado em 127.0.0.1:8000 (sem header Server)
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header

# Alternativa equivalente (já usa server_header=False):
.venv/bin/python -m backend.main

# 2. (Opcional) Subir a aplicação-alvo de demonstração em outro terminal
.venv/bin/python demo-app/app.py --mode vulnerable --port 8001
```

Abra no navegador: `http://127.0.0.1:8000`

### Fluxo completo (M2)

1. Cadastre uma aplicação (ex.: `http://127.0.0.1:8001`).
2. Na tela de **Checklist**, clique em **Rodar verificação passiva** e/ou responda itens manualmente e clique em **Salvar e gerar achados**.
3. Na tela de **Achados**, filtre por severidade/status/categoria, consulte as recomendações e atualize o status dos itens.
4. Abra **Painel** para visualizar a postura consolidada e **Relatório** para imprimir ou salvar em PDF.

## Princípios de segurança aplicados

- **Prevenção de XSS**: todo conteúdo vindo da API ou digitado pelo usuário entra no DOM exclusivamente via `textContent`/`createTextNode` (nenhum uso de `innerHTML`).
- **Compatibilidade com CSP estrita (`default-src 'self'`)**: zero scripts inline, zero handlers inline, zero CDN externo e zero estilos inline (`element.style.*`); barras e indicadores usam elementos SVG com classes CSS.
- **Uso ético**: avisos explícitos no cadastro e antes do disparo do scanner passivo, que consulta apenas a URL previamente cadastrada no backend.

## Como testar

```bash
# Executar os testes do módulo frontend
.venv/bin/pytest frontend/tests -v

# Alternativa via python -m pytest
.venv/bin/python -m pytest frontend/tests -v

# Verificar sintaxe JavaScript
node --check frontend/js/api.js && node --check frontend/js/app.js

# Executar toda a suíte integrada do projeto
.venv/bin/pytest -v
```
