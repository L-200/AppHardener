# Módulo `frontend/` (Responsável: P3)

Interface web do **AppHardener** em HTML/CSS/JS puro (sem build e sem Node), com gráficos em CSS puro compatíveis com CSP restritiva e relatório imprimível (`@media print`).

## Estrutura

```text
frontend/
├── index.html      # Casca principal e carregamento dos assets locais
├── css/
│   └── style.css   # Estilos responsivos, gráficos de barra e folha de impressão
└── js/
    ├── api.js      # Cliente HTTP + modo simulado alinhado a contracts/
    └── app.js      # Telas, roteamento por hash e renderização segura (sem innerHTML)
```

## Telas e rotas

- `#/apps`: listagem e cadastro de aplicações (com validação de URL `http`/`https` e aviso de uso ético).
- `#/apps/{id}/dashboard`: painel consolidado (`percentual_atendido`, itens avaliados, gráficos por severidade, status e categoria).
- `#/apps/{id}/checklist`: formulário agrupado por categoria, evidências e acionamento do scanner passivo.
- `#/apps/{id}/findings`: lista de achados com filtros (severidade, status e categoria), recomendação expansível e atualização de status.
- `#/apps/{id}/report`: relatório consolidado pronto para impressão ou salvamento em PDF pelo navegador.

## Como executar na Fase 1 (modo simulado)

O modo simulado carrega os fixtures oficiais de [`../contracts/`](../contracts/) quando servido a partir da raiz do repositório (e usa fallback idêntico em memória ao abrir via `file://`).

**Opção 1 — Servidor estático local (recomendado, lê `contracts/*.json` diretamente):**

```bash
# A partir da raiz do repositório AppHardener/
python3 -m http.server 8080 --bind 127.0.0.1
```

Abra no navegador: `http://127.0.0.1:8080/frontend/?mock=1`

**Opção 2 — Abertura direta via arquivo:**

Abra `frontend/index.html` diretamente no navegador (`file://` ativa o modo simulado automaticamente).

## Integração na Fase 2 (API real)

Quando servido pelo FastAPI em `http://127.0.0.1:8000` (sem `?mock=1`), `js/api.js` consome diretamente os endpoints do contrato:

- `GET /api/apps` e `POST /api/apps`
- `GET /api/checklist`
- `GET /api/apps/{id}/answers` e `PUT /api/apps/{id}/answers`
- `GET /api/apps/{id}/findings` e `PATCH /api/apps/{id}/findings/{finding_id}`
- `POST /api/apps/{id}/scan`
- `GET /api/apps/{id}/summary`

Se a API estiver em outra origem, ajuste apenas `API_BASE_URL` em `frontend/js/api.js`.
