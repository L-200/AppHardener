# Contrato de integração (`contracts/`)

Esta pasta contém os **fixtures JSON** que servem como contrato oficial de dados entre os 4 módulos do **AppHardener** (`backend/`, `engine/`, `frontend/` e `scanner/`).

Definidos na Fase 0 para permitir o desenvolvimento isolado na Fase 1, esses arquivos continuam servindo como referência de contrato validada continuamente pela suíte de testes automatizados.

---

## 1. Entidades e arquivos de exemplo

| Entidade | Arquivo de fixture | Campos principais |
| :--- | :--- | :--- |
| **Application** | [`applications.json`](./applications.json) | `id`, `nome`, `url`, `descricao`, `stack`, `criada_em` |
| **ChecklistItem** | [`checklist.json`](./checklist.json) | `id`, `categoria`, `pergunta`, `referencia`, `severidade_base`, `recomendacao` |
| **Answer** | [`answers.json`](./answers.json) | `app_id`, `item_id`, `resposta`, `origem`, `evidencia` |
| **Finding** | [`findings.json`](./findings.json) | `id`, `app_id`, `item_id`, `titulo`, `descricao`, `severidade`, `prioridade`, `status`, `recomendacao` |
| **Summary** | [`summary.json`](./summary.json) | `app_id`, `percentual_atendido`, `total_itens_avaliados`, `total_achados`, `por_severidade`, `por_status`, `por_categoria` |

---

## 2. Valores padronizados (enums)

- **`severidade` / `severidade_base`**: `"critica"` | `"alta"` | `"media"` | `"baixa"`
- **`resposta` (`Answer`)**: `"ok"` | `"falha"` | `"nao_se_aplica"` | `"nao_verificado"`
- **`origem` (`Answer`)**: `"manual"` | `"scanner"`
- **`status` (`Finding`)**: `"aberto"` | `"em_correcao"` | `"corrigido"`

---

## 3. Endpoints da API

Os endpoints nucleares definidos no contrato (complementados por rotas CRUD completas, histórico de status e `/health` documentados em [`backend/README.md`](../backend/README.md) e [`docs/arquitetura.md`](../docs/arquitetura.md)):

| Método e rota | Função | Responsável |
| :--- | :--- | :--- |
| `GET /health` | Verificar disponibilidade da API | P1 |
| `GET /api/apps` / `POST /api/apps` | Listar e cadastrar aplicações | P1 |
| `GET` / `PATCH` / `DELETE /api/apps/{id}` | Consultar, atualizar e remover aplicação | P1 |
| `GET /api/checklist` | Retornar os 39 itens do checklist (via `engine.load_checklist()`) | P1 + P2 |
| `GET /api/apps/{id}/answers` | Listar respostas salvas para a aplicação | P1 |
| `PUT /api/apps/{id}/answers` | Salvar respostas e sincronizar achados (via `engine.evaluate(answers)`) | P1 + P2 |
| `GET` / `POST /api/apps/{id}/findings` | Listar achados (com filtros) e registrar achado manual | P1 |
| `GET` / `PATCH` / `DELETE /api/apps/{id}/findings/{finding_id}` | Consultar, atualizar status (`aberto`, `em_correcao`, `corrigido`) ou remover achado | P1 |
| `GET /api/apps/{id}/findings/{finding_id}/history` | Consultar histórico de transições de status do achado | P1 |
| `POST /api/apps/{id}/scan` | Rodar verificações passivas na URL cadastrada (via `scanner.run_checks(url)`) | P1 + P4 |
| `GET /api/apps/{id}/summary` | Dados consolidados do painel e do relatório | P1 |

---

## 4. Interfaces Python internas

- **P2 (`engine/`)**:
  - `load_checklist() -> list[dict]`: carrega o YAML e retorna lista de `ChecklistItem`.
  - `evaluate(answers: list[dict]) -> list[dict]`: recebe lista de `Answer` e devolve lista de `Finding` com severidade, prioridade e recomendação.
- **P4 (`scanner/`)**:
  - `run_checks(url: str) -> list[dict]`: executa verificações passivas na URL e devolve resultados no formato de `Answer` (`origem: "scanner"`).
