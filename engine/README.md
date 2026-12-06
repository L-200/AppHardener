# Módulo `engine/` (responsável: P2)

Checklist completo de segurança em YAML (mapeado para **OWASP Top 10:2021** e **CWE**) e motor puro em Python para geração de achados com severidade, regra de prioridade final e recomendações detalhadas passo a passo de *hardening* para o **AppHardener**.

> Para a justificativa completa da metodologia (critérios do checklist, matriz completa OWASP/CWE dos 39 controles e fundamentação do modelo de severidade e prioridade), consulte [`docs/metodologia.md`](../docs/metodologia.md) e [`README.md`](../README.md).

---

## 1. Estrutura do módulo

```text
engine/
├── __init__.py          # Interface pública (load_checklist, evaluate, assess_priority, get_checklist_stats)
├── checklist.yaml       # Checklist completo com 39 itens nas 9 categorias e OWASP Top 10:2021 (Fase 3)
├── loader.py            # Carregamento seguro (yaml.safe_load) e validação estrita de contrato do YAML
├── scoring.py           # Regra de prioridade final (fórmula, guardrails, desempate) e avaliação de achados
└── tests/
    ├── __init__.py
    ├── test_engine.py          # Testes unitários, de borda, de prioridade final e de contrato
    └── test_integration_e2e.py # Testes de ponta a ponta (engine + backend + scanner + demo-app + frontend)
```

---

## 2. Checklist completo (Fase 3, 39 itens)

O arquivo [`checklist.yaml`](./checklist.yaml) possui **39 itens** (meta da Fase 3: 30 a 40 itens) distribuídos nas 9 categorias definidas no plano de desenvolvimento, mantendo 100% de compatibilidade com os IDs de [`contracts/checklist.json`](../contracts/checklist.json) (`AUTH-01`, `HDR-01`, `HDR-02`, `SEC-01`) e do módulo [`scanner/`](../scanner/README.md) (`HDR-01` a `HDR-05`, `AUTH-03`, `NET-01`, `DATA-01`, `EXP-01`, `EXP-02`, `ERR-01`):

| # | Categoria | IDs | Qtd. | Foco principal |
| :-: | :--- | :--- | :-: | :--- |
| 1 | **Autenticação** | `AUTH-01` a `AUTH-05` | 5 | Hashing forte, força bruta, cookies de sessão, ciclo de vida/JWT, política de senhas e MFA |
| 2 | **Autorização** | `AUTHZ-01` a `AUTHZ-04` | 4 | Deny by default no servidor, IDOR/BOLA, RBAC/mass assignment, BFLA em funções admin |
| 3 | **Credenciais e segredos** | `SEC-01` a `SEC-04` | 4 | Segredos fora do código, remoção de credenciais padrão, `.gitignore`/gitleaks, rotação e entropia |
| 4 | **Validação de entrada** | `VAL-01` a `VAL-07` | 7 | SQLi, XSS, validação/CSRF, Command Injection, Path Traversal/uploads, SSRF/Open Redirect, desserialização segura |
| 5 | **Headers de segurança** | `HDR-01` a `HDR-06` | 6 | CSP, X-Frame-Options, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| 6 | **Exposição de endpoints** | `EXP-01` a `EXP-03` | 3 | `.git`/`.env`/backups/SQLite, `/admin` e docs interativas, directory listing/`TRACE`/debug |
| 7 | **Mensagens de erro** | `ERR-01` a `ERR-03` | 3 | Debug desativado e ocultação de stack traces, prevenção de enumeração, logging estruturado seguro |
| 8 | **Dados sensíveis** | `DATA-01` a `DATA-03` | 3 | HTTPS/TLS e redirecionamento, minimização/`Cache-Control: no-store`, dados em repouso/backups |
| 9 | **Superfície de rede** | `NET-01` a `NET-04` | 4 | Banners HTTP, bind `127.0.0.1`/CORS, dependências/SCA, limites de payload/timeouts/não-root |

### Cobertura OWASP Top 10 (2021)

Todos os 10 grupos do **OWASP Top 10:2021** (`A01:2021` a `A10:2021`) são cobertos com referência explícita de **CWE**, título/descrição técnica do achado e **recomendação detalhada em 3 a 4 passos numerados** (incluindo ação concreta de correção, boas práticas complementares e passo objetivo de verificação).

---

## 3. Regra de prioridade final (Fase 3)

A severidade segue os valores padronizados em [`contracts/README.md`](../contracts/README.md): `"critica"`, `"alta"`, `"media"` e `"baixa"`.

A prioridade (inteiro de `1` a `4`, onde `1` indica maior urgência) combina **severidade**, **impacto técnico/negócio** e **esforço de correção** (valorizando *quick wins* de baixo esforço), acrescida de **salvaguardas (*guardrails*)** e **critérios determinísticos de desempate**:

### 3.1 Pontuação composta

```text
score = (peso_severidade * 2) + peso_impacto + ajuste_esforco
```

- `peso_severidade`: `critica=4`, `alta=3`, `media=2`, `baixa=1`
- `peso_impacto`: `alto=3`, `medio=2`, `baixo=1`
- `ajuste_esforco`: `baixo=+1` (*quick win*), `medio=0`, `alto=-1`

Faixa teórica: `2` (`baixa` / `baixo` / `alto`) até `12` (`critica` / `alto` / `baixo`).

### 3.2 Conversão para faixa de prioridade e salvaguardas (*guardrails*)

| Faixa de score | Prioridade | Rótulo | Interpretação |
| :---: | :---: | :--- | :--- |
| `score >= 10` | **1** | Imediata | Corrigir antes de expor a aplicação (críticas ou altas *quick wins* de alto impacto) |
| `7 <= score <= 9` | **2** | Alta | Corrigir no ciclo atual (altas ou médias de alto impacto / *quick wins* médios) |
| `4 <= score <= 6` | **3** | Média | Planejar no curto prazo (médias moderadas ou baixas *quick wins*) |
| `score <= 3` | **4** | Baixa | Melhoria contínua / endurecimento complementar |

**Salvaguardas finais (*guardrails*)**:

1. **Proteção de falhas críticas**: itens com `severidade == "critica"` e `impacto` `alto` ou `medio` permanecem sempre em **Prioridade 1 (imediata)**, impedindo que esforço elevado rebaixe um risco crítico; mesmo em cenário extremo de baixo impacto, nunca caem abaixo de **Prioridade 2 (alta)**.
2. **Teto de severidade baixa**: itens com `severidade == "baixa"` nunca são promovidos acima de **Prioridade 3 (média)**, evitando que melhorias pontuais disputem o topo da fila com falhas críticas ou altas.

### 3.3 Critério de ordenação e desempate (`evaluate`)

Quando múltiplos achados são gerados por `evaluate(answers)`, a fila final é ordenada deterministicamente por:

1. `prioridade` crescente (`1` → `4`)
2. `severidade` decrescente (`critica` → `alta` → `media` → `baixa`)
3. `score` composto decrescente (`12` → `2`)
4. **Exposição confirmada passivamente** (`origem == "scanner"` antes de `"manual"`)
5. **Menor esforço de correção** (`baixo` → `medio` → `alto`, priorizando *quick wins*)
6. `item_id` alfabético e `app_id` crescente

---

## 4. Interface pública (contrato e auditoria)

```python
from engine import (
    assess_priority,
    evaluate,
    get_checklist_stats,
    load_checklist,
)

# 1. Carrega os 39 itens no formato exato de contracts/checklist.json
itens = load_checklist()

# 2. Avalia respostas no formato contracts/answers.json e gera achados (contracts/findings.json)
achados = evaluate([
    {
        "app_id": 1,
        "item_id": "SEC-01",
        "resposta": "falha",
        "origem": "manual",
        "evidencia": "Chave de sessão definida diretamente em app.py.",
    }
])

# 3. Inspeciona a justificativa completa da regra de prioridade final
avaliacao = assess_priority("critica", impacto="medio", esforco="alto")
print(avaliacao.prioridade, avaliacao.rotulo, avaliacao.justificativa)

# 4. Consulta estatísticas consolidadas do checklist (categorias, prioridades e OWASP Top 10)
stats = get_checklist_stats()
```

Regras de `evaluate(answers)`:

- Apenas respostas `"falha"` geram achados (com `"status": "aberto"`).
- Respostas `"ok"`, `"nao_se_aplica"` e `"nao_verificado"` (incluindo aliases em português) não geram achados.
- Se houver respostas repetidas para o mesmo `(app_id, item_id)`, prevalece a última.
- Evidências são higienizadas (remoção de caracteres de controle e prefixo duplicado `"Evidência:"`) e truncadas ao limite do contrato (`2000` caracteres).

---

## 5. Como executar os testes

Na raiz do repositório (`AppHardener/`):

```bash
# Testes unitários e de ponta a ponta do módulo engine (P2)
.venv/bin/pytest engine/tests -v

# Toda a suíte integrada do projeto
.venv/bin/pytest -v
```
