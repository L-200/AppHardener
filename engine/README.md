# Módulo `engine/` (Responsável: P2)

Checklist de segurança em YAML (mapeado para OWASP Top 10 e CWE) e motor puro em Python para geração de achados com severidade, prioridade e recomendações de *hardening* para o **AppHardener**.

---

## 1. Estrutura do Módulo

```text
engine/
├── __init__.py          # Interface pública do módulo (load_checklist, evaluate)
├── checklist.yaml       # Base de 25 itens de segurança cobrindo 9 categorias (Fases 1 e 2)
├── loader.py            # Carregamento seguro (yaml.safe_load) e validação de contrato do YAML
├── scoring.py           # Cálculo de prioridade (severidade, impacto, esforço) e geração de achados
└── tests/
    ├── __init__.py
    ├── test_engine.py          # Testes unitários, de borda e de conformidade com contracts/
    └── test_integration_e2e.py # Testes de ponta a ponta (engine + backend + scanner + demo-app + frontend)
```

---

## 2. Categorias Cobertas no Checklist (Fase 1)

O arquivo [`checklist.yaml`](./checklist.yaml) possui **25 itens** iniciais distribuídos nas 9 categorias previstas no plano de desenvolvimento, mantendo compatibilidade total com os IDs de [`contracts/checklist.json`](../contracts/checklist.json) (`AUTH-01`, `HDR-01`, `HDR-02`, `SEC-01`):

1. **Autenticação** (`AUTH-01` a `AUTH-03`)
2. **Autorização** (`AUTHZ-01` a `AUTHZ-03`)
3. **Credenciais e Segredos** (`SEC-01` a `SEC-03`)
4. **Validação de Entrada** (`VAL-01` a `VAL-03`)
5. **Headers de Segurança** (`HDR-01` a `HDR-05`)
6. **Exposição de Endpoints** (`EXP-01` e `EXP-02`)
7. **Mensagens de Erro** (`ERR-01` e `ERR-02`)
8. **Dados Sensíveis** (`DATA-01` e `DATA-02`)
9. **Superfície de Rede** (`NET-01` e `NET-02`)

Todos os itens incluem mapeamento **OWASP Top 10 (2021) / CWE**, severidade base, recomendação de *hardening* passo a passo, impacto e esforço estimado de correção.

---

## 3. Regra de Severidade e Prioridade

A severidade segue os valores padronizados em [`contracts/README.md`](../contracts/README.md): `"critica"`, `"alta"`, `"media"` e `"baixa"`.

A prioridade (inteiro de `1` a `4`, onde `1` indica maior urgência) combina **severidade**, **impacto** e **esforço de correção** (favorecendo *quick wins* de baixo esforço):

```text
score = (peso_severidade * 2) + peso_impacto + ajuste_esforco
```

- `peso_severidade`: `critica=4`, `alta=3`, `media=2`, `baixa=1`
- `peso_impacto`: `alto=3`, `medio=2`, `baixo=1`
- `ajuste_esforco`: `baixo=+1` (*quick win*), `medio=0`, `alto=-1`

Conversão para prioridade:
- `score >= 10` → **Prioridade 1** (Imediata)
- `7 <= score <= 9` → **Prioridade 2** (Alta)
- `4 <= score <= 6` → **Prioridade 3** (Média)
- `score <= 3` → **Prioridade 4** (Baixa)

---

## 4. Interface Pública (Contrato)

```python
from engine import load_checklist, evaluate

# 1. Carrega os itens no formato contracts/checklist.json
itens = load_checklist()

# 2. Avalia respostas no formato contracts/answers.json e gera achados (contracts/findings.json)
achados = evaluate([
    {
        "app_id": 1,
        "item_id": "SEC-01",
        "resposta": "falha",
        "origem": "manual",
        "evidencia": "SECRET_KEY definida diretamente em app.py.",
    }
])
```

Regras de `evaluate(answers)`:
- Apenas respostas `"falha"` geram achados (com `"status": "aberto"`).
- Respostas `"ok"`, `"nao_se_aplica"` e `"nao_verificado"` não geram achados.
- Se houver respostas repetidas para o mesmo `(app_id, item_id)`, prevalece a última.
- Os achados são retornados ordenados da maior para a menor urgência.

---

## 5. Como Executar os Testes

Na raiz do repositório (`AppHardener/`):

```bash
.venv/bin/pytest engine/tests -v
```
