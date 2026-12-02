# Módulo `scanner/` (Responsável: P4)

Scanner **passivo** de segurança do **AppHardener** (não é um DAST nem scanner invasivo). Executa poucas requisições `GET` controladas contra uma URL HTTP/HTTPS cadastrada e retorna resultados no formato oficial de [`contracts/answers.json`](../contracts/answers.json).

> **Aviso de uso ético**: execute verificações passivas exclusivamente em sistemas próprios, locais ou para os quais haja autorização explícita de teste.

---

## 1. Estrutura do Módulo

```text
scanner/
├── __init__.py          # Interface pública (run_checks, ETHICAL_USE_NOTICE, exceções)
├── __main__.py          # Suporte a execução direta via `python -m scanner`
├── cli.py               # CLI isolada para testes e demonstrações (Fase 1)
├── http_client.py       # Validação de URL e cliente HTTP passivo com redirecionamento controlado
├── checks.py            # Verificações passivas (headers, cookies, banner, HTTPS)
├── runner.py            # Orquestrador `run_checks(url)`
├── exceptions.py        # Exceções tipadas (`ScannerError`, `ScannerRequestError`)
└── tests/
    ├── __init__.py
    └── test_scanner.py  # Testes unitários, de contrato e integração com o `demo-app`
```

---

## 2. Verificações Implementadas na Fase 1

Todas as verificações abaixo são executadas a partir da resposta passiva à URL alvo e produzem itens alinhados aos IDs do checklist (`engine/checklist.yaml` e `contracts/checklist.json`):

| `item_id` | Verificação Passiva | Critério de Aprovação (`"ok"`) |
| :--- | :--- | :--- |
| `HDR-01` | `Content-Security-Policy` (CSP) | Cabeçalho presente e sem diretivas permissivas (`*`, `'unsafe-inline'`, `'unsafe-eval'` em scripts) |
| `HDR-02` | `X-Frame-Options` | Valor igual a `DENY` ou `SAMEORIGIN` |
| `HDR-03` | `Strict-Transport-Security` (HSTS) | Cabeçalho presente com `max-age` numérico positivo |
| `HDR-04` | `X-Content-Type-Options` | Valor igual a `nosniff` |
| `HDR-05` | `Referrer-Policy` | Valor restritivo (`no-referrer`, `same-origin`, `strict-origin` ou `strict-origin-when-cross-origin`) |
| `AUTH-03` | Flags de `Set-Cookie` | Todos os cookies possuem `HttpOnly`, `Secure` e `SameSite` (`Lax` ou `Strict`); retorna `nao_verificado` se não houver cookies |
| `NET-01` | Banner do servidor (`Server`, `X-Powered-By`) | Ausência de cabeçalhos revelando versão ou tecnologia do servidor/framework |
| `DATA-01` | HTTPS / Redirecionamento HTTP → HTTPS | Acesso direto em `https://` ou redirecionamento automático (`301`/`302`/`307`/`308`) de `http://` para `https://` |

*(Verificações adicionais de caminhos expostos e páginas de erro serão incorporadas na Fase 3.)*

---

## 3. Interface Pública (Contrato)

```python
from scanner import run_checks

# Chamada mínima conforme o contrato
respostas = run_checks("http://127.0.0.1:8001")

# Opcionalmente informando app_id e timeout (Fase 2 / API)
respostas = run_checks("http://127.0.0.1:8001", app_id=1, timeout=5.0)
```

Cada item retornado segue rigorosamente [`contracts/answers.json`](../contracts/answers.json):

```json
{
  "app_id": null,
  "item_id": "HDR-01",
  "resposta": "falha",
  "origem": "scanner",
  "evidencia": "Header Content-Security-Policy ausente na resposta de GET /."
}
```

### Tratamento de Erros
- **`ValueError`**: URL inválida, vazia, com caracteres de controle ou esquema fora de `http`/`https`.
- **`ScannerRequestError`**: erro de rede, timeout, certificado TLS inválido, redirecionamento inválido ou excesso de redirecionamentos.

---

## 4. Execução via CLI

Na raiz do repositório (`AppHardener/`):

```bash
.venv/bin/python -m scanner http://127.0.0.1:8001
```

O aviso de uso ético é exibido em `stderr` e o JSON compatível com o contrato é impresso em `stdout`.

---

## 5. Como Executar os Testes

```bash
.venv/bin/pytest scanner/tests -v
```
