# Módulo `scanner/` (responsável: P4)

Scanner **passivo** de segurança do **AppHardener** (não é um DAST nem scanner invasivo). Executa poucas requisições `GET` controladas contra uma URL HTTP/HTTPS cadastrada e retorna resultados no formato oficial de [`contracts/answers.json`](../contracts/answers.json).

> **Aviso de uso ético**: execute verificações passivas exclusivamente em sistemas próprios, locais ou para os quais haja autorização explícita de teste.

---

## 1. Estrutura do módulo

```text
scanner/
├── __init__.py          # Interface pública (run_checks, ETHICAL_USE_NOTICE, exceções)
├── __main__.py          # Suporte a execução direta via `python -m scanner`
├── cli.py               # CLI isolada para testes e demonstrações
├── http_client.py       # Validação de URL e cliente HTTP passivo com redirecionamento controlado e sondas pontuais
├── checks.py            # Verificações passivas (headers, cookies, banner, HTTPS, exposição e páginas de erro)
├── runner.py            # Orquestrador `run_checks(url)`
├── exceptions.py        # Exceções tipadas (`ScannerError`, `ScannerRequestError`)
└── tests/
    ├── __init__.py
    └── test_scanner.py  # Testes unitários, de contrato e integração com o `demo-app`
```

---

## 2. Verificações passivas implementadas (11 itens)

O scanner executa 1 requisição inicial (seguindo no máximo `MAX_REDIRECTS`), 1 sonda baseline em rota inexistente (`/__apphardener_not_found_probe__`) para mitigar falsos positivos em SPAs/*catch-all* `200` e 8 sondas `GET` pontuais sem seguir redirecionamentos (10 requisições `GET` no fluxo padrão, leitura limitada a 64 KB). Todas produzem itens alinhados aos IDs do checklist (`engine/checklist.yaml` e `contracts/checklist.json`):

| `item_id` | Verificação passiva | Critério de aprovação (`"ok"`) |
| :--- | :--- | :--- |
| `HDR-01` | `Content-Security-Policy` (CSP) | Cabeçalho presente e sem diretivas permissivas (`*`, `'unsafe-inline'`, `'unsafe-eval'` em scripts) |
| `HDR-02` | `X-Frame-Options` | Valor igual a `DENY` ou `SAMEORIGIN` |
| `HDR-03` | `Strict-Transport-Security` (HSTS) | Cabeçalho presente com `max-age` numérico positivo |
| `HDR-04` | `X-Content-Type-Options` | Valor igual a `nosniff` |
| `HDR-05` | `Referrer-Policy` | Valor restritivo (`no-referrer`, `same-origin`, `strict-origin` ou `strict-origin-when-cross-origin`) |
| `AUTH-03` | Flags de `Set-Cookie` | Todos os cookies possuem `HttpOnly`, `Secure` e `SameSite` (`Lax` ou `Strict`); retorna `nao_verificado` se não houver cookies |
| `NET-01` | Banner do servidor (`Server`, `X-Powered-By`) | Ausência de cabeçalhos revelando versão ou tecnologia do servidor/framework |
| `DATA-01` | HTTPS / redirecionamento HTTP → HTTPS | Acesso direto em `https://` ou redirecionamento automático (`301`/`302`/`307`/`308`) de `http://` para `https://` |
| `EXP-01` | Caminhos e arquivos sensíveis | Ausência de exposição em `/.git/HEAD`, `/.env`, `/backup.sql` e `/database.db` (validado por assinatura não-HTML e comparação com rota baseline) |
| `EXP-02` | Painéis administrativos e docs de API | Ausência de painel `/admin` aberto sem autenticação e de docs `/docs`, `/redoc`, `/openapi.json` acessíveis publicamente |
| `ERR-01` | Vazamento em respostas e páginas de erro | Ausência de stack traces (`Traceback`), erros SQL (`sqlite3.*Error`, `SQLSTATE`), `DEBUG = True` ou versões de framework/runtime em respostas `4xx`/`5xx` |

---

## 3. Interface pública (contrato)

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

### Tratamento de erros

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

## 5. Como executar os testes

```bash
.venv/bin/pytest scanner/tests -v
```
