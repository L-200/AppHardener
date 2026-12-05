# Workflows de CI (Responsável: P4)

Pipeline GitHub Actions definida em [`ci.yml`](./ci.yml), disparada em `push` (`main`, `feat/**`) e `pull_request` (`main`), com os seguintes jobs:

- **`tests`**: Python 3.12 + Node 20, instalação de `requirements.txt`, validação de sintaxe YAML/JSON, `node --check` em `frontend/js/*.js` e `python -m pytest -v`.
- **`gitleaks`**: varredura de segredos no histórico completo (`fetch-depth: 0`).
- **`semgrep`**: análise SAST (`p/python` e `p/javascript`) sobre `backend`, `engine`, `frontend`, `scanner` e `demo-app`.
- **`pip-audit`**: auditoria SCA das dependências em `requirements.txt`.
