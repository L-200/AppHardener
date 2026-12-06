# Workflows de CI (responsável: P4)

Pipeline GitHub Actions definida em [`ci.yml`](./ci.yml), disparada em `push` (`main`, `feat/**`, `fix/**`, `docs/**`, `test/**`) e `pull_request` (`main`), com permissão mínima (`contents: read`) e os seguintes jobs:

- **`tests`**: Python 3.12 + Node 20, instalação de `requirements.txt`, validação de sintaxe YAML/JSON, `node --check` em `frontend/js/*.js` e `python -m pytest -v` (incluindo testes unitários, de integração, do banco de exemplo e de máquina limpa).
- **`gitleaks`**: varredura de segredos no histórico completo (`fetch-depth: 0`).
- **`semgrep`**: análise estática SAST (`p/python` e `p/javascript`) sobre `backend`, `engine`, `frontend`, `scanner` e `demo-app`.
- **`pip-audit`**: auditoria SCA das dependências em `requirements.txt`.
