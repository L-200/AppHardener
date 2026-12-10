"""Testes de integração, segurança CSP/XSS e fluxo fim a fim do módulo frontend (P3 - Fase 3)."""

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading

import pytest
from fastapi.testclient import TestClient

FRONTEND_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = FRONTEND_DIR.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import app  # noqa: E402

INDEX_HTML = FRONTEND_DIR / "index.html"
STYLE_CSS = FRONTEND_DIR / "css" / "style.css"
API_JS = FRONTEND_DIR / "js" / "api.js"
APP_JS = FRONTEND_DIR / "js" / "app.js"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Cria cliente HTTP da aplicação integrada com banco SQLite isolado."""
    db_file = tmp_path / "test_frontend_integration.db"
    monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_file))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def vulnerable_local_target() -> Iterator[str]:
    """Sobe um servidor HTTP local simples em 127.0.0.1 simulando um alvo vulnerável."""

    class VulnerableHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Powered-By", "DemoApp/1.0")
                self.send_header("Set-Cookie", "demo_session=weak; Path=/")
                self.end_headers()
                self.wfile.write(b"<html><body>Alvo Local</body></html>")
                return

            if path == "/.git/HEAD":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"ref: refs/heads/main\n")
                return

            if path == "/.env":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"APP_NAME=FrontendDemo\nAPP_ENV=demo-vulnerable\nAPP_DEBUG=true\n"
                )
                return

            if path == "/admin":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h1>Painel Administrativo</h1>"
                    b"<p>Gerenciar usuarios</p></body></html>"
                )
                return

            if path == "/docs":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><div id='swagger-ui'>Swagger UI</div></body></html>"
                )
                return

            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b'Traceback (most recent call last):\n'
                b'  File "demo.py", line 12, in dispatch\n'
                b'sqlite3.OperationalError: simulated debug error\n'
            )

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_frontend_assets_served_with_security_headers_and_no_private_leak(
    client: TestClient,
) -> None:
    for route, expected_mime in (
        ("/", "text/html"),
        ("/index.html", "text/html"),
        ("/css/style.css", "text/css"),
        ("/js/api.js", "javascript"),
        ("/js/app.js", "javascript"),
    ):
        response = client.get(route)
        assert response.status_code == 200, f"Falha ao servir {route}"
        assert expected_mime in response.headers["content-type"].lower()
        assert response.headers["Content-Security-Policy"] == "default-src 'self'"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert response.headers["Cache-Control"] == "no-store"
        assert (
            response.headers["Permissions-Policy"]
            == "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        lower_headers = {k.lower() for k in response.headers}
        assert "server" not in lower_headers
        assert "x-powered-by" not in lower_headers

    # Arquivos internos do módulo frontend/ e docs interativas não devem ser expostos via HTTP
    assert client.get("/README.md").status_code == 404
    assert client.get("/tests/test_frontend.py").status_code == 404
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_phase2_removed_mock_fixtures_and_targets_real_api() -> None:
    api_source = API_JS.read_text(encoding="utf-8")
    app_source = APP_JS.read_text(encoding="utf-8")

    # Constante de URL base preservada apontando para a mesma origem (FastAPI)
    assert "const API_BASE_URL = '';" in api_source

    # Nenhum fixture simulado ou fallback da Fase 1 permanece no cliente
    for forbidden_mock_token in (
        "FALLBACK_APPLICATIONS",
        "FALLBACK_CHECKLIST",
        "FALLBACK_ANSWERS",
        "FALLBACK_FINDINGS",
        "mockDb",
        "handleMockRequest",
        "IS_MOCK_MODE",
        "../contracts/",
        "Modo simulado",
    ):
        assert forbidden_mock_token not in api_source
        assert forbidden_mock_token not in app_source

    # Endpoints reais do contrato presentes no cliente HTTP
    for expected_endpoint in (
        "/health",
        "/api/apps",
        "/api/checklist",
        "/answers",
        "/findings",
        "/history",
        "/scan",
        "/summary",
    ):
        assert expected_endpoint in api_source


def test_frontend_respects_strict_csp_and_xss_hygiene() -> None:
    html_source = INDEX_HTML.read_text(encoding="utf-8")
    css_source = STYLE_CSS.read_text(encoding="utf-8")
    api_source = API_JS.read_text(encoding="utf-8")
    app_source = APP_JS.read_text(encoding="utf-8")

    # index.html sem recursos externos (CDN), scripts inline ou handlers inline
    assert not re.search(r"https?://", html_source, re.IGNORECASE)
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_source, re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", html_source, re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html_source, re.IGNORECASE)

    # style.css sem URLs externas ou @import e com folha @media print completa
    assert not re.search(r"https?://", css_source, re.IGNORECASE)
    assert "@import" not in css_source.lower()
    assert "@media print" in css_source
    assert "@page" in css_source
    assert "table-header-group" in css_source
    assert "break-inside: avoid" in css_source
    assert ".tablewrap table td:last-child select" in css_source

    # Dica de execução local alinhada com supressão do header Server
    assert "--no-server-header" in api_source
    assert "python -m backend.main" in api_source

    # JS sem sinks inseguros de XSS e sem estilos inline (.style.) bloqueados por CSP estrita
    for js_file, js_source in (("api.js", api_source), ("app.js", app_source)):
        code_without_comments = re.sub(r"//[^\n]*", "", js_source)
        for forbidden_pattern in (
            r"\.innerHTML\b",
            r"\.outerHTML\b",
            r"\binsertAdjacentHTML\b",
            r"\bdocument\.write\b",
            r"\beval\s*\(",
            r"\bnew\s+Function\b",
            r"\.style\.",
        ):
            assert not re.search(forbidden_pattern, code_without_comments), (
                f"Padrão incompatível com segurança/CSP ({forbidden_pattern}) encontrado em {js_file}"
            )

    # Aviso de uso ético mantido nas telas de cadastro e checklist
    assert "Uso ético" in app_source
    assert "sistemas próprios ou" in app_source


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js não instalado no ambiente")
def test_frontend_javascript_syntax_is_valid() -> None:
    for script in (API_JS, APP_JS):
        result = subprocess.run(
            ["node", "--check", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"Erro de sintaxe em {script.name}: {result.stderr}"


def test_frontend_m2_end_to_end_api_flow(
    client: TestClient,
    vulnerable_local_target: str,
) -> None:
    """Valida a sequência real de chamadas HTTP feitas pelo frontend no fluxo M2 completo."""
    # 1. Verificação de saúde exibida na barra superior
    assert client.get("/health").json() == {"status": "ok"}

    # 2. Cadastro de aplicação + edição + consulta individual (GET /api/apps/{id})
    created = client.post(
        "/api/apps",
        json={
            "nome": "Portal Integrado P3",
            "url": vulnerable_local_target,
            "stack": "Python / FastAPI",
            "descricao": "Validação fim a fim da Fase 2.",
        },
    )
    assert created.status_code == 201
    app_id = created.json()["id"]

    fetched_app = client.get(f"/api/apps/{app_id}")
    assert fetched_app.status_code == 200
    assert fetched_app.json()["nome"] == "Portal Integrado P3"

    edited = client.patch(
        f"/api/apps/{app_id}",
        json={"nome": "Portal Integrado P3 (Atualizado)"},
    )
    assert edited.status_code == 200
    assert edited.json()["nome"] == "Portal Integrado P3 (Atualizado)"

    # 3. Carregamento do checklist real (39 itens do engine/) e respostas iniciais vazias
    checklist = client.get("/api/checklist").json()
    assert len(checklist) == 39
    assert client.get(f"/api/apps/{app_id}/answers").json() == []

    # 4. Execução do scanner passivo (persist=false) e envio apenas dos itens preenchidos
    scan_resp = client.post(f"/api/apps/{app_id}/scan")
    assert scan_resp.status_code == 200
    scanned_answers = scan_resp.json()
    assert len(scanned_answers) == 11
    scanned_by_id = {item["item_id"]: item for item in scanned_answers}
    for expected_id in (
        "HDR-01",
        "HDR-02",
        "HDR-03",
        "HDR-04",
        "HDR-05",
        "AUTH-03",
        "NET-01",
        "DATA-01",
        "EXP-01",
        "EXP-02",
        "ERR-01",
    ):
        assert scanned_by_id[expected_id]["resposta"] == "falha"

    # Adiciona uma resposta manual 'ok' e uma 'nao_se_aplica', sem enviar os demais intocados
    submitted_payload = [
        *scanned_answers,
        {
            "app_id": app_id,
            "item_id": "AUTH-01",
            "resposta": "ok",
            "origem": "manual",
            "evidencia": "Hashing Argon2id confirmado.",
        },
        {
            "app_id": app_id,
            "item_id": "ERR-02",
            "resposta": "nao_se_aplica",
            "origem": "manual",
            "evidencia": "Aplicação sem fluxo de recuperação de senha.",
        },
    ]
    save_resp = client.put(f"/api/apps/{app_id}/answers", json=submitted_payload)
    assert save_resp.status_code == 200

    # 5. Listagem de achados, atualização de status, histórico e achado manual
    findings = client.get(f"/api/apps/{app_id}/findings").json()
    assert len(findings) == 11
    first_finding = findings[0]

    patch_resp = client.patch(
        f"/api/apps/{app_id}/findings/{first_finding['id']}",
        json={"status": "em_correcao"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "em_correcao"

    history_resp = client.get(
        f"/api/apps/{app_id}/findings/{first_finding['id']}/history"
    )
    assert history_resp.status_code == 200
    assert [h["status_novo"] for h in history_resp.json()] == ["aberto", "em_correcao"]

    manual_resp = client.post(
        f"/api/apps/{app_id}/findings",
        json={
            "titulo": "Endpoint de debug acessível sem autenticação",
            "descricao": "Rota /debug retornou HTTP 200 em ambiente de teste.",
            "severidade": "media",
            "recomendacao": "Remover rota de debug antes de publicar.",
        },
    )
    assert manual_resp.status_code == 201
    assert manual_resp.json()["item_id"] is None

    # 6. Painel e relatório: total_itens_avaliados deve considerar apenas os 12 avaliados
    #    (11 do scanner + AUTH-01 ok; ERR-02 nao_se_aplica excluído; 26 intocados não enviados)
    summary = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary["total_itens_avaliados"] == 12
    assert summary["total_achados"] == 12
    assert summary["por_status"]["em_correcao"] == 1
    assert summary["percentual_atendido"] == 8.3

    # 7. Remoção de aplicação pela tela inicial
    delete_resp = client.delete(f"/api/apps/{app_id}")
    assert delete_resp.status_code == 204
    assert client.get(f"/api/apps/{app_id}").status_code == 404


def test_frontend_fase3_checklist_39_items_and_summary_evolution(
    client: TestClient,
) -> None:
    """Valida checklist de 39 itens / 9 categorias e evolução do painel ao corrigir achados."""
    checklist_resp = client.get("/api/checklist")
    assert checklist_resp.status_code == 200
    checklist = checklist_resp.json()
    assert len(checklist) == 39

    expected_categories = {
        "Autenticação",
        "Autorização",
        "Credenciais e Segredos",
        "Validação de Entrada",
        "Headers de Segurança",
        "Exposição de Endpoints",
        "Mensagens de Erro",
        "Dados Sensíveis",
        "Superfície de Rede",
    }
    assert {item["categoria"] for item in checklist} == expected_categories
    for item in checklist:
        rec = item["recomendacao"]
        assert rec.startswith("1. ")
        assert " 2. " in rec and " 3. " in rec

    created = client.post(
        "/api/apps",
        json={
            "nome": "App Evolução Fase 3",
            "url": "http://127.0.0.1:8001",
            "stack": "Python / FastAPI",
        },
    )
    assert created.status_code == 201
    app_id = created.json()["id"]

    # Envia 1 ok, 1 falha e 1 nao_se_aplica -> percentual inicial = 50.0%
    save_resp = client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "app_id": app_id,
                "item_id": "HDR-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "CSP configurado.",
            },
            {
                "app_id": app_id,
                "item_id": "AUTH-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Hash legado sem salt.",
            },
            {
                "app_id": app_id,
                "item_id": "ERR-02",
                "resposta": "nao_se_aplica",
                "origem": "manual",
                "evidencia": "Sem fluxo de recuperação de senha.",
            },
        ],
    )
    assert save_resp.status_code == 200

    summary_initial = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary_initial["total_itens_avaliados"] == 2
    assert summary_initial["percentual_atendido"] == 50.0
    assert summary_initial["por_categoria"]["Autenticação"]["falha"] == 1

    findings = client.get(f"/api/apps/{app_id}/findings").json()
    assert len(findings) == 1
    finding_id = findings[0]["id"]

    # Marcar achado como corrigido deve elevar o percentual no painel para 100.0%
    patch_corrigido = client.patch(
        f"/api/apps/{app_id}/findings/{finding_id}",
        json={"status": "corrigido"},
    )
    assert patch_corrigido.status_code == 200
    summary_fixed = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary_fixed["percentual_atendido"] == 100.0
    assert summary_fixed["por_status"]["corrigido"] == 1
    assert summary_fixed["por_categoria"]["Autenticação"]["ok"] == 1
    assert summary_fixed["por_categoria"]["Autenticação"]["falha"] == 0

    # Reabrir achado para aberto deve retornar o painel para 50.0%
    patch_aberto = client.patch(
        f"/api/apps/{app_id}/findings/{finding_id}",
        json={"status": "aberto"},
    )
    assert patch_aberto.status_code == 200
    summary_reopened = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary_reopened["percentual_atendido"] == 50.0
    assert summary_reopened["por_categoria"]["Autenticação"]["falha"] == 1

    # App com apenas nao_se_aplica deve preencher por_categoria mesmo com total_itens_avaliados == 0
    na_only_app = client.post(
        "/api/apps",
        json={"nome": "App Somente N/A", "url": "http://127.0.0.1:8002"},
    ).json()
    client.put(
        f"/api/apps/{na_only_app['id']}/answers",
        json=[
            {
                "app_id": na_only_app["id"],
                "item_id": "ERR-02",
                "resposta": "nao_se_aplica",
                "origem": "manual",
                "evidencia": "Não aplicável.",
            }
        ],
    )
    na_summary = client.get(f"/api/apps/{na_only_app['id']}/summary").json()
    assert na_summary["total_itens_avaliados"] == 0
    assert na_summary["total_achados"] == 0
    assert "Mensagens de Erro" in na_summary["por_categoria"]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js não instalado no ambiente")
def test_frontend_ui_filters_print_and_11_item_passive_scan(client: TestClient) -> None:
    """Executa api.js e app.js via Node vm validando filtros, recomendações, dashboard e scan de 11 itens."""
    checklist_items = client.get("/api/checklist").json()
    assert len(checklist_items) == 39

    node_harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class FakeClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  _syncFromString(str) {
    this.set = new Set(String(str || '').trim().split(/\s+/).filter(Boolean));
  }
  add(...tokens) {
    for (const t of tokens) if (t) this.set.add(t);
  }
  remove(...tokens) {
    for (const t of tokens) this.set.delete(t);
  }
  toggle(token, force) {
    if (force === undefined) {
      if (this.set.has(token)) {
        this.set.delete(token);
        return false;
      }
      this.set.add(token);
      return true;
    }
    if (force) {
      this.set.add(token);
      return true;
    }
    this.set.delete(token);
    return false;
  }
  contains(token) {
    return this.set.has(token);
  }
  toString() {
    return Array.from(this.set).join(' ');
  }
}

class FakeNode {}

class FakeText extends FakeNode {
  constructor(text) {
    super();
    this._text = String(text ?? '');
  }
  get textContent() {
    return this._text;
  }
  set textContent(val) {
    this._text = String(val ?? '');
  }
}

class FakeElement extends FakeNode {
  constructor(tagName, namespaceURI = null) {
    super();
    this.tagName = String(tagName).toLowerCase();
    this.namespaceURI = namespaceURI;
    this.attrs = {};
    this.children = [];
    this.listeners = {};
    this.classList = new FakeClassList(this);
    this._value = '';
    this.disabled = false;
    this.hidden = false;
    this.open = false;
  }
  get className() {
    return this.classList.toString();
  }
  set className(val) {
    this.classList._syncFromString(val);
    this.attrs.class = this.classList.toString();
  }
  get value() {
    return this._value;
  }
  set value(val) {
    this._value = String(val ?? '');
  }
  get textContent() {
    return this.children.map(ch => ch.textContent).join('');
  }
  set textContent(val) {
    const str = String(val ?? '');
    this.children = str ? [new FakeText(str)] : [];
  }
  setAttribute(name, value) {
    const str = String(value);
    this.attrs[name] = str;
    if (name === 'class') this.classList._syncFromString(str);
    if (name === 'value') this._value = str;
  }
  getAttribute(name) {
    return name in this.attrs ? this.attrs[name] : null;
  }
  addEventListener(type, fn) {
    (this.listeners[type] ??= []).push(fn);
  }
  trigger(type, extra = {}) {
    const evt = { type, target: this, preventDefault() {}, ...extra };
    for (const fn of this.listeners[type] || []) {
      fn(evt);
    }
  }
  append(...nodes) {
    for (const item of nodes) {
      if (item == null) continue;
      if (item instanceof FakeNode) {
        this.children.push(item);
        if (this.tagName === 'select' && item.tagName === 'option' && this.children.length === 1) {
          this._value = item.value;
        }
      } else {
        this.children.push(new FakeText(String(item)));
      }
    }
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }
  focus() {}
  findAll(predicate, acc = []) {
    if (predicate(this)) acc.push(this);
    for (const ch of this.children) {
      if (ch instanceof FakeElement) ch.findAll(predicate, acc);
    }
    return acc;
  }
  findOne(predicate) {
    return this.findAll(predicate)[0] || null;
  }
}

const mainEl = new FakeElement('main');
mainEl.attrs.id = 'main';
const statusEl = new FakeElement('span');
statusEl.attrs.id = 'api-status';

const globalListeners = {};
const locationObj = { hash: '#/apps/1/dashboard', protocol: 'http:' };

let summaryMode = 'normal';
const mockApp = {
  id: 1,
  nome: 'App Teste M2',
  url: 'http://127.0.0.1:8001',
  stack: 'Python / FastAPI',
  descricao: 'Aplicação de teste Fase 3',
};

const nineCategoriesSummary = {
  app_id: 1,
  percentual_atendido: 66.7,
  total_itens_avaliados: 12,
  total_achados: 4,
  por_severidade: { critica: 1, alta: 1, media: 1, baixa: 1 },
  por_status: { aberto: 2, em_correcao: 1, corrigido: 1 },
  por_categoria: {
    'Autenticação': { ok: 2, falha: 1, nao_se_aplica: 0, nao_verificado: 0 },
    'Autorização': { ok: 1, falha: 0, nao_se_aplica: 0, nao_verificado: 0 },
    'Credenciais e Segredos': { ok: 1, falha: 1, nao_se_aplica: 0, nao_verificado: 0 },
    'Validação de Entrada': { ok: 2, falha: 0, nao_se_aplica: 0, nao_verificado: 0 },
    'Headers de Segurança': { ok: 1, falha: 1, nao_se_aplica: 0, nao_verificado: 0 },
    'Exposição de Endpoints': { ok: 1, falha: 0, nao_se_aplica: 1, nao_verificado: 0 },
    'Mensagens de Erro': { ok: 0, falha: 1, nao_se_aplica: 0, nao_verificado: 0 },
    'Dados Sensíveis': { ok: 1, falha: 0, nao_se_aplica: 0, nao_verificado: 0 },
    'Superfície de Rede': { ok: 1, falha: 0, nao_se_aplica: 0, nao_verificado: 0 },
  },
};

const naOnlySummary = {
  app_id: 1,
  percentual_atendido: 0.0,
  total_itens_avaliados: 0,
  total_achados: 0,
  por_severidade: {},
  por_status: {},
  por_categoria: {
    'Mensagens de Erro': { ok: 0, falha: 0, nao_se_aplica: 1, nao_verificado: 0 },
  },
};

const mockFindings = [
  {
    id: 1,
    app_id: 1,
    item_id: 'EXP-01',
    titulo: 'Exposição de diretório .git',
    descricao: 'Arquivo /.git/HEAD acessível. Evidência: HTTP 200 ref: refs/heads/main',
    severidade: 'critica',
    prioridade: 1,
    status: 'aberto',
    recomendacao: '1. Bloquear acesso a dotfiles.\n2. Remover .git do deploy.\n3. Validar retorno 404.',
  },
  {
    id: 2,
    app_id: 1,
    item_id: 'HDR-01',
    titulo: 'Ausência de CSP',
    descricao: 'Header Content-Security-Policy ausente.',
    severidade: 'alta',
    prioridade: 2,
    status: 'corrigido',
    recomendacao: '1. Definir CSP default-src self. 2. Remover inline scripts. 3. Validar resposta.',
  },
  {
    id: 3,
    app_id: 1,
    item_id: null,
    titulo: 'Painel interno sem bloqueio',
    descricao: 'Rota /internal aberta para diagnóstico.',
    severidade: 'media',
    prioridade: 3,
    status: 'em_correcao',
    recomendacao: '1. Restringir acesso por IP.\n2. Exigir autenticação.\n3. Auditar logs.',
  },
];

const elevenScanResults = [
  { app_id: 1, item_id: 'HDR-01', resposta: 'falha', origem: 'scanner', evidencia: 'CSP ausente.' },
  { app_id: 1, item_id: 'HDR-02', resposta: 'falha', origem: 'scanner', evidencia: 'X-Frame-Options ausente.' },
  { app_id: 1, item_id: 'HDR-03', resposta: 'ok', origem: 'scanner', evidencia: 'nosniff presente.' },
  { app_id: 1, item_id: 'HDR-04', resposta: 'falha', origem: 'scanner', evidencia: 'Referrer-Policy ausente.' },
  { app_id: 1, item_id: 'HDR-05', resposta: 'falha', origem: 'scanner', evidencia: 'Server: Demo/1.0 exposto.' },
  { app_id: 1, item_id: 'AUTH-03', resposta: 'falha', origem: 'scanner', evidencia: 'Cookie sem HttpOnly.' },
  { app_id: 1, item_id: 'NET-01', resposta: 'nao_verificado', origem: 'scanner', evidencia: 'Alvo HTTP local.' },
  { app_id: 1, item_id: 'DATA-01', resposta: 'ok', origem: 'scanner', evidencia: 'Cache-Control adequado.' },
  { app_id: 1, item_id: 'EXP-01', resposta: 'falha', origem: 'scanner', evidencia: '/.git/HEAD retornou 200.' },
  { app_id: 1, item_id: 'EXP-02', resposta: 'falha', origem: 'scanner', evidencia: '/docs acessível.' },
  { app_id: 1, item_id: 'ERR-01', resposta: 'falha', origem: 'scanner', evidencia: 'Traceback exposto em 500.' },
];

async function mockFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  let data = {};
  if (url === '/health') data = { status: 'ok' };
  else if (url === '/api/checklist') data = payload.checklist;
  else if (url === '/api/apps/1') data = mockApp;
  else if (url === '/api/apps/1/answers') data = [];
  else if (url === '/api/apps/1/findings') data = mockFindings;
  else if (url === '/api/apps/1/summary') data = summaryMode === 'na_only' ? naOnlySummary : nineCategoriesSummary;
  else if (url.startsWith('/api/apps/1/scan') && method === 'POST') data = elevenScanResults;

  return {
    ok: true,
    status: 200,
    headers: { get: () => 'application/json' },
    json: async () => data,
  };
}

const sandbox = {
  console,
  URL,
  URLSearchParams,
  Date,
  FormData,
  Node: FakeNode,
  window: { print() {} },
  location: locationObj,
  fetch: mockFetch,
  addEventListener: (type, fn) => {
    (globalListeners[type] ??= []).push(fn);
  },
  document: {
    querySelector(sel) {
      if (sel === '#main') return mainEl;
      if (sel === '#api-status') return statusEl;
      return null;
    },
    createElement(tag) {
      return new FakeElement(tag);
    },
    createElementNS(ns, tag) {
      return new FakeElement(tag, ns);
    },
    createTextNode(text) {
      return new FakeText(text);
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(payload.apiJs, 'utf8'), sandbox, { filename: 'api.js' });
vm.runInContext(fs.readFileSync(payload.appJs, 'utf8'), sandbox, { filename: 'app.js' });

async function flush() {
  for (let i = 0; i < 8; i += 1) {
    await new Promise(resolve => setTimeout(resolve, 0));
  }
}

(async () => {
  await flush();

  // 1. parseNumberedSteps em todos os 39 itens reais + texto separado por \n
  for (const item of payload.checklist) {
    const steps = sandbox.parseNumberedSteps(item.recomendacao);
    assert.ok(Array.isArray(steps), `Esperava passos numerados em ${item.id}`);
    assert.ok(steps.length >= 3 && steps.length <= 4, `Esperava 3-4 passos em ${item.id}, veio ${steps.length}`);
  }
  const newlineSteps = sandbox.parseNumberedSteps('1. Passo A.\n2. Passo B.\n3. Passo C.');
  assert.deepEqual(Array.from(newlineSteps), ['Passo A.', 'Passo B.', 'Passo C.']);

  // 2. Dashboard com 9 categorias e 39 itens + guarda de nao_se_aplica
  const bigPct = mainEl.findOne(n => n.classList.contains('big'));
  assert.equal(bigPct.textContent, '66,7%');
  assert.ok(mainEl.textContent.includes('12 de 39 item(ns) do checklist avaliado(s)'));
  const catRows = mainEl.findAll(n => n.classList.contains('bar-cat'));
  assert.equal(catRows.length, 9);
  assert.ok(catRows.some(r => r.textContent.includes('Credenciais e Segredos')));
  assert.ok(catRows.some(r => r.textContent.includes('Exposição de Endpoints')));
  assert.equal(mainEl.findAll(n => n.classList.contains('info-banner')).length, 0);

  summaryMode = 'na_only';
  await sandbox.handleRoute();
  await flush();
  assert.equal(mainEl.findAll(n => n.classList.contains('info-banner')).length, 0);
  summaryMode = 'normal';

  // 3. Findings: filtros combinados + busca textual leve (insensível a acentos) + Limpar filtros
  locationObj.hash = '#/apps/1/findings';
  for (const fn of globalListeners.hashchange || []) fn();
  await flush();

  assert.equal(mainEl.findAll(n => n.tagName === 'tbody')[0].children.length, 3);
  const findingsSearch = mainEl.findOne(n => n.tagName === 'input' && n.getAttribute('aria-label') === 'Buscar achados');
  const findingsSev = mainEl.findOne(n => n.tagName === 'select' && n.getAttribute('aria-label') === 'Severidade');
  const findingsClear = mainEl.findOne(n => n.tagName === 'button' && n.textContent === 'Limpar filtros');
  assert.ok(findingsSearch && findingsSev && findingsClear);
  assert.equal(findingsClear.hidden, true);

  findingsSearch.value = 'exposicao';
  findingsSearch.trigger('input');
  assert.equal(findingsClear.hidden, false);
  assert.equal(mainEl.findAll(n => n.tagName === 'tbody')[0].children.length, 1);
  assert.ok(mainEl.textContent.includes('Exibindo 1 de 3 achado(s).'));

  findingsSev.value = 'critica';
  findingsSev.trigger('change');
  assert.equal(mainEl.findAll(n => n.tagName === 'tbody')[0].children.length, 1);

  findingsSearch.value = 'manual';
  findingsSearch.trigger('input');
  assert.equal(mainEl.findAll(n => n.tagName === 'tbody').length, 0);
  assert.ok(mainEl.textContent.includes('Nenhum achado encontrado com os filtros selecionados.'));

  findingsClear.trigger('click');
  assert.equal(findingsSearch.value, '');
  assert.equal(findingsSev.value, '');
  assert.equal(findingsClear.hidden, true);
  assert.equal(mainEl.findAll(n => n.tagName === 'tbody')[0].children.length, 3);

  // 4. Checklist: 39 itens, 9 cards, filtros combinados + ocultação de cards vazios + scan de 11 itens
  locationObj.hash = '#/apps/1/checklist';
  for (const fn of globalListeners.hashchange || []) fn();
  await flush();

  const allChecklistRows = mainEl.findAll(n => n.classList.contains('q'));
  assert.equal(allChecklistRows.length, 39);
  const catCards = mainEl.findAll(
    n => n.tagName === 'section' && n.classList.contains('card') && n.findAll(c => c.classList.contains('q')).length > 0
  );
  assert.equal(catCards.length, 9);

  const chkCat = mainEl.findOne(n => n.tagName === 'select' && n.getAttribute('aria-label') === 'Filtrar categoria do checklist');
  const chkAns = mainEl.findOne(n => n.tagName === 'select' && n.getAttribute('aria-label') === 'Filtrar resposta do checklist');
  const chkSev = mainEl.findOne(n => n.tagName === 'select' && n.getAttribute('aria-label') === 'Filtrar severidade do checklist');
  const chkSearch = mainEl.findOne(n => n.tagName === 'input' && n.getAttribute('aria-label') === 'Buscar no checklist');
  const chkClear = mainEl.findOne(n => n.tagName === 'button' && n.textContent === 'Limpar filtros');
  const scanBtn = mainEl.findOne(n => n.tagName === 'button' && n.textContent === 'Rodar verificação passiva');
  assert.ok(chkCat && chkAns && chkSev && chkSearch && chkClear && scanBtn);

  chkSearch.value = 'exposicao';
  chkSearch.trigger('input');
  chkSev.value = 'critica';
  chkSev.trigger('change');
  const visibleRowsAfterFilter = allChecklistRows.filter(r => !r.classList.contains('hidden'));
  const visibleCardsAfterFilter = catCards.filter(c => !c.classList.contains('hidden'));
  assert.ok(visibleRowsAfterFilter.length >= 1 && visibleRowsAfterFilter.length < 39);
  assert.ok(visibleCardsAfterFilter.length >= 1 && visibleCardsAfterFilter.length < 9);
  assert.ok(mainEl.textContent.includes(`Exibindo ${visibleRowsAfterFilter.length} de 39 item(ns).`));

  chkCat.value = 'Autenticação';
  chkCat.trigger('change');
  assert.equal(catCards.filter(c => !c.classList.contains('hidden')).length, 0);

  chkClear.trigger('click');
  assert.equal(catCards.filter(c => !c.classList.contains('hidden')).length, 9);
  assert.equal(allChecklistRows.filter(r => !r.classList.contains('hidden')).length, 39);
  assert.equal(chkClear.hidden, true);

  chkAns.value = 'ok';
  chkAns.trigger('change');
  assert.equal(catCards.filter(c => !c.classList.contains('hidden')).length, 0);
  assert.ok(mainEl.textContent.includes('Nenhum item do checklist encontrado com os filtros selecionados.'));

  // Scan passivo de 11 itens deve resetar os filtros e preencher os 11 controles
  scanBtn.trigger('click');
  await flush();

  assert.equal(chkCat.value, '');
  assert.equal(chkAns.value, '');
  assert.equal(chkSev.value, '');
  assert.equal(chkSearch.value, '');
  assert.equal(chkClear.hidden, true);
  assert.equal(catCards.filter(c => !c.classList.contains('hidden')).length, 9);
  assert.equal(allChecklistRows.filter(r => r.classList.contains('q-scanned')).length, 11);
  assert.ok(mainEl.textContent.includes('11 item(ns) analisado(s)'));
  assert.ok(mainEl.textContent.includes('10 de 39 itens respondidos'));

  // Filtro de resposta após scan deve localizar apenas itens atendidos (2 no payload simulado)
  chkAns.value = 'ok';
  chkAns.trigger('change');
  assert.equal(allChecklistRows.filter(r => !r.classList.contains('hidden')).length, 2);

  // 5. Report: tabela com 9 categorias e recomendações em <ol class="rec-list">
  locationObj.hash = '#/apps/1/report';
  for (const fn of globalListeners.hashchange || []) fn();
  await flush();
  const reportTable = mainEl.findOne(n => n.classList.contains('report-table'));
  assert.ok(reportTable);
  const reportTbody = reportTable.findOne(n => n.tagName === 'tbody');
  assert.equal(reportTbody.children.length, 9);
  assert.equal(mainEl.findAll(n => n.classList.contains('rec-list')).length, 3);
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
    result = subprocess.run(
        ["node", "-e", node_harness],
        input=json.dumps(
            {
                "checklist": checklist_items,
                "apiJs": str(API_JS),
                "appJs": str(APP_JS),
            }
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"Falha no harness Node VM:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
