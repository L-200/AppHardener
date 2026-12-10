"""Testes finais de QA, banco de exemplo e ambiente de demo em máquina limpa (P4 - Fase 4)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.database import get_connection  # noqa: E402
from backend.main import app as backend_app  # noqa: E402
from backend.schemas import (  # noqa: E402
    AnswerOut,
    ApplicationOut,
    AppSummaryOut,
    ChecklistItemOut,
    FindingHistoryOut,
    FindingOut,
)

DEMO_APP_DIR = REPO_ROOT / "demo-app"
DEMO_APP_FILE = DEMO_APP_DIR / "app.py"
SEED_DB_FILE = DEMO_APP_DIR / "seed_db.py"
RUN_DEMO_ENV_FILE = DEMO_APP_DIR / "run_demo_env.py"
EXAMPLE_DB_PATH = DEMO_APP_DIR / "example.db"


def _load_module(name: str, file_path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, file_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _get_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(url: str, timeout: float = 15.0) -> httpx.Response:
    deadline = time.monotonic() + timeout
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=1.5)
            if resp.status_code == 200:
                return resp
        except httpx.HTTPError as exc:
            last_exc = exc
        time.sleep(0.15)
    raise AssertionError(f"Serviço {url} não ficou disponível: {last_exc}")


def _stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


class TestExampleDatabaseIntegrity:
    """Valida integridade, contrato e reprodutibilidade de demo-app/example.db."""

    def test_committed_example_db_passes_sqlite_integrity_and_fk_checks(self) -> None:
        assert EXAMPLE_DB_PATH.is_file(), "Banco de exemplo demo-app/example.db não encontrado."

        conn = get_connection(EXAMPLE_DB_PATH)
        try:
            integrity = conn.execute("PRAGMA integrity_check;").fetchone()
            assert integrity is not None and integrity[0] == "ok"
            assert conn.execute("PRAGMA foreign_key_check;").fetchall() == []

            counts = {
                "applications": conn.execute(
                    "SELECT COUNT(*) FROM applications;"
                ).fetchone()[0],
                "answers": conn.execute("SELECT COUNT(*) FROM answers;").fetchone()[0],
                "findings": conn.execute("SELECT COUNT(*) FROM findings;").fetchone()[0],
                "finding_status_history": conn.execute(
                    "SELECT COUNT(*) FROM finding_status_history;"
                ).fetchone()[0],
            }
        finally:
            conn.close()

        assert counts["applications"] == 2
        assert counts["answers"] == 78
        assert counts["findings"] >= 40
        assert counts["finding_status_history"] > counts["findings"]

    def test_committed_example_db_works_through_real_api_and_contracts(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        db_copy = tmp_path / "example_copy.db"
        shutil.copy2(EXAMPLE_DB_PATH, db_copy)
        monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_copy))

        with TestClient(backend_app) as client:
            apps_resp = client.get("/api/apps")
            assert apps_resp.status_code == 200
            apps = [ApplicationOut.model_validate(item) for item in apps_resp.json()]
            assert len(apps) == 2

            before_app, after_app = apps[0], apps[1]
            assert "antes" in before_app.nome.lower()
            assert "após" in after_app.nome.lower()

            # Cenário 1: antes do hardening
            before_answers = [
                AnswerOut.model_validate(item)
                for item in client.get(f"/api/apps/{before_app.id}/answers").json()
            ]
            assert len(before_answers) == 39
            assert {a.origem for a in before_answers} == {"manual", "scanner"}

            before_findings = [
                FindingOut.model_validate(item)
                for item in client.get(f"/api/apps/{before_app.id}/findings").json()
            ]
            assert len(before_findings) >= 20

            before_summary = AppSummaryOut.model_validate(
                client.get(f"/api/apps/{before_app.id}/summary").json()
            )
            assert len(before_summary.por_categoria) == 9
            assert all(count > 0 for count in before_summary.por_severidade.values())
            assert all(count > 0 for count in before_summary.por_status.values())

            # Verifica histórico de transições gravado em achado corrigido da App 1
            remediated_before = next(f for f in before_findings if f.item_id == "NET-03")
            before_history = [
                FindingHistoryOut.model_validate(item)
                for item in client.get(
                    f"/api/apps/{before_app.id}/findings/{remediated_before.id}/history"
                ).json()
            ]
            assert [h.status_novo for h in before_history] == [
                "aberto",
                "em_correcao",
                "corrigido",
            ]

            # Cenário 2: após hardening
            after_summary = AppSummaryOut.model_validate(
                client.get(f"/api/apps/{after_app.id}/summary").json()
            )
            assert after_summary.percentual_atendido > before_summary.percentual_atendido
            assert after_summary.percentual_atendido >= 90.0
            assert after_summary.por_status["aberto"] == 1
            assert after_summary.por_status["corrigido"] >= 20

            open_after = [
                FindingOut.model_validate(item)
                for item in client.get(
                    f"/api/apps/{after_app.id}/findings", params={"status": "aberto"}
                ).json()
            ]
            assert len(open_after) == 1
            assert open_after[0].item_id == "DATA-01"

            # Verifica histórico completo aberto -> em_correcao -> corrigido em EXP-01
            exp01_after = client.get(
                f"/api/apps/{after_app.id}/findings", params={"item_id": "EXP-01"}
            ).json()[0]
            exp01_history = [
                FindingHistoryOut.model_validate(item)
                for item in client.get(
                    f"/api/apps/{after_app.id}/findings/{exp01_after['id']}/history"
                ).json()
            ]
            assert [h.status_novo for h in exp01_history] == [
                "aberto",
                "em_correcao",
                "corrigido",
            ]

    def test_seed_db_is_reproducible_and_matches_committed_example_db(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seed_module = _load_module("seed_db_qa", SEED_DB_FILE)
        rebuilt_db = tmp_path / "rebuilt_example.db"
        seed_module.seed_example_db(rebuilt_db, force=True)

        with pytest.raises(FileExistsError):
            seed_module.seed_example_db(rebuilt_db, force=False)

        committed_copy = tmp_path / "committed_copy.db"
        shutil.copy2(EXAMPLE_DB_PATH, committed_copy)

        def _collect_summaries(db_file: Path) -> list[dict[str, object]]:
            monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_file))
            with TestClient(backend_app) as client:
                apps = client.get("/api/apps").json()
                return [
                    client.get(f"/api/apps/{app['id']}/summary").json()
                    for app in apps
                ]

        assert _collect_summaries(rebuilt_db) == _collect_summaries(committed_copy)


class TestCleanMachineLiveFlow:
    """Valida subida real em máquina limpa, fluxo completo e launcher de demo."""

    def test_clean_machine_live_end_to_end_before_and_after_hardening(
        self,
        tmp_path: Path,
    ) -> None:
        api_port = _get_free_loopback_port()
        demo_port = _get_free_loopback_port()
        while demo_port == api_port:
            demo_port = _get_free_loopback_port()

        api_url = f"http://127.0.0.1:{api_port}"
        demo_url = f"http://127.0.0.1:{demo_port}"
        clean_db = tmp_path / "clean_machine.db"

        api_env = {
            **os.environ,
            "APPHARDENER_HOST": "127.0.0.1",
            "APPHARDENER_PORT": str(api_port),
            "APPHARDENER_DB_PATH": str(clean_db),
        }

        api_proc: subprocess.Popen[bytes] | None = None
        demo_proc: subprocess.Popen[bytes] | None = None
        try:
            api_proc = subprocess.Popen(
                [sys.executable, "-m", "backend.main"],
                cwd=str(REPO_ROOT),
                env=api_env,
            )
            demo_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(DEMO_APP_FILE),
                    "--mode",
                    "vulnerable",
                    "--port",
                    str(demo_port),
                ],
                cwd=str(REPO_ROOT),
            )

            health = _wait_health(f"{api_url}/health")
            _wait_health(f"{demo_url}/health")

            # Proteções da própria ferramenta em processo real
            assert clean_db.is_file()
            assert "server" not in {k.lower() for k in health.headers}
            assert health.headers["x-content-type-options"] == "nosniff"
            assert health.headers["x-frame-options"] == "DENY"
            assert health.headers["content-security-policy"] == "default-src 'self'"
            assert httpx.get(f"{api_url}/docs", timeout=3.0).status_code == 404

            # Frontend servido pela própria API
            root = httpx.get(f"{api_url}/", timeout=3.0)
            assert root.status_code == 200
            assert "AppHardener" in root.text

            # 1. Cadastro de aplicação
            created = httpx.post(
                f"{api_url}/api/apps",
                json={
                    "nome": "Alvo QA Limpo",
                    "url": demo_url,
                    "descricao": "Validação ponta a ponta em máquina limpa.",
                    "stack": "Python / FastAPI",
                },
                timeout=3.0,
            )
            assert created.status_code == 201
            app_id = created.json()["id"]

            # 2. Checklist completo (39 itens)
            checklist = httpx.get(f"{api_url}/api/checklist", timeout=3.0)
            assert checklist.status_code == 200
            assert len(checklist.json()) == 39

            # 3. Scanner passivo no modo vulnerable (persist=true)
            scan_vuln = httpx.post(
                f"{api_url}/api/apps/{app_id}/scan",
                params={"persist": "true"},
                timeout=10.0,
            )
            assert scan_vuln.status_code == 200
            assert len(scan_vuln.json()) == 11
            assert all(item["resposta"] == "falha" for item in scan_vuln.json())

            # 4. Achados com severidade, prioridade e recomendação passo a passo
            findings_vuln = httpx.get(
                f"{api_url}/api/apps/{app_id}/findings", timeout=3.0
            ).json()
            assert len(findings_vuln) == 11
            assert all("1. " in f["recomendacao"] for f in findings_vuln)
            summary_vuln = httpx.get(
                f"{api_url}/api/apps/{app_id}/summary", timeout=3.0
            ).json()
            assert summary_vuln["percentual_atendido"] == 0.0

            # 5. Atualização de status, histórico e reflexo dinâmico no summary
            target_finding = next(f for f in findings_vuln if f["item_id"] == "HDR-01")
            assert (
                httpx.patch(
                    f"{api_url}/api/apps/{app_id}/findings/{target_finding['id']}",
                    json={"status": "em_correcao"},
                    timeout=3.0,
                ).status_code
                == 200
            )
            assert (
                httpx.patch(
                    f"{api_url}/api/apps/{app_id}/findings/{target_finding['id']}",
                    json={"status": "corrigido"},
                    timeout=3.0,
                ).status_code
                == 200
            )
            history = httpx.get(
                f"{api_url}/api/apps/{app_id}/findings/{target_finding['id']}/history",
                timeout=3.0,
            ).json()
            assert [h["status_novo"] for h in history] == [
                "aberto",
                "em_correcao",
                "corrigido",
            ]
            summary_mid = httpx.get(
                f"{api_url}/api/apps/{app_id}/summary", timeout=3.0
            ).json()
            assert summary_mid["percentual_atendido"] == 9.1

            # 6. Alterna demo-app para modo hardened e reavalia
            _stop_proc(demo_proc)
            demo_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(DEMO_APP_FILE),
                    "--mode",
                    "hardened",
                    "--port",
                    str(demo_port),
                ],
                cwd=str(REPO_ROOT),
            )
            hardened_health = _wait_health(f"{demo_url}/health")
            assert hardened_health.json()["mode"] == "hardened"

            scan_hardened = httpx.post(
                f"{api_url}/api/apps/{app_id}/scan",
                params={"persist": "true"},
                timeout=10.0,
            )
            assert scan_hardened.status_code == 200
            by_id = {item["item_id"]: item["resposta"] for item in scan_hardened.json()}
            assert by_id["DATA-01"] == "falha"
            assert sum(1 for val in by_id.values() if val == "ok") == 10

            summary_after = httpx.get(
                f"{api_url}/api/apps/{app_id}/summary", timeout=3.0
            ).json()
            assert summary_after["percentual_atendido"] == 90.9
            assert summary_after["por_status"]["aberto"] == 1
            assert summary_after["por_status"]["corrigido"] == 10
        finally:
            _stop_proc(demo_proc)
            _stop_proc(api_proc)

    @pytest.mark.parametrize(
        ("mode", "db_mode"),
        [
            ("vulnerable", "example"),
            ("hardened", "fresh"),
        ],
    )
    def test_demo_env_launcher_check_only_succeeds_without_mutating_example_db(
        self,
        mode: str,
        db_mode: str,
    ) -> None:
        before_bytes = EXAMPLE_DB_PATH.read_bytes()
        api_port = _get_free_loopback_port()
        demo_port = _get_free_loopback_port()
        while demo_port == api_port:
            demo_port = _get_free_loopback_port()

        result = subprocess.run(
            [
                sys.executable,
                str(RUN_DEMO_ENV_FILE),
                "--mode",
                mode,
                "--db",
                db_mode,
                "--api-port",
                str(api_port),
                "--demo-port",
                str(demo_port),
                "--check-only",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert "Verificação de inicialização concluída com sucesso." in result.stdout
        assert EXAMPLE_DB_PATH.read_bytes() == before_bytes

    def test_demo_env_launcher_rejects_same_ports(self) -> None:
        launcher_module = _load_module("run_demo_env_qa", RUN_DEMO_ENV_FILE)
        with pytest.raises(ValueError, match="devem ser diferentes"):
            launcher_module.run_demo_environment(
                api_port=18050,
                demo_port=18050,
                check_only=True,
            )

    def test_backend_main_runs_directly_as_script(self, tmp_path: Path) -> None:
        api_port = _get_free_loopback_port()
        api_url = f"http://127.0.0.1:{api_port}"
        api_env = {
            **os.environ,
            "APPHARDENER_HOST": "127.0.0.1",
            "APPHARDENER_PORT": str(api_port),
            "APPHARDENER_DB_PATH": str(tmp_path / "direct_script.db"),
        }
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "backend" / "main.py")],
                cwd=str(REPO_ROOT),
                env=api_env,
            )
            health = _wait_health(f"{api_url}/health")
            assert health.json() == {"status": "ok"}
        finally:
            _stop_proc(proc)


class TestDeliveryHygieneAndCi:
    """Valida requisitos de CI, pre-commit, .gitignore e fixtures de contrato."""

    def test_ci_workflow_has_all_required_security_and_test_jobs(self) -> None:
        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))

        assert workflow["permissions"] == {"contents": "read"}
        jobs = workflow["jobs"]
        assert {"tests", "gitleaks", "semgrep", "pip-audit"}.issubset(jobs.keys())

        gitleaks_steps = jobs["gitleaks"]["steps"]
        checkout_step = gitleaks_steps[0]
        assert checkout_step["with"]["fetch-depth"] == 0

        semgrep_run = " ".join(step.get("run", "") for step in jobs["semgrep"]["steps"])
        for module_dir in ("backend", "engine", "frontend", "scanner", "demo-app"):
            assert module_dir in semgrep_run

    def test_repo_security_configs_and_contract_fixtures_are_valid(self) -> None:
        pre_commit = yaml.safe_load(
            (REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        )
        hook_ids = {
            hook["id"]
            for repo in pre_commit["repos"]
            for hook in repo["hooks"]
        }
        assert {"gitleaks", "detect-private-key", "check-yaml", "check-json"}.issubset(
            hook_ids
        )

        gitignore_lines = {
            line.strip()
            for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        }
        assert "*.db" in gitignore_lines
        assert ".env" in gitignore_lines
        assert "!demo-app/*.db" in gitignore_lines

        contracts_dir = REPO_ROOT / "contracts"
        apps_data = json.loads((contracts_dir / "applications.json").read_text(encoding="utf-8"))
        checklist_data = json.loads((contracts_dir / "checklist.json").read_text(encoding="utf-8"))
        answers_data = json.loads((contracts_dir / "answers.json").read_text(encoding="utf-8"))
        findings_data = json.loads((contracts_dir / "findings.json").read_text(encoding="utf-8"))
        summary_data = json.loads((contracts_dir / "summary.json").read_text(encoding="utf-8"))

        assert [ApplicationOut.model_validate(item) for item in apps_data]
        assert [ChecklistItemOut.model_validate(item) for item in checklist_data]
        assert [AnswerOut.model_validate(item) for item in answers_data]
        assert [FindingOut.model_validate(item) for item in findings_data]
        assert AppSummaryOut.model_validate(summary_data)

    def test_readme_user_manual_and_internal_markdown_links_are_valid(self) -> None:
        readme_path = REPO_ROOT / "README.md"
        manual_path = REPO_ROOT / "docs" / "manual-de-uso.md"
        arch_path = REPO_ROOT / "docs" / "arquitetura.md"
        methodology_path = REPO_ROOT / "docs" / "metodologia.md"

        for doc_path in (readme_path, manual_path, arch_path, methodology_path):
            assert doc_path.is_file(), f"Documentação obrigatória ausente: {doc_path}"
            assert doc_path.stat().st_size > 500

        readme_text = readme_path.read_text(encoding="utf-8")
        for expected_ref in (
            "docs/manual-de-uso.md",
            "demo-app/run_demo_env.py",
            "demo-app/example.db",
            "git clone",
        ):
            assert expected_ref in readme_text, (
                f"Referência esperada ausente no README.md: {expected_ref}"
            )

        markdown_docs = [readme_path, *sorted((REPO_ROOT / "docs").glob("*.md"))]
        for md_file in markdown_docs:
            content = md_file.read_text(encoding="utf-8")
            for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", content):
                target = match.group(1).strip()
                if target.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                path_part = target.split("#", 1)[0]
                if not path_part:
                    continue
                resolved = (md_file.parent / path_part).resolve()
                assert resolved.exists(), (
                    f"Link quebrado em {md_file.relative_to(REPO_ROOT)}: {target}"
                )
