"""Gerador determinístico do banco SQLite de exemplo do AppHardener (P4 - Fase 4).

Popula ``demo-app/example.db`` utilizando os módulos reais do projeto
(``backend``, ``engine``, ``scanner`` e ``demo-app``) com dois cenários
complementares:
1. Aplicação avaliada antes do hardening (11 falhas passivas + controles manuais).
2. Mesma aplicação após aplicação das correções de hardening (histórico completo).

Uso:
    python demo-app/seed_db.py --force
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sqlite3
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from backend import repositories  # noqa: E402
from backend.database import get_connection, init_db  # noqa: E402
from backend.schemas import (  # noqa: E402
    AnswerIn,
    ApplicationCreate,
    FindingCreate,
    FindingStatusUpdate,
)
from engine import load_checklist  # noqa: E402
from scanner import run_checks  # noqa: E402

DEMO_APP_DIR = Path(__file__).resolve().parent
DEMO_APP_FILE = DEMO_APP_DIR / "app.py"
DEFAULT_OUTPUT_PATH = DEMO_APP_DIR / "example.db"
DEMO_TARGET_URL = "http://127.0.0.1:8001"


def _load_demo_app_module() -> ModuleType:
    """Carrega demo-app/app.py via importlib (pasta contém hífen)."""
    spec = importlib.util.spec_from_file_location("apphardener_demo_app", DEMO_APP_FILE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar {DEMO_APP_FILE}.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_passive_scan_against_demo(mode: str, app_id: int) -> list[AnswerIn]:
    """Executa o scanner passivo real contra demo-app no modo informado."""
    demo_module = _load_demo_app_module()
    target_app = demo_module.create_app(mode)
    with TestClient(target_app, base_url=DEMO_TARGET_URL) as client:
        raw_results = run_checks(f"{DEMO_TARGET_URL}/", app_id=app_id, client=client)
    return [AnswerIn.model_validate(item) for item in raw_results]


def _manual_answers_before_hardening(app_id: int) -> list[AnswerIn]:
    """Retorna os 28 itens manuais para o cenário inicial (antes do hardening)."""
    entries: list[tuple[str, str, str]] = [
        (
            "AUTH-01",
            "falha",
            "Cadastro de usuários usa hash rápido sem sal aleatório por conta.",
        ),
        (
            "AUTH-02",
            "falha",
            "Endpoint /login não impõe limitação de tentativas por IP ou conta.",
        ),
        (
            "AUTH-04",
            "ok",
            "Sessões expiram após 30 minutos de inatividade com invalidação no logout.",
        ),
        (
            "AUTH-05",
            "ok",
            "Política exige mínimo de 12 caracteres e rejeita senhas comuns.",
        ),
        (
            "AUTHZ-01",
            "falha",
            "Rotas administrativas internas verificam perfil apenas no menu do cliente.",
        ),
        (
            "AUTHZ-02",
            "ok",
            "Consultas por ID validam pertencimento do registro ao usuário autenticado.",
        ),
        (
            "AUTHZ-03",
            "ok",
            "Perfis separados entre estudante e coordenação com lista explícita de permissões.",
        ),
        (
            "AUTHZ-04",
            "ok",
            "Operações POST, PATCH e DELETE exigem checagem de papel no servidor.",
        ),
        (
            "SEC-01",
            "falha",
            "Chave de assinatura de sessão definida diretamente no código-fonte em vez de variável de ambiente.",
        ),
        (
            "SEC-02",
            "ok",
            "Nenhuma conta padrão de fábrica ativa na base inicial.",
        ),
        (
            "SEC-03",
            "ok",
            "Arquivo .gitignore bloqueia .env e bancos locais; gitleaks ativo no pre-commit.",
        ),
        (
            "SEC-04",
            "ok",
            "Tokens de sessão gerados com módulo secrets da biblioteca padrão.",
        ),
        (
            "VAL-01",
            "falha",
            "Busca de disciplinas concatena termo de pesquisa diretamente na consulta SQL.",
        ),
        (
            "VAL-02",
            "falha",
            "Campo de observações do mural renderiza texto sem escape contextual HTML.",
        ),
        (
            "VAL-03",
            "ok",
            "Payloads JSON validados com modelos Pydantic no backend.",
        ),
        (
            "VAL-04",
            "ok",
            "Aplicação não executa comandos de sistema operacional a partir de entrada do usuário.",
        ),
        (
            "VAL-05",
            "nao_se_aplica",
            "Aplicação não possui funcionalidade de upload de arquivos.",
        ),
        (
            "VAL-06",
            "nao_se_aplica",
            "Aplicação não dispara webhooks nem requisições HTTP controladas pelo usuário.",
        ),
        (
            "VAL-07",
            "ok",
            "Apenas JSON e YAML seguro (yaml.safe_load) são utilizados na troca de dados.",
        ),
        (
            "HDR-06",
            "falha",
            "Cabeçalho Permissions-Policy ausente nas respostas da aplicação.",
        ),
        (
            "EXP-03",
            "falha",
            "Listagem de diretórios estáticos permanece habilitada no servidor de desenvolvimento.",
        ),
        (
            "ERR-02",
            "falha",
            "Tela de login diferencia mensagens de usuário inexistente e senha incorreta.",
        ),
        (
            "ERR-03",
            "nao_verificado",
            "Revisão de política de logs estruturados e retenção pendente com a equipe.",
        ),
        (
            "DATA-02",
            "ok",
            "Respostas da API omitem hash de senha e campos internos do banco.",
        ),
        (
            "DATA-03",
            "ok",
            "Backups locais armazenados fora do diretório público com permissão restrita.",
        ),
        (
            "NET-02",
            "ok",
            "Serviço escuta apenas em 127.0.0.1 com CORS restrito à origem local.",
        ),
        (
            "NET-03",
            "falha",
            "Dependências Python sem verificação automatizada de vulnerabilidades (SCA).",
        ),
        (
            "NET-04",
            "ok",
            "Limites de payload e timeouts configurados na borda da API.",
        ),
    ]
    return [
        AnswerIn(
            app_id=app_id,
            item_id=item_id,
            resposta=resposta,  # type: ignore[arg-type]
            origem="manual",
            evidencia=evidencia,
        )
        for item_id, resposta, evidencia in entries
    ]


def _manual_answers_after_hardening(app_id: int) -> list[AnswerIn]:
    """Retorna os 28 itens manuais após aplicação das correções de hardening."""
    entries: list[tuple[str, str, str]] = [
        (
            "AUTH-01",
            "ok",
            "Senhas migradas para Argon2id com parâmetros recomendados pela OWASP.",
        ),
        (
            "AUTH-02",
            "ok",
            "Rate limiting aplicado no endpoint /login (5 tentativas por minuto por IP).",
        ),
        (
            "AUTH-04",
            "ok",
            "Sessões expiram após 30 minutos de inatividade com regeneração de identificador no login.",
        ),
        (
            "AUTH-05",
            "ok",
            "Política exige mínimo de 12 caracteres e bloqueia senhas comuns.",
        ),
        (
            "AUTHZ-01",
            "ok",
            "Middleware de autorização nega acesso por padrão em todas as rotas administrativas.",
        ),
        (
            "AUTHZ-02",
            "ok",
            "Consultas por ID validam pertencimento do registro ao usuário autenticado.",
        ),
        (
            "AUTHZ-03",
            "ok",
            "Perfis separados entre estudante e coordenação com menor privilégio.",
        ),
        (
            "AUTHZ-04",
            "ok",
            "Operações POST, PATCH e DELETE exigem checagem de papel no servidor.",
        ),
        (
            "SEC-01",
            "ok",
            "Segredos removidos do código e carregados exclusivamente por variáveis de ambiente.",
        ),
        (
            "SEC-02",
            "ok",
            "Nenhuma conta padrão de fábrica ativa na base inicial.",
        ),
        (
            "SEC-03",
            "ok",
            "Arquivo .gitignore bloqueia .env e bancos locais; gitleaks ativo no pre-commit e no CI.",
        ),
        (
            "SEC-04",
            "ok",
            "Tokens de sessão gerados com secrets.token_urlsafe(24).",
        ),
        (
            "VAL-01",
            "ok",
            "Todas as consultas SQL convertidas para placeholders parametrizados (?).",
        ),
        (
            "VAL-02",
            "ok",
            "Saída HTML escapada com html.escape e renderização segura sem innerHTML.",
        ),
        (
            "VAL-03",
            "ok",
            "Payloads JSON validados com modelos Pydantic no backend.",
        ),
        (
            "VAL-04",
            "ok",
            "Aplicação não executa comandos de sistema operacional a partir de entrada do usuário.",
        ),
        (
            "VAL-05",
            "nao_se_aplica",
            "Aplicação não possui funcionalidade de upload de arquivos.",
        ),
        (
            "VAL-06",
            "nao_se_aplica",
            "Aplicação não dispara webhooks nem requisições HTTP controladas pelo usuário.",
        ),
        (
            "VAL-07",
            "ok",
            "Apenas JSON e YAML seguro (yaml.safe_load) são utilizados na troca de dados.",
        ),
        (
            "HDR-06",
            "ok",
            "Permissions-Policy restritivo aplicado em todas as respostas HTTP.",
        ),
        (
            "EXP-03",
            "ok",
            "Listagem de diretórios desativada e métodos HTTP restritos ao necessário.",
        ),
        (
            "ERR-02",
            "ok",
            "Mensagem genérica padronizada para falhas de autenticação.",
        ),
        (
            "ERR-03",
            "ok",
            "Logs estruturados de eventos de segurança ativos sem registro de senhas ou tokens.",
        ),
        (
            "DATA-02",
            "ok",
            "Respostas da API omitem hash de senha e campos internos do banco.",
        ),
        (
            "DATA-03",
            "ok",
            "Backups locais armazenados fora do diretório público com permissão restrita.",
        ),
        (
            "NET-02",
            "ok",
            "Serviço escuta apenas em 127.0.0.1 com CORS restrito à origem local.",
        ),
        (
            "NET-03",
            "ok",
            "Auditoria SCA configurada com pip-audit no pipeline de CI.",
        ),
        (
            "NET-04",
            "ok",
            "Limites de payload e timeouts configurados na borda da API.",
        ),
    ]
    return [
        AnswerIn(
            app_id=app_id,
            item_id=item_id,
            resposta=resposta,  # type: ignore[arg-type]
            origem="manual",
            evidencia=evidencia,
        )
        for item_id, resposta, evidencia in entries
    ]


def _transition_by_item_id(
    conn: sqlite3.Connection,
    app_id: int,
    item_id: str,
    new_status: str,
) -> None:
    """Atualiza o status do achado vinculado ao item_id informado."""
    findings = repositories.list_findings(conn, app_id=app_id, item_id=item_id)
    for finding in findings:
        repositories.update_finding_status(
            conn,
            app_id=app_id,
            finding_id=finding.id,
            payload=FindingStatusUpdate(status=new_status),  # type: ignore[arg-type]
        )


def _verify_sqlite_integrity(db_path: Path) -> None:
    """Garante integridade física e referencial do SQLite gerado."""
    conn = get_connection(db_path)
    try:
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise RuntimeError(f"Falha em PRAGMA integrity_check: {integrity}")
        fk_errors = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_errors:
            raise RuntimeError(f"Falha em PRAGMA foreign_key_check: {fk_errors}")
    finally:
        conn.close()


def seed_example_db(output_path: Path = DEFAULT_OUTPUT_PATH, *, force: bool = True) -> dict[str, Any]:
    """Cria o banco SQLite de exemplo de forma atômica e retorna metadados de resumo."""
    resolved = output_path.resolve()
    if resolved.exists() and not force:
        raise FileExistsError(
            f"O arquivo {resolved} já existe. Use --force para sobrescrever."
        )

    expected_item_ids = {str(item["id"]) for item in load_checklist()}
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved.parent / f".{resolved.name}.tmp"
    if tmp_path.exists():
        tmp_path.unlink()

    try:
        init_db(tmp_path)
        conn = get_connection(tmp_path)
        try:
            # 1. Aplicação antes do hardening (diagnóstico completo com progresso parcial)
            app_before = repositories.create_application(
                conn,
                ApplicationCreate(
                    nome="Portal Acadêmico Demo (antes do hardening)",
                    url=DEMO_TARGET_URL,
                    descricao=(
                        "Aplicação-alvo de demonstração avaliada antes das correções de "
                        "segurança, combinando os 11 checks passivos do modo vulnerable "
                        "com a avaliação completa dos 39 itens do checklist."
                    ),
                    stack="Python / FastAPI / SQLite",
                ),
            )
            before_answers = _run_passive_scan_against_demo(
                "vulnerable", app_before.id
            ) + _manual_answers_before_hardening(app_before.id)
            if {ans.item_id for ans in before_answers} != expected_item_ids:
                raise RuntimeError("Cobertura incompleta do checklist no cenário antes do hardening.")
            repositories.upsert_answers_and_sync_findings(conn, app_before.id, before_answers)

            # Simula andamento real de remediação (em_correcao e corrigido com histórico)
            _transition_by_item_id(conn, app_before.id, "AUTH-01", "em_correcao")
            _transition_by_item_id(conn, app_before.id, "AUTH-02", "em_correcao")
            _transition_by_item_id(conn, app_before.id, "HDR-02", "em_correcao")
            _transition_by_item_id(conn, app_before.id, "NET-03", "em_correcao")
            _transition_by_item_id(conn, app_before.id, "NET-03", "corrigido")
            _transition_by_item_id(conn, app_before.id, "HDR-06", "corrigido")

            # Achado manual complementar sem item_id fixo
            repositories.create_finding(
                conn,
                app_before.id,
                FindingCreate(
                    item_id=None,
                    titulo="Política de revisão periódica de permissões ainda não formalizada",
                    descricao=(
                        "Registro manual complementar: não há rotina trimestral documentada "
                        "para revisar contas administrativas inativas."
                    ),
                    severidade="baixa",
                    prioridade=4,
                    status="aberto",
                    recomendacao=(
                        "1. Documentar rotina trimestral de revisão de contas com perfil administrativo. "
                        "2. Revogar acessos inativos há mais de 90 dias. "
                        "3. Registrar evidência da revisão no controle de mudanças da equipe."
                    ),
                ),
            )

            # 2. Aplicação após hardening (evolução completa antes -> em correção -> corrigido)
            app_after = repositories.create_application(
                conn,
                ApplicationCreate(
                    nome="Portal Acadêmico Demo (após hardening)",
                    url=DEMO_TARGET_URL,
                    descricao=(
                        "Mesma aplicação-alvo após aplicação das correções de hardening: "
                        "10/11 checks passivos aprovados em HTTP local (restante apenas DATA-01 "
                        "por ausência de TLS em loopback) e controles manuais remediados."
                    ),
                    stack="Python / FastAPI / SQLite",
                ),
            )
            initial_after_answers = _run_passive_scan_against_demo(
                "vulnerable", app_after.id
            ) + _manual_answers_before_hardening(app_after.id)
            repositories.upsert_answers_and_sync_findings(
                conn, app_after.id, initial_after_answers
            )

            # Registra passagem intermediária por em_correcao em achados prioritários
            for item_id in ("EXP-01", "SEC-01", "VAL-01", "AUTHZ-01", "HDR-01", "AUTH-03"):
                _transition_by_item_id(conn, app_after.id, item_id, "em_correcao")

            # Reavalia após hardening (scanner real no modo hardened + controles manuais corrigidos)
            hardened_answers = _run_passive_scan_against_demo(
                "hardened", app_after.id
            ) + _manual_answers_after_hardening(app_after.id)
            if {ans.item_id for ans in hardened_answers} != expected_item_ids:
                raise RuntimeError("Cobertura incompleta do checklist no cenário após hardening.")
            repositories.upsert_answers_and_sync_findings(conn, app_after.id, hardened_answers)

            summary_before = repositories.get_app_summary(conn, app_before.id)
            summary_after = repositories.get_app_summary(conn, app_after.id)
        finally:
            conn.close()

        _verify_sqlite_integrity(tmp_path)
        os.replace(tmp_path, resolved)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    return {
        "db_path": str(resolved),
        "applications": [
            {
                "id": app_before.id,
                "nome": app_before.nome,
                "percentual_atendido": summary_before.percentual_atendido,
                "total_itens_avaliados": summary_before.total_itens_avaliados,
                "total_achados": summary_before.total_achados,
                "por_status": summary_before.por_status,
                "por_severidade": summary_before.por_severidade,
            },
            {
                "id": app_after.id,
                "nome": app_after.nome,
                "percentual_atendido": summary_after.percentual_atendido,
                "total_itens_avaliados": summary_after.total_itens_avaliados,
                "total_achados": summary_after.total_achados,
                "por_status": summary_after.por_status,
                "por_severidade": summary_after.por_severidade,
            },
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python demo-app/seed_db.py",
        description="Gera o banco SQLite de exemplo do AppHardener com dados realistas de antes e depois do hardening.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help=f"Caminho de saída do arquivo SQLite (padrão: {DEFAULT_OUTPUT_PATH}).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Sobrescreve o arquivo SQLite caso já exista.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = seed_example_db(args.output, force=args.force)
    print(f"Banco de exemplo gerado com sucesso em: {report['db_path']}")
    for entry in report["applications"]:
        print(
            f"- App #{entry['id']} ({entry['nome']}): "
            f"{entry['percentual_atendido']}% atendido | "
            f"{entry['total_achados']} achados | "
            f"status={entry['por_status']} | "
            f"severidade={entry['por_severidade']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
