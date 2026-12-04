"""Testes unitários, de borda e de conformidade com contracts/ para o módulo engine (P2)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from engine import (
    calculate_priority,
    calculate_priority_score,
    evaluate,
    load_checklist,
    load_checklist_definitions,
)
from engine.loader import CONTRACT_CHECKLIST_FIELDS, VALID_SEVERITIES
from engine.scoring import MAX_DESCRIPTION_LENGTH

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"

EXPECTED_CATEGORIES = {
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

EXPECTED_FINDING_FIELDS = {
    "id",
    "app_id",
    "item_id",
    "titulo",
    "descricao",
    "severidade",
    "prioridade",
    "status",
    "recomendacao",
}


class TestLoadChecklist:
    """Validações do checklist YAML e da função load_checklist()."""

    def test_minimum_items_and_categories_phase1(self) -> None:
        items = load_checklist()
        assert len(items) >= 20, "Fase 1 exige pelo menos 20 itens no checklist YAML."

        categories = {item["categoria"] for item in items}
        assert EXPECTED_CATEGORIES.issubset(categories)

    def test_contract_fields_and_values(self) -> None:
        items = load_checklist()
        seen_ids: set[str] = set()

        for item in items:
            assert tuple(item.keys()) == CONTRACT_CHECKLIST_FIELDS
            assert item["id"] not in seen_ids
            seen_ids.add(item["id"])

            assert 2 <= len(item["id"]) <= 50
            assert item["severidade_base"] in VALID_SEVERITIES
            assert re.search(r"OWASP\s+A\d{2}:2021", item["referencia"]), (
                f"Referência OWASP ausente ou fora do padrão em {item['id']}: {item['referencia']}"
            )
            assert re.search(r"CWE-\d+", item["referencia"]), (
                f"Referência CWE ausente ou fora do padrão em {item['id']}: {item['referencia']}"
            )
            assert len(item["pergunta"]) >= 10
            assert 10 <= len(item["recomendacao"]) <= 2000

        # Deve ser serializável diretamente para JSON
        serialized = json.dumps(items, ensure_ascii=False)
        assert isinstance(serialized, str)

    def test_definitions_respect_finding_length_limits(self) -> None:
        definitions = load_checklist_definitions()
        for definition in definitions:
            assert 3 <= len(definition.titulo_achado) <= 200
            assert 10 <= len(definition.descricao_achado) <= 2000
            assert 10 <= len(definition.recomendacao) <= 2000

    def test_matches_contract_checklist_fixture_items(self) -> None:
        fixture_items = json.loads((CONTRACTS_DIR / "checklist.json").read_text(encoding="utf-8"))
        loaded_by_id = {item["id"]: item for item in load_checklist()}

        for fixture_item in fixture_items:
            item_id = fixture_item["id"]
            assert item_id in loaded_by_id, f"Item de contrato '{item_id}' ausente no checklist.yaml."
            loaded = loaded_by_id[item_id]
            assert loaded["categoria"] == fixture_item["categoria"]
            assert loaded["referencia"] == fixture_item["referencia"]
            assert loaded["severidade_base"] == fixture_item["severidade_base"]

    def test_returns_fresh_copy_on_each_call(self) -> None:
        first = load_checklist()
        first[0]["categoria"] = "ALTERADO"
        second = load_checklist()
        assert second[0]["categoria"] != "ALTERADO"

    def test_missing_file_raises_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            load_checklist(checklist_path=tmp_path / "nao_existe.yaml")

    def test_duplicate_ids_raise_value_error(self, tmp_path: Path) -> None:
        bad_yaml = tmp_path / "dup.yaml"
        bad_yaml.write_text(
            """
items:
  - id: DUP-01
    categoria: Autenticação
    pergunta: Pergunta um?
    referencia: OWASP A07:2021 / CWE-916
    severidade_base: alta
    recomendacao: Recomendação um.
  - id: DUP-01
    categoria: Autenticação
    pergunta: Pergunta dois?
    referencia: OWASP A07:2021 / CWE-307
    severidade_base: media
    recomendacao: Recomendação dois.
""",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="ID duplicado"):
            load_checklist(checklist_path=bad_yaml)

    def test_invalid_severity_raises_value_error(self, tmp_path: Path) -> None:
        bad_yaml = tmp_path / "invalid_sev.yaml"
        bad_yaml.write_text(
            """
items:
  - id: TEST-01
    categoria: Autenticação
    pergunta: Pergunta teste?
    referencia: OWASP A07:2021 / CWE-916
    severidade_base: extrema
    recomendacao: Recomendação teste.
""",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="severidade_base"):
            load_checklist(checklist_path=bad_yaml)

    def test_invalid_item_id_pattern_or_length_raises_value_error(self, tmp_path: Path) -> None:
        bad_id_yaml = tmp_path / "bad_id.yaml"
        bad_id_yaml.write_text(
            """
items:
  - id: "AUTH 01"
    categoria: Autenticação
    pergunta: Pergunta teste?
    referencia: OWASP A07:2021 / CWE-916
    severidade_base: alta
    recomendacao: Recomendação teste válida.
""",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="id"):
            load_checklist(checklist_path=bad_id_yaml)

        long_title_yaml = tmp_path / "long_title.yaml"
        long_title_yaml.write_text(
            f"""
items:
  - id: TEST-02
    categoria: Autenticação
    pergunta: Pergunta teste?
    referencia: OWASP A07:2021 / CWE-916
    severidade_base: alta
    titulo_achado: "{'A' * 201}"
    recomendacao: Recomendação teste válida.
""",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="titulo_achado"):
            load_checklist(checklist_path=long_title_yaml)


class TestPriorityScoring:
    """Validações do modelo de severidade, impacto e esforço de correção."""

    def test_priority_ordering_and_quick_wins(self) -> None:
        # Crítica com alto impacto e baixo esforço tem pontuação máxima e prioridade 1
        assert calculate_priority_score("critica", "alto", "baixo") == 12
        assert calculate_priority("critica", "alto", "baixo") == 1

        # Alta com alto impacto e baixo esforço (quick win) sobe para prioridade 1
        assert calculate_priority("alta", "alto", "baixo") == 1
        # Alta com esforço médio fica em prioridade 2
        assert calculate_priority("alta", "alto", "medio") == 2

        # Média com baixo esforço (quick win, ex.: CSP) fica em prioridade 2
        assert calculate_priority("media", "medio", "baixo") == 2
        # Média com esforço alto cai para prioridade 3
        assert calculate_priority("media", "medio", "alto") == 3

        # Baixa com baixo esforço (ex.: X-Frame-Options) fica em prioridade 3
        assert calculate_priority("baixa", "baixo", "baixo") == 3
        # Baixa com esforço alto fica em prioridade 4
        assert calculate_priority("baixa", "baixo", "alto") == 4

    def test_invalid_scoring_inputs_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="Severidade inválida"):
            calculate_priority("desconhecida", "alto", "baixo")
        with pytest.raises(ValueError, match="Impacto inválido"):
            calculate_priority("alta", "gigante", "baixo")
        with pytest.raises(ValueError, match="Esforço inválido"):
            calculate_priority("alta", "alto", "infinito")


class TestEvaluate:
    """Validações da função evaluate(answers) e conformidade com contracts/."""

    def test_evaluate_against_contract_fixtures(self) -> None:
        contract_answers = json.loads((CONTRACTS_DIR / "answers.json").read_text(encoding="utf-8"))
        contract_findings = json.loads((CONTRACTS_DIR / "findings.json").read_text(encoding="utf-8"))

        generated = evaluate(contract_answers)

        assert len(generated) == len(contract_findings) == 3
        assert [f["item_id"] for f in generated] == [f["item_id"] for f in contract_findings]
        assert [f["id"] for f in generated] == [1, 2, 3]
        assert [f["severidade"] for f in generated] == ["critica", "media", "baixa"]
        assert [f["prioridade"] for f in generated] == [1, 2, 3]

        for finding in generated:
            assert set(finding.keys()) == EXPECTED_FINDING_FIELDS
            assert finding["app_id"] == 1
            assert finding["status"] == "aberto"
            assert "Evidência:" in finding["descricao"]
            assert len(finding["recomendacao"]) >= 10

        # Garante compatibilidade JSON pura
        assert json.loads(json.dumps(generated, ensure_ascii=False)) == generated

    def test_non_failure_answers_generate_no_findings(self) -> None:
        answers = [
            {"app_id": 1, "item_id": "AUTH-01", "resposta": "ok", "origem": "manual", "evidencia": ""},
            {
                "app_id": 1,
                "item_id": "HDR-01",
                "resposta": "nao_se_aplica",
                "origem": "manual",
                "evidencia": "API pura sem HTML.",
            },
            {
                "app_id": 1,
                "item_id": "HDR-02",
                "resposta": "não se aplica",
                "origem": "manual",
                "evidencia": "",
            },
            {
                "app_id": 1,
                "item_id": "SEC-01",
                "resposta": "nao_verificado",
                "origem": "manual",
                "evidencia": "Pendente de revisão.",
            },
            {
                "app_id": 1,
                "item_id": "VAL-01",
                "resposta": "não verificado",
                "origem": "manual",
                "evidencia": "",
            },
        ]
        assert evaluate(answers) == []

    def test_empty_answers_returns_empty_list(self) -> None:
        assert evaluate([]) == []

    def test_duplicate_answers_last_entry_wins(self) -> None:
        answers = [
            {
                "app_id": 2,
                "item_id": "HDR-01",
                "resposta": "falha",
                "origem": "scanner",
                "evidencia": "CSP ausente no primeiro scan.",
            },
            {
                "app_id": 2,
                "item_id": "HDR-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "CSP adicionado no proxy reverso.",
            },
            {
                "app_id": 2,
                "item_id": "AUTH-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "Inicialmente marcado ok.",
            },
            {
                "app_id": 2,
                "item_id": "AUTH-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Encontrado MD5 em módulo legado.",
            },
        ]
        findings = evaluate(answers)
        assert len(findings) == 1
        assert findings[0]["item_id"] == "AUTH-01"
        assert findings[0]["app_id"] == 2
        assert "Encontrado MD5 em módulo legado." in findings[0]["descricao"]

    def test_multiple_apps_evaluated_independently(self) -> None:
        answers = [
            {"app_id": 1, "item_id": "SEC-01", "resposta": "falha", "origem": "manual", "evidencia": "App 1"},
            {"app_id": 2, "item_id": "SEC-01", "resposta": "falha", "origem": "manual", "evidencia": "App 2"},
        ]
        findings = evaluate(answers)
        assert len(findings) == 2
        assert {f["app_id"] for f in findings} == {1, 2}

    def test_missing_app_id_and_empty_evidence(self) -> None:
        answers = [
            {"item_id": "VAL-01", "resposta": "falha"},
        ]
        findings = evaluate(answers)
        assert len(findings) == 1
        assert findings[0]["app_id"] is None
        assert findings[0]["item_id"] == "VAL-01"
        assert findings[0]["severidade"] == "critica"
        assert findings[0]["prioridade"] == 1
        assert "Evidência:" not in findings[0]["descricao"]

    def test_long_evidence_is_truncated_to_contract_limit(self) -> None:
        answers = [
            {
                "app_id": 1,
                "item_id": "ERR-01",
                "resposta": "falha",
                "origem": "scanner",
                "evidencia": "X" * 3000,
            }
        ]
        findings = evaluate(answers)
        assert len(findings) == 1
        assert len(findings[0]["descricao"]) <= MAX_DESCRIPTION_LENGTH
        assert findings[0]["descricao"].endswith("...")

    def test_evidence_sanitizes_control_chars_and_duplicate_prefix(self) -> None:
        answers = [
            {
                "app_id": 1,
                "item_id": "HDR-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "  Evidência:   Header\r\n\tCSP\x00ausente  ",
            }
        ]
        findings = evaluate(answers)
        assert len(findings) == 1
        desc = findings[0]["descricao"]
        assert desc.count("Evidência:") == 1
        assert desc.endswith("Evidência: Header CSP ausente")
        assert "\n" not in desc and "\r" not in desc and "\x00" not in desc

    def test_answer_aliases_with_accents_underscores_and_spaces(self) -> None:
        answers = [
            {"app_id": 1, "item_id": "AUTH-01", "resposta": "não_se_aplica"},
            {"app_id": 1, "item_id": "AUTH-02", "resposta": "não   verificado"},
            {"app_id": 1, "item_id": "HDR-01", "resposta": "não_verificado"},
        ]
        assert evaluate(answers) == []

    def test_multiple_apps_sorted_deterministically_by_app_id(self) -> None:
        answers = [
            {"app_id": None, "item_id": "SEC-01", "resposta": "falha", "evidencia": "Sem app"},
            {"app_id": 5, "item_id": "SEC-01", "resposta": "falha", "evidencia": "App 5"},
            {"app_id": 2, "item_id": "SEC-01", "resposta": "falha", "evidencia": "App 2"},
        ]
        findings = evaluate(answers)
        assert [f["app_id"] for f in findings] == [2, 5, None]

    def test_invalid_inputs_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="lista"):
            evaluate("nao_e_lista")  # type: ignore[arg-type]

        with pytest.raises(ValueError, match="desconhecido"):
            evaluate([{"app_id": 1, "item_id": "INEXISTENTE-99", "resposta": "falha"}])

        with pytest.raises(ValueError, match="resposta inválido"):
            evaluate([{"app_id": 1, "item_id": "AUTH-01", "resposta": "talvez"}])

        with pytest.raises(ValueError, match="Origem inválida"):
            evaluate([{"app_id": 1, "item_id": "AUTH-01", "resposta": "falha", "origem": "email"}])

        with pytest.raises(ValueError, match="app_id"):
            evaluate([{"app_id": True, "item_id": "AUTH-01", "resposta": "falha"}])

        with pytest.raises(ValueError, match="app_id"):
            evaluate([{"app_id": 0, "item_id": "AUTH-01", "resposta": "falha"}])

        with pytest.raises(ValueError, match="app_id"):
            evaluate([{"app_id": -3, "item_id": "AUTH-01", "resposta": "falha"}])
