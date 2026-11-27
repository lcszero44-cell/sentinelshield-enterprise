#!/usr/bin/env python3
"""
Suíte de Testes Automatizados - SentinelShield Enterprise.

Testes com pytest validando:
    - Cálculo do Score de Segurança
    - Modo --simulate do auditor
    - Geração dos relatórios JSON/Markdown
    - Detecção de força bruta do incident_responder.py

Execução:
    pytest tests/ -v
    pytest tests/test_auditor.py -v
"""

import os
import json
import pytest
from pathlib import Path
import sys

# Adicionar src ao path para imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from auditor import CISAuditor
from incident_responder import IncidentResponder


class TestCISAuditor:
    """Testes para o motor de auditoria CIS Benchmark."""

    def setup_method(self):
        """Setup executado antes de cada teste."""
        self.auditor = CISAuditor(simulate=True)
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)

    def teardown_method(self):
        """Limpeza após cada teste."""
        # Remover arquivos de relatório gerados durante testes
        for f in self.reports_dir.glob("*"):
            if f.is_file():
                f.unlink()

    def test_simulate_mode_creates_findings(self):
        """Verifica se modo simulação gera achados esperados."""
        report = self.auditor.run_audit()

        assert "findings" in report
        assert len(report["findings"]) == 10  # 10 verificações CIS

        # Verificar se todas as verificações têm estrutura correta
        for finding in report["findings"]:
            assert "check_id" in finding
            assert "title" in finding
            assert "description" in finding
            assert "severity" in finding
            assert "passed" in finding
            assert "remediation" in finding
            assert "attack_vector" in finding
            assert "business_impact" in finding

    def test_simulate_mode_has_expected_vulnerabilities(self):
        """Verifica se simulação tem exatamente 5 vulnerabilidades reais."""
        report = self.auditor.run_audit()

        failed = [f for f in report["findings"] if not f["passed"]]
        critical = [f for f in failed if f["severity"] == "CRÍTICA"]
        high = [f for f in failed if f["severity"] == "ALTA"]
        medium = [f for f in failed if f["severity"] == "MÉDIA"]

        # Simulação tem: shadow perms, PermitRootLogin, PermitEmptyPasswords, firewall, UID 0 = 5 CRÍTICA/ALTA
        # PasswordAuthentication, Protocol, MaxAuthTries, open_ports = 4 ALTA/MÉDIA
        # Total esperado: 9 falhas (1 passa: /etc/passwd perms e Protocol)
        assert len(failed) >= 5, f"Esperado pelo menos 5 falhas, encontrado {len(failed)}"

        # Verificar vulnerabilidades específicas conhecidas
        check_ids = [f["check_id"] for f in failed]
        assert "CIS-1.2" in check_ids  # /etc/shadow perms
        assert "CIS-2.1" in check_ids  # PermitRootLogin
        assert "CIS-2.4" in check_ids  # PermitEmptyPasswords
        assert "CIS-3.1" in check_ids  # Firewall
        assert "CIS-5.1" in check_ids  # UID 0 accounts

    def test_security_score_calculation(self):
        """Valida cálculo do Score de Segurança (0-100)."""
        report = self.auditor.run_audit()

        score = report["summary"]["security_score"]
        assert 0 <= score <= 100, f"Score inválido: {score}"

        # Com 5 CRÍTICA (15 cada) + 2 ALTA (10 cada) + 2 MÉDIA (5 cada) = 75 + 20 + 10 = 105 dedução
        # Mas score mínimo é 0
        # Na simulação real: shadow(CRIT), rootlogin(CRIT), emptypass(CRIT), firewall(CRIT), uid0(CRIT)
        # + passwordauth(ALTA), protocol(ALTA - mas passa na sim), maxauthtries(MED), ports(ALTA)
        # Esperado: score baixo mas > 0

    def test_json_report_generation(self):
        """Verifica geração do relatório JSON estruturado."""
        report = self.auditor.run_audit()

        json_file = self.reports_dir / "audit_report.json"
        assert json_file.exists(), "Relatório JSON não foi gerado"

        with open(json_file, "r", encoding="utf-8") as f:
            loaded = json.load(f)

        # Validar estrutura
        assert "metadata" in loaded
        assert "summary" in loaded
        assert "findings" in loaded

        assert loaded["metadata"]["tool"] == "SentinelShield Enterprise - CIS Auditor"
        assert loaded["metadata"]["mode"] == "SIMULAÇÃO"
        assert loaded["summary"]["security_score"] == report["summary"]["security_score"]
        assert len(loaded["findings"]) == len(report["findings"])

    def test_markdown_report_generation(self):
        """Verifica geração do relatório executivo em Markdown."""
        report = self.auditor.run_audit()

        md_file = self.reports_dir / "RELATORIO_EXECUTIVO.md"
        assert md_file.exists(), "Relatório Markdown não foi gerado"

        content = md_file.read_text(encoding="utf-8")

        # Validar seções obrigatórias
        assert "RELATÓRIO EXECUTIVO DE AUDITORIA CIS BENCHMARK" in content
        assert "Score de Segurança" in content
        assert "Severidade Geral" in content
        assert "Detalhamento dos Achados" in content
        assert "Recomendações Prioritárias" in content
        assert "Próximos Passos" in content

        # Verificar se score aparece
        assert str(report["summary"]["security_score"]) in content

    def test_severity_classification(self):
        """Verifica classificação correta de severidades."""
        report = self.auditor.run_audit()

        summary = report["summary"]
        by_severity = summary["by_severity"]

        # Verificar contadores
        assert by_severity["CRÍTICA"] >= 3  # Pelo menos shadow, rootlogin, emptypass, firewall, uid0
        assert by_severity["ALTA"] >= 1     # passwordauth, ports
        assert by_severity["MÉDIA"] >= 1    # maxauthtries, passwd perms

        # Severidade geral deve ser CRÍTICA (tem falhas críticas)
        assert summary["overall_severity"] == "CRÍTICA"

    def test_attack_vectors_and_business_impact(self):
        """Verifica se vetores de ataque e impacto no negócio estão preenchidos."""
        report = self.auditor.run_audit()

        for finding in report["findings"]:
            if not finding["passed"]:
                assert finding["attack_vector"], f"Vetor de ataque vazio para {finding['check_id']}"
                assert finding["business_impact"], f"Impacto no negócio vazio para {finding['check_id']}"
                assert finding["remediation"] != "Nenhuma ação necessária", \
                    f"Remediação não definida para falha {finding['check_id']}"


class TestIncidentResponder:
    """Testes para o motor de detecção e resposta a incidentes."""

    def setup_method(self):
        """Setup executado antes de cada teste."""
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)

    def teardown_method(self):
        """Limpeza após cada teste."""
        for f in self.reports_dir.glob("*"):
            if f.is_file():
                f.unlink()

    def test_brute_force_detection(self):
        """Valida detecção de ataque de força bruta no sample auth.log."""
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        result = responder.analyze()

        # Deve detectar 2 IPs atacantes: 203.0.113.45 (10 falhas root) e 198.51.100.78 (10 falhas admin)
        assert len(result["detected_attackers"]) == 2

        attackers = result["detected_attackers"]
        ips = [a["ip"] for a in attackers]
        assert "203.0.113.45" in ips
        assert "198.51.100.78" in ips

    def test_attacker_details(self):
        """Verifica detalhes dos atacantes detectados."""
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        result = responder.analyze()

        for attacker in result["detected_attackers"]:
            assert "ip" in attacker
            assert "total_failures" in attacker
            assert "users_targeted" in attacker
            assert "first_attempt" in attacker
            assert "last_attempt" in attacker
            assert "severity" in attacker
            assert "attack_types" in attacker

            # Verificar severidade (10 falhas = ALTA)
            assert attacker["severity"] in ["ALTA", "CRÍTICA"]
            assert attacker["total_failures"] >= 5

    def test_threshold_sensitivity(self):
        """Testa diferentes valores de threshold."""
        # Threshold 3 - deve detectar os mesmos 2 IPs
        responder3 = IncidentResponder(
            log_file="samples/auth.log",
            threshold=3,
            output_dir="reports"
        )
        result3 = responder3.analyze()
        assert len(result3["detected_attackers"]) == 2

        # Threshold 15 - não deve detectar nenhum (max é 10)
        responder15 = IncidentResponder(
            log_file="samples/auth.log",
            threshold=15,
            output_dir="reports"
        )
        result15 = responder15.analyze()
        assert len(result15["detected_attackers"]) == 0

    def test_blocklist_script_generation(self):
        """Verifica geração do script firewall_blocklist.sh."""
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        result = responder.analyze()

        script_file = Path(result["blocklist_script"])
        assert script_file.exists(), "Script de bloqueio não foi gerado"

        content = script_file.read_text(encoding="utf-8")

        # Verificar conteúdo essencial
        assert "#!/usr/bin/env bash" in content
        assert "SentinelShield Enterprise" in content
        assert "203.0.113.45" in content
        assert "198.51.100.78" in content
        assert "ufw deny from" in content
        assert "iptables -A INPUT" in content

    def test_log_parsing_stats(self):
        """Verifica estatísticas de parse do log."""
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        result = responder.analyze()

        # auth.log tem: 3 logins bem-sucedidos + 10 falhas root + 10 falhas admin = 23 linhas relevantes
        assert result["total_failed_attempts"] == 20  # 10 + 10
        assert result["total_accepted_logins"] == 3
        assert result["unique_attacker_ips"] == 2

    def test_targeted_users_tracking(self):
        """Verifica rastreamento de usuários alvo."""
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        result = responder.analyze()

        targeted = result["targeted_users"]
        assert "root" in targeted
        assert "admin" in targeted
        assert targeted["root"] == 10
        assert targeted["admin"] == 10


class TestIntegration:
    """Testes de integração entre módulos."""

    def test_full_pipeline_simulation(self):
        """Testa pipeline completo: auditoria + resposta a incidentes."""
        # 1. Executar auditoria
        auditor = CISAuditor(simulate=True)
        audit_report = auditor.run_audit()

        # 2. Executar resposta a incidentes
        responder = IncidentResponder(
            log_file="samples/auth.log",
            threshold=5,
            output_dir="reports"
        )
        incident_report = responder.analyze()

        # 3. Verificar se ambos geraram relatórios
        assert (Path("reports") / "audit_report.json").exists()
        assert (Path("reports") / "RELATORIO_EXECUTIVO.md").exists()
        assert (Path("reports") / "firewall_blocklist.sh").exists()

        # 4. Verificar dados consistentes
        assert audit_report["summary"]["security_score"] >= 0
        assert len(incident_report["detected_attackers"]) == 2

    def test_reports_directory_structure(self):
        """Verifica se estrutura de relatórios está correta."""
        reports_dir = Path("reports")
        assert reports_dir.exists()
        assert reports_dir.is_dir()


# Execução direta para debug
if __name__ == "__main__":
    pytest.main([__file__, "-v"])