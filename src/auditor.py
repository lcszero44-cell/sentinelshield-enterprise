#!/usr/bin/env python3
"""
Motor de Auditoria CIS Benchmark Linux - SentinelShield Enterprise.

Este módulo realiza verificações críticas de segurança em servidores Linux,
seguindo as diretrizes do CIS Benchmark. Possui modo de simulação (--simulate)
que funciona tanto em Windows quanto Linux sem necessidade de privilégios de root.

Verificações realizadas:
    - Permissões de /etc/passwd e /etc/shadow
    - Configurações do /etc/ssh/sshd_config (PermitRootLogin, PasswordAuthentication, Protocol)
    - Status do firewall (UFW/iptables)
    - Portas TCP abertas em escuta
    - Contas com UID 0 (root)

Gera relatórios em:
    - reports/audit_report.json (dados estruturados para SIEM/dashboards)
    - reports/RELATORIO_EXECUTIVO.md (relatório executivo formatado)

Uso:
    python src/auditor.py --simulate
    python src/auditor.py  # Execução real (requer Linux e root para algumas verificações)
"""

import os
import re
import json
import stat
import socket
import platform
import argparse
import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple


class CISAuditor:
    """Classe principal para auditoria CIS Benchmark em sistemas Linux."""

    def __init__(self, simulate: bool = False):
        """
        Inicializa o auditor.

        Args:
            simulate: Se True, executa em modo simulação com dados pré-definidos
                     de um servidor corporativo com 5 vulnerabilidades reais.
        """
        self.simulate = simulate
        self.findings: List[Dict[str, Any]] = []
        self.score = 100
        self.os_type = platform.system().lower()

        # Configurações de simulação (5 vulnerabilidades reais)
        self.simulation_data = self._get_simulation_data()

    def _get_simulation_data(self) -> Dict[str, Any]:
        """Retorna dados de simulação representando um servidor corporativo vulnerável."""
        return {
            "etc_passwd_perms": "644",  # Correto: 644
            "etc_shadow_perms": "640",  # Vulnerável: deveria ser 600 ou 640 sem world-read
            "sshd_config": {
                "PermitRootLogin": "yes",      # VULNERÁVEL: deveria ser 'no'
                "PasswordAuthentication": "yes", # VULNERÁVEL: deveria ser 'no' (usar chaves)
                "Protocol": "2",               # Correto: apenas protocolo 2
                "PermitEmptyPasswords": "yes", # VULNERÁVEL: deveria ser 'no'
                "X11Forwarding": "yes",        # VULNERÁVEL: deveria ser 'no' se não usado
                "MaxAuthTries": "6",           # Vulnerável: deveria ser 3 ou menos
            },
            "firewall_active": False,         # VULNERÁVEL: firewall inativo
            "open_ports": [22, 80, 443, 3306, 5432, 6379],  # Portas expostas desnecessariamente
            "uid_zero_accounts": ["root", "toor", "admin"],  # VULNERÁVEL: contas extras com UID 0
        }

    def run_audit(self) -> Dict[str, Any]:
        """
        Executa a auditoria completa e retorna resultados estruturados.

        Returns:
            Dicionário com todos os achados, score e metadados.
        """
        print(f"[INFO] Iniciando auditoria CIS Benchmark - Modo: {'SIMULAÇÃO' if self.simulate else 'REAL'}")
        print(f"[INFO] Sistema operacional detectado: {platform.system()} {platform.release()}")

        if self.simulate:
            self._run_simulated_audit()
        else:
            self._run_real_audit()

        # Calcular score final
        self._calculate_score()

        # Gerar relatórios
        report_data = self._generate_report_data()
        self._save_json_report(report_data)
        self._save_markdown_report(report_data)

        return report_data

    def _run_simulated_audit(self) -> None:
        """Executa auditoria usando dados de simulação (funciona em Windows/Linux sem root)."""
        print("[INFO] Executando auditoria em modo SIMULAÇÃO (dados de servidor corporativo)")

        data = self.simulation_data

        # Verificação 1: Permissões /etc/passwd
        self._check_file_permissions(
            path="/etc/passwd",
            current_perms=data["etc_passwd_perms"],
            expected_perms="644",
            check_id="CIS-1.1",
            title="Permissões do arquivo /etc/passwd",
            description="O arquivo /etc/passwd deve ter permissões 644 (rw-r--r--)",
            remediation="chmod 644 /etc/passwd",
            severity="MÉDIA" if data["etc_passwd_perms"] != "644" else "INFORMATIVA"
        )

        # Verificação 2: Permissões /etc/shadow
        self._check_file_permissions(
            path="/etc/shadow",
            current_perms=data["etc_shadow_perms"],
            expected_perms="600",
            check_id="CIS-1.2",
            title="Permissões do arquivo /etc/shadow",
            description="O arquivo /etc/shadow deve ter permissões 600 (rw-------) para proteger hashes de senha",
            remediation="chmod 600 /etc/shadow",
            severity="CRÍTICA" if data["etc_shadow_perms"] != "600" else "INFORMATIVA"
        )

        # Verificação 3: SSH - PermitRootLogin
        self._check_ssh_config(
            param="PermitRootLogin",
            current_value=data["sshd_config"]["PermitRootLogin"],
            expected_value="no",
            check_id="CIS-2.1",
            title="SSH - Login direto de root desabilitado",
            description="O login direto como root via SSH deve ser desabilitado para forçar uso de contas individuais com sudo",
            remediation="sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd",
            severity="CRÍTICA"
        )

        # Verificação 4: SSH - PasswordAuthentication
        self._check_ssh_config(
            param="PasswordAuthentication",
            current_value=data["sshd_config"]["PasswordAuthentication"],
            expected_value="no",
            check_id="CIS-2.2",
            title="SSH - Autenticação por senha desabilitada",
            description="A autenticação por senha deve ser desabilitada, exigindo chaves SSH para acesso",
            remediation="sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload sshd",
            severity="ALTA"
        )

        # Verificação 5: SSH - Protocol
        self._check_ssh_config(
            param="Protocol",
            current_value=data["sshd_config"]["Protocol"],
            expected_value="2",
            check_id="CIS-2.3",
            title="SSH - Apenas protocolo versão 2",
            description="Apenas o protocolo SSH versão 2 deve ser permitido (versão 1 é insegura)",
            remediation="sed -i 's/^Protocol.*/Protocol 2/' /etc/ssh/sshd_config && systemctl reload sshd",
            severity="ALTA" if data["sshd_config"]["Protocol"] != "2" else "INFORMATIVA"
        )

        # Verificação 6: SSH - PermitEmptyPasswords
        self._check_ssh_config(
            param="PermitEmptyPasswords",
            current_value=data["sshd_config"]["PermitEmptyPasswords"],
            expected_value="no",
            check_id="CIS-2.4",
            title="SSH - Senhas vazias proibidas",
            description="Contas com senhas vazias não devem poder autenticar via SSH",
            remediation="sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && systemctl reload sshd",
            severity="CRÍTICA"
        )

        # Verificação 7: SSH - MaxAuthTries
        self._check_ssh_config(
            param="MaxAuthTries",
            current_value=data["sshd_config"]["MaxAuthTries"],
            expected_value="3",
            check_id="CIS-2.5",
            title="SSH - Limite de tentativas de autenticação",
            description="Limitar tentativas de autenticação falhas para mitigar ataques de força bruta",
            remediation="sed -i 's/^MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config && systemctl reload sshd",
            severity="MÉDIA"
        )

        # Verificação 8: Firewall ativo
        self._check_firewall(
            active=data["firewall_active"],
            check_id="CIS-3.1",
            title="Firewall ativo e configurado",
            description="Firewall (UFW/iptables) deve estar ativo bloqueando tráfego não autorizado",
            remediation="ufw enable && ufw default deny incoming && ufw default allow outgoing",
            severity="CRÍTICA"
        )

        # Verificação 9: Portas abertas desnecessárias
        self._check_open_ports(
            open_ports=data["open_ports"],
            allowed_ports=[22, 80, 443],  # Apenas SSH, HTTP, HTTPS
            check_id="CIS-4.1",
            title="Portas de rede expostas desnecessariamente",
            description="Apenas portas essenciais (SSH/HTTP/HTTPS) devem estar abertas ao público",
            remediation="ufw deny 3306 && ufw deny 5432 && ufw deny 6379  # Bloquear portas de banco de dados",
            severity="ALTA"
        )

        # Verificação 10: Contas com UID 0
        self._check_uid_zero_accounts(
            accounts=data["uid_zero_accounts"],
            check_id="CIS-5.1",
            title="Contas com UID 0 (root)",
            description="Apenas a conta 'root' deve ter UID 0. Contas adicionais com UID 0 são backdoors",
            remediation="usermod -u 1001 toor && usermod -u 1002 admin  # Alterar UID para usuários regulares",
            severity="CRÍTICA"
        )

    def _run_real_audit(self) -> None:
        """Executa auditoria real no sistema (requer Linux e root para algumas verificações)."""
        if self.os_type != "linux":
            print("[AVISO] Auditoria real só disponível em Linux. Use --simulate para demonstração.")
            return

        print("[INFO] Executando auditoria REAL no sistema atual")

        # Verificação 1: /etc/passwd
        self._check_real_file_permissions("/etc/passwd", "644", "CIS-1.1",
            "Permissões do arquivo /etc/passwd",
            "O arquivo /etc/passwd deve ter permissões 644",
            "chmod 644 /etc/passwd", "MÉDIA")

        # Verificação 2: /etc/shadow
        self._check_real_file_permissions("/etc/shadow", "600", "CIS-1.2",
            "Permissões do arquivo /etc/shadow",
            "O arquivo /etc/shadow deve ter permissões 600",
            "chmod 600 /etc/shadow", "CRÍTICA")

        # Verificação 3-7: SSH config
        sshd_config = self._read_sshd_config()
        checks = [
            ("PermitRootLogin", "no", "CIS-2.1", "SSH - Login direto de root desabilitado",
             "Login direto como root via SSH deve ser desabilitado",
             "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd", "CRÍTICA"),
            ("PasswordAuthentication", "no", "CIS-2.2", "SSH - Autenticação por senha desabilitada",
             "Autenticação por senha deve ser desabilitada, exigindo chaves SSH",
             "sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload sshd", "ALTA"),
            ("Protocol", "2", "CIS-2.3", "SSH - Apenas protocolo versão 2",
             "Apenas protocolo SSH versão 2 deve ser permitido",
             "sed -i 's/^Protocol.*/Protocol 2/' /etc/ssh/sshd_config && systemctl reload sshd", "ALTA"),
            ("PermitEmptyPasswords", "no", "CIS-2.4", "SSH - Senhas vazias proibidas",
             "Contas com senhas vazias não devem autenticar via SSH",
             "sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && systemctl reload sshd", "CRÍTICA"),
            ("MaxAuthTries", "3", "CIS-2.5", "SSH - Limite de tentativas de autenticação",
             "Limitar tentativas de autenticação falhas",
             "sed -i 's/^MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config && systemctl reload sshd", "MÉDIA"),
        ]
        for param, expected, cid, title, desc, rem, sev in checks:
            current = sshd_config.get(param, "não configurado")
            self._check_ssh_config(param, current, expected, cid, title, desc, rem, sev)

        # Verificação 8: Firewall
        firewall_active = self._check_firewall_status()
        self._check_firewall(firewall_active, "CIS-3.1", "Firewall ativo e configurado",
            "Firewall deve estar ativo", "ufw enable && ufw default deny incoming", "CRÍTICA")

        # Verificação 9: Portas abertas
        open_ports = self._get_listening_ports()
        self._check_open_ports(open_ports, [22, 80, 443], "CIS-4.1",
            "Portas de rede expostas desnecessariamente",
            "Apenas portas essenciais devem estar abertas",
            "ufw deny <porta> para cada porta desnecessária", "ALTA")

        # Verificação 10: UID 0 accounts
        uid_zero = self._get_uid_zero_accounts()
        self._check_uid_zero_accounts(uid_zero, "CIS-5.1", "Contas com UID 0",
            "Apenas root deve ter UID 0",
            "usermod -u <novo_uid> <usuario> para contas extras", "CRÍTICA")

    def _check_file_permissions(self, path: str, current_perms: str, expected_perms: str,
                                 check_id: str, title: str, description: str,
                                 remediation: str, severity: str) -> None:
        """Verifica permissões de arquivo (modo simulação)."""
        passed = current_perms == expected_perms
        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "path": path,
            "expected": expected_perms,
            "current": current_perms,
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity})"
        print(f"  [{check_id}] {title}: {status}")

    def _check_real_file_permissions(self, path: str, expected_perms: str,
                                      check_id: str, title: str, description: str,
                                      remediation: str, severity: str) -> None:
        """Verifica permissões de arquivo real no sistema."""
        try:
            st = os.stat(path)
            current_perms = oct(st.st_mode & 0o777)[2:]
            passed = current_perms == expected_perms
        except FileNotFoundError:
            current_perms = "ARQUIVO_NÃO_EXISTE"
            passed = False
        except PermissionError:
            current_perms = "SEM_PERMISSÃO"
            passed = False

        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "path": path,
            "expected": expected_perms,
            "current": current_perms,
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity})"
        print(f"  [{check_id}] {title}: {status}")

    def _read_sshd_config(self) -> Dict[str, str]:
        """Lê configurações do sshd_config."""
        config = {}
        paths = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"]
        for path in paths:
            try:
                if "*" in path:
                    import glob
                    for f in glob.glob(path):
                        self._parse_sshd_file(f, config)
                else:
                    self._parse_sshd_file(path, config)
            except Exception:
                pass
        return config

    def _parse_sshd_file(self, filepath: str, config: Dict[str, str]) -> None:
        """Parseia arquivo de configuração SSH."""
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        parts = line.split(None, 1)
                        if len(parts) == 2:
                            config[parts[0]] = parts[1]
        except Exception:
            pass

    def _check_ssh_config(self, param: str, current_value: str, expected_value: str,
                          check_id: str, title: str, description: str,
                          remediation: str, severity: str) -> None:
        """Verifica parâmetro de configuração SSH."""
        # Normalizar valores para comparação
        current_normalized = current_value.lower().strip()
        expected_normalized = expected_value.lower().strip()

        # Para Protocol, aceitar "2" ou "2,1" como válido se contém 2
        if param == "Protocol":
            passed = "2" in current_normalized and "1" not in current_normalized
        else:
            passed = current_normalized == expected_normalized

        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "parameter": param,
            "expected": expected_value,
            "current": current_value,
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity})"
        print(f"  [{check_id}] {title}: {status} (atual: {current_value}, esperado: {expected_value})")

    def _check_firewall_status(self) -> bool:
        """Verifica se firewall está ativo (Linux real)."""
        try:
            import subprocess
            # Verificar UFW
            result = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=5)
            if "active" in result.stdout.lower() or "ativo" in result.stdout.lower():
                return True
            # Verificar iptables
            result = subprocess.run(["iptables", "-L", "-n"], capture_output=True, text=True, timeout=5)
            return len(result.stdout.strip().split("\n")) > 8  # Mais que regras padrão
        except Exception:
            return False

    def _check_firewall(self, active: bool, check_id: str, title: str,
                        description: str, remediation: str, severity: str) -> None:
        """Verifica status do firewall."""
        passed = active
        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "expected": "Ativo",
            "current": "Ativo" if active else "Inativo",
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity})"
        print(f"  [{check_id}] {title}: {status}")

    def _get_listening_ports(self) -> List[int]:
        """Obtém portas TCP em escuta no sistema (Linux real)."""
        ports = []
        try:
            import subprocess
            result = subprocess.run(["ss", "-tln"], capture_output=True, text=True, timeout=5)
            for line in result.stdout.split("\n"):
                if "LISTEN" in line:
                    parts = line.split()
                    if len(parts) >= 4:
                        addr = parts[3]
                        if ":" in addr:
                            port = addr.split(":")[-1]
                            if port.isdigit():
                                ports.append(int(port))
        except Exception:
            pass
        return ports

    def _check_open_ports(self, open_ports: List[int], allowed_ports: List[int],
                          check_id: str, title: str, description: str,
                          remediation: str, severity: str) -> None:
        """Verifica portas abertas desnecessárias."""
        unexpected = [p for p in open_ports if p not in allowed_ports]
        passed = len(unexpected) == 0

        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "expected": f"Apenas {allowed_ports}",
            "current": f"Portas abertas: {open_ports}",
            "unexpected_ports": unexpected,
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity}) - Portas inesperadas: {unexpected}"
        print(f"  [{check_id}] {title}: {status}")

    def _get_uid_zero_accounts(self) -> List[str]:
        """Obtém contas com UID 0 (Linux real)."""
        accounts = []
        try:
            with open("/etc/passwd", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 3 and parts[2] == "0":
                        accounts.append(parts[0])
        except Exception:
            pass
        return accounts

    def _check_uid_zero_accounts(self, accounts: List[str], check_id: str, title: str,
                                  description: str, remediation: str, severity: str) -> None:
        """Verifica contas com UID 0."""
        unexpected = [a for a in accounts if a != "root"]
        passed = len(unexpected) == 0

        finding = {
            "check_id": check_id,
            "title": title,
            "description": description,
            "expected": "Apenas 'root'",
            "current": f"Contas UID 0: {accounts}",
            "unexpected_accounts": unexpected,
            "passed": passed,
            "severity": severity if not passed else "INFORMATIVA",
            "remediation": remediation if not passed else "Nenhuma ação necessária",
            "attack_vector": self._get_attack_vector(check_id),
            "business_impact": self._get_business_impact(check_id, severity)
        }
        self.findings.append(finding)
        status = "[OK] PASSOU" if passed else f"[FALHA] FALHOU ({severity}) - Contas extras: {unexpected}"
        print(f"  [{check_id}] {title}: {status}")

    def _get_attack_vector(self, check_id: str) -> str:
        """Retorna vetor de ataque para cada verificação."""
        vectors = {
            "CIS-1.1": "Leitura de enumerção de usuários válidos para ataques de força bruta direcionados",
            "CIS-1.2": "Acesso aos hashes de senha para ataques offline (rainbow tables, hashcat, John the Ripper)",
            "CIS-2.1": "Acesso direto como root via SSH - compromete total do servidor sem auditoria de quem acessou",
            "CIS-2.2": "Ataques de força bruta e credential stuffing contra contas com senhas fracas",
            "CIS-2.3": "Exploração de vulnerabilidades conhecidas do protocolo SSH v1 (MITM, replay attacks)",
            "CIS-2.4": "Acesso sem credenciais a contas mal configuradas - backdoor silencioso",
            "CIS-2.5": "Ataques de força bruta ilimitados - permite enumeração de credenciais válidas",
            "CIS-3.1": "Exposição de todos os serviços de rede a varreduras e exploração remota",
            "CIS-4.1": "Superfície de ataque expandida - bancos de dados e caches expostos diretamente à internet",
            "CIS-5.1": "Backdoor persistente - atacante mantém acesso root mesmo após troca de senha do root",
        }
        return vectors.get(check_id, "Vetor de ataque não especificado")

    def _get_business_impact(self, check_id: str, severity: str) -> str:
        """Retorna impacto no negócio para cada verificação."""
        impacts = {
            "CIS-1.1": "Vazamento de lista de usuários facilita ataques direcionados e engenharia social",
            "CIS-1.2": "Comprometimento total de credenciais - violação LGPD/GDPR, multas e dano reputacional",
            "CIS-2.1": "Perda de rastreabilidade (quem fez o quê), impossibilidade de auditoria, takeover silencioso",
            "CIS-2.2": "Credenciais fracas = porta de entrada garantida - ransomware, exfiltração de dados",
            "CIS-2.3": "Protocolo obsoleto com falhas conhecidas - não conformidade com PCI-DSS, ISO 27001",
            "CIS-2.4": "Acesso não autorizado sem deixar rastros em logs de autenticação",
            "CIS-2.5": "Aceleração de ataques de força bruta - tempo para quebrar senhas reduzido exponencialmente",
            "CIS-3.1": "Qualquer vulnerabilidade em qualquer serviço exposto = comprometimento do servidor",
            "CIS-4.1": "Bancos de dados expostos = roubo direto de dados sensíveis (clientes, financeiro, PII)",
            "CIS-5.1": "Persistência de ameaça - atacante mantém acesso root indefinidamente, difícil detecção",
        }
        return impacts.get(check_id, "Impacto no negócio não especificado")

    def _calculate_score(self) -> None:
        """Calcula score de segurança de 0 a 100."""
        if not self.findings:
            self.score = 100
            return

        # Pesos por severidade
        severity_weights = {
            "CRÍTICA": 15,
            "ALTA": 10,
            "MÉDIA": 5,
            "INFORMATIVA": 0
        }

        total_deduction = 0
        for finding in self.findings:
            if not finding["passed"]:
                severity = finding["severity"]
                total_deduction += severity_weights.get(severity, 0)

        self.score = max(0, 100 - total_deduction)

    def _generate_report_data(self) -> Dict[str, Any]:
        """Gera dados estruturados do relatório."""
        failed_checks = [f for f in self.findings if not f["passed"]]
        critical = len([f for f in failed_checks if f["severity"] == "CRÍTICA"])
        high = len([f for f in failed_checks if f["severity"] == "ALTA"])
        medium = len([f for f in failed_checks if f["severity"] == "MÉDIA"])

        # Determinar severidade geral
        if critical > 0:
            overall_severity = "CRÍTICA"
        elif high > 0:
            overall_severity = "ALTA"
        elif medium > 0:
            overall_severity = "MÉDIA"
        else:
            overall_severity = "BAIXA"

        return {
            "metadata": {
                "tool": "SentinelShield Enterprise - CIS Auditor",
                "version": "1.0.0",
                "timestamp": datetime.datetime.now().isoformat(),
                "mode": "SIMULAÇÃO" if self.simulate else "REAL",
                "os": f"{platform.system()} {platform.release()}",
                "hostname": socket.gethostname()
            },
            "summary": {
                "security_score": self.score,
                "overall_severity": overall_severity,
                "total_checks": len(self.findings),
                "passed": len([f for f in self.findings if f["passed"]]),
                "failed": len(failed_checks),
                "by_severity": {
                    "CRÍTICA": critical,
                    "ALTA": high,
                    "MÉDIA": medium,
                    "INFORMATIVA": len([f for f in failed_checks if f["severity"] == "INFORMATIVA"])
                }
            },
            "findings": self.findings
        }

    def _save_json_report(self, report_data: Dict[str, Any]) -> None:
        """Salva relatório JSON em reports/audit_report.json."""
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)

        filepath = reports_dir / "audit_report.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        print(f"[INFO] Relatório JSON salvo em: {filepath}")

    def _save_markdown_report(self, report_data: Dict[str, Any]) -> None:
        """Salva relatório executivo em Markdown."""
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)

        filepath = reports_dir / "RELATORIO_EXECUTIVO.md"
        meta = report_data["metadata"]
        summary = report_data["summary"]
        findings = report_data["findings"]

        # Cabeçalho
        md = f"""# RELATÓRIO EXECUTIVO DE AUDITORIA CIS BENCHMARK
**SentinelShield Enterprise v1.0.0**

---

## 📋 Informações da Auditoria

| Item | Detalhe |
|------|---------|
| **Data/Hora** | {meta['timestamp']} |
| **Modo** | {meta['mode']} |
| **Sistema Operacional** | {meta['os']} |
| **Hostname** | {meta['hostname']} |
| **Ferramenta** | {meta['tool']} |

---

## 🎯 Resumo Executivo

### Score de Segurança: **{summary['security_score']}/100**

### Severidade Geral: **{summary['overall_severity']}**

| Métrica | Valor |
|---------|-------|
| Total de Verificações | {summary['total_checks']} |
| ✅ Passaram | {summary['passed']} |
| ❌ Falharam | {summary['failed']} |
| 🔴 Críticas | {summary['by_severity']['CRÍTICA']} |
| 🟠 Altas | {summary['by_severity']['ALTA']} |
| 🟡 Médias | {summary['by_severity']['MÉDIA']} |

---

## 📊 Detalhamento dos Achados

"""

        # Agrupar por severidade
        severity_order = ["CRÍTICA", "ALTA", "MÉDIA", "INFORMATIVA"]
        severity_icons = {"CRÍTICA": "🔴", "ALTA": "🟠", "MÉDIA": "🟡", "INFORMATIVA": "🔵"}

        for severity in severity_order:
            sev_findings = [f for f in findings if f["severity"] == severity and not f["passed"]]
            if not sev_findings:
                continue

            md += f"\n### {severity_icons[severity]} Severidade: {severity} ({len(sev_findings)} achados)\n\n"

            for i, finding in enumerate(sev_findings, 1):
                md += f"""#### {i}. {finding['title']} (`{finding['check_id']}`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | {finding['description']} |
| **Esperado** | `{finding.get('expected', 'N/A')}` |
| **Atual** | `{finding.get('current', 'N/A')}` |
| **Severidade** | {finding['severity']} |
| **Vetor de Ataque** | {finding['attack_vector']} |
| **Impacto no Negócio** | {finding['business_impact']} |
| **Comando de Correção** | `{finding['remediation']}` |

---

"""

        # Adicionar verificações que passaram
        passed_findings = [f for f in findings if f["passed"]]
        if passed_findings:
            md += f"\n### ✅ Verificações Aprovadas ({len(passed_findings)})\n\n"
            for finding in passed_findings:
                md += f"- **{finding['check_id']}**: {finding['title']} - *Conforme esperado*\n"

        md += f"""

---

## 📌 Recomendações Prioritárias

1. **Imediato (Críticas)**: Corrigir todas as falhas CRÍTICAS - representam risco de comprometimento total
2. **Curto Prazo (Altas)**: Endereçar falhas ALTA nos próximos 7 dias - vetores de ataque ativos
3. **Médio Prazo (Médias)**: Planejar correção das falhas MÉDIA no próximo ciclo de manutenção
4. **Contínuo**: Implementar monitoramento contínuo e re-auditoria mensal

---

## 🔧 Próximos Passos

1. Executar script de blindagem: `scripts/harden_linux.sh --dry-run` (simulação) → `--apply` (aplicar)
2. Configurar monitoramento de logs com `src/incident_responder.py`
3. Agendar re-auditoria automática semanal
4. Integrar `reports/audit_report.json` com SIEM/dashboard corporativo

---

*Relatório gerado automaticamente pelo SentinelShield Enterprise*
*Para suporte técnico, consulte a documentação em README.md*
"""

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"[INFO] Relatório executivo salvo em: {filepath}")


def main():
    """Função principal - parseia argumentos e executa auditoria."""
    parser = argparse.ArgumentParser(
        description="SentinelShield Enterprise - Motor de Auditoria CIS Benchmark Linux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos de uso:
  python src/auditor.py --simulate     # Modo simulação (Windows/Linux, sem root)
  python src/auditor.py                # Auditoria real (Linux, recomenda-se root)
        """
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Executa em modo simulação com dados de servidor corporativo vulnerável (5 falhas reais)"
    )
    parser.add_argument(
        "--version",
        action="version",
        version="SentinelShield Enterprise Auditor 1.0.0"
    )

    args = parser.parse_args()

    auditor = CISAuditor(simulate=args.simulate)
    report = auditor.run_audit()

    print(f"\n{'='*60}")
    print(f"AUDITORIA CONCLUÍDA")
    print(f"{'='*60}")
    print(f"Score de Segurança: {report['summary']['security_score']}/100")
    print(f"Severidade Geral: {report['summary']['overall_severity']}")
    print(f"Verificações: {report['summary']['passed']} passaram, {report['summary']['failed']} falharam")
    print(f"\nRelatórios gerados em ./reports/")
    print(f"  - audit_report.json (dados estruturados)")
    print(f"  - RELATORIO_EXECUTIVO.md (relatório para diretoria)")


if __name__ == "__main__":
    main()