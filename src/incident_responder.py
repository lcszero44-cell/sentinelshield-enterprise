#!/usr/bin/env python3
"""
Motor de Detecção e Resposta a Incidentes (SOC) - SentinelShield Enterprise.

Este módulo analisa logs de autenticação SSH (auth.log) para detectar ataques
de força bruta (Brute Force) e gera scripts de bloqueio de firewall para
resposta automatizada.

Funcionalidades:
    - Parse de logs auth.log (formato padrão systemd/journald)
    - Detecção de IPs com 5+ falhas de autenticação (configurável)
    - Identificação de usuários alvo (root, admin, etc.)
    - Geração de relatório de alerta formatado no terminal
    - Geração de script firewall_blocklist.sh com comandos UFW/iptables

Uso:
    python src/incident_responder.py                    # Usa samples/auth.log padrão
    python src/incident_responder.py --log-file /var/log/auth.log  # Arquivo customizado
    python src/incident_responder.py --threshold 3      # Altera threshold de detecção
    python src/incident_responder.py --output reports/  # Diretório de saída customizado
"""

import os
import re
import argparse
import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any
from collections import defaultdict


class IncidentResponder:
    """Analisador de logs de autenticação para detecção de força bruta."""

    def __init__(
        self,
        log_file: str = "samples/auth.log",
        threshold: int = 5,
        output_dir: str = "reports"
    ):
        """
        Inicializa o respondente de incidentes.

        Args:
            log_file: Caminho para o arquivo de log de autenticação
            threshold: Número mínimo de falhas para considerar ataque (padrão: 5)
            output_dir: Diretório para relatórios de saída
        """
        self.log_file = Path(log_file)
        self.threshold = threshold
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

        # Padrões regex para parse do auth.log
        # Formato: 2024-11-20T08:15:22.123Z sshd[1245]: Failed password for root from 203.0.113.45 port 38291 ssh2
        self.failed_pattern = re.compile(
            r'(\d{4}-\d{2}-\d{2}T[\d:.]+Z).*?sshd\[\d+\]:\s+Failed\s+password\s+for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)'
        )
        # Formato alternativo: Invalid user
        self.invalid_user_pattern = re.compile(
            r'(\d{4}-\d{2}-\d{2}T[\d:.]+Z).*?sshd\[\d+\]:\s+Invalid\s+user\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)'
        )
        # Formato aceito (para estatísticas)
        self.accepted_pattern = re.compile(
            r'(\d{4}-\d{2}-\d{2}T[\d:.]+Z).*?sshd\[\d+\]:\s+Accepted\s+(?:password|publickey)\s+for\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)'
        )

        # Dados coletados
        self.failed_attempts: Dict[str, List[Dict]] = defaultdict(list)
        self.invalid_users: Dict[str, List[Dict]] = defaultdict(list)
        self.accepted_logins: Dict[str, List[Dict]] = defaultdict(list)
        self.targeted_users: Dict[str, int] = defaultdict(int)

    def analyze(self) -> Dict[str, Any]:
        """
        Executa análise completa do arquivo de log.

        Returns:
            Dicionário com resultados da análise
        """
        print(f"[INFO] Iniciando análise de incidentes - SOC SentinelShield")
        print(f"[INFO] Arquivo de log: {self.log_file}")
        print(f"[INFO] Threshold de detecção: {self.threshold} falhas")
        print(f"[INFO] Diretório de saída: {self.output_dir}")

        if not self.log_file.exists():
            raise FileNotFoundError(f"Arquivo de log não encontrado: {self.log_file}")

        self._parse_log_file()
        attackers = self._detect_attackers()
        self._display_alert(attackers)
        blocklist_script = self._generate_blocklist_script(attackers)
        self._save_blocklist_script(blocklist_script)

        return {
            "log_file": str(self.log_file),
            "threshold": self.threshold,
            "timestamp": datetime.datetime.now().isoformat(),
            "total_failed_attempts": sum(len(v) for v in self.failed_attempts.values()),
            "total_invalid_users": sum(len(v) for v in self.invalid_users.values()),
            "total_accepted_logins": sum(len(v) for v in self.accepted_logins.values()),
            "unique_attacker_ips": len(self.failed_attempts) + len(self.invalid_users),
            "detected_attackers": attackers,
            "targeted_users": dict(self.targeted_users),
            "blocklist_script": str(self.output_dir / "firewall_blocklist.sh")
        }

    def _parse_log_file(self) -> None:
        """Parseia o arquivo de log linha por linha."""
        print(f"[INFO] Processando log...")

        with open(self.log_file, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue

                # Tentar padrão de falha de senha
                match = self.failed_pattern.search(line)
                if match:
                    timestamp, user, ip = match.groups()
                    self.failed_attempts[ip].append({
                        "timestamp": timestamp,
                        "user": user,
                        "line": line_num
                    })
                    self.targeted_users[user] += 1
                    continue

                # Tentar padrão de usuário inválido
                match = self.invalid_user_pattern.search(line)
                if match:
                    timestamp, user, ip = match.groups()
                    self.invalid_users[ip].append({
                        "timestamp": timestamp,
                        "user": user,
                        "line": line_num
                    })
                    self.targeted_users[user] += 1
                    continue

                # Tentar padrão de login aceito
                match = self.accepted_pattern.search(line)
                if match:
                    timestamp, user, ip = match.groups()
                    self.accepted_logins[ip].append({
                        "timestamp": timestamp,
                        "user": user,
                        "line": line_num
                    })

        print(f"[INFO] Parse concluído: {len(self.failed_attempts)} IPs com falhas, "
              f"{len(self.invalid_users)} IPs com usuários inválidos, "
              f"{len(self.accepted_logins)} IPs com logins bem-sucedidos")

    def _detect_attackers(self) -> List[Dict[str, Any]]:
        """
        Detecta IPs atacantes baseados no threshold.

        Returns:
            Lista de dicionários com informações dos atacantes detectados
        """
        attackers = []

        # Combinar falhas de senha e usuários inválidos por IP
        all_failures = defaultdict(list)
        for ip, attempts in self.failed_attempts.items():
            all_failures[ip].extend([{**a, "type": "failed_password"} for a in attempts])
        for ip, attempts in self.invalid_users.items():
            all_failures[ip].extend([{**a, "type": "invalid_user"} for a in attempts])

        for ip, attempts in all_failures.items():
            total_failures = len(attempts)
            if total_failures >= self.threshold:
                # Agrupar por usuário alvo
                users_targeted = defaultdict(int)
                for attempt in attempts:
                    users_targeted[attempt["user"]] += 1

                # Determinar primeiro e último tentativo
                timestamps = [a["timestamp"] for a in attempts]
                first_attempt = min(timestamps)
                last_attempt = max(timestamps)

                # Classificar severidade
                if total_failures >= 20:
                    severity = "CRÍTICA"
                elif total_failures >= 10:
                    severity = "ALTA"
                else:
                    severity = "MÉDIA"

                attacker = {
                    "ip": ip,
                    "total_failures": total_failures,
                    "users_targeted": dict(users_targeted),
                    "first_attempt": first_attempt,
                    "last_attempt": last_attempt,
                    "severity": severity,
                    "attack_types": list(set(a["type"] for a in attempts))
                }
                attackers.append(attacker)

        # Ordenar por severidade e número de falhas
        severity_order = {"CRÍTICA": 0, "ALTA": 1, "MÉDIA": 2}
        attackers.sort(key=lambda x: (severity_order.get(x["severity"], 3), -x["total_failures"]))

        return attackers

    def _display_alert(self, attackers: List[Dict[str, Any]]) -> None:
        """Exibe alerta formatado no terminal."""
        print(f"\n{'='*70}")
        print(f"{'[ALERTA] ALERTA DE SEGURANCA - SENTINELSHIELD SOC':^70}")
        print(f"{'='*70}")

        if not attackers:
            print(f"\n[OK] Nenhum ataque de forca bruta detectado (threshold: {self.threshold})")
            print(f"{'='*70}\n")
            return

        print(f"\n[!!] ATAQUES DETECTADOS: {len(attackers)} IP(s) malicioso(s)")
        print(f"{'='*70}")

        for i, attacker in enumerate(attackers, 1):
            severity_icon = {"CRÍTICA": "[!!]", "ALTA": "[!]", "MÉDIA": "[!]"}.get(attacker["severity"], "[?]")

            print(f"\n{severity_icon} ATACANTE #{i} - Severidade: {attacker['severity']}")
            print(f"{'-'*50}")
            print(f"  IP Origem:           {attacker['ip']}")
            print(f"  Total de Falhas:     {attacker['total_failures']}")
            print(f"  Primeiro Tentativo:  {attacker['first_attempt']}")
            print(f"  Último Tentativo:    {attacker['last_attempt']}")
            print(f"  Tipos de Ataque:     {', '.join(attacker['attack_types'])}")
            print(f"  Usuários Alvo:")

            for user, count in attacker["users_targeted"].items():
                print(f"    - {user}: {count} tentativa(s)")

            # Verificar se algum login bem-sucedido veio deste IP (credential stuffing bem-sucedido)
            if attacker["ip"] in self.accepted_logins:
                successful = self.accepted_logins[attacker["ip"]]
                print(f"  [AVISO] LOGINS BEM-SUCEDIDOS DETECTADOS DO MESMO IP:")
                for s in successful:
                    print(f"    - Usuario: {s['user']} as {s['timestamp']}")

        print(f"\n{'='*70}")
        print(f"[RECOMENDACAO] Bloquear IPs no firewall")
        print(f"[INFO] Script de bloqueio gerado em: {self.output_dir}/firewall_blocklist.sh")
        print(f"{'='*70}\n")

    def _generate_blocklist_script(self, attackers: List[Dict[str, Any]]) -> str:
        """Gera script de bloqueio para firewall (UFW e iptables)."""
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        script = f"""#!/usr/bin/env bash
# =============================================================================
# SentinelShield Enterprise - Firewall Blocklist Script
# =============================================================================
# Gerado automaticamente em: {timestamp}
# Detectado pelo: Incident Responder (SOC)
# Log analisado: {self.log_file}
# Threshold: {self.threshold} falhas de autenticação
#
# ATENÇÃO: Revise antes de executar! Execute com sudo/root.
# =============================================================================

set -euo pipefail

echo "[INFO] Aplicando bloqueios de IPs maliciosos detectados pelo SentinelShield..."
echo "[INFO] Total de IPs a bloquear: {len(attackers)}"
echo

"""

        if not attackers:
            script += """# Nenhum atacante detectado - nenhum bloqueio necessário
echo "[INFO] Nenhum IP para bloquear."
exit 0
"""
            return script

        # Comandos UFW
        script += "# --- BLOQUEIO VIA UFW (Recomendado para Ubuntu/Debian) ---\n"
        script += "if command -v ufw &> /dev/null; then\n"
        script += "    echo \"[INFO] UFW detectado - aplicando regras...\"\n"
        for attacker in attackers:
            ip = attacker["ip"]
            failures = attacker["total_failures"]
            severity = attacker["severity"]
            users = ", ".join(f"{u}({c})" for u, c in attacker["users_targeted"].items())
            script += f"    # IP: {ip} | Falhas: {failures} | Severidade: {severity} | Usuários: {users}\n"
            script += f"    ufw deny from {ip} to any comment \"SentinelShield: Brute force ({failures} falhas, {severity})\"\n"
        script += "    echo \"[SUCESSO] Regras UFW aplicadas.\"\n"
        script += "else\n"
        script += "    echo \"[AVISO] UFW não encontrado - pulando para iptables.\"\n"
        script += "fi\n\n"

        # Comandos iptables (fallback)
        script += "# --- BLOQUEIO VIA IPTABLES (Fallback universal) ---\n"
        script += "echo \"[INFO] Aplicando regras iptables...\"\n"
        for attacker in attackers:
            ip = attacker["ip"]
            failures = attacker["total_failures"]
            severity = attacker["severity"]
            script += f"# IP: {ip} | Falhas: {failures} | Severidade: {severity}\n"
            script += f"iptables -A INPUT -s {ip} -j DROP -m comment --comment \"SentinelShield: Brute force ({failures} falhas, {severity})\"\n"
        script += "\n"

        # Salvar regras iptables (persistência)
        script += "# --- PERSISTÊNCIA DAS REGRAS ---\n"
        script += "echo \"[INFO] Salvando regras iptables para persistência...\"\n"
        script += "if command -v netfilter-persistent &> /dev/null; then\n"
        script += "    netfilter-persistent save\n"
        script += "elif command -v iptables-save &> /dev/null; then\n"
        script += "    iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null\n"
        script += "fi\n\n"

        # Verificação
        script += "# --- VERIFICAÇÃO ---\n"
        script += "echo\n"
        script += "echo \"[INFO] Verificando regras aplicadas:\"\n"
        script += "if command -v ufw &> /dev/null; then\n"
        script += "    ufw status numbered | grep -E \"DENY.*SentinelShield\"\n"
        script += "fi\n"
        script += "iptables -L INPUT -n --line-numbers | grep -E \"DROP.*SentinelShield\"\n\n"

        script += f"echo \"[SUCESSO] Bloqueio concluído! {len(attackers)} IP(s) bloqueado(s).\"\n"
        script += "echo \"[INFO] Log de auditoria: /var/log/sentinelshield_blocklist.log\"\n"
        script += f"echo \"{timestamp} - Blocked {len(attackers)} IPs via SentinelShield\" >> /var/log/sentinelshield_blocklist.log\n"

        return script

    def _save_blocklist_script(self, script_content: str) -> None:
        """Salva o script de bloqueio no diretório de relatórios."""
        output_file = self.output_dir / "firewall_blocklist.sh"
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(script_content)

        # Tornar executável (no Linux)
        try:
            os.chmod(output_file, 0o755)
        except Exception:
            pass

        print(f"[INFO] Script de bloqueio salvo em: {output_file}")
        print(f"[INFO] Para aplicar: sudo bash {output_file}")


def main():
    """Função principal - parseia argumentos e executa análise."""
    parser = argparse.ArgumentParser(
        description="SentinelShield Enterprise - Motor de Detecção e Resposta a Incidentes (SOC)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos de uso:
  python src/incident_responder.py                                    # Usa samples/auth.log padrão
  python src/incident_responder.py --log-file /var/log/auth.log      # Log customizado
  python src/incident_responder.py --threshold 3                     # Threshold mais sensível
  python src/incident_responder.py --output /tmp/reports             # Diretório customizado
        """
    )
    parser.add_argument(
        "--log-file",
        default="samples/auth.log",
        help="Caminho para o arquivo de log de autenticação (padrão: samples/auth.log)"
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Número mínimo de falhas para considerar ataque (padrão: 5)"
    )
    parser.add_argument(
        "--output",
        default="reports",
        help="Diretório para relatórios de saída (padrão: reports)"
    )
    parser.add_argument(
        "--version",
        action="version",
        version="SentinelShield Enterprise Incident Responder 1.0.0"
    )

    args = parser.parse_args()

    try:
        responder = IncidentResponder(
            log_file=args.log_file,
            threshold=args.threshold,
            output_dir=args.output
        )
        result = responder.analyze()

        print(f"\n[OK] Analise concluida com sucesso!")
        print(f"   IPs analisados: {result['unique_attacker_ips']}")
        print(f"   Atacantes detectados: {len(result['detected_attackers'])}")
        print(f"   Script de bloqueio: {result['blocklist_script']}")

    except FileNotFoundError as e:
        print(f"[ERRO] {e}")
        exit(1)
    except Exception as e:
        print(f"[ERRO] ERRO INESPERADO: {e}")
        exit(1)


if __name__ == "__main__":
    main()