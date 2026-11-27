#!/usr/bin/env bash
# =============================================================================
# SentinelShield Enterprise - Firewall Blocklist Script
# =============================================================================
# Gerado automaticamente em: 2026-11-27 16:18:41
# Detectado pelo: Incident Responder (SOC)
# Log analisado: samples\auth.log
# Threshold: 5 falhas de autenticação
#
# ATENÇÃO: Revise antes de executar! Execute com sudo/root.
# =============================================================================

set -euo pipefail

echo "[INFO] Aplicando bloqueios de IPs maliciosos detectados pelo SentinelShield..."
echo "[INFO] Total de IPs a bloquear: 2"
echo

# --- BLOQUEIO VIA UFW (Recomendado para Ubuntu/Debian) ---
if command -v ufw &> /dev/null; then
    echo "[INFO] UFW detectado - aplicando regras..."
    # IP: 203.0.113.45 | Falhas: 10 | Severidade: ALTA | Usuários: root(10)
    ufw deny from 203.0.113.45 to any comment "SentinelShield: Brute force (10 falhas, ALTA)"
    # IP: 198.51.100.78 | Falhas: 10 | Severidade: ALTA | Usuários: admin(10)
    ufw deny from 198.51.100.78 to any comment "SentinelShield: Brute force (10 falhas, ALTA)"
    echo "[SUCESSO] Regras UFW aplicadas."
else
    echo "[AVISO] UFW não encontrado - pulando para iptables."
fi

# --- BLOQUEIO VIA IPTABLES (Fallback universal) ---
echo "[INFO] Aplicando regras iptables..."
# IP: 203.0.113.45 | Falhas: 10 | Severidade: ALTA
iptables -A INPUT -s 203.0.113.45 -j DROP -m comment --comment "SentinelShield: Brute force (10 falhas, ALTA)"
# IP: 198.51.100.78 | Falhas: 10 | Severidade: ALTA
iptables -A INPUT -s 198.51.100.78 -j DROP -m comment --comment "SentinelShield: Brute force (10 falhas, ALTA)"

# --- PERSISTÊNCIA DAS REGRAS ---
echo "[INFO] Salvando regras iptables para persistência..."
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save
elif command -v iptables-save &> /dev/null; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || iptables-save > /etc/sysconfig/iptables 2>/dev/null
fi

# --- VERIFICAÇÃO ---
echo
echo "[INFO] Verificando regras aplicadas:"
if command -v ufw &> /dev/null; then
    ufw status numbered | grep -E "DENY.*SentinelShield"
fi
iptables -L INPUT -n --line-numbers | grep -E "DROP.*SentinelShield"

echo "[SUCESSO] Bloqueio concluído! 2 IP(s) bloqueado(s)."
echo "[INFO] Log de auditoria: /var/log/sentinelshield_blocklist.log"
echo "2026-11-27 16:18:41 - Blocked 2 IPs via SentinelShield" >> /var/log/sentinelshield_blocklist.log
