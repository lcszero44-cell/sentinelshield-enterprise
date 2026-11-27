#!/usr/bin/env bash
# =============================================================================
# SentinelShield Enterprise - Script de Blindagem Automatizada (Hardening)
# =============================================================================
# Descrição: Aplica configurações de hardening CIS Benchmark em servidores Linux
# Autor: SentinelShield Team
# Versão: 1.0.0
# Licença: MIT
#
# Uso:
#   ./harden_linux.sh --dry-run    # Simula alterações sem aplicá-las
#   ./harden_linux.sh --apply      # Aplica alterações (requer root)
#
# Funcionalidades:
#   1. Endurecimento do sshd_config
#   2. Ativação e configuração do UFW (firewall)
#   3. Proteção de rede via sysctl (anti-SYN flood, anti-IP spoofing, ICMP redirect)
#   4. Ajuste de permissões em /etc/shadow e /etc/passwd
#   5. Backup automático com timestamp antes de qualquer alteração
# =============================================================================

set -euo pipefail

# -----------------------------------------------------------------------------
# CONFIGURAÇÕES E CONSTANTES
# -----------------------------------------------------------------------------
readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
readonly BACKUP_DIR="/var/backups/sentinelshield"
readonly TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
readonly BACKUP_PREFIX="sentinelshield_backup_${TIMESTAMP}"

# Cores para output
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m' # No Color

# Flags de execução
DRY_RUN=false
APPLY=false

# Contadores
CHANGES_PLANNED=0
CHANGES_APPLIED=0
ERRORS=0

# -----------------------------------------------------------------------------
# FUNÇÕES AUXILIARES
# -----------------------------------------------------------------------------

log_info() {
    echo -e "${BLUE}[INFO]${NC} $*"
}

log_success() {
    echo -e "${GREEN}[SUCESSO]${NC} $*"
}

log_warning() {
    echo -e "${YELLOW}[AVISO]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERRO]${NC} $*" >&2
    ((ERRORS++))
}

log_action() {
    echo -e "${CYAN}[AÇÃO]${NC} $*"
}

log_dryrun() {
    echo -e "${YELLOW}[DRY-RUN]${NC} $*"
}

print_header() {
    echo -e "${BOLD}${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════════════════════╗"
    echo "║       SentinelShield Enterprise - Blindagem Automatizada Linux             ║"
    echo "║                         Hardening CIS Benchmark                             ║"
    echo "╚══════════════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_usage() {
    cat << EOF
Uso: $SCRIPT_NAME [OPÇÕES]

Opções:
  --dry-run    Simula as alterações que seriam feitas sem modificar o sistema
  --apply      Aplica as alterações de hardening (REQUER ROOT)
  -h, --help   Exibe esta ajuda

Exemplos:
  $SCRIPT_NAME --dry-run    # Ver o que seria alterado
  sudo $SCRIPT_NAME --apply # Aplicar hardening (com backup automático)

⚠️  IMPORTANTE:
  - O modo --apply REQUIERE privilégios de root (sudo)
  - Backups automáticos são criados em $BACKUP_DIR/
  - Recomenda-se testar com --dry-run primeiro
  - Este script é idempotente: pode ser executado múltiplas vezes

EOF
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "Este modo requer privilégios de root. Use: sudo $SCRIPT_NAME --apply"
        exit 1
    fi
}

check_linux() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        log_error "Este script só funciona em sistemas Linux"
        exit 1
    fi
}

create_backup_dir() {
    if [[ ! -d "$BACKUP_DIR" ]]; then
        log_action "Criando diretório de backup: $BACKUP_DIR"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "mkdir -p $BACKUP_DIR"
        else
            mkdir -p "$BACKUP_DIR"
            chmod 700 "$BACKUP_DIR"
        fi
    fi
}

backup_file() {
    local file="$1"
    local backup_name="${BACKUP_PREFIX}_$(basename "$file")_$(echo "$file" | sed 's|/|_|g')"
    local backup_path="$BACKUP_DIR/$backup_name"

    if [[ -f "$file" ]]; then
        log_action "Backup: $file → $backup_path"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "cp -p $file $backup_path"
        else
            cp -p "$file" "$backup_path"
            log_success "Backup criado: $backup_path"
        fi
    else
        log_warning "Arquivo não encontrado para backup: $file"
    fi
}

# -----------------------------------------------------------------------------
# MÓDULOS DE HARDENING
# -----------------------------------------------------------------------------

harden_ssh() {
    log_info "═══ MÓDULO 1: Endurecimento do SSH (sshd_config) ═══"
    local sshd_config="/etc/ssh/sshd_config"
    local changes=0

    if [[ ! -f "$sshd_config" ]]; then
        log_warning "Arquivo $sshd_config não encontrado, pulando..."
        return 0
    fi

    backup_file "$sshd_config"

    # Configurações desejadas (chave=valor)
    declare -A ssh_settings=(
        ["PermitRootLogin"]="no"
        ["PasswordAuthentication"]="no"
        ["PermitEmptyPasswords"]="no"
        ["PubkeyAuthentication"]="yes"
        ["Protocol"]="2"
        ["MaxAuthTries"]="3"
        ["LoginGraceTime"]="60"
        ["MaxSessions"]="4"
        ["X11Forwarding"]="no"
        ["AllowAgentForwarding"]="no"
        ["AllowTcpForwarding"]="no"
        ["PermitTunnel"]="no"
        ["ClientAliveInterval"]="300"
        ["ClientAliveCountMax"]="2"
        ["Banner"]="/etc/issue.net"
    )

    for key in "${!ssh_settings[@]}"; do
        local expected="${ssh_settings[$key]}"
        local current=""

        # Buscar valor atual (ignora comentários)
        if grep -qE "^[[:space:]]*${key}[[:space:]]+" "$sshd_config"; then
            current=$(grep -E "^[[:space:]]*${key}[[:space:]]+" "$sshd_config" | head -1 | awk '{print $2}')
        fi

        if [[ "$current" != "$expected" ]]; then
            ((CHANGES_PLANNED++))
            ((changes++))
            if [[ "$DRY_RUN" == "true" ]]; then
                log_dryrun "SSH: $key = $current → $expected"
                log_dryrun "  Comando: sed -i 's/^${key}.*/${key} ${expected}/' $sshd_config"
            else
                log_action "SSH: Alterando $key = $current → $expected"
                sed -i "s/^${key}.*/${key} ${expected}/" "$sshd_config"
                # Se não existia, adicionar
                if ! grep -qE "^[[:space:]]*${key}[[:space:]]+" "$sshd_config"; then
                    echo "${key} ${expected}" >> "$sshd_config"
                fi
                ((CHANGES_APPLIED++))
            fi
        else
            log_info "SSH: $key já está correto ($current)"
        fi
    done

    # Validar configuração SSH
    if [[ "$DRY_RUN" == "false" && $changes -gt 0 ]]; then
        log_action "Validando configuração SSH..."
        if sshd -t 2>/dev/null; then
            log_success "Configuração SSH válida"
            log_action "Recarregando SSH..."
            systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null
            log_success "SSH recarregado com sucesso"
        else
            log_error "Configuração SSH inválida! Verifique $sshd_config"
            ((ERRORS++))
        fi
    fi

    log_info "SSH: $changes alterações planejadas"
}

harden_firewall() {
    log_info "═══ MÓDULO 2: Configuração do Firewall (UFW) ═══"
    local changes=0

    # Verificar se UFW está instalado
    if ! command -v ufw &> /dev/null; then
        log_warning "UFW não instalado. Instalando..."
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "apt-get update && apt-get install -y ufw"
        else
            apt-get update && apt-get install -y ufw
        fi
    fi

    # Verificar status atual
    local ufw_status
    ufw_status=$(ufw status verbose 2>/dev/null | head -1 || echo "inactive")

    if [[ "$ufw_status" != *"active"* && "$ufw_status" != *"ativo"* ]]; then
        ((CHANGES_PLANNED++))
        ((changes++))
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "FIREWALL: Ativando UFW com política padrão deny incoming"
            log_dryrun "  ufw default deny incoming"
            log_dryrun "  ufw default allow outgoing"
            log_dryrun "  ufw allow 22/tcp   # SSH"
            log_dryrun "  ufw allow 80/tcp   # HTTP"
            log_dryrun "  ufw allow 443/tcp  # HTTPS"
            log_dryrun "  ufw enable"
        else
            log_action "FIREWALL: Configurando UFW..."
            ufw default deny incoming
            ufw default allow outgoing
            ufw allow 22/tcp comment "SSH"
            ufw allow 80/tcp comment "HTTP"
            ufw allow 443/tcp comment "HTTPS"
            echo "y" | ufw enable
            log_success "UFW ativado e configurado"
            ((CHANGES_APPLIED++))
        fi
    else
        log_info "FIREWALL: UFW já está ativo"
        # Verificar regras essenciais
        for port in 22 80 443; do
            if ! ufw status | grep -q "$port/tcp"; then
                ((CHANGES_PLANNED++))
                ((changes++))
                if [[ "$DRY_RUN" == "true" ]]; then
                    log_dryrun "FIREWALL: Adicionando regra allow $port/tcp"
                else
                    log_action "FIREWALL: Adicionando regra allow $port/tcp"
                    ufw allow "$port/tcp"
                    ((CHANGES_APPLIED++))
                fi
            fi
        done
    fi

    log_info "Firewall: $changes alterações planejadas"
}

harden_sysctl() {
    log_info "═══ MÓDULO 3: Proteção de Rede (sysctl) ═══"
    local sysctl_conf="/etc/sysctl.d/99-sentinelshield-hardening.conf"
    local changes=0

    backup_file "$sysctl_conf"

    # Configurações de hardening de rede
    declare -A sysctl_settings=(
        # Proteção contra SYN Flood
        ["net.ipv4.tcp_syncookies"]="1"
        ["net.ipv4.tcp_synack_retries"]="2"
        ["net.ipv4.tcp_syn_retries"]="5"
        ["net.ipv4.tcp_max_syn_backlog"]="4096"

        # Anti-IP Spoofing
        ["net.ipv4.conf.all.rp_filter"]="1"
        ["net.ipv4.conf.default.rp_filter"]="1"
        ["net.ipv4.conf.all.log_martians"]="1"
        ["net.ipv4.conf.default.log_martians"]="1"

        # Bloquear ICMP Redirect (prevenção de MITM)
        ["net.ipv4.conf.all.accept_redirects"]="0"
        ["net.ipv4.conf.default.accept_redirects"]="0"
        ["net.ipv4.conf.all.secure_redirects"]="0"
        ["net.ipv4.conf.default.secure_redirects"]="0"
        ["net.ipv4.conf.all.send_redirects"]="0"
        ["net.ipv4.conf.default.send_redirects"]="0"

        # Ignorar ICMP Echo (ping) - opcional, comentado por padrão
        # ["net.ipv4.icmp_echo_ignore_all"]="1"

        # Ignorar ICMP Broadcast (Smurf attack)
        ["net.ipv4.icmp_echo_ignore_broadcasts"]="1"

        # Não aceitar Source Routing
        ["net.ipv4.conf.all.accept_source_route"]="0"
        ["net.ipv4.conf.default.accept_source_route"]="0"

        # IPv6 - mesmas proteções
        ["net.ipv6.conf.all.accept_redirects"]="0"
        ["net.ipv6.conf.default.accept_redirects"]="0"
        ["net.ipv6.conf.all.accept_source_route"]="0"
        ["net.ipv6.conf.default.accept_source_route"]="0"
    )

    # Construir conteúdo do arquivo
    local content="# SentinelShield Enterprise - Hardening de Rede CIS Benchmark
# Gerado automaticamente em $(date)
# Não edite manualmente - use scripts/harden_linux.sh

"

    for key in "${!sysctl_settings[@]}"; do
        local expected="${sysctl_settings[$key]}"
        local current=""
        current=$(sysctl -n "$key" 2>/dev/null || echo "N/A")

        content+="${key} = ${expected}\n"

        if [[ "$current" != "$expected" ]]; then
            ((CHANGES_PLANNED++))
            ((changes++))
            if [[ "$DRY_RUN" == "true" ]]; then
                log_dryrun "SYSCTL: $key = $current → $expected"
            else
                log_action "SYSCTL: Aplicando $key = $expected"
            fi
        fi
    done

    if [[ "$DRY_RUN" == "true" ]]; then
        log_dryrun "SYSCTL: Salvando configuração em $sysctl_conf"
        log_dryrun "  sysctl --system  # Para aplicar imediatamente"
    else
        echo -e "$content" > "$sysctl_conf"
        log_action "Aplicando configurações sysctl..."
        sysctl --system >/dev/null 2>&1
        log_success "Configurações de rede aplicadas"
        ((CHANGES_APPLIED += changes))
    fi

    log_info "Sysctl: $changes alterações planejadas"
}

harden_file_permissions() {
    log_info "═══ MÓDULO 4: Permissões de Arquivos Críticos ═══"
    local changes=0

    # /etc/passwd - deve ser 644
    local passwd_perms
    passwd_perms=$(stat -c "%a" /etc/passwd 2>/dev/null || echo "N/A")
    if [[ "$passwd_perms" != "644" ]]; then
        ((CHANGES_PLANNED++))
        ((changes++))
        backup_file "/etc/passwd"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "PERMS: /etc/passwd = $passwd_perms → 644"
            log_dryrun "  chmod 644 /etc/passwd"
        else
            log_action "PERMS: Corrigindo /etc/passwd para 644"
            chmod 644 /etc/passwd
            ((CHANGES_APPLIED++))
        fi
    else
        log_info "PERMS: /etc/passwd já está correto (644)"
    fi

    # /etc/shadow - deve ser 600 ou 640
    local shadow_perms
    shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null || echo "N/A")
    if [[ "$shadow_perms" != "600" && "$shadow_perms" != "640" ]]; then
        ((CHANGES_PLANNED++))
        ((changes++))
        backup_file "/etc/shadow"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "PERMS: /etc/shadow = $shadow_perms → 600"
            log_dryrun "  chmod 600 /etc/shadow"
        else
            log_action "PERMS: Corrigindo /etc/shadow para 600"
            chmod 600 /etc/shadow
            ((CHANGES_APPLIED++))
        fi
    else
        log_info "PERMS: /etc/shadow já está correto ($shadow_perms)"
    fi

    # /etc/group - deve ser 644
    local group_perms
    group_perms=$(stat -c "%a" /etc/group 2>/dev/null || echo "N/A")
    if [[ "$group_perms" != "644" ]]; then
        ((CHANGES_PLANNED++))
        ((changes++))
        backup_file "/etc/group"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "PERMS: /etc/group = $group_perms → 644"
            log_dryrun "  chmod 644 /etc/group"
        else
            log_action "PERMS: Corrigindo /etc/group para 644"
            chmod 644 /etc/group
            ((CHANGES_APPLIED++))
        fi
    else
        log_info "PERMS: /etc/group já está correto (644)"
    fi

    # /etc/gshadow - deve ser 600
    local gshadow_perms
    gshadow_perms=$(stat -c "%a" /etc/gshadow 2>/dev/null || echo "N/A")
    if [[ "$gshadow_perms" != "600" ]]; then
        ((CHANGES_PLANNED++))
        ((changes++))
        backup_file "/etc/gshadow"
        if [[ "$DRY_RUN" == "true" ]]; then
            log_dryrun "PERMS: /etc/gshadow = $gshadow_perms → 600"
            log_dryrun "  chmod 600 /etc/gshadow"
        else
            log_action "PERMS: Corrigindo /etc/gshadow para 600"
            chmod 600 /etc/gshadow
            ((CHANGES_APPLIED++))
        fi
    else
        log_info "PERMS: /etc/gshadow já está correto (600)"
    fi

    log_info "Permissões: $changes alterações planejadas"
}

# -----------------------------------------------------------------------------
# FUNÇÃO PRINCIPAL
# -----------------------------------------------------------------------------

main() {
    print_header

    # Parse de argumentos
    if [[ $# -eq 0 ]]; then
        print_usage
        exit 0
    fi

    while [[ $# -gt 0 ]]; do
        case $1 in
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --apply)
                APPLY=true
                shift
                ;;
            -h|--help)
                print_usage
                exit 0
                ;;
            *)
                log_error "Opção desconhecida: $1"
                print_usage
                exit 1
                ;;
        esac
    done

    # Validações
    check_linux

    if [[ "$APPLY" == "true" ]]; then
        check_root
        create_backup_dir
        log_warning "MODO APLICAR ATIVO - Alterações serão feitas no sistema!"
        log_info "Backups serão salvos em: $BACKUP_DIR/"
        sleep 2
    elif [[ "$DRY_RUN" == "true" ]]; then
        log_info "MODO SIMULAÇÃO (DRY-RUN) - Nenhuma alteração será feita"
    else
        log_error "Nenhum modo selecionado. Use --dry-run ou --apply"
        print_usage
        exit 1
    fi

    echo
    log_info "Iniciando hardening CIS Benchmark..."
    echo

    # Executar módulos
    harden_ssh
    echo
    harden_firewall
    echo
    harden_sysctl
    echo
    harden_file_permissions
    echo

    # Resumo final
    echo -e "${BOLD}${BLUE}═══════════════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}RESUMO DA EXECUÇÃO${NC}"
    echo -e "${BOLD}${BLUE}═══════════════════════════════════════════════════════════════════════════${NC}"
    echo -e "  Modo:                $( [[ "$DRY_RUN" == "true" ]] && echo -e "${YELLOW}SIMULAÇÃO (DRY-RUN)${NC}" || echo -e "${GREEN}APLICAR${NC}" )"
    echo -e "  Alterações planejadas: ${CHANGES_PLANNED}"
    echo -e "  Alterações aplicadas:  ${CHANGES_APPLIED}"
    echo -e "  Erros:                ${ERRORS}"

    if [[ "$DRY_RUN" == "true" && $CHANGES_PLANNED -gt 0 ]]; then
        echo
        log_info "Para aplicar estas alterações, execute:"
        echo -e "  ${BOLD}sudo $SCRIPT_NAME --apply${NC}"
    elif [[ "$APPLY" == "true" && $CHANGES_APPLIED -gt 0 ]]; then
        echo
        log_success "Hardening aplicado com sucesso!"
        log_info "Backups disponíveis em: $BACKUP_DIR/"
        log_warning "Recomenda-se reiniciar o servidor para garantir todas as configurações"
    elif [[ $CHANGES_PLANNED -eq 0 ]]; then
        echo
        log_success "Sistema já está em conformidade com as políticas de hardening!"
    fi

    if [[ $ERRORS -gt 0 ]]; then
        log_error "Houve $ERRORS erro(s) durante a execução. Verifique os logs acima."
        exit 1
    fi
}

# Executar apenas se chamado diretamente
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi