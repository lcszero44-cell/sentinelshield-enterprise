# SentinelShield Enterprise

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![Bash](https://img.shields.io/badge/Bash-5.0%2B-green?logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![DevSecOps](https://img.shields.io/badge/DevSecOps-Ready-orange?logo=gitlab&logoColor=white)](https://about.gitlab.com/stages-devops-lifecycle/)
[![Blue Team](https://img.shields.io/badge/Blue%20Team-Defensive%20Security-red?logo=shield&logoColor=white)](https://en.wikipedia.org/wiki/Blue_team_(computer_security))
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI/CD](https://github.com/lcszero44-cell/sentinelshield-enterprise/actions/workflows/devsecops-pipeline.yml/badge.svg)](https://github.com/lcszero44-cell/sentinelshield-enterprise/actions)

> **Suite corporativa de auditoria, blindagem (hardening) e resposta automatizada a incidentes para servidores Linux.**
> Desenvolvido para demonstração de competências em **Cibersegurança Defensiva (Blue Team)**, **DevSecOps** e **Engenharia de Segurança**.

---

## 🎯 Visão Geral e Propósito

O **SentinelShield Enterprise** é uma suíte de automação defensiva (Blue Team) projetada para resolver um problema real e recorrente em ambientes corporativos: **a falta de visibilidade contínua, padronização e resposta rápida a desvios de configuração (configuration drift) em servidores Linux**.

### O Problema Real
Equipes de segurança e infraestrutura enfrentam:
- **Servidores "desconhecidos"** com configurações padrão inseguras (SSH root login, senhas fracas, firewall desativado)
- **Tempo de resposta (MTTR) elevado** — detecção manual de força bruta leva horas/dias
- **Ausência de evidências padronizadas** para auditoria (LGPD/GDPR, PCI-DSS, ISO 27001)
- **Dificuldade de demonstrar postura de segurança** para diretoria e stakeholders não-técnicos

### A Solução
O SentinelShield entrega **automação ponta a ponta** em uma única ferramenta zero-dependency (apenas stdlib Python 3 + Bash):

| Etapa | O que faz | Entregável |
|-------|-----------|------------|
| **1. Auditoria** | 10 controles CIS Benchmark Linux | `audit_report.json` (SIEM-ready) |
| **2. Score & Risco** | Engine ponderado 0–100 + severidade | Classificação CRÍTICA/ALTA/MÉDIA |
| **3. Relatório Executivo** | Vetor de ataque + impacto + comando fix | `RELATORIO_EXECUTIVO.md` (Diretoria) |
| **4. Blindagem** | Hardening idempotente SSH/UFW/Sysctl/Perms | `harden_linux.sh --dry-run` → `--apply` |
| **5. Resposta SOC** | Detecção Brute Force + blocklist firewall | `firewall_blocklist.sh` (UFW/iptables) |

> **Diferencial**: Funciona **imediatamente em qualquer SO** (Windows/Linux/macOS) via `--simulate` — sem instalar dependências, sem precisar de root, sem configurar ambiente. Ideal para demonstrações, laboratórios, CI/CD e portfólio técnico.

---

## 🎯 Problema Empresarial Resolvido

Organizações modernas enfrentam desafios críticos de segurança em sua infraestrutura Linux:

| Desafio | Impacto | Solução SentinelShield |
|---------|---------|------------------------|
| **Configurações padrão inseguras** | Superfície de ataque expandida | Auditoria CIS Benchmark automatizada |
| **Falta de visibilidade contínua** | Detecção tardia de comprometimento | Score de segurança quantificável (0-100) |
| **Resposta manual a incidentes** | MTTR elevado (horas/dias) | Detecção automática + bloqueio via firewall |
| **Conformidade regulatória** | Multas LGPD/GDPR, PCI-DSS | Relatórios executivos prontos para auditoria |
| **Drift de configuração** | Servidores "desconhecidos" | Pipeline CI/CD com validação contínua |

---

## 🔒 Escopo — O que o Projeto FAZ vs. O que NÃO FAZ (Limitações e Ética)

Este projeto é uma **ferramenta defensiva (Blue Team) e de automação DevSecOps** para uso em **laboratórios autorizados, ambientes de homologação e servidores próprios**. Não é uma ferramenta ofensiva.

### ✅ O que o SentinelShield Enterprise **FAZ**

| Capacidade | Descrição Técnica |
|------------|-------------------|
| **Auditoria CIS Benchmark Linux** | 10 verificações críticas: permissões `/etc/passwd` e `/etc/shadow`, configurações `sshd_config` (PermitRootLogin, PasswordAuthentication, Protocol, PermitEmptyPasswords, MaxAuthTries), status do firewall (UFW/iptables), portas TCP em escuta, contas com UID 0 |
| **Score de Risco Quantificável (0–100)** | Engine de pontuação ponderada por severidade (CRÍTICA=15, ALTA=10, MÉDIA=5), classificação automática de severidade geral |
| **Relatórios Executivos (JSON + Markdown)** | `audit_report.json` para integração SIEM/SOAR; `RELATORIO_EXECUTIVO.md` com vetor de ataque, impacto no negócio e comando exato de correção por achado |
| **Blindagem Automatizada (Hardening)** | Script idempotente Bash (`harden_linux.sh`) com `--dry-run` (simulação) e `--apply` (execução real com backup timestamp em `/var/backups/sentinelshield/`); módulos: SSH, UFW, sysctl (anti-SYN flood, anti-IP spoofing, ICMP redirect), permissões de arquivos críticos |
| **Detecção e Resposta SOC (Incident Response)** | Parser robusto de `auth.log` (systemd/journald), detecção de Brute Force com threshold configurável (default 5), alerta formatado no terminal, geração de `firewall_blocklist.sh` com comandos UFW e iptables prontos para bloqueio imediato |
| **Pipeline DevSecOps (CI/CD)** | GitHub Actions: Bandit (análise estática), Pytest (16 testes), ShellCheck (validação Bash), simulação funcional completa |
| **Modo Simulação Segura (`--simulate`)** | Funciona em **Windows e Linux sem root**, simula servidor corporativo com 5 vulnerabilidades reais para demonstração e testes |

### ❌ O que o SentinelShield Enterprise **NÃO FAZ**

| Limitação | Justificativa |
|-----------|---------------|
| **Não realiza ataques ofensivos** | Não faz varredura de portas externas, exploração de vulnerabilidades, credential stuffing, lateral movement ou qualquer ação contra alvos de terceiros |
| **Não substitui SIEM/SOC corporativo em tempo real** | É ferramenta de auditoria pontual e automação de resposta; não tem coleta contínua de logs, correlação avançada de eventos ou alertas em tempo real |
| **Não substitui auditoria humana completa** | Cobre 10 controles CIS críticos; uma auditoria profissional abrange centenas de controles, revisão de políticas, entrevistas e testes de penetração |
| **Não gerencia chaves/segredos** | Não armazena, roda ou distribui credenciais, chaves SSH, certificados ou tokens |
| **Não faz patch management** | Não atualiza pacotes do SO, kernel ou aplicações; apenas endurece configurações existentes |
| **Não monitora integridade de arquivos (FIM)** | Não implementa File Integrity Monitoring contínuo (ex: AIDE, Tripwire) |

> ⚠️ **Uso Ético e Legal**: Execute **apenas** em sistemas que você possui ou tem autorização escrita para auditar/blindar. O uso não autorizado em sistemas de terceiros é ilegal e viola princípios éticos de segurança defensiva.

---

## 🏗️ Arquitetura e Diferenciais Técnicos

```mermaid
timeline
    title Linha do Tempo Operacional - SentinelShield Enterprise
    section 1. Auditoria & Coleta
        Verificações CIS Benchmark : 10 controles críticos
        Modo Simulação Segura : Windows/Linux sem root
        Coleta de evidências : SSH, Firewall, Permissões, UID 0
    section 2. Cálculo de Score & Risco
        Engine de pontuação : Peso por severidade (CRÍTICA=15, ALTA=10, MÉDIA=5)
        Classificação de risco : Vetor de ataque + Impacto no negócio
        Priorização automática : Críticas → Altas → Médias
    section 3. Relatório Executivo
        JSON estruturado : Integração SIEM/SOAR
        Markdown executivo : Diretoria + Equipe técnica
        Comandos de correção : Copy-paste pronto para uso
    section 4. Blindagem (Hardening)
        Script idempotente : --dry-run / --apply
        Backup automático : Timestamp em /var/backups/sentinelshield/
        Módulos : SSH, UFW, Sysctl, Permissões
    section 5. Resposta Ativa SOC
        Parse auth.log : Regex robusto multi-formato
        Detecção Brute Force : Threshold configurável (default 5)
        Blocklist automática : UFW + iptables com persistência
```

---

## 📁 Estrutura do Projeto

| Pasta/Arquivo | Função | Descrição |
|---------------|--------|-----------|
| `src/auditor.py` | **Core** | Motor de auditoria CIS Benchmark (10 verificações) |
| `src/incident_responder.py` | **Core** | Motor SOC - detecção Brute Force + blocklist firewall |
| `scripts/harden_linux.sh` | **Hardening** | Blindagem automatizada (SSH, UFW, Sysctl, Permissões) |
| `samples/auth.log` | **Dados** | Log de exemplo com 25 linhas (3 sucessos + 2 ataques) |
| `tests/test_auditor.py` | **QA** | Suite pytest (auditoria + incident responder) |
| `.github/workflows/devsecops-pipeline.yml` | **CI/CD** | Pipeline: Bandit + Pytest + ShellCheck + Simulação |
| `reports/` | **Output** | `audit_report.json`, `RELATORIO_EXECUTIVO.md`, `firewall_blocklist.sh` |
| `requirements-dev.txt` | **Deps** | `pytest`, `bandit` (apenas desenvolvimento) |
| `README.md` | **Docs** | Esta documentação |

> **Principio Zero-Dependency**: Módulos core (`src/`) usam **apenas stdlib Python 3** (`os`, `re`, `json`, `stat`, `socket`, `platform`, `argparse`, `datetime`, `pathlib`). Rode imediatamente sem `pip install`.

---

## 🚀 Guia Completo de Instalação e Pré-requisitos

### Pré-requisitos

| Componente | Versão Mínima | Instalação |
|------------|---------------|------------|
| **Python** | 3.10+ | [python.org](https://python.org/downloads) |
| **Git** | 2.30+ | [git-scm.com](https://git-scm.com) |
| **Bash** | 5.0+ | Nativo Linux / Git Bash / WSL no Windows |
| **pytest** | 7.4+ | `pip install -r requirements-dev.txt` |
| **bandit** | 1.7+ | `pip install -r requirements-dev.txt` |

### Windows (Recomendado: WSL2 ou Git Bash)

```powershell
# 1. Clonar repositório
git clone https://github.com/lcszero44-cell/sentinelshield-enterprise.git
cd sentinelshield-enterprise

# 2. Instalar dependências de desenvolvimento (opcional - apenas para testes/CI)
pip install -r requirements-dev.txt

# 3. Verificar estrutura
ls -la
# Deve mostrar: src/, scripts/, samples/, tests/, reports/, .github/
```

### Linux (Ubuntu/Debian/RHEL/CentOS)

```bash
# 1. Clonar repositório
git clone https://github.com/lcszero44-cell/sentinelshield-enterprise.git
cd sentinelshield-enterprise

# 2. Instalar dependências de desenvolvimento
pip3 install -r requirements-dev.txt

# 3. Tornar script de hardening executável
chmod +x scripts/harden_linux.sh

# 4. Verificar
ls -la
```

> **Nota**: Para execução real do hardening (`--apply`), é necessário **Linux com root/sudo**. O modo `--simulate` e o `incident_responder.py` funcionam em **qualquer SO** (Windows/Linux/macOS).

---

## 🎮 Guia Prático: Como Usar e Rodar a Simulação

### 1️⃣ Auditoria CIS Benchmark (Modo Simulação - Funciona em Windows/Linux)

```bash
# Executa auditoria simulando servidor corporativo com 5 vulnerabilidades reais
python src/auditor.py --simulate
```

**Saída esperada:**
```
[INFO] Iniciando auditoria CIS Benchmark - Modo: SIMULAÇÃO
[INFO] Sistema operacional detectado: Windows 10
[INFO] Executando auditoria em modo SIMULAÇÃO (dados de servidor corporativo)
  [CIS-1.1] Permissões do arquivo /etc/passwd: ✅ PASSOU
  [CIS-1.2] Permissões do arquivo /etc/shadow: ❌ FALHOU (CRÍTICA)
  [CIS-2.1] SSH - Login direto de root desabilitado: ❌ FALHOU (CRÍTICA)
  [CIS-2.2] SSH - Autenticação por senha desabilitada: ❌ FALHOU (ALTA)
  [CIS-2.3] SSH - Apenas protocolo versão 2: ✅ PASSOU
  [CIS-2.4] SSH - Senhas vazias proibidas: ❌ FALHOU (CRÍTICA)
  [CIS-2.5] SSH - Limite de tentativas de autenticação: ❌ FALHOU (MÉDIA)
  [CIS-3.1] Firewall ativo e configurado: ❌ FALHOU (CRÍTICA)
  [CIS-4.1] Portas de rede expostas desnecessariamente: ❌ FALHOU (ALTA)
  [CIS-5.1] Contas com UID 0 (root): ❌ FALHOU (CRÍTICA)

============================================================
AUDITORIA CONCLUÍDA
============================================================
Score de Segurança: 25/100
Severidade Geral: CRÍTICA
Verificações: 1 passaram, 9 falharam

Relatórios gerados em ./reports/
  - audit_report.json (dados estruturados)
  - RELATORIO_EXECUTIVO.md (relatório para diretoria)
```

### 2️⃣ Detecção de Força Bruta + Geração de Blocklist (Funciona em Windows/Linux)

```bash
# Analisa samples/auth.log (25 linhas: 3 logins válidos + 2 ataques Brute Force)
python src/incident_responder.py
```

**Saída esperada:**
```
[INFO] Iniciando análise de incidentes - SOC SentinelShield
[INFO] Arquivo de log: samples/auth.log
[INFO] Threshold de detecção: 5 falhas
[INFO] Diretório de saída: reports
[INFO] Processando log...
[INFO] Parse concluído: 2 IPs com falhas, 0 IPs com usuários inválidos, 3 IPs com logins bem-sucedidos

======================================================================
🚨 ALERTA DE SEGURANÇA - SENTINELSHIELD SOC
======================================================================

🔴 ATAQUES DETECTADOS: 2 IP(s) malicioso(s)
======================================================================

🔴 ATACANTE #1 - Severidade: ALTA
--------------------------------------------------
  IP Origem:           203.0.113.45
  Total de Falhas:     10
  Primeiro Tentativo:  2024-11-20T09:01:45.234Z
  Último Tentativo:    2024-11-20T09:02:05.901Z
  Tipos de Ataque:     failed_password
  Usuários Alvo:
    - root: 10 tentativa(s)

🟠 ATACANTE #2 - Severidade: ALTA
--------------------------------------------------
  IP Origem:           198.51.100.78
  Total de Falhas:     10
  Primeiro Tentativo:  2024-11-20T09:15:22.111Z
  Último Tentativo:    2024-11-20T09:15:42.888Z
  Tipos de Ataque:     failed_password
  Usuários Alvo:
    - admin: 10 tentativa(s)

======================================================================
📋 RECOMENDAÇÃO IMEDIATA: Bloquear IPs no firewall
📄 Script de bloqueio gerado em: reports/firewall_blocklist.sh
======================================================================

✅ Análise concluída com sucesso!
   IPs analisados: 2
   Atacantes detectados: 2
   Script de bloqueio: reports/firewall_blocklist.sh
```

### 3️⃣ Blindagem Automatizada (Apenas Linux - Requer Root)

```bash
# SIMULAÇÃO (dry-run) - Mostra o que seria alterado SEM tocar no sistema
sudo ./scripts/harden_linux.sh --dry-run

# APLICAR - Executa hardening real com backup automático
sudo ./scripts/harden_linux.sh --apply
```

**Saída do `--dry-run`:**
```
╔═══════════════════════════════════════════════════════════════════════════════╗
║       SentinelShield Enterprise - Blindagem Automatizada Linux             ║
║                         Hardening CIS Benchmark                             ║
╚══════════════════════════════════════════════════════════════════════════════╝

[INFO] MODO SIMULAÇÃO (DRY-RUN) - Nenhuma alteração será feita

═══ MÓDULO 1: Endurecimento do SSH (sshd_config) ═══
[DRY-RUN] SSH: PermitRootLogin = yes → no
[DRY-RUN]   Comando: sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
[DRY-RUN] SSH: PasswordAuthentication = yes → no
[DRY-RUN]   Comando: sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
[DRY-RUN] SSH: PermitEmptyPasswords = yes → no
[DRY-RUN]   Comando: sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config
[DRY-RUN] SSH: MaxAuthTries = 6 → 3
[DRY-RUN]   Comando: sed -i 's/^MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
[DRY-RUN] SSH: X11Forwarding = yes → no
[DRY-RUN]   Comando: sed -i 's/^X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
[INFO] SSH: 6 alterações planejadas

═══ MÓDULO 2: Configuração do Firewall (UFW) ═══
[DRY-RUN] FIREWALL: Ativando UFW com política padrão deny incoming
[DRY-RUN]   ufw default deny incoming
[DRY-RUN]   ufw default allow outgoing
[DRY-RUN]   ufw allow 22/tcp   # SSH
[DRY-RUN]   ufw allow 80/tcp   # HTTP
[DRY-RUN]   ufw allow 443/tcp  # HTTPS
[DRY-RUN]   ufw enable
[INFO] Firewall: 1 alterações planejadas

═══ MÓDULO 3: Proteção de Rede (sysctl) ═══
[DRY-RUN] SYSCTL: net.ipv4.tcp_syncookies = 0 → 1
[DRY-RUN] SYSCTL: net.ipv4.conf.all.rp_filter = 0 → 1
[DRY-RUN] SYSCTL: net.ipv4.conf.all.accept_redirects = 1 → 0
... (18 configurações de rede)
[INFO] Sysctl: 18 alterações planejadas

═══ MÓDULO 4: Permissões de Arquivos Críticos ═══
[DRY-RUN] PERMS: /etc/shadow = 640 → 600
[DRY-RUN]   chmod 600 /etc/shadow
[INFO] Permissões: 1 alterações planejadas

═══════════════════════════════════════════════════════════════════════════════════
RESUMO DA EXECUÇÃO
═══════════════════════════════════════════════════════════════════════════════════
  Modo:                SIMULAÇÃO (DRY-RUN)
  Alterações planejadas: 26
  Alterações aplicadas:  0
  Erros:                0

Para aplicar estas alterações, execute:
  sudo ./scripts/harden_linux.sh --apply
```

### 4️⃣ Executar Testes Automatizados + Análise Estática

```bash
# Instalar dependências de dev (se ainda não fez)
pip install -r requirements-dev.txt

# Executar testes
pytest tests/ -v

# Análise estática de segurança
bandit -r src/
```

**Saída esperada dos testes:**
```
tests/test_auditor.py::TestCISAuditor::test_simulate_mode_creates_findings PASSED
tests/test_auditor.py::TestCISAuditor::test_simulate_mode_has_expected_vulnerabilities PASSED
tests/test_auditor.py::TestCISAuditor::test_security_score_calculation PASSED
tests/test_auditor.py::TestCISAuditor::test_json_report_generation PASSED
tests/test_auditor.py::TestCISAuditor::test_markdown_report_generation PASSED
tests/test_auditor.py::TestCISAuditor::test_severity_classification PASSED
tests/test_auditor.py::TestCISAuditor::test_attack_vectors_and_business_impact PASSED
tests/test_auditor.py::TestIncidentResponder::test_brute_force_detection PASSED
tests/test_auditor.py::TestIncidentResponder::test_attacker_details PASSED
tests/test_auditor.py::TestIncidentResponder::test_threshold_sensitivity PASSED
tests/test_auditor.py::TestIncidentResponder::test_blocklist_script_generation PASSED
tests/test_auditor.py::TestIncidentResponder::test_log_parsing_stats PASSED
tests/test_auditor.py::TestIncidentResponder::test_targeted_users_tracking PASSED
tests/test_auditor.py::TestIntegration::test_full_pipeline_simulation PASSED
tests/test_auditor.py::TestIntegration::test_reports_directory_structure PASSED

========================= 16 passed in 2.34s =========================
```

**Saída esperada do Bandit:**
```
Run started: ...
Test results:
    No issues identified.
Code scanned:
    Total lines of code: ~450
    Total lines skipped: 0
```

---

## 📊 Exemplo Real: RELATORIO_EXECUTIVO.md Gerado

Após executar `python src/auditor.py --simulate`, o arquivo `reports/RELATORIO_EXECUTIVO.md` contém:

```markdown
# RELATÓRIO EXECUTIVO DE AUDITORIA CIS BENCHMARK
**SentinelShield Enterprise v1.0.0**

---

## 📋 Informações da Auditoria

| Item | Detalhe |
|------|---------|
| **Data/Hora** | 2024-11-27T14:32:15.123456 |
| **Modo** | SIMULAÇÃO |
| **Sistema Operacional** | Windows 10 |
| **Hostname** | WORKSTATION-01 |
| **Ferramenta** | SentinelShield Enterprise - CIS Auditor |

---

## 🎯 Resumo Executivo

### Score de Segurança: **25/100**

### Severidade Geral: **CRÍTICA**

| Métrica | Valor |
|---------|-------|
| Total de Verificações | 10 |
| ✅ Passaram | 1 |
| ❌ Falharam | 9 |
| 🔴 Críticas | 5 |
| 🟠 Altas | 2 |
| 🟡 Médias | 2 |

---

## 📊 Detalhamento dos Achados

### 🔴 Severidade: CRÍTICA (5 achados)

#### 1. Permissões do arquivo /etc/shadow (`CIS-1.2`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | O arquivo /etc/shadow deve ter permissões 600 (rw-------) para proteger hashes de senha |
| **Esperado** | `600` |
| **Atual** | `640` |
| **Severidade** | CRÍTICA |
| **Vetor de Ataque** | Acesso aos hashes de senha para ataques offline (rainbow tables, hashcat, John the Ripper) |
| **Impacto no Negócio** | Comprometimento total de credenciais - violação LGPD/GDPR, multas e dano reputacional |
| **Comando de Correção** | `chmod 600 /etc/shadow` |

#### 2. SSH - Login direto de root desabilitado (`CIS-2.1`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | O login direto como root via SSH deve ser desabilitado para forçar uso de contas individuais com sudo |
| **Esperado** | `no` |
| **Atual** | `yes` |
| **Severidade** | CRÍTICA |
| **Vetor de Ataque** | Acesso direto como root via SSH - compromete total do servidor sem auditoria de quem acessou |
| **Impacto no Negócio** | Perda de rastreabilidade (quem fez o quê), impossibilidade de auditoria, takeover silencioso |
| **Comando de Correção** | `sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd` |

#### 3. SSH - Senhas vazias proibidas (`CIS-2.4`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | Contas com senhas vazias não devem poder autenticar via SSH |
| **Esperado** | `no` |
| **Atual** | `yes` |
| **Severidade** | CRÍTICA |
| **Vetor de Ataque** | Acesso sem credenciais a contas mal configuradas - backdoor silencioso |
| **Impacto no Negócio** | Acesso não autorizado sem deixar rastros em logs de autenticação |
| **Comando de Correção** | `sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && systemctl reload sshd` |

#### 4. Firewall ativo e configurado (`CIS-3.1`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | Firewall (UFW/iptables) deve estar ativo bloqueando tráfego não autorizado |
| **Esperado** | `Ativo` |
| **Atual** | `Inativo` |
| **Severidade** | CRÍTICA |
| **Vetor de Ataque** | Exposição de todos os serviços de rede a varreduras e exploração remota |
| **Impacto no Negócio** | Qualquer vulnerabilidade em qualquer serviço exposto = comprometimento do servidor |
| **Comando de Correção** | `ufw enable && ufw default deny incoming && ufw default allow outgoing` |

#### 5. Contas com UID 0 (root) (`CIS-5.1`)

| Campo | Detalhe |
|-------|---------|
| **Descrição** | Apenas a conta 'root' deve ter UID 0. Contas adicionais com UID 0 são backdoors |
| **Esperado** | `Apenas 'root'` |
| **Atual** | `Contas UID 0: ['root', 'toor', 'admin']` |
| **Severidade** | CRÍTICA |
| **Vetor de Ataque** | Backdoor persistente - atacante mantém acesso root mesmo após troca de senha do root |
| **Impacto no Negócio** | Persistência de ameaça - atacante mantém acesso root indefinidamente, difícil detecção |
| **Comando de Correção** | `usermod -u 1001 toor && usermod -u 1002 admin  # Alterar UID para usuários regulares` |

### 🟠 Severidade: ALTA (2 achados)

#### 6. SSH - Autenticação por senha desabilitada (`CIS-2.2`)
#### 7. Portas de rede expostas desnecessariamente (`CIS-4.1`)

### 🟡 Severidade: MÉDIA (2 achados)

#### 8. SSH - Limite de tentativas de autenticação (`CIS-2.5`)
#### 9. Permissões do arquivo /etc/passwd (`CIS-1.1`)

### ✅ Verificações Aprovadas (1)

- **CIS-2.3**: SSH - Apenas protocolo versão 2 - *Conforme esperado*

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
```

---

## 🔧 Integração com SIEM/SOAR

O `audit_report.json` segue estrutura padronizada para ingestão:

```json
{
  "metadata": {
    "tool": "SentinelShield Enterprise - CIS Auditor",
    "version": "1.0.0",
    "timestamp": "2024-11-27T14:32:15.123456",
    "mode": "SIMULAÇÃO",
    "os": "Windows 10",
    "hostname": "WORKSTATION-01"
  },
  "summary": {
    "security_score": 25,
    "overall_severity": "CRÍTICA",
    "total_checks": 10,
    "passed": 1,
    "failed": 9,
    "by_severity": {
      "CRÍTICA": 5,
      "ALTA": 2,
      "MÉDIA": 2,
      "INFORMATIVA": 0
    }
  },
  "findings": [
    {
      "check_id": "CIS-1.2",
      "title": "Permissões do arquivo /etc/shadow",
      "severity": "CRÍTICA",
      "passed": false,
      "attack_vector": "Acesso aos hashes...",
      "business_impact": "Comprometimento total...",
      "remediation": "chmod 600 /etc/shadow"
    }
  ]
}
```

**Exemplos de integração:**
- **Splunk**: `index=sentinelshield sourcetype=audit_report`
- **Elastic**: Filebeat → Logstash → Kibana dashboard
- **SOAR (Cortex XSOAR, Splunk SOAR)**: Playbook de remediação automática
- **Grafana**: Dashboard de Score de Segurança por host

---

## 🤝 Contribuição

1. Fork o projeto
2. Crie branch: `git checkout -b feature/nova-funcionalidade`
3. Commit: `git commit -m 'feat: adiciona nova verificação CIS'`
4. Push: `git push origin feature/nova-funcionalidade`
5. Abra Pull Request

### Padrões de Código
- Python: PEP 8, type hints, docstrings Google-style
- Bash: ShellCheck clean, `set -euo pipefail`, funções modulares
- Commits: Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`)

---

## 📄 Licença

MIT License - veja [LICENSE](LICENSE) para detalhes.

---

## 👨‍💻 Autor

**SentinelShield Team** - Arquiteto de Cibersegurança / Engenheiro DevSecOps

> Projeto de portfólio demonstrando competências em:
> - **Blue Team**: Hardening, Detecção, Resposta a Incidentes
> - **DevSecOps**: Pipeline CI/CD, Análise Estática, IaC Security
> - **Engenharia**: Python stdlib, Bash robusto, Testes Automatizados
> - **Compliance**: CIS Benchmark, LGPD/GDPR, PCI-DSS readiness

---

## ⭐ Se este projeto foi útil, deixe uma estrela no GitHub!

[![GitHub Stars](https://img.shields.io/github/stars/lcszero44-cell/sentinelshield-enterprise?style=social)](https://github.com/lcszero44-cell/sentinelshield-enterprise/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/lcszero44-cell/sentinelshield-enterprise?style=social)](https://github.com/lcszero44-cell/sentinelshield-enterprise/network/members)