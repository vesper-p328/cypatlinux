#!/usr/bin/env bash
# ==============================================================================
# linux.sh - CyberPatriot Modular Linux Hardening & Audit Script (Ubuntu/Debian/Mint)
# ==============================================================================
# SAFETY FIRST:
#   1. Read the Competition README completely before running any module.
#   2. Answer Forensics Questions BEFORE deleting files, users, or logs.
#   3. Run Module 1 (Backup & Audit) first and review /root/linux_audit_report.txt.
# ==============================================================================

set -uo pipefail

# --- Must be run as root ---
if [[ \$EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root (sudo \$0)."
    exit 1
fi

# --- Global Variables & Colors ---
TIMESTAMP="\$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="/root/linux_backup_\${TIMESTAMP}"
AUDIT_LOG="/root/linux_audit_report.txt"
ACTION_LOG="/root/linux_actions_\${TIMESTAMP}.log"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC} $1" \vert{} tee -a "$ACTION_LOG"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $1" \vert{} tee -a "$ACTION_LOG"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" \vert{} tee -a "$ACTION_LOG"; }
log_err()   { echo -e "${RED}[ERR]${NC} $1" \vert{} tee -a "$ACTION_LOG"; }

confirm() {
    local prompt="\${1:-Proceed?}"
    read -r -p "\$prompt [y/N]: " reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

# ==============================================================================
# MODULE 1: Backups & Non-Destructive System Audit
# ==============================================================================
mod_backup_and_audit() {
    log_info "Creating configuration backup in \$BACKUP_DIR..."
    mkdir -p "\$BACKUP_DIR"
    cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs \
          /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/sysctl.conf \
          /etc/sysctl.d /etc/crontab /etc/apt/sources.list "\$BACKUP_DIR/" 2>/dev/null || true
    [[ -d /etc/ssh ]] && cp -a /etc/ssh "\$BACKUP_DIR/" 2>/dev/null || true
    chmod 700 "\$BACKUP_DIR"
    log_ok "Backups saved to \$BACKUP_DIR"

    log_info "Generating full system audit report at \$AUDIT_LOG..."
    {
        echo "========================================================"
        echo " LINUX SYSTEM AUDIT REPORT - \$(date)"
        echo "========================================================"

        echo -e "\n--- [1] OS & KERNEL ---"
        lsb_release -a 2>/dev/null || cat /etc/os-release
        uname -a

        echo -e "\n--- [2] HUMAN USERS (UID >= 1000) & LOGIN SHELLS ---"
        awk -F: '\$3 >= 1000 && \$1 != "nobody" {print \$1 " (UID:" \$3 ", GID:" \$4 ", Shell:" \$7 ")"}' /etc/passwd

        echo -e "\n--- [3] NON-ROOT UID 0 ACCOUNTS (CRITICAL!) ---"
        awk -F: '\$3 == 0 && \$1 != "root" {print \$0}' /etc/passwd

        echo -e "\n--- [4] ACCOUNTS WITH EMPTY PASSWORDS (CRITICAL!) ---"
        awk -F: '(\$2 == "" || \$2 == "!") {print \$1 " -> " \$2}' /etc/shadow

        echo -e "\n--- [5] SUDO & ADMIN GROUP MEMBERS ---"
        getent group sudo admin wheel adm 2>/dev/null

        echo -e "\n--- [6] SUDOERS NOPASSWD / !AUTHENTICATE ENTRIES ---"
        grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null

        echo -e "\n--- [7] LISTENING NETWORK PORTS & PROCESSES ---"
        ss -tulnp

        echo -e "\n--- [8] ENABLED SYSTEMD SERVICES ---"
        systemctl list-unit-files --type=service --state=enabled --no-pager

        echo -e "\n--- [9] CRON JOBS & TIMERS ---"
        cat /etc/crontab 2>/dev/null
        ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null
        for u in \$(cut -f1 -d: /etc/passwd); do
            crontab -u "$u" -l 2>/dev/null \vert{} sed "s/^/[$u] /"
        done

        echo -e "\n--- [10] WORLD-WRITABLE FILES IN /etc AND /usr ---"
        find /etc /usr/local -xdev -type f -perm -0002 2>/dev/null

        echo -e "\n--- [11] UNUSUAL SUID / SGID BINARIES ---"
        find / -xdev \(-perm -4000 -o -perm -2000\) -type f 2>/dev/null

        echo -e "\n--- [12] UNAUTHORIZED MEDIA FILES IN /home ---"
        find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" \ -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" \ -o -iname "*.ogg" -o -iname "*.m4a" -o -iname "*.aac" \) 2>/dev/null

        echo -e "\n--- [13] SUSPICIOUS / HACKING TOOLS DETECTED ---"
        dpkg -l | grep -iE "nmap|zenmap|hydra|john|ophcrack|wireshark|netcat|ncat|nikto|aircrack|kismet|medusa|hashcat|metasploit|sqlmap|ettercap|yersinia|dsniff|hping|minetest|freeciv|aisleriot|telnetd|rsh-server|tftpd|x11vnc|tightvnc|realvnc|samba|vsftpd|pure-ftpd|proftpd|apache2|nginx|mysql|openssh-server" || true

        echo -e "\n--- [14] /etc/hosts CHECK ---"
        cat /
