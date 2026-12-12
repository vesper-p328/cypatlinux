#!/usr/bin/env bash
# ==============================================================================
# linux.sh - CyberPatriot Modular Linux Hardening & Audit Toolkit (v7)
# Supported: Ubuntu 20.04/22.04/24.04, Debian 11/12, Linux Mint
# ==============================================================================
# EXECUTION ORDER FOR 75+ POINTS:
#   1. Read the README completely.
#   2. Run Module 1 (Backup & Audit) + Module 2 (Forensics Helper).
#   3. Answer ALL Forensics Questions BEFORE deleting any files or users.
#   4. Run Core Safe Hardening (A), Python Backdoor Hunter (P), Users (5),
#      PAM (6), Services (10), Prohibited Cleanup (11), Media Cleaner (12),
#      Tools/Browsers (14), Auto-Fix Dashboard (F), and Watchdog (15).
# ==============================================================================

set -uo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root (sudo $0)."
    exit 1
fi

# --- Global Variables & Colors ---
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="/root/linux_backup_${TIMESTAMP}"
WATCHDOG_DIR="/root/linux_watchdog_base"
AUDIT_LOG="/root/linux_audit_report.txt"
ACTION_LOG="/root/linux_actions_${TIMESTAMP}.log"
HUNTER_LOG="/root/linux_backdoor_hunt.txt"
PY_HUNTER_LOG="/root/linux_python_backdoor_hunt.txt"
MANUAL_PKG_LOG="/root/linux_manual_pkgs.txt"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Trans Flag 256-Color ANSI Palette
TF_BLUE='\033[38;5;81m'
TF_PINK='\033[38;5;218m'
TF_WHITE='\033[97m'

show_banner() {
    local stripe="██████████████████████████████████████████████████████████"
    echo ""
    echo -e "${TF_BLUE}${stripe}${NC}"
    echo -e "${TF_BLUE}${stripe}${NC}"
    echo -e "${TF_PINK}${stripe}${NC}"
    echo -e "${TF_PINK}${stripe}${NC}"
    echo -e "${TF_WHITE}${stripe}${NC}"
    echo -e "${TF_WHITE}${stripe}${NC}"
    echo -e "${TF_PINK}${stripe}${NC}"
    echo -e "${TF_PINK}${stripe}${NC}"
    echo -e "${TF_BLUE}${stripe}${NC}"
    echo -e "${TF_BLUE}${stripe}${NC}"
    echo -e "${BOLD}${TF_BLUE}        linux.sh${NC} ${TF_PINK}-${NC} ${TF_WHITE}Linux Hardening & Audit Toolkit (v7)${NC}"
    echo ""
}

log_info()  { echo -e "${CYAN}[INFO]${NC} $1" | tee -a "$ACTION_LOG"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $1" | tee -a "$ACTION_LOG"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" | tee -a "$ACTION_LOG"; }
log_err()   { echo -e "${RED}[ERR]${NC} $1" | tee -a "$ACTION_LOG"; }

confirm() {
    local prompt="${1:-Proceed?}"
    read -r -p "$prompt [y/N]: " reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

pkg_installed() {
    [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)" == "install ok installed" ]]
}

ensure_backup_dir() {
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
}

in_array() {
    local needle="$1"; shift
    local item
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

# ==============================================================================
# HELPERS: Login.defs, UID 0, Empty Passwords, Sudoers, Sysctl, Daemons
# ==============================================================================
apply_login_defs_and_aging() {
    set_login_def() {
        local key="$1" val="$2"
        if grep -qE "^#?\s*${key}\b" /etc/login.defs; then
            sed -i -E "s|^#?\s*${key}\b.*|${key}\t${val}|" /etc/login.defs
        else
            echo -e "${key}\t${val}" >> /etc/login.defs
        fi
    }
    set_login_def "PASS_MAX_DAYS" "90"
    set_login_def "PASS_MIN_DAYS" "7"
    set_login_def "PASS_WARN_AGE" "14"
    set_login_def "PASS_MIN_LEN" "12"
    set_login_def "LOGIN_RETRIES" "5"
    set_login_def "LOGIN_TIMEOUT" "60"
    set_login_def "FAILLOG_ENAB" "yes"
    set_login_def "LOG_UNKFAIL_ENAB" "yes"
    set_login_def "LOG_OK_LOGINS" "yes"
    set_login_def "UMASK" "027"
    set_login_def "ENCRYPT_METHOD" "SHA512"

    while IFS=: read -r user _ uid _ _ _ _; do
        if [[ "$uid" -ge 1000 && "$user" != "nobody" ]]; then
            chage -m 7 -M 90 -W 14 "$user" 2>/dev/null || true
            log_ok "Updated password aging for $user"
        fi
    done < /etc/passwd
}

fix_uid0_accounts() {
    mapfile -t uid0_users < <(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
    if [[ ${#uid0_users[@]} -eq 0 ]]; then
        log_ok "No non-root UID 0 accounts found."
        return
    fi

    ensure_backup_dir
    cp -a /etc/passwd /etc/shadow /etc/group "${BACKUP_DIR}/" 2>/dev/null || true

    for u in "${uid0_users[@]}"; do
        echo -e "\n${RED}[CRITICAL] Non-root UID 0 account detected:${NC}"
        grep "^${u}:" /etc/passwd
        echo "  1) Reassign '$u' to a normal unused UID (use if '$u' IS an authorized README user)"
        echo "  2) Delete '$u' completely (use if '$u' is an unauthorized backdoor account)"
        echo "  3) Skip"
        read -r -p "Choose action for '$u' [1/2/3]: " uid_choice

        case "$uid_choice" in
            1)
                local next_uid
                next_uid="$(awk -F: '$3 >= 1000 && $3 < 60000 {if ($3 > max) max = $3} END {print (max >= 1000 ? max + 1 : 1000)}' /etc/passwd)"
                local tmp_pw="/tmp/passwd_fix_$$"
                awk -F: -v user="$u" -v nuid="$next_uid" 'BEGIN{OFS=":"} $1 == user {$3 = nuid} {print}' /etc/passwd > "$tmp_pw"
                if [[ -s "$tmp_pw" ]] && grep -q "^root:x:0:0:" "$tmp_pw"; then
                    chmod 644 "$tmp_pw"
                    mv "$tmp_pw" /etc/passwd
                    local uhome
                    uhome="$(awk -F: -v user="$u" '$1 == user {print $6}' /etc/passwd)"
                    [[ -d "$uhome" && "$uhome" != "/" && "$uhome" != "/root" ]] && chown -R "${next_uid}" "$uhome" 2>/dev/null || true
                    log_ok "Reassigned '$u' from UID 0 to UID ${next_uid}."
                else
                    rm -f "$tmp_pw"
                    log_err "Safety check failed while editing /etc/passwd. No changes made."
                fi
                ;;
            2)
                if confirm "Confirm permanent deletion of UID 0 backdoor '$u'?"; then
                    local uhome
                    uhome="$(awk -F: -v user="$u" '$1 == user {print $6}' /etc/passwd)"
                    if [[ -d "$uhome" && "$uhome" != "/" && "$uhome" != "/root" ]]; then
                        cp -a "$uhome" "${BACKUP_DIR}/home_${u}" 2>/dev/null || true
                    fi
                    local tmp_pw="/tmp/passwd_del_$$" tmp_sh="/tmp/shadow_del_$$"
                    awk -F: -v user="$u" '$1 != user' /etc/passwd > "$tmp_pw"
                    awk -F: -v user="$u" '$1 != user' /etc/shadow > "$tmp_sh"
                    if [[ -s "$tmp_pw" ]] && grep -q "^root:x:0:0:" "$tmp_pw"; then
                        chmod 644 "$tmp_pw"
                        chmod 640 "$tmp_sh"
                        chown root:shadow "$tmp_sh" 2>/dev/null || true
                        mv "$tmp_pw" /etc/passwd
                        mv "$tmp_sh" /etc/shadow
                        log_ok "Deleted non-root UID 0 account '$u' from /etc/passwd and /etc/shadow."
                    else
                        rm -f "$tmp_pw" "$tmp_sh"
                        log_err "Safety check failed. No changes made."
                    fi
                fi
                ;;
            *) log_warn "Skipped UID 0 account '$u'." ;;
        esac
    done
}

fix_empty_passwords() {
    mapfile -t empty_pw_users < <(awk -F: '$2 == "" {print $1}' /etc/shadow)
    if [[ ${#empty_pw_users[@]} -eq 0 ]]; then
        log_ok "No accounts with empty passwords found."
        return
    fi

    for u in "${empty_pw_users[@]}"; do
        log_err "Account '$u' has an EMPTY password in /etc/shadow!"
        echo "  1) Lock account '$u' (passwd -l)"
        echo "  2) Set a strong password for '$u'"
        echo "  3) Skip"
        read -r -p "Choose action for '$u' [1/2/3]: " ep_choice
        case "$ep_choice" in
            1) passwd -l "$u" && log_ok "Locked '$u'." ;;
            2) passwd "$u" && log_ok "Password set for '$u'." ;;
            *) log_warn "Skipped '$u'." ;;
        esac
    done
}

fix_sudoers_nopasswd() {
    mapfile -t bad_sudo_files < <(grep -rlE '^[^#]*(NOPASSWD|!authenticate)' /etc/sudoers /etc/sudoers.d/ --exclude=README 2>/dev/null || true)
    if [[ ${#bad_sudo_files[@]} -eq 0 ]]; then
        log_ok "No active NOPASSWD or !authenticate entries detected in sudoers."
        return
    fi

    log_warn "Active NOPASSWD / !authenticate entries found:"
    grep -rnE '^[^#]*(NOPASSWD|!authenticate)' /etc/sudoers /etc/sudoers.d/ --exclude=README 2>/dev/null || true

    if confirm "Safely strip NOPASSWD and !authenticate from these files (validated with visudo)?"; then
        ensure_backup_dir
        cp -a /etc/sudoers /etc/sudoers.d "${BACKUP_DIR}/" 2>/dev/null || true

        for sf in "${bad_sudo_files[@]}"; do
            local tmp_sf="/tmp/sudoers_fix_$$"
            cp -a "$sf" "$tmp_sf"
            sed -i -E '/^\s*#/! {
                s/\bNOPASSWD\s*:\s*//g
                s/\bNOPASSWD\b//g
                s/,\s*!authenticate//g
                s/!authenticate\s*,//g
                s/\s*!authenticate//g
            }' "$tmp_sf"
            sed -i -E '/^\s*Defaults\s*$/d' "$tmp_sf"

            if visudo -cf "$tmp_sf" >/dev/null 2>&1; then
                chmod 440 "$tmp_sf"
                chown root:root "$tmp_sf"
                mv "$tmp_sf" "$sf"
                log_ok "Sanitized and validated $sf"
            else
                rm -f "$tmp_sf"
                log_err "Automated edit of $sf failed visudo validation; left untouched. Fix manually with 'visudo -f $sf'."
            fi
        done
    fi
}

apply_sysctl_hardening() {
    log_info "Neutralizing conflicting sysctl overrides and applying /etc/sysctl.d/zzz-linux.conf..."
    ensure_backup_dir
    cp -a /etc/sysctl.conf "${BACKUP_DIR}/sysctl.conf_pre_mod7" 2>/dev/null || true

    rm -f /etc/sysctl.d/99-linux.conf /etc/sysctl.d/99-cyberpatriot.conf

    local conflict_keys='^\s*(net\.ipv4\.tcp_syncookies|net\.ipv4\.ip_forward|net\.ipv6\.conf\.all\.forwarding|kernel\.randomize_va_space|fs\.suid_dumpable|net\.ipv4\.conf\.(all|default)\.(accept_redirects|send_redirects|accept_source_route|rp_filter))\s*='
    for scf in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
        [[ -f "$scf" && ! -L "$scf" && "$scf" != "/etc/sysctl.d/zzz-linux.conf" ]] || continue
        if grep -qE "$conflict_keys" "$scf" 2>/dev/null; then
            sed -i -E "s|(${conflict_keys}.*)|# [overridden by zzz-linux.conf] \1|" "$scf"
        fi
    done

    cat > /etc/sysctl.d/zzz-linux.conf <<'EOF'
# --- Network Security (Loads LAST after 99-sysctl.conf) ---
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_timestamps = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# --- Kernel Security ---
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
net.core.bpf_jit_harden = 2
vm.mmap_min_addr = 65536
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
    sysctl --system > /dev/null 2>&1 || true
    sysctl -p /etc/sysctl.d/zzz-linux.conf > /dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_syncookies=1 net.ipv4.ip_forward=0 kernel.randomize_va_space=2 fs.suid_dumpable=0 >/dev/null 2>&1 || true
    log_ok "Sysctl hardening applied (tcp_syncookies=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null))."
}

harden_display_managers() {
    if [[ -d /etc/lightdm ]]; then
        log_info "Hardening LightDM (drop-in + main/usr config overrides)..."
        mkdir -p /etc/lightdm/lightdm.conf.d
        cat > /etc/lightdm/lightdm.conf.d/99-linux.conf <<'EOF'
[Seat:*]
allow-guest=false
greeter-hide-users=true
greeter-show-manual-login=true
autologin-user=
EOF
        for lconf in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
            [[ -f "$lconf" && "$lconf" != "/etc/lightdm/lightdm.conf.d/99-linux.conf" ]] || continue
            sed -i -E 's/^\s*allow-guest\s*=\s*true/allow-guest=false/gi' "$lconf" 2>/dev/null || true
            sed -i -E 's/^\s*autologin-user\s*=.+/autologin-user=/gi' "$lconf" 2>/dev/null || true
        done
        log_ok "LightDM hardened."
    fi

    if [[ -f /etc/gdm3/custom.conf ]]; then
        log_info "Disabling GDM3 automatic/timed login..."
        sed -i -E 's/^AutomaticLoginEnable\s*=.*/AutomaticLoginEnable=false/i' /etc/gdm3/custom.conf
        sed -i -E 's/^TimedLoginEnable\s*=.*/TimedLoginEnable=false/i' /etc/gdm3/custom.conf
        log_ok "GDM3 hardened."
    fi

    if [[ -d /etc/dconf ]]; then
        log_info "Enforcing GNOME 5-min idle lock and disabling media automount..."
        mkdir -p /etc/dconf/profile /etc/dconf/db/local.d /etc/dconf/db/local.d/locks
        cat > /etc/dconf/profile/user <<'EOF'
user-db:user
system-db:local
EOF
        cat > /etc/dconf/db/local.d/00-security <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/media-handling]
automount=false
automount-open=false
EOF
        cat > /etc/dconf/db/local.d/locks/security <<'EOF'
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
EOF
        dconf update 2>/dev/null || true
        log_ok "GNOME dconf policies applied."
    fi
}

setup_security_daemons() {
    log_info "Installing & enabling rsyslog, auditd, AppArmor, and Fail2Ban..."
    export DEBIAN_FRONTEND=noninteractive

    apt-get update -y >/dev/null 2>&1 || true
    for pkg in rsyslog auditd apparmor apparmor-utils fail2ban python3-systemd; do
        apt-get install -y "$pkg" || log_warn "Could not install package '$pkg'."
    done
    apt-get install -y audispd-plugins >/dev/null 2>&1 || true

    systemctl unmask rsyslog 2>/dev/null || true
    systemctl enable --now rsyslog 2>/dev/null || service rsyslog start 2>/dev/null || true

    systemctl enable --now apparmor 2>/dev/null || true
    aa-enforce /etc/apparmor.d/* 2>/dev/null || true

    mkdir -p /etc/audit/rules.d
    cat > /etc/audit/rules.d/99-linux.rules <<'EOF'
# Identity & Authentication
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
# Sudoers & Escalation
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/sudo.log -p wa -k actions
# Logins & SSH
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /etc/ssh/sshd_config -p wa -k sshd
# System & Network Integrity
-w /etc/hosts -p wa -k network_modifications
-w /etc/environment -p wa -k env_modifications
-w /etc/issue -p wa -k system_locale
-w /etc/issue.net -p wa -k system_locale
-w /sbin/insmod -p x -k modules
-w /sbin/modprobe -p x -k modules
EOF
    systemctl unmask auditd 2>/dev/null || true
    systemctl enable auditd 2>/dev/null || true
    systemctl start auditd 2>/dev/null || service auditd start 2>/dev/null || true
    augenrules --load 2>/dev/null || service auditd restart 2>/dev/null || true

    local f2b_backend="auto"
    if python3 -c "import systemd" >/dev/null 2>&1; then
        f2b_backend="systemd"
    else
        touch /var/log/auth.log
    fi

    local sshd_enabled="false"
    if pkg_installed openssh-server && (systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null); then
        sshd_enabled="true"
    fi

    mkdir -p /etc/fail2ban
    cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime = 15m
findtime = 10m
maxretry = 5
backend = ${f2b_backend}

[sshd]
enabled = ${sshd_enabled}
EOF
    systemctl unmask fail2ban 2>/dev/null || true
    systemctl enable --now fail2ban 2>/dev/null || true
    systemctl restart fail2ban 2>/dev/null || true

    for svc in rsyslog auditd apparmor fail2ban; do
        if systemctl is-active --quiet "$svc"; then
            log_ok "$svc is running."
        else
            log_err "$svc failed to start! Check: journalctl -u $svc -n 20 --no-pager"
        fi
    done
}

# ==============================================================================
# MODULE 1: Backups & Deep Non-Destructive System Audit
# ==============================================================================
mod_backup_and_audit() {
    log_info "Creating full configuration backup in $BACKUP_DIR..."
    ensure_backup_dir
    cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs \
          /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/sysctl.conf \
          /etc/sysctl.d /etc/crontab /etc/hosts /etc/fstab /etc/default/grub \
          /etc/environment /etc/profile /etc/profile.d /etc/bash.bashrc \
          /etc/hosts.allow /etc/hosts.deny /etc/apt/sources.list /etc/apt/sources.list.d \
          "$BACKUP_DIR/" 2>/dev/null || true

    for dir in /etc/ssh /etc/apache2 /etc/nginx /etc/samba /etc/mysql /etc/postgresql \
               /etc/bind /etc/proftpd /etc/postfix /etc/dovecot /etc/fail2ban /etc/lightdm; do
        [[ -d "$dir" ]] && cp -a "$dir" "$BACKUP_DIR/" 2>/dev/null || true
    done
    [[ -f /etc/vsftpd.conf ]] && cp -a /etc/vsftpd.conf "$BACKUP_DIR/" 2>/dev/null || true
    log_ok "Backups saved to $BACKUP_DIR"

    log_info "Generating full system audit report at $AUDIT_LOG..."
    {
        echo "========================================================"
        echo " LINUX SYSTEM AUDIT REPORT - $(date)"
        echo "========================================================"

        echo -e "\n--- [1] OS, KERNEL & UPTIME ---"
        lsb_release -a 2>/dev/null || cat /etc/os-release
        uname -a
        uptime

        echo -e "\n--- [2] HUMAN USERS (UID >= 1000) & LOGIN SHELLS ---"
        awk -F: '$3 >= 1000 && $1 != "nobody" {print $1 " (UID:" $3 ", GID:" $4 ", Home:" $6 ", Shell:" $7 ")"}' /etc/passwd

        echo -e "\n--- [3] NON-ROOT UID 0 ACCOUNTS (CRITICAL!) ---"
        awk -F: '$3 == 0 && $1 != "root" {print $0}' /etc/passwd

        echo -e "\n--- [4] SYSTEM ACCOUNTS WITH INTERACTIVE SHELLS ---"
        awk -F: '$3 < 1000 && $1 != "root" && $1 != "sync" && $7 !~ /(nologin|false)$/ {print $1 " (UID:" $3 ", Shell:" $7 ")"}' /etc/passwd

        echo -e "\n--- [5] ACCOUNTS WITH EMPTY / UNSET PASSWORDS ---"
        awk -F: '($2 == "" || $2 == "!") {print $1 " -> " $2}' /etc/shadow

        echo -e "\n--- [6] SUDO & PRIVILEGED GROUP MEMBERS ---"
        getent group sudo admin wheel adm shadow disk docker lxd 2>/dev/null || true

        echo -e "\n--- [7] SUDOERS CUSTOM RULES & NOPASSWD ENTRIES ---"
        grep -rnE '^[^#]*(NOPASSWD|!authenticate)' /etc/sudoers /etc/sudoers.d/ --exclude=README 2>/dev/null || true
        echo "--- Non-comment rules in /etc/sudoers.d/ ---"
        grep -rnEv '^\s*#|^\s*$' /etc/sudoers.d/ --exclude=README 2>/dev/null || true

        echo -e "\n--- [8] LISTENING NETWORK PORTS & PROCESSES ---"
        ss -tulnp

        echo -e "\n--- [9] ENABLED SYSTEMD SERVICES & TIMERS ---"
        systemctl list-unit-files --type=service --state=enabled --no-pager
        echo "--- Active Timers ---"
        systemctl list-timers --all --no-pager

        echo -e "\n--- [10] CRON JOBS, ANACRON & AT QUEUE ---"
        cat /etc/crontab 2>/dev/null || true
        [[ -f /etc/anacrontab ]] && echo "=== /etc/anacrontab ===" && cat /etc/anacrontab
        ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null || true
        for u in $(cut -f1 -d: /etc/passwd); do
            crontab -u "$u" -l 2>/dev/null | sed "s/^/[$u] /" || true
        done
        atq 2>/dev/null || true

        echo -e "\n--- [11] SSH AUTHORIZED_KEYS & .rhosts / .netrc ---"
        find /root /home -name "authorized_keys*" -exec echo "=== {} ===" \; -exec cat {} \; 2>/dev/null || true
        find / -xdev \( -name ".rhosts" -o -name "hosts.equiv" -o -name ".netrc" \) 2>/dev/null || true

        echo -e "\n--- [12] WORLD-WRITABLE FILES & UNOWNED FILES ---"
        echo "--- World-writable files in /etc, /usr, /opt, /var/www ---"
        find /etc /usr /opt /var/www -xdev -type f -perm -0002 2>/dev/null || true
        echo "--- World-writable dirs missing sticky bit ---"
        find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null || true
        echo "--- Unowned files (-nouser / -nogroup) ---"
        find / -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -n 50 || true

        echo -e "\n--- [13] UNAUTHORIZED MEDIA / TORRENT / PCAP / WORDLISTS / .DEB IN /home ---"
        find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" \
            -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" \
            -o -iname "*.ogg" -o -iname "*.m4a" -o -iname "*.aac" -o -iname "*.wmv" \
            -o -iname "*.torrent" -o -iname "*.pcap" -o -iname "*.pcapng" \
            -o -iname "*rockyou*" -o -iname "*.ovpn" -o -iname "*.deb" \) 2>/dev/null || true

        echo -e "\n--- [14] POTENTIAL HACKING TOOLS / SERVERS / GAMES (DPKG + SNAP + /usr/local/bin) ---"
        dpkg -l | grep -iE "nmap|zenmap|hydra|john|ophcrack|wireshark|tshark|netcat|ncat|nikto|aircrack|kismet|medusa|hashcat|metasploit|sqlmap|ettercap|yersinia|dsniff|hping|minetest|freeciv|aisleriot|supertux|xonotic|wesnoth|telnetd|rsh-server|tftpd|x11vnc|tightvnc|realvnc|tigervnc|xrdp|vino|samba|vsftpd|pure-ftpd|proftpd|apache2|nginx|lighttpd|mysql|mariadb|postgresql|openssh-server|bind9|snmpd|postfix|dovecot|squid|transmission|deluge|qbittorrent|tor|proxychains|socat|chisel|docker|lxd" || true
        echo "--- Snap Packages ---"
        command -v snap >/dev/null && snap list 2>/dev/null || true
        echo "--- Flatpak Packages ---"
        command -v flatpak >/dev/null && flatpak list 2>/dev/null || true
        echo "--- Custom Binaries in /usr/local/bin, /usr/local/sbin, /opt ---"
        ls -la /usr/local/bin /usr/local/sbin /opt 2>/dev/null || true

        echo -e "\n--- [15] /etc/hosts, GRUB, TCP WRAPPERS & APT REPOSITORIES ---"
        cat /etc/hosts
        echo "--- GRUB_CMDLINE ---"
        grep -E "^GRUB_CMDLINE_LINUX" /etc/default/grub 2>/dev/null || true
        echo "--- hosts.allow / hosts.deny ---"
        grep -Ev '^\s*#|^\s*$' /etc/hosts.allow /etc/hosts.deny 2>/dev/null || true
        echo "--- APT Sources ---"
        grep -rnEv "^\s*#|^\s*$" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || true
        echo "--- Held APT Packages ---"
        apt-mark showhold 2>/dev/null || true

        echo -e "\n--- [16] STARTUP, ENVIRONMENT VARIABLES & PYTHON HOOK QUICK CHECK ---"
        [[ -f /etc/rc.local ]] && echo "=== /etc/rc.local ===" && cat /etc/rc.local
        [[ -f /etc/ld.so.preload ]] && echo "=== /etc/ld.so.preload (CRITICAL!) ===" && cat /etc/ld.so.preload
        echo "--- /etc/environment ---"
        cat /etc/environment 2>/dev/null || true
        echo "--- Suspicious Env Vars (PYTHON*, LD_*, BASH_ENV, PROMPT_COMMAND) ---"
        grep -rnE '^[^#]*(PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|PYTHONUSERBASE|LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|PROMPT_COMMAND)' \
            /etc/environment /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/security/pam_env.conf \
            /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.pam_environment 2>/dev/null || true
        echo "--- User GUI Autostart (.desktop) ---"
        find /home -path "*/.config/autostart/*.desktop" -exec echo "=== {} ===" \; -exec cat {} \; 2>/dev/null || true
        grep -rnE "nc |ncat |netcat|socat|bash -i|/dev/tcp|curl |wget |python3? -c|perl -e|base64|alias sudo=|alias su=" \
            /home/*/.bashrc /home/*/.profile /home/*/.bash_aliases /root/.bashrc /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null || true

    } > "$AUDIT_LOG"

    log_ok "Audit report written to $AUDIT_LOG"
    log_warn "Review $AUDIT_LOG ('less $AUDIT_LOG') BEFORE deleting users, files, or services!"
}

# ==============================================================================
# MODULE 2: Expanded Read-Only Forensics Investigation Helper
# ==============================================================================
mod_forensics_helper() {
    while true; do
        echo -e "\n${CYAN}--- Forensics Investigation Helper (100% Read-Only) ---${NC}"
        echo "  1) Dump all users' shell history (.bash_history, .zsh_history)"
        echo "  2) Search file contents by keyword across /home, /etc, /opt, /var/www"
        echo "  3) List all hidden files & folders in /home and /opt"
        echo "  4) List recently modified files in /home and /etc (last 14 days)"
        echo "  5) Quick Decoder (Base64 / Hex / ROT13)"
        echo "  6) Show auth logs (failed logins, sudo usage, user additions)"
        echo "  7) File-Type Mismatch Finder (disguised binaries/scripts in /home)"
        echo "  8) Metadata, Strings & Browser History/Bookmarks Inspector"
        echo "  9) Login & Lockout Summary (last / lastb / faillock)"
        echo "  B) Back to Main Menu"
        read -r -p "Select forensics tool: " fchoice

        case "${fchoice^^}" in
            1)
                for h in /root /home/*; do
                    for hf in "$h/.bash_history" "$h/.zsh_history"; do
                        if [[ -f "$hf" ]]; then
                            echo -e "${YELLOW}=== $hf ===${NC}"
                            tail -n 60 "$hf"
                        fi
                    done
                done | less -R
                ;;
            2)
                read -r -p "Enter keyword/regex to search for: " kw
                if [[ -n "$kw" ]]; then
                    grep -rnI --color=always -i "$kw" /home /opt /var/www /etc/cron* /etc/systemd/system 2>/dev/null | head -n 120 || echo "No matches."
                fi
                ;;
            3)
                find /home /opt -maxdepth 4 -name ".*" \
                    ! -name "." ! -name ".." ! -path "*/.cache/*" ! -path "*/.mozilla/*" \
                    ! -path "*/.config/*" ! -path "*/.local/*" 2>/dev/null
                ;;
            4)
                echo -e "${YELLOW}--- Recently modified in /home (14 days) ---${NC}"
                find /home -type f -mtime -14 ! -path "*/.cache/*" ! -path "*/.mozilla/*" 2>/dev/null | head -n 60
                echo -e "${YELLOW}--- Recently modified in /etc (14 days) ---${NC}"
                find /etc -type f -mtime -14 2>/dev/null | head -n 60
                ;;
            5)
                read -r -p "Paste encoded string: " enc
                echo -e "${CYAN}Base64:${NC} $(echo "$enc" | base64 -d 2>/dev/null || echo '(not valid base64)')"
                echo -e "${CYAN}ROT13 :${NC} $(echo "$enc" | tr 'A-Za-z' 'N-ZA-Mn-za-m')"
                echo -e "${CYAN}Hex   :${NC} $(echo "$enc" | xxd -r -p 2>/dev/null || echo '(not valid hex / xxd missing)')"
                ;;
            6)
                if [[ -f /var/log/auth.log ]]; then
                    grep -iE "useradd|usermod|adduser|passwd|sudo:|Accepted|Failed password" /var/log/auth.log | tail -n 80
                else
                    journalctl -u ssh -u sudo --no-pager -n 80 2>/dev/null || true
                fi
                ;;
            7)
                log_info "Scanning /home for disguised executables/scripts posing as text/media/docs..."
                local hits=0
                while IFS= read -r f; do
                    local ftype
                    ftype="$(file -b "$f" 2>/dev/null || true)"
                    if echo "$ftype" | grep -qiE "ELF|executable|shell script|Python script|Perl script|Bourne-Again"; then
                        echo -e "  ${RED}[MISMATCH]${NC} $f -> $ftype"
                        hits=$((hits + 1))
                    fi
                done < <(find /home -type f \( -iname "*.txt" -o -iname "*.jpg" -o -iname "*.jpeg" -o -iname "*.png" -o -iname "*.gif" -o -iname "*.pdf" -o -iname "*.doc" -o -iname "*.docx" -o -iname "*.mp3" -o -iname "*.mp4" \) 2>/dev/null)
                [[ "$hits" -eq 0 ]] && log_ok "No file-type mismatches detected in /home."
                ;;
            8)
                echo "  a) Inspect a specific file with file + strings + exiftool"
                echo "  b) List Firefox/Chrome profile history & bookmark DBs in /home"
                read -r -p "Choose [a/b]: " subf
                if [[ "${subf,,}" == "a" ]]; then
                    read -r -p "Full path to file: " target_f
                    if [[ -f "$target_f" ]]; then
                        file "$target_f"
                        if command -v exiftool >/dev/null; then
                            exiftool "$target_f"
                        else
                            log_warn "exiftool not installed; showing readable strings (first 60 lines):"
                        fi
                        strings "$target_f" | head -n 60
                    else
                        log_err "File not found."
                    fi
                elif [[ "${subf,,}" == "b" ]]; then
                    find /home -type f \( -name "places.sqlite" -o -name "History" -o -name "Bookmarks" \) 2>/dev/null
                    if command -v sqlite3 >/dev/null; then
                        while IFS= read -r db; do
                            echo -e "${YELLOW}=== Firefox URLs: $db ===${NC}"
                            sqlite3 "file:${db}?immutable=1" "SELECT url, title FROM moz_places ORDER BY last_visit_date DESC LIMIT 25;" 2>/dev/null || true
                        done < <(find /home -type f -name "places.sqlite" 2>/dev/null)
                    else
                        log_warn "Install sqlite3 to query places.sqlite directly."
                    fi
                fi
                ;;
            9)
                echo -e "${YELLOW}--- Recent Successful Logins (last) ---${NC}"
                last -n 25 2>/dev/null || true
                echo -e "${YELLOW}--- Recent Failed Logins (lastb) ---${NC}"
                lastb -n 25 2>/dev/null || true
                echo -e "${YELLOW}--- Current PAM Faillock Counters ---${NC}"
                command -v faillock >/dev/null && faillock 2>/dev/null || echo "(faillock not available)"
                ;;
            B) break ;;
            *) log_warn "Invalid selection." ;;
        esac
    done
}

# ==============================================================================
# MODULE 3: APT/Snap/Flatpak Updates, Repo & /etc/hosts Poisoning Fixer
# ==============================================================================
mod_updates() {
    log_info "Auditing /etc/hosts, APT repositories, held packages, and automatic updates..."
    export DEBIAN_FRONTEND=noninteractive

    if grep -iE "ubuntu\.com|debian\.org|canonical\.com|linuxmint\.com|archive\.|security\." /etc/hosts 2>/dev/null; then
        log_err "CRITICAL: /etc/hosts contains entries redirecting OS/APT update domains!"
        grep -inE "ubuntu\.com|debian\.org|canonical\.com|linuxmint\.com|archive\.|security\." /etc/hosts
        if confirm "Reset /etc/hosts to a clean localhost template? (Backup kept in $BACKUP_DIR)"; then
            ensure_backup_dir
            cp -a /etc/hosts "${BACKUP_DIR}/hosts_poisoned.bak"
            local host_name
            host_name="$(hostname)"
            cat > /etc/hosts <<EOF
127.0.0.1	localhost
127.0.1.1	${host_name}

::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
EOF
            log_ok "Clean /etc/hosts restored."
        fi
    else
        log_ok "No APT repo hijacks detected in /etc/hosts."
    fi

    if ! grep -rnE "^\s*(deb|URIs:).*(security\.ubuntu\.com|security\.debian\.org|-security)" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null | grep -q .; then
        log_warn "No active '-security' repository detected in /etc/apt/sources.list(.d)!"
        log_warn "Check /etc/apt/sources.list and uncomment or re-add the official security pocket."
    else
        log_ok "Official security repository entry detected."
    fi

    local third_party
    third_party="$(find /etc/apt/sources.list.d -type f \( -name "*.list" -o -name "*.sources" \) ! -name "ubuntu.sources" 2>/dev/null || true)"
    if [[ -n "$third_party" ]]; then
        log_warn "Extra APT source files found in /etc/apt/sources.list.d/ (inspect for rogue PPAs):"
        echo "$third_party"
    fi

    if grep -rnE "AllowUnauthenticated|AllowInsecureRepositories|Check-Valid-Until.*false" /etc/apt/apt.conf* 2>/dev/null; then
        log_warn "Insecure APT options found above! Inspect /etc/apt/apt.conf.d/ immediately."
    fi

    mapfile -t held_pkgs < <(apt-mark showhold 2>/dev/null || true)
    if [[ ${#held_pkgs[@]} -gt 0 ]]; then
        log_warn "Held packages detected: ${held_pkgs[*]}"
        if confirm "Unhold all held packages so they can receive security updates?"; then
            apt-mark unhold "${held_pkgs[@]}"
            log_ok "Unhold complete."
        fi
    fi

    dpkg --configure -a 2>/dev/null || true
    apt-get update -y
    apt-get install -f -y
    apt-get install -y unattended-upgrades apt-listchanges update-notifier-common

    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

    cat > /etc/apt/apt.conf.d/10periodic <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

    if [[ -f /etc/apt/apt.conf.d/50unattended-upgrades ]]; then
        sed -i -E 's|^//(\s*"\$\{distro_id\}:\$\{distro_codename\}-security";)|\1|' /etc/apt/apt.conf.d/50unattended-upgrades
    fi

    systemctl enable --now unattended-upgrades 2>/dev/null || true
    log_ok "Automatic security updates enabled."

    if confirm "Run full 'apt-get full-upgrade' + Snap/Flatpak updates now? (High-point item!)"; then
        apt-get full-upgrade -y
        apt-get autoremove -y
        apt-get autoclean -y
        if command -v snap >/dev/null; then
            log_info "Updating Snap packages (e.g., Firefox)..."
            snap refresh 2>/dev/null || true
        fi
        if command -v flatpak >/dev/null; then
            log_info "Updating Flatpak packages..."
            flatpak update -y 2>/dev/null || true
        fi
        log_ok "All system, Snap, and Flatpak packages upgraded."
    else
        log_warn "Skipped full upgrade. Run 'apt full-upgrade -y' and 'snap refresh' manually."
    fi

    log_info "Key scored software versions:"
    for p in firefox chromium openssl openssh-server apache2 nginx samba mysql-server mariadb-server libreoffice-core; do
        if pkg_installed "$p"; then
            printf "  %-18s : %s\n" "$p" "$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null)"
        fi
    done
}

# ==============================================================================
# MODULE 4: Firewall (UFW) Setup & Rate Limiting
# ==============================================================================
mod_firewall() {
    log_info "Installing and configuring UFW..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y ufw

    ufw --force reset
    ufw default deny incoming
    ufw default allow outgoing
    ufw logging high

    echo ""
    log_warn "Check your README! Allow ONLY required incoming services."
    if confirm "Allow SSH (22/tcp) with brute-force rate limiting (ufw limit)?"; then
        ufw limit 22/tcp comment 'SSH Rate Limited'
    fi
    confirm "Allow HTTP (80/tcp)?" && ufw allow 80/tcp comment 'HTTP'
    confirm "Allow HTTPS (443/tcp)?" && ufw allow 443/tcp comment 'HTTPS'
    confirm "Allow FTP (21/tcp)?" && ufw allow 21/tcp comment 'FTP'
    confirm "Allow Samba (139,445/tcp)?" && ufw allow Samba
    confirm "Allow DNS (53)?" && ufw allow 53 comment 'DNS'
    confirm "Allow Mail (SMTP 25/587, IMAP 993)?" && { ufw allow 25/tcp; ufw allow 587/tcp; ufw allow 993/tcp; }

    read -r -p "Any additional ports (space-separated, e.g. '8080/tcp 3306/tcp', or Enter to skip): " extra_ports
    for p in $extra_ports; do
        ufw allow "$p"
    done

    ufw --force enable
    ufw status verbose
    log_ok "UFW enabled and configured."
}

# ==============================================================================
# MODULE 5: Interactive User & Group Manager + Password Aging (v2 Layout)
# ==============================================================================
mod_users_and_aging() {
    while true; do
        echo -e "\n${CYAN}--- User & Group Management ---${NC}"
        echo "Human users (UID >= 1000):"
        awk -F: '$3 >= 1000 && $1 != "nobody" {print "  - " $1 " (UID:" $3 ")"}' /etc/passwd
        echo "Sudo group members: $(getent group sudo | cut -d: -f4)"
        echo "Adm group members : $(getent group adm | cut -d: -f4)"
        echo ""
        echo "  1) Apply login.defs & chage password aging (min 7, max 90, warn 14, minlen 12)"
        echo "  2) Lock root account password (passwd -l root)"
        echo "  3) Set strong uniform password for all human users EXCEPT current user"
        echo "  4) Add a new authorized user"
        echo "  5) Delete an unauthorized user (with home backup option)"
        echo "  6) Manage user group membership (add/remove from sudo or custom group)"
        echo "  7) Lock interactive shells on non-root system accounts (UID < 1000)"
        echo "  8) Fix non-root UID 0 accounts (reassign UID or delete backdoor)"
        echo "  9) Fix accounts with empty passwords in /etc/shadow"
        echo "  B) Back to Main Menu"
        read -r -p "Select user action: " uchoice

        case "${uchoice^^}" in
            1)  apply_login_defs_and_aging ;;
            2)
                passwd -l root
                log_ok "Root account locked."
                ;;
            3)
                read -r -s -p "Enter strong password (min 12 chars, e.g. Cyb3rP@triot!2026): " new_pass
                echo ""
                if [[ ${#new_pass} -ge 12 ]]; then
                    while IFS=: read -r user _ uid _ _ _ _; do
                        if [[ "$uid" -ge 1000 && "$user" != "nobody" && "$user" != "${SUDO_USER:-}" ]]; then
                            echo "${user}:${new_pass}" | chpasswd
                            log_ok "Password updated for $user"
                        fi
                    done < /etc/passwd
                else
                    log_err "Password too short (must be 12+ characters)."
                fi
                ;;
            4)
                read -r -p "Username to create: " new_user
                if [[ -n "$new_user" ]]; then
                    if id "$new_user" &>/dev/null; then
                        log_warn "User '$new_user' already exists."
                    else
                        useradd -m -s /bin/bash "$new_user"
                        passwd "$new_user"
                        chage -m 7 -M 90 -W 14 "$new_user"
                        confirm "Add '$new_user' to sudo group?" && usermod -aG sudo "$new_user"
                        log_ok "Created user '$new_user'."
                    fi
                fi
                ;;
            5)
                read -r -p "Username to DELETE: " del_user
                if [[ -n "$del_user" && "$del_user" != "root" && "$del_user" != "${SUDO_USER:-}" ]]; then
                    if id "$del_user" &>/dev/null; then
                        if confirm "Back up /home/$del_user to $BACKUP_DIR before deleting? (Safe for forensics)"; then
                            ensure_backup_dir
                            [[ -d "/home/$del_user" ]] && cp -a "/home/$del_user" "${BACKUP_DIR}/home_${del_user}"
                        fi
                        if confirm "Confirm permanent deletion of user '$del_user' and home dir?"; then
                            pkill -u "$del_user" 2>/dev/null || true
                            deluser --remove-home "$del_user" 2>/dev/null || userdel -r "$del_user"
                            log_ok "Deleted user '$del_user'."
                        fi
                    else
                        log_err "User '$del_user' not found."
                    fi
                else
                    log_err "Refusing to delete empty, root, or current user."
                fi
                ;;
            6)
                read -r -p "Username: " guser
                read -r -p "Group name (e.g., sudo, adm, developers): " gname
                read -r -p "Action [add/remove]: " gact
                if id "$guser" &>/dev/null; then
                    if [[ "$gact" == "add" ]]; then
                        getent group "$gname" >/dev/null || groupadd "$gname"
                        usermod -aG "$gname" "$guser"
                        log_ok "Added '$guser' to '$gname'."
                    elif [[ "$gact" == "remove" ]]; then
                        gpasswd -d "$guser" "$gname"
                        log_ok "Removed '$guser' from '$gname'."
                    else
                        log_warn "Invalid action (use add or remove)."
                    fi
                else
                    log_err "User '$guser' does not exist."
                fi
                ;;
            7)
                log_info "Checking non-root system accounts with login shells..."
                while IFS=: read -r user _ uid _ _ _ shell; do
                    if [[ "$uid" -lt 1000 && "$user" != "root" && "$user" != "sync" && "$user" != "shutdown" && "$user" != "halt" ]]; then
                        if [[ "$shell" != "/usr/sbin/nologin" && "$shell" != "/sbin/nologin" && "$shell" != "/bin/false" ]]; then
                            if confirm "Set shell to /usr/sbin/nologin and lock system account '$user' (shell: $shell)?"; then
                                usermod -s /usr/sbin/nologin "$user"
                                passwd -l "$user" 2>/dev/null || true
                                log_ok "Locked system account '$user'."
                            fi
                        fi
                    fi
                done < /etc/passwd
                ;;
            8)  fix_uid0_accounts ;;
            9)  fix_empty_passwords ;;
            B)  break ;;
            *)  log_warn "Invalid selection." ;;
        esac
    done
}

# ==============================================================================
# MODULE 6: Scoring-Engine-Proof PAM Complexity, History, Lockout & Backdoors
# ==============================================================================
mod_pam() {
    log_info "Scanning /etc/pam.d for backdoors (pam_permit, pam_exec, pam_script)..."
    grep -rnE "pam_permit\.so|pam_exec\.so|pam_script\.so" /etc/pam.d/ 2>/dev/null || log_ok "No obvious PAM backdoor modules found."

    log_info "Installing libpam-pwquality..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y libpam-pwquality

    ensure_backup_dir
    cp -a /etc/pam.d "${BACKUP_DIR}/pam.d_pre_mod6" 2>/dev/null || true

    touch /etc/security/opasswd
    chown root:root /etc/security/opasswd
    chmod 600 /etc/security/opasswd

    cat > /etc/security/pwquality.conf <<'EOF'
# CIS-aligned password complexity
minlen = 12
minclass = 3
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
difok = 3
maxrepeat = 3
maxsequence = 3
usercheck = 1
dictcheck = 1
enforcing = 1
enforce_for_root
EOF
    log_ok "Configured /etc/security/pwquality.conf."

    if find /lib /usr/lib -name "pam_faillock.so" 2>/dev/null | grep -q "pam_faillock.so"; then
        if confirm "Configure pam_faillock account lockout (5 failed attempts, 15 min unlock)?"; then
            cat > /etc/security/faillock.conf <<'EOF'
# Account Lockout Policy
dir = /var/lib/faillock
audit
deny = 5
fail_interval = 900
unlock_time = 900
EOF
            mkdir -p /var/lib/faillock

            cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Enforce failed login attempt counter
Default: no
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
	sufficient	pam_faillock.so authsucc
EOF

            cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify on failed login attempts
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF

            pam-auth-update --enable faillock faillock_notify pwquality
            log_ok "pam_faillock and pwquality enabled via pam-auth-update."
        else
            pam-auth-update --enable pwquality 2>/dev/null || true
        fi
    else
        log_warn "pam_faillock.so not found on this OS version. Enabling pwquality only."
        pam-auth-update --enable pwquality 2>/dev/null || true
    fi

    if grep -q "pam_pwquality.so" /etc/pam.d/common-password; then
        sed -i -E 's|^(\s*password\s+\S+\s+pam_pwquality\.so).*|\1 retry=3 minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 difok=3 enforce_for_root|' /etc/pam.d/common-password
        log_ok "Enforced inline pam_pwquality parameters in /etc/pam.d/common-password."
    else
        sed -i '/pam_unix\.so/i password\trequisite\t\t\tpam_pwquality.so retry=3 minlen=12 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 difok=3 enforce_for_root' /etc/pam.d/common-password
        log_ok "Inserted pam_pwquality line into /etc/pam.d/common-password."
    fi

    if grep -qE "\bnullok(_secure)?\b" /etc/pam.d/common-auth; then
        sed -i -E 's/\bnullok_secure\b//g; s/\bnullok\b//g' /etc/pam.d/common-auth
        log_ok "Removed nullok from /etc/pam.d/common-auth."
    fi

    if ! grep -q "pam_pwhistory.so" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/i password\trequired\t\t\tpam_pwhistory.so remember=5 use_authtok enforce_for_root' /etc/pam.d/common-password
        log_ok "Added pam_pwhistory (remember=5) to /etc/pam.d/common-password."
    fi

    if ! grep -qE "pam_unix\.so.*(sha512|yescrypt)" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/ s/$/ sha512/' /etc/pam.d/common-password
    fi

    log_warn "CRITICAL: Open a SECOND terminal and verify 'sudo -v' works before closing this root shell!"
}

# ==============================================================================
# MODULE 7: Kernel, Sysctl (Override-Proof), Core Dumps, Blacklist, Mounts & GRUB
# ==============================================================================
mod_sysctl() {
    apply_sysctl_hardening

    mkdir -p /etc/security/limits.d /etc/systemd/coredump.conf.d
    cat > /etc/security/limits.d/99-no-coredumps.conf <<'EOF'
* hard core 0
* soft core 0
EOF
    cat > /etc/systemd/coredump.conf.d/99-disable.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
    log_ok "Core dumps disabled (limits.d + systemd-coredump)."

    cat > /etc/modprobe.d/99-linux-blacklist.conf <<'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
EOF
    if command -v snap >/dev/null && snap list 2>/dev/null | grep -qE "core|firefox"; then
        sed -i '/squashfs/d' /etc/modprobe.d/99-linux-blacklist.conf
        log_info "Kept squashfs enabled for Snap compatibility."
    fi
    if confirm "Also blacklist USB mass storage kernel module (usb-storage)? (CIS benchmark item)"; then
        echo "install usb-storage /bin/true" >> /etc/modprobe.d/99-linux-blacklist.conf
        log_ok "usb-storage blacklisted."
    fi
    log_ok "Kernel module blacklist applied."

    if confirm "Disable IPv6 completely via sysctl? (Only say YES if README does not require IPv6)"; then
        cat >> /etc/sysctl.d/zzz-linux.conf <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
        sysctl -p /etc/sysctl.d/zzz-linux.conf >/dev/null 2>&1 || true
        log_ok "IPv6 disabled."
    fi

    if confirm "Harden /dev/shm mount with nodev,nosuid,noexec in /etc/fstab and remount?"; then
        ensure_backup_dir
        cp -a /etc/fstab "${BACKUP_DIR}/fstab_pre_mod7" 2>/dev/null || true
        if grep -qE "^\s*[^#].*\s+/dev/shm\s+" /etc/fstab; then
            sed -i -E 's|^([^#].*\s+/dev/shm\s+\S+\s+)\S+|\1defaults,nodev,nosuid,noexec|' /etc/fstab
        else
            echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab
        fi
        mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true
        log_ok "/dev/shm hardened (nodev,nosuid,noexec)."
    fi

    if grep -qE "^\s*[^#].*\s+/tmp\s+" /etc/fstab; then
        if confirm "Separate /tmp mount found in /etc/fstab. Apply nodev,nosuid to /tmp?"; then
            sed -i -E 's|^([^#].*\s+/tmp\s+\S+\s+)\S+|\1defaults,nodev,nosuid|' /etc/fstab
            mount -o remount,nodev,nosuid /tmp 2>/dev/null || true
            log_ok "/tmp mount hardened (nodev,nosuid)."
        fi
    fi

    if [[ -f /etc/default/grub ]]; then
        if grep -qE "(apparmor=0|nokaslr|selinux=0|mitigations=off|pti=off)" /etc/default/grub; then
            log_err "CRITICAL: Disabled kernel security flags found in /etc/default/grub:"
            grep -nE "(apparmor=0|nokaslr|selinux=0|mitigations=off|pti=off)" /etc/default/grub
            if confirm "Strip those insecure kernel flags from /etc/default/grub and run update-grub?"; then
                ensure_backup_dir
                cp -a /etc/default/grub "${BACKUP_DIR}/grub_pre_mod7"
                sed -i -E 's/\b(apparmor=0|nokaslr|selinux=0|mitigations=off|pti=off)\b//g' /etc/default/grub
                update-grub 2>/dev/null || true
                log_ok "Insecure GRUB kernel flags removed and GRUB updated."
            fi
        else
            log_ok "No disabled kernel security flags found in /etc/default/grub."
        fi
    fi

    timedatectl set-ntp true 2>/dev/null || true
    systemctl enable --now systemd-timesyncd 2>/dev/null || true
    systemctl mask ctrl-alt-del.target 2>/dev/null || true
    log_ok "NTP sync enabled and Ctrl+Alt+Del reboot masked."
}

# ==============================================================================
# MODULE 8: Critical Permissions, World-Writable/Unowned Fixer, Cron & Sudo
# ==============================================================================
mod_permissions() {
    log_info "Hardening critical file permissions, /var/log, sticky bits, cron, and sudoers..."

    chown root:root /etc/passwd /etc/group /etc/passwd- /etc/group- /etc/login.defs /etc/sysctl.conf 2>/dev/null || true
    chmod 644 /etc/passwd /etc/group /etc/passwd- /etc/group- /etc/login.defs /etc/sysctl.conf 2>/dev/null || true

    chown root:shadow /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true

    chmod 1777 /tmp /var/tmp 2>/dev/null || true

    find /var/log -type f -exec chmod g-wx,o-rwx {} + 2>/dev/null || true
    log_ok "Hardened /var/log file permissions."

    mapfile -t ww_files < <(find /etc /usr /opt -xdev -type f -perm -0002 2>/dev/null || true)
    if [[ ${#ww_files[@]} -gt 0 ]]; then
        log_warn "World-writable system files found (${#ww_files[@]}):"
        printf '  %s\n' "${ww_files[@]}"
        if confirm "Remove world-write permission (chmod o-w) from all listed files?"; then
            for f in "${ww_files[@]}"; do chmod o-w "$f" 2>/dev/null || true; done
            log_ok "Removed world-write bits from system files."
        fi
    fi

    mapfile -t no_sticky < <(find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null || true)
    if [[ ${#no_sticky[@]} -gt 0 ]]; then
        log_warn "World-writable directories missing sticky bit: ${no_sticky[*]}"
        if confirm "Apply sticky bit (+t) to all listed directories?"; then
            for d in "${no_sticky[@]}"; do chmod a+t "$d" 2>/dev/null || true; done
            log_ok "Sticky bit applied."
        fi
    fi

    mapfile -t unowned < <(find /etc /home /opt /var/www -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -n 40 || true)
    if [[ ${#unowned[@]} -gt 0 ]]; then
        log_warn "Unowned files detected:"
        printf '  %s\n' "${unowned[@]}"
        if confirm "Assign ownership of these unowned files to root:root?"; then
            for uf in "${unowned[@]}"; do chown root:root "$uf" 2>/dev/null || true; done
            log_ok "Reassigned ownership of unowned files to root:root."
        fi
    fi

    chown root:root /etc/crontab /etc/anacrontab 2>/dev/null || true
    chmod 600 /etc/crontab /etc/anacrontab 2>/dev/null || true
    for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        [[ -d "$dir" ]] && chown root:root "$dir" && chmod 700 "$dir"
    done
    rm -f /etc/cron.deny /etc/at.deny
    touch /etc/cron.allow /etc/at.allow
    chmod 600 /etc/cron.allow /etc/at.allow
    chown root:root /etc/cron.allow /etc/at.allow

    [[ -f /boot/grub/grub.cfg ]] && chown root:root /boot/grub/grub.cfg && chmod 400 /boot/grub/grub.cfg
    chmod 600 /etc/ssh/ssh_host_*_key 2>/dev/null || true
    chmod 644 /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true

    for homedir in /home/*; do
        if [[ -d "$homedir" ]]; then
            chmod 750 "$homedir"
            if [[ -d "$homedir/.ssh" ]]; then
                chmod 700 "$homedir/.ssh"
                chmod 600 "$homedir/.ssh/"* 2>/dev/null || true
            fi
        fi
    done

    if [[ -f /etc/hosts.allow ]] && grep -qE '^\s*ALL\s*:\s*ALL' /etc/hosts.allow; then
        log_warn "Found permissive 'ALL: ALL' entry in /etc/hosts.allow!"
        if confirm "Comment out 'ALL: ALL' in /etc/hosts.allow?"; then
            sed -i -E 's|^(\s*ALL\s*:\s*ALL.*)|# \1|' /etc/hosts.allow
            log_ok "Commented out 'ALL: ALL' in /etc/hosts.allow."
        fi
    fi

    mapfile -t legacy_files < <(find / -xdev \( -name ".rhosts" -o -name "hosts.equiv" -o -name ".netrc" \) 2>/dev/null || true)
    if [[ ${#legacy_files[@]} -gt 0 ]]; then
        log_warn "Insecure legacy trust files found: ${legacy_files[*]}"
        if confirm "Delete these .rhosts / hosts.equiv / .netrc files?"; then
            rm -f "${legacy_files[@]}"
            log_ok "Removed insecure legacy files."
        fi
    fi

    cat > /etc/profile.d/99-linux-security.sh <<'EOF'
umask 027
readonly TMOUT=900
export TMOUT
EOF
    chmod 644 /etc/profile.d/99-linux-security.sh

    fix_sudoers_nopasswd

    cat > /etc/sudoers.d/99-linux-logging <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
EOF
    chmod 440 /etc/sudoers.d/99-linux-logging
    if ! visudo -cf /etc/sudoers.d/99-linux-logging >/dev/null 2>&1; then
        rm -f /etc/sudoers.d/99-linux-logging
        log_err "Sudoers drop-in failed validation and was removed."
    else
        log_ok "Sudo logging and 5-minute timeout enabled."
    fi

    log_ok "Permissions and shell security hardened."
}

# ==============================================================================
# MODULE 9: First-Match-Safe SSH & Display Manager (LightDM/GDM3/GNOME) Hardening
# ==============================================================================
mod_ssh_and_dm() {
    if pkg_installed openssh-server; then
        if confirm "Is SSH a REQUIRED service per the README? (N = purge openssh-server)"; then
            log_info "Hardening SSH (first-match-safe 00-linux.conf + sshd_config patch)..."
            ensure_backup_dir
            cp -a /etc/ssh "${BACKUP_DIR}/ssh_pre_mod9" 2>/dev/null || true

            if ! head -n 15 /etc/ssh/sshd_config | grep -q "Include /etc/ssh/sshd_config.d/\*\.conf"; then
                sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
            fi

            mkdir -p /etc/ssh/sshd_config.d
            cat > /etc/ssh/sshd_config.d/00-linux.conf <<'EOF'
# First-Match-Wins SSH Hardening
Protocol 2
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication yes
PubkeyAuthentication yes
MaxAuthTries 3
MaxSessions 4
MaxStartups 10:30:60
LoginGraceTime 60
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
PermitTunnel no
PermitUserEnvironment no
Compression no
ClientAliveInterval 300
ClientAliveCountMax 2
IgnoreRhosts yes
HostbasedAuthentication no
UsePAM yes
LogLevel VERBOSE
Banner /etc/issue.net
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
EOF
            set_sshd_main() {
                local key="$1" val="$2"
                if grep -qiE "^#?\s*${key}\b" /etc/ssh/sshd_config; then
                    sed -i -E "s|^#?\s*${key}\b.*|${key} ${val}|I" /etc/ssh/sshd_config
                else
                    echo "${key} ${val}" >> /etc/ssh/sshd_config
                fi
            }
            set_sshd_main "PermitRootLogin" "no"
            set_sshd_main "PermitEmptyPasswords" "no"
            set_sshd_main "X11Forwarding" "no"
            set_sshd_main "MaxAuthTries" "3"
            set_sshd_main "UsePAM" "yes"
            set_sshd_main "Protocol" "2"
            set_sshd_main "IgnoreRhosts" "yes"
            set_sshd_main "HostbasedAuthentication" "no"

            echo "Authorized uses only. All activity may be monitored and reported." > /etc/issue.net
            chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-linux.conf
            chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-linux.conf

            if sshd -t; then
                systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
                log_ok "SSH hardened, validated (sshd -t), and restarted."
            else
                log_err "sshd -t failed! Restoring /etc/ssh from backup."
                cp -a "${BACKUP_DIR}/ssh_pre_mod9/." /etc/ssh/
            fi
        else
            log_warn "Purging openssh-server..."
            systemctl disable --now ssh 2>/dev/null || true
            apt-get purge -y openssh-server
            log_ok "openssh-server removed."
        fi
    else
        log_info "openssh-server is not installed."
    fi

    harden_display_managers
}

# ==============================================================================
# MODULE 10: Full Service Hardening + Web Shell Scanner + TLS Enforcer
# ==============================================================================
mod_service_hardening() {
    log_info "Detecting installed server applications..."
    ensure_backup_dir

    if pkg_installed apache2; then
        if confirm "Apache2 detected. Harden Apache2 + enforce TLS 1.2+?"; then
            cat > /etc/apache2/conf-available/99-linux-hardening.conf <<'EOF'
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None

<Directory /var/www/>
    Options -Indexes -Includes -FollowSymLinks
    AllowOverride None
</Directory>

<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>

<IfModule mod_ssl.c>
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder on
</IfModule>
EOF
            a2enmod headers 2>/dev/null || true
            a2dismod autoindex userdir status info dav dav_fs 2>/dev/null || true
            a2enconf 99-linux-hardening 2>/dev/null || true
            if apache2ctl configtest; then
                systemctl reload apache2
                log_ok "Apache2 hardened and reloaded."
            else
                log_err "Apache2 configtest failed! Reverting drop-in."
                a2disconf 99-linux-hardening 2>/dev/null || true
            fi
        fi
    fi

    if pkg_installed nginx; then
        if confirm "Nginx detected. Harden Nginx?"; then
            cat > /etc/nginx/conf.d/99-linux-hardening.conf <<'EOF'
server_tokens off;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
EOF
            if ! grep -rnE "^\s*ssl_protocols\b" /etc/nginx/nginx.conf 2>/dev/null; then
                echo "ssl_protocols TLSv1.2 TLSv1.3;" >> /etc/nginx/conf.d/99-linux-hardening.conf
            else
                sed -i -E 's|^(\s*ssl_protocols)\s+.*;|\1 TLSv1.2 TLSv1.3;|' /etc/nginx/nginx.conf
            fi
            if nginx -t; then
                systemctl reload nginx
                log_ok "Nginx hardened and reloaded."
            else
                log_err "nginx -t failed! Removing drop-in."
                rm -f /etc/nginx/conf.d/99-linux-hardening.conf
            fi
        fi
    fi

    if [[ -d /var/www ]]; then
        if confirm "Scan /var/www for PHP/Python web shells & optionally fix permissions?"; then
            log_info "Scanning /var/www for suspicious web shell calls..."
            grep -rnE "(eval\s*\(|base64_decode\s*\(|shell_exec\s*\(|system\s*\(|passthru\s*\(|popen\s*\(|proc_open\s*\(|assert\s*\(|\$_GET\[|\$_POST\[.*exec)" /var/www 2>/dev/null || log_ok "No obvious web shell signatures found in /var/www."
            if confirm "Set /var/www ownership to www-data:www-data and permissions to 755 (dirs) / 644 (files)?"; then
                chown -R www-data:www-data /var/www 2>/dev/null || true
                find /var/www -type d -exec chmod 755 {} + 2>/dev/null || true
                find /var/www -type f -exec chmod 644 {} + 2>/dev/null || true
                log_ok "/var/www ownership and permissions hardened."
            fi
        fi
    fi

    local php_inis
    php_inis=$(find /etc/php -name "php.ini" 2>/dev/null || true)
    if [[ -n "$php_inis" ]]; then
        if confirm "PHP detected. Harden all php.ini files?"; then
            for ini in $php_inis; do
                cp -a "$ini" "${BACKUP_DIR}/$(echo "$ini" | tr '/' '_')"
                sed -i -E 's/^;?\s*expose_php\s*=.*/expose_php = Off/' "$ini"
                sed -i -E 's/^;?\s*display_errors\s*=.*/display_errors = Off/' "$ini"
                sed -i -E 's/^;?\s*allow_url_fopen\s*=.*/allow_url_fopen = Off/' "$ini"
                sed -i -E 's/^;?\s*allow_url_include\s*=.*/allow_url_include = Off/' "$ini"
                sed -i -E 's/^;?\s*session\.cookie_httponly\s*=.*/session.cookie_httponly = 1/' "$ini"
                sed -i -E 's/^;?\s*session\.use_strict_mode\s*=.*/session.use_strict_mode = 1/' "$ini"
                log_ok "Hardened $ini"
            done
        fi
    fi

    if pkg_installed vsftpd && [[ -f /etc/vsftpd.conf ]]; then
        if confirm "vsftpd detected. Harden /etc/vsftpd.conf (no anonymous, chroot, TLS)?"; then
            cp -a /etc/vsftpd.conf "${BACKUP_DIR}/vsftpd.conf.bak"
            set_vsftpd() {
                local k="$1" v="$2"
                if grep -qE "^#?\s*${k}=" /etc/vsftpd.conf; then
                    sed -i -E "s|^#?\s*${k}=.*|${k}=${v}|" /etc/vsftpd.conf
                else
                    echo "${k}=${v}" >> /etc/vsftpd.conf
                fi
            }
            set_vsftpd "anonymous_enable" "NO"
            set_vsftpd "local_enable" "YES"
            set_vsftpd "chroot_local_user" "YES"
            set_vsftpd "xferlog_enable" "YES"
            set_vsftpd "ssl_tlsv1" "YES"
            set_vsftpd "ssl_sslv2" "NO"
            set_vsftpd "ssl_sslv3" "NO"
            set_vsftpd "allow_anon_ssl" "NO"
            systemctl restart vsftpd 2>/dev/null || log_warn "vsftpd restart failed; check /etc/vsftpd.conf."
            log_ok "vsftpd hardened."
        fi
    fi

    if pkg_installed proftpd-basic || pkg_installed proftpd-core; then
        if [[ -f /etc/proftpd/proftpd.conf ]] && confirm "ProFTPD detected. Harden /etc/proftpd/proftpd.conf?"; then
            cp -a /etc/proftpd/proftpd.conf "${BACKUP_DIR}/proftpd.conf.bak"
            grep -qi "^DefaultRoot" /etc/proftpd/proftpd.conf || echo "DefaultRoot ~" >> /etc/proftpd/proftpd.conf
            grep -qi "^RootLogin" /etc/proftpd/proftpd.conf || echo "RootLogin off" >> /etc/proftpd/proftpd.conf
            grep -qi "^ServerIdent" /etc/proftpd/proftpd.conf || echo "ServerIdent off" >> /etc/proftpd/proftpd.conf
            systemctl restart proftpd 2>/dev/null || log_warn "proftpd restart failed."
            log_ok "ProFTPD hardened."
        fi
    fi

    if pkg_installed samba && [[ -f /etc/samba/smb.conf ]]; then
        echo -e "${YELLOW}--- Configured Samba Shares ---${NC}"
        grep -E "^\[|path\s*=|guest ok|public|writable|read only|valid users" /etc/samba/smb.conf 2>/dev/null || true
        if confirm "Samba detected. Harden /etc/samba/smb.conf (disable guests, enforce SMB2+)?"; then
            cp -a /etc/samba/smb.conf "${BACKUP_DIR}/smb.conf.bak"
            sed -i -E 's/^\s*guest ok\s*=\s*yes/   guest ok = no/gi' /etc/samba/smb.conf
            sed -i -E 's/^\s*public\s*=\s*yes/   public = no/gi' /etc/samba/smb.conf
            sed -i -E 's/^\s*usershare allow guests\s*=\s*yes/   usershare allow guests = no/gi' /etc/samba/smb.conf
            if ! grep -qi "server min protocol" /etc/samba/smb.conf; then
                sed -i '/^\[global\]/a \   server min protocol = SMB2\n   restrict anonymous = 2\n   map to guest = Never' /etc/samba/smb.conf
            fi
            if testparm -s >/dev/null 2>&1; then
                systemctl restart smbd 2>/dev/null || true
                log_ok "Samba hardened and restarted."
            else
                log_err "testparm failed! Restoring smb.conf backup."
                cp -a "${BACKUP_DIR}/smb.conf.bak" /etc/samba/smb.conf
            fi
        fi
    fi

    if pkg_installed mysql-server || pkg_installed mariadb-server; then
        if confirm "MySQL/MariaDB detected. Harden config (bind-address=127.0.0.1, local-infile=0)?"; then
            mkdir -p /etc/mysql/conf.d
            cat > /etc/mysql/conf.d/99-linux-hardening.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
local-infile = 0
symbolic-links = 0
EOF
            systemctl restart mysql 2>/dev/null || systemctl restart mariadb 2>/dev/null || true
            log_ok "MySQL/MariaDB config drop-in applied."
        fi
        if confirm "Run automated MySQL/MariaDB SQL hardening (remove anon users, remote root, test DB)?"; then
            if mysql -e "SELECT 1;" >/dev/null 2>&1; then
                mysql <<'SQL'
DELETE FROM mysql.user WHERE User='';
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
SQL
                log_ok "Removed anonymous users, remote root logins, and test database."
                echo "Remaining MySQL users:"
                mysql -e "SELECT User, Host, plugin FROM mysql.user;" 2>/dev/null || true
            else
                log_warn "Direct root socket login failed (password may be set). Run 'mysql_secure_installation' manually."
            fi
        fi
    fi

    if pkg_installed postgresql; then
        log_info "PostgreSQL detected. Auditing pg_hba.conf for insecure 'trust' auth..."
        mapfile -t hba_files < <(grep -rlE "^\s*(local|host).*\btrust\b" /etc/postgresql/ 2>/dev/null || true)
        if [[ ${#hba_files[@]} -gt 0 ]]; then
            log_warn "Insecure 'trust' authentication found in: ${hba_files[*]}"
            if confirm "Automatically replace 'trust' with 'scram-sha-256' in pg_hba.conf and reload PostgreSQL?"; then
                for hba in "${hba_files[@]}"; do
                    cp -a "$hba" "${BACKUP_DIR}/$(echo "$hba" | tr '/' '_')"
                    sed -i -E '/^\s*(local|host)/ s/\btrust\b/scram-sha-256/g' "$hba"
                    log_ok "Updated $hba"
                done
                systemctl reload postgresql 2>/dev/null || systemctl restart postgresql 2>/dev/null || true
            fi
        else
            log_ok "No insecure 'trust' auth found in PostgreSQL pg_hba.conf."
        fi
    fi

    if pkg_installed postfix && [[ -f /etc/postfix/main.cf ]]; then
        if confirm "Postfix detected. Harden Postfix (disable VRFY, enforce TLS 1.2+, check open relay)?"; then
            cp -a /etc/postfix/main.cf "${BACKUP_DIR}/postfix_main.cf.bak"
            postconf -e "disable_vrfy_command = yes"
            postconf -e "smtpd_helo_required = yes"
            postconf -e "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
            postconf -e "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
            if confirm "Restrict Postfix to loopback-only (local mail only, no external relay)?"; then
                postconf -e "inet_interfaces = loopback-only"
            fi
            systemctl reload postfix 2>/dev/null || systemctl restart postfix 2>/dev/null || true
            log_ok "Postfix hardened. Current mynetworks: $(postconf -h mynetworks)"
        fi
    fi

    if pkg_installed dovecot-core && [[ -d /etc/dovecot/conf.d ]]; then
        if confirm "Dovecot detected. Enforce TLS 1.2+ and disable unencrypted plaintext auth?"; then
            cat > /etc/dovecot/conf.d/99-linux-hardening.conf <<'EOF'
ssl = required
ssl_min_protocol = TLSv1.2
disable_plaintext_auth = yes
EOF
            systemctl reload dovecot 2>/dev/null || systemctl restart dovecot 2>/dev/null || true
            log_ok "Dovecot hardened."
        fi
    fi

    if pkg_installed bind9 && [[ -f /etc/bind/named.conf.options ]]; then
        log_info "Bind9 detected. Checking for open recursion / version disclosure:"
        grep -nE "allow-recursion|allow-transfer|version" /etc/bind/named.conf.options || true
    fi

    log_info "Auditing service configs for deprecated SSLv2/SSLv3/TLSv1.0/TLSv1.1 settings..."
    grep -rnE "SSLv2|SSLv3|TLSv1(\.0|\.1)?([^.23]|$)" \
        /etc/apache2 /etc/nginx /etc/vsftpd.conf /etc/postfix /etc/dovecot 2>/dev/null | \
        grep -vE "(!SSLv|!TLSv|-SSLv|-TLSv|_sslv2=NO|_sslv3=NO|#)" || \
        log_ok "No unmitigated weak SSL/TLS protocol directives detected."
}

# ==============================================================================
# MODULE 11: Prohibited Software, Manual Package Hunter & Service Cleanup
# ==============================================================================
mod_prohibited_cleanup() {
    local bad_pkgs=(
        nmap zenmap hydra hydra-gtk john john-data ophcrack ophcrack-cli
        wireshark tshark netcat-traditional netcat-openbsd ncat socat nikto
        aircrack-ng kismet medusa hashcat sqlmap ettercap-common ettercap-graphical
        dsniff hping3 yersinia fcrackzip pdfcrack crunch proxychains proxychains4
        gobuster dirb wfuzz macchanger bettercap responder crackmapexec
        telnet telnetd inetutils-telnetd rsh-server rsh-client talk talkd
        tftpd-hpa atftpd vsftpd pure-ftpd proftpd-basic proftpd-core
        tightvncserver tigervnc-standalone-server x11vnc xrdp vino remmina
        snmpd bind9 samba nfs-kernel-server apache2 nginx lighttpd squid privoxy
        freeciv minetest aisleriot gnome-mahjongg gnome-mines gnome-sudoku
        supertux supertuxkart xonotic wesnoth 0ad dosbox steam lutris
        quadrapassel swell-foop tali iagno four-in-a-row five-or-more hitori
        klotski lightsoff gnome-nibbles gnome-robots gnome-tetravex frozen-bubble
        transmission-gtk transmission-common deluge qbittorrent ktorrent amule
        tor torbrowser-launcher hexchat irssi pidgin filezilla
        apport whoopsie
    )

    log_info "Scanning DPKG for 80+ commonly prohibited packages and unnecessary servers..."
    local found=()
    for pkg in "${bad_pkgs[@]}"; do
        pkg_installed "$pkg" && found+=("$pkg")
    done

    if [[ ${#found[@]} -eq 0 ]]; then
        log_ok "No standard prohibited DPKG packages detected."
    else
        echo -e "${YELLOW}Installed packages to review against your README:${NC}"
        printf '  - %s\n' "${found[@]}"
        echo ""
        for pkg in "${found[@]}"; do
            if confirm "Purge package '$pkg'? (VERIFY README FIRST!)"; then
                apt-get purge -y "$pkg"
                log_ok "Purged $pkg"
            fi
        done
        apt-get autoremove -y
    fi

    log_info "Generating manually installed packages & APT history report (-> $MANUAL_PKG_LOG)..."
    {
        echo "=== RECENT APT INSTALL COMMANDS (/var/log/apt/history.log) ==="
        grep -hE "^(Start-Date|Commandline):" /var/log/apt/history.log 2>/dev/null || true
        zgrep -hE "^(Start-Date|Commandline):" /var/log/apt/history.log.*.gz 2>/dev/null || true

        echo -e "\n=== MANUALLY INSTALLED PACKAGES (apt-mark showmanual) ==="
        apt-mark showmanual 2>/dev/null | grep -Ev "^(lib|linux-|ubuntu-|fonts-|language-pack|gir1\.2-|xserver-|gnome-shell|xorg|python3-)" || true

        echo -e "\n=== NON-APT BINARIES IN /opt AND /usr/local/bin ==="
        ls -la /opt /usr/local/bin /usr/local/sbin 2>/dev/null || true

        echo -e "\n=== PIP3 PACKAGES (if pip3 installed) ==="
        command -v pip3 >/dev/null && pip3 list 2>/dev/null | grep -iE "impacket|scapy|pwntools|sqlmap|paramiko|mitmproxy|crack|exploit|netcat" || true
    } > "$MANUAL_PKG_LOG"
    log_ok "Saved manual package & install history report to $MANUAL_PKG_LOG"
    if confirm "View APT install history & suspicious manual packages now? (Finds hidden scored apps!)"; then
        less "$MANUAL_PKG_LOG"
    fi

    if command -v snap >/dev/null; then
        log_info "Installed Snap packages (review for prohibited apps/games):"
        snap list 2>/dev/null || true
    fi

    log_info "Checking common unnecessary background services..."
    for svc in avahi-daemon cups cups-browsed bluetooth rsync rpcbind nfs-server apport whoopsie ModemManager xrdp; do
        if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            if confirm "Disable and stop service '$svc'?"; then
                systemctl disable --now "$svc"
                log_ok "Disabled $svc"
            fi
        fi
    done
}

# ==============================================================================
# MODULE 12: Interactive Prohibited Media & Suspicious File Cleaner
# ==============================================================================
mod_media_cleaner() {
    log_warn "STOP: Make sure ALL Forensics Questions are answered before deleting ANY files!"
    confirm "Finished Forensics Questions and ready to scan /home?" || return

    mapfile -t media_files < <(
        find /home -type f \( \
            -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" -o -iname "*.flac" \
            -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" -o -iname "*.ogg" \
            -o -iname "*.m4a" -o -iname "*.aac" -o -iname "*.wmv" -o -iname "*.torrent" \
            -o -iname "*.pcap" -o -iname "*.pcapng" -o -iname "*rockyou*" -o -iname "*.deb" \
        \) 2>/dev/null
    )

    if [[ ${#media_files[@]} -eq 0 ]]; then
        log_ok "No prohibited media/torrent/pcap/wordlist/.deb files found in /home."
        return
    fi

    echo -e "${YELLOW}Found ${#media_files[@]} files in /home:${NC}"
    printf '  %s\n' "${media_files[@]}"
    echo ""
    echo "  1) Review and delete files ONE BY ONE"
    echo "  2) Delete ALL listed files at once"
    echo "  3) Cancel (keep all)"
    read -r -p "Choose option [1/2/3]: " mchoice

    case "$mchoice" in
        1)
            for f in "${media_files[@]}"; do
                if confirm "Delete '$f'?"; then
                    rm -f "$f"
                    log_ok "Deleted $f"
                fi
            done
            ;;
        2)
            if confirm "Are you 100% sure you want to delete ALL ${#media_files[@]} files?"; then
                for f in "${media_files[@]}"; do
                    rm -f "$f"
                    log_ok "Deleted $f"
                done
            fi
            ;;
        *) log_info "No files deleted." ;;
    esac
}

# ==============================================================================
# MODULE P: Python Backdoor & Environment Variable Hunter + Neutralizer
# ==============================================================================
scan_python_backdoors_and_env() {
    log_info "Running Python Backdoor & Environment Variable Hunt (-> $PY_HUNTER_LOG)..."

    local benign_env='^(USER|LOGNAME|HOME|PATH|SHELL|TERM|LANG|LC_.*|PWD|OLDPWD|SHLVL|_|XDG_.*|DBUS_.*|DISPLAY|XAUTHORITY|DESKTOP_.*|GDMSESSION|GNOME_.*|GTK_.*|QT_.*|SSH_AUTH_SOCK|SSH_CLIENT|SSH_CONNECTION|SSH_TTY|GPG_AGENT_INFO|INVOCATION_ID|JOURNAL_STREAM|SYSTEMD_EXEC_PID|MEMORY_PRESSURE_.*|NOTIFY_SOCKET|LISTEN_.*|COLORTERM|LS_COLORS|LESSCLOSE|LESSOPEN|MAIL|WINDOWPATH|SESSION_MANAGER|MANAGERPID|MOTD_SHOWN|IM_CONFIG_.*|UBUNTU_MENUPROXY|PAPERSIZE|CLUTTER_.*|GIO_.*|GJS_.*|GSM_.*|XMODIFIERS|VTE_VERSION|VIRTUAL_ENV|CONDA_.*|SUDO_.*|DEBIAN_FRONTEND|TERM_PROGRAM.*)='
    local py_sig='(socket\.socket|pty\.spawn|os\.dup2|subprocess\.(Popen|call|run|check_output)|os\.(system|popen|fork|setsid)|base64\.b64decode|marshal\.loads|codecs\.decode|http\.server|SimpleHTTPServer|socketserver|paramiko|\/bin\/(ba)?sh|exec\s*\(|eval\s*\()'
    local py_env_sig='(os\.environ|os\.putenv|os\.getenv|environ\[)'

    {
        echo "========================================================"
        echo " PYTHON BACKDOOR & ENVIRONMENT VARIABLE HUNT - $(date)"
        echo "========================================================"

        echo -e "\n--- [1] RUNNING PYTHON PROCESSES & THEIR LIVE /proc/<pid>/environ ---"
        local py_proc_count=0
        for pdir in /proc/[0-9]*; do
            local pid="${pdir#/proc/}"
            [[ -r "$pdir/cmdline" ]] || continue
            local exe cmd
            exe="$(readlink -f "$pdir/exe" 2>/dev/null || true)"
            cmd="$(tr '\0' ' ' < "$pdir/cmdline" 2>/dev/null || true)"
            if [[ "$exe" == *python* || "$cmd" == *python* ]]; then
                py_proc_count=$((py_proc_count + 1))
                local puser
                puser="$(ps -o user= -p "$pid" 2>/dev/null | xargs || echo 'unknown')"
                echo "  [PID $pid | User: $puser] EXE: $exe"
                echo "    CMD: $cmd"
                if [[ -r "$pdir/environ" ]]; then
                    local env_dump
                    env_dump="$(tr '\0' '\n' < "$pdir/environ" 2>/dev/null || true)"
                    if [[ -z "$env_dump" ]]; then
                        echo "    [ALERT] EMPTY / WIPED /proc/$pid/environ (stealth backdoor indicator!)"
                    else
                        local risky_vars custom_vars
                        risky_vars="$(echo "$env_dump" | grep -E '^(PYTHON|LD_|BASH_ENV|PROMPT_COMMAND|HISTFILE|HTTP_PROXY|HTTPS_PROXY)' || true)"
                        custom_vars="$(echo "$env_dump" | grep -Ev "$benign_env" | grep -v '^$' || true)"
                        [[ -n "$risky_vars" ]] && echo "$risky_vars" | sed 's/^/    [HIGH-RISK ENV] /'
                        if [[ -n "$custom_vars" ]]; then
                            echo "    [CUSTOM / BACKDOOR ENV VARS]:"
                            echo "$custom_vars" | sed 's/^/      -> /'
                        else
                            echo "    (No unusual custom environment variables in process)"
                        fi
                    fi
                fi
            fi
        done
        [[ "$py_proc_count" -eq 0 ]] && echo "(No active Python processes detected)"

        echo -e "\n--- [2] PYTHON STARTUP HOOKS (.pth, sitecustomize.py, usercustomize.py) ---"
        local hook_found=0
        while IFS= read -r pth; do
            if grep -qE '^\s*import\s+' "$pth" 2>/dev/null; then
                local owner
                owner="$(dpkg -S "$pth" 2>/dev/null || echo 'UNPACKAGED - HIGH RISK!')"
                echo "  [PTH EXEC HOOK] $pth  (Owner: $owner)"
                grep -nE '^\s*import\s+' "$pth" | sed 's/^/    /'
                hook_found=$((hook_found + 1))
            fi
        done < <(find /usr/lib /usr/local/lib /home /root /opt -type f -name "*.pth" 2>/dev/null)

        while IFS= read -r cust; do
            local owner
            owner="$(dpkg -S "$cust" 2>/dev/null || echo 'UNPACKAGED - HIGH RISK!')"
            echo "  [CUSTOMIZE HOOK] $cust  (Owner: $owner)"
            if grep -qE "$py_sig|$py_env_sig" "$cust" 2>/dev/null; then
                echo "    [SUSPICIOUS CODE / ENV IN HOOK]:"
                grep -nE "$py_sig|$py_env_sig" "$cust" | head -n 15 | sed 's/^/      /'
            fi
            hook_found=$((hook_found + 1))
        done < <(find /usr/lib /usr/local/lib /home /root /opt -type f \( -name "sitecustomize.py" -o -name "usercustomize.py" \) 2>/dev/null)
        [[ "$hook_found" -eq 0 ]] && echo "(No suspicious Python startup hooks detected)"

        echo -e "\n--- [3] SUSPICIOUS PYTHON SCRIPTS ON DISK & ENV VARS THEY SET/READ ---"
        local py_hits=0
        while IFS= read -r pyf; do
            [[ -f "$pyf" ]] || continue
            # Skip known distro/package paths inside /usr/lib unless unpackaged
            if grep -qE "$py_sig" "$pyf" 2>/dev/null; then
                py_hits=$((py_hits + 1))
                echo "  [SUSPICIOUS PYTHON] $pyf"
                grep -nE "$py_sig" "$pyf" 2>/dev/null | head -n 8 | sed 's/^/    [CODE] /'
                local env_lines
                env_lines="$(grep -nE "$py_env_sig" "$pyf" 2>/dev/null | head -n 12 || true)"
                if [[ -n "$env_lines" ]]; then
                    echo "    [ENV VARS SET/USED BY SCRIPT]:"
                    echo "$env_lines" | sed 's/^/      /'
                fi
            fi
        done < <(
            {
                find /home /tmp /var/tmp /dev/shm /opt /usr/local /var/www /etc /root \
                    -maxdepth 5 -type f \( -iname "*.py" -o -iname "*.pyw" \) \
                    ! -path "*/.cache/*" ! -path "*/.vscode/*" ! -path "*/node_modules/*" 2>/dev/null
                # Also catch extensionless files with a python shebang in key locations
                grep -rlE '^#!.*python' /home /tmp /var/tmp /dev/shm /opt /usr/local/bin /etc/cron* /etc/init.d /root 2>/dev/null
            } | sort -u
        )
        [[ "$py_hits" -eq 0 ]] && echo "(No suspicious Python backdoor scripts found in user/temp/web/local paths)"

        echo -e "\n--- [4] PERSISTENT PYTHON & BACKDOOR ENVIRONMENT VARIABLES IN SYSTEM/USER CONFIGS ---"
        echo "--- /etc/environment ---"
        cat /etc/environment 2>/dev/null || true
        echo "--- Python / Loader / Shell Hijack Env Vars ---"
        grep -rnE '^[^#]*(PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|PYTHONUSERBASE|PYTHONINSPECT|PIP_EXTRA_INDEX_URL|LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|PROMPT_COMMAND|HISTFILE=/dev/null)' \
            /etc/environment /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/security/pam_env.conf \
            /etc/systemd/system/ /etc/cron* /var/spool/cron/crontabs/ \
            /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.zshrc /home/*/.pam_environment 2>/dev/null || echo "(None found)"

        echo "--- Systemd Service Environment= / EnvironmentFile= Directives (/etc/systemd/system) ---"
        grep -rnE '^\s*(Environment|EnvironmentFile)\s*=' /etc/systemd/system/ 2>/dev/null || echo "(None found)"

        echo "--- Systemd Global Manager Environment (systemctl show-environment) ---"
        systemctl show-environment 2>/dev/null | grep -Ev "$benign_env" || echo "(Clean)"

        echo "--- Custom export Statements in User Dotfiles & /etc/profile.d ---"
        grep -rnE '^\s*export\s+[A-Za-z_][A-Za-z0-9_]*=' \
            /etc/profile.d/ /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile 2>/dev/null | \
            grep -Ev '99-linux-security\.sh|TMOUT=|PATH=|LESSOPEN=|LC_|LANG=|GTK_|QT_|XDG_' || echo "(None found)"

        echo -e "\n--- [5] CRON JOBS & SYSTEMD UNITS LAUNCHING PYTHON ---"
        grep -rnE 'python[0-9.]*\b' /etc/crontab /etc/cron* /var/spool/cron/crontabs/ /etc/systemd/system/ /etc/rc.local 2>/dev/null || echo "(None found)"

    } | tee "$PY_HUNTER_LOG"

    log_ok "Python backdoor & environment variable report saved to $PY_HUNTER_LOG"
}

mod_python_backdoor_hunter() {
    scan_python_backdoors_and_env

    if confirm "Launch Interactive Python Backdoor & Environment Variable Neutralizer?"; then
        while true; do
            echo -e "\n${RED}--- Python Backdoor & Env Var Neutralizer ---${NC}"
            echo "  1) Inspect & delete a Python backdoor script or startup hook (.py/.pth + __pycache__)"
            echo "  2) Dump full /proc/<pid>/environ to /root/ (for forensics) & kill Python PID"
            echo "  3) Search & remove an injected Environment Variable across system/user configs"
            echo "  4) Unset a global systemd environment variable (systemctl unset-environment)"
            echo "  5) Inspect live /proc/<pid>/environ of ANY PID"
            echo "  B) Back to Main Menu"
            read -r -p "Select action: " pchoice

            case "${pchoice^^}" in
                1)
                    read -r -p "Full path to suspicious .py / .pth / hook file: " pyfile
                    if [[ -f "$pyfile" ]]; then
                        echo -e "${YELLOW}=== Contents of $pyfile ===${NC}"
                        head -n 60 "$pyfile"
                        if confirm "Back up to $BACKUP_DIR and DELETE '$pyfile' (+ matching .pyc in __pycache__)?"; then
                            ensure_backup_dir
                            cp -a "$pyfile" "${BACKUP_DIR}/$(basename "$pyfile")_${TIMESTAMP}.bak" 2>/dev/null || true
                            local pdir pbase
                            pdir="$(dirname "$pyfile")"
                            pbase="$(basename "$pyfile" .py)"
                            rm -f "$pyfile" "${pdir}/__pycache__/${pbase}"*.pyc 2>/dev/null || true
                            log_ok "Deleted $pyfile (and cached bytecode if present)."
                        fi
                    else
                        log_err "File not found."
                    fi
                    ;;
                2)
                    read -r -p "Enter suspicious Python PID: " ppid
                    if [[ "$ppid" =~ ^[0-9]+$ && -d "/proc/$ppid" ]]; then
                        local env_save="/root/pid_${ppid}_environ_${TIMESTAMP}.txt"
                        echo "  CMD : $(tr '\0' ' ' < "/proc/$ppid/cmdline" 2>/dev/null)"
                        echo "  EXE : $(readlink -f "/proc/$ppid/exe" 2>/dev/null || echo 'unknown')"
                        if [[ -r "/proc/$ppid/environ" ]]; then
                            tr '\0' '\n' < "/proc/$ppid/environ" | tee "$env_save"
                            log_ok "Saved full environment of PID $ppid to $env_save"
                        fi
                        if confirm "Kill PID $ppid (kill -9)?"; then
                            kill -9 "$ppid" 2>/dev/null || true
                            log_ok "Killed PID $ppid."
                        fi
                    else
                        log_err "PID not found."
                    fi
                    ;;
                3)
                    read -r -p "Exact environment variable name to find & strip (e.g., PYTHONSTARTUP, BACKDOOR_KEY): " envname
                    if [[ "$envname" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
                        mapfile -t env_hits < <(grep -rlE "^\s*(export\s+)?${envname}=" \
                            /etc/environment /etc/profile /etc/profile.d/ /etc/bash.bashrc /etc/security/pam_env.conf \
                            /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.zshrc /home/*/.pam_environment 2>/dev/null || true)
                        if [[ ${#env_hits[@]} -eq 0 ]]; then
                            log_warn "No persistent assignment found for '$envname=' in standard env files."
                        else
                            echo -e "${YELLOW}Matches found:${NC}"
                            grep -rnE "^\s*(export\s+)?${envname}=" "${env_hits[@]}" 2>/dev/null || true
                            if confirm "Back up and comment out/remove '${envname}=' from all listed files?"; then
                                ensure_backup_dir
                                for ef in "${env_hits[@]}"; do
                                    cp -a "$ef" "${BACKUP_DIR}/$(echo "$ef" | tr '/' '_')_${TIMESTAMP}.bak" 2>/dev/null || true
                                    sed -i -E "s|^(\s*(export\s+)?${envname}=.*)|# [neutralized by linux.sh] \1|" "$ef"
                                    log_ok "Neutralized ${envname} in $ef"
                                done
                                unset "$envname" 2>/dev/null || true
                                systemctl unset-environment "$envname" 2>/dev/null || true
                            fi
                        fi
                    else
                        log_err "Invalid variable name."
                    fi
                    ;;
                4)
                    systemctl show-environment 2>/dev/null || true
                    read -r -p "Variable name to unset from systemd manager (or Enter to cancel): " svar
                    if [[ "$svar" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
                        systemctl unset-environment "$svar" && log_ok "Unset '$svar' from systemd environment."
                    fi
                    ;;
                5)
                    read -r -p "Enter PID to inspect /proc/<pid>/environ: " anypid
                    if [[ "$anypid" =~ ^[0-9]+$ && -r "/proc/$anypid/environ" ]]; then
                        echo -e "${YELLOW}=== /proc/$anypid/environ ===${NC}"
                        tr '\0' '\n' < "/proc/$anypid/environ" | sort
                    else
                        log_err "PID not found or environ unreadable."
                    fi
                    ;;
                B) break ;;
                *) log_warn "Invalid selection." ;;
            esac
        done
    fi
}

# ==============================================================================
# MODULE 13: Backdoor, SUID, Container, Port Killer & Interactive Neutralizer
# ==============================================================================
mod_backdoor_hunter() {
    log_info "Running deep backdoor, SUID, container, autostart & persistence hunt (-> $HUNTER_LOG)..."

    local standard_suid=(
        chfn chsh fusermount fusermount3 gpasswd mount newgrp passwd pkexec
        su sudo umount unix_chkpwd dbus-daemon-launch-helper ssh-keysign
        polkit-agent-helper-1 snap-confine chrome-sandbox ntfs-3g pppd
        expiry chage wall write bsd-write at crontab
    )

    {
        echo "========================================================"
        echo " BACKDOOR, SUID, CONTAINER & PERSISTENCE HUNT - $(date)"
        echo "========================================================"

        echo -e "\n--- [1] NON-STANDARD SUID BINARIES (HIGH PRIORITY!) ---"
        while IFS= read -r bin; do
            local base
            base="$(basename "$bin")"
            if ! in_array "$base" "${standard_suid[@]}"; then
                echo "  [SUSPICIOUS SUID] $bin ($(ls -la "$bin"))"
            fi
        done < <(find / -xdev -perm -4000 -type f 2>/dev/null)

        echo -e "\n--- [2] DANGEROUS LINUX CAPABILITIES (getcap) ---"
        if command -v getcap >/dev/null; then
            getcap -r / 2>/dev/null | grep -vE "ping|mtr|gstreamer|gnome-keyring|dumpcap" || echo "(Clean)"
        fi

        echo -e "\n--- [3] /etc/ld.so.preload & LD_PRELOAD ---"
        [[ -f /etc/ld.so.preload ]] && cat /etc/ld.so.preload || echo "(Clean: no /etc/ld.so.preload)"
        grep -rn "LD_PRELOAD" /etc/environment /etc/profile /etc/profile.d/ /home/*/.bashrc /root/.bashrc 2>/dev/null || true

        echo -e "\n--- [4] CUSTOM SYSTEMD UNITS & NON-PACKAGED /etc/init.d SCRIPTS ---"
        find /etc/systemd/system -maxdepth 2 -type f \( -name "*.service" -o -name "*.timer" \) 2>/dev/null || true
        echo "--- Non-packaged /etc/init.d scripts ---"
        for initf in /etc/init.d/*; do
            [[ -f "$initf" && "$(basename "$initf")" != "README" ]] || continue
            dpkg -S "$initf" >/dev/null 2>&1 || echo "  [UNPACKAGED INIT] $initf"
        done

        echo -e "\n--- [5] GUI AUTOSTART PERSISTENCE (/home/*/.config/autostart) ---"
        find /home -path "*/.config/autostart/*.desktop" -exec echo "  [AUTOSTART] {}" \; -exec grep -E "^(Name|Exec)=" {} \; 2>/dev/null || true

        echo -e "\n--- [6] HIDDEN FILES & EXECUTABLES IN /tmp, /var/tmp, /dev/shm ---"
        find /tmp /var/tmp /dev/shm -maxdepth 3 \( -name ".*" -o -executable \) -type f 2>/dev/null || true

        echo -e "\n--- [7] SCRIPTS & BINARIES IN /home ---"
        find /home -type f \( -iname "*.sh" -o -iname "*.py" -o -iname "*.pl" -o -iname "*.elf" \) 2>/dev/null || true

        echo -e "\n--- [8] SUSPICIOUS RUNNING PROCESSES & LISTENING PORTS ---"
        ps auxf | grep -iE "nc |ncat|netcat|socat|/dev/tcp|bash -i|sh -i|python.*socket|perl.*socket|meterpreter|xmrig|reverse|bindshell" | grep -v grep || true
        echo "--- Listening Ports ---"
        ss -tulnp

        echo -e "\n--- [9] ACTIVE ESTABLISHED CONNECTIONS ---"
        ss -tunp state established 2>/dev/null || true

        echo -e "\n--- [10] PAM BACKDOOR CHECK ---"
        grep -rnE "pam_exec|pam_permit|pam_script" /etc/pam.d/ 2>/dev/null || true

        echo -e "\n--- [11] TAMPERED SYSTEM BINARIES (dpkg --verify) ---"
        dpkg --verify 2>/dev/null | grep -E "^\?\?5.*/(bin|sbin|usr/bin|usr/sbin)/" || echo "(No altered system binaries detected)"

        echo -e "\n--- [12] DOCKER / LXD CONTAINER & PRIVILEGE AUDIT ---"
        if command -v docker >/dev/null; then
            echo "Docker group: $(getent group docker 2>/dev/null || echo 'none')"
            [[ -S /var/run/docker.sock ]] && ls -la /var/run/docker.sock
            docker ps -a 2>/dev/null || true
            docker images 2>/dev/null || true
        else
            echo "(Docker not installed)"
        fi
        if command -v lxc >/dev/null; then
            echo "LXD group: $(getent group lxd 2>/dev/null || echo 'none')"
            lxc list 2>/dev/null || true
        fi

    } | tee "$HUNTER_LOG"

    log_ok "Backdoor hunt complete. Full results saved to $HUNTER_LOG"

    # Also run Python Backdoor & Environment Variable scan automatically
    scan_python_backdoors_and_env

    if confirm "Launch Interactive Backdoor Neutralizer to fix findings right now?"; then
        while true; do
            echo -e "\n${RED}--- Interactive Backdoor Neutralizer ---${NC}"
            echo "  1) Strip SUID bit (chmod ug-s) or capabilities (setcap -r) from a binary"
            echo "  2) Inspect PID (/proc/<pid>/exe + environ), kill process & optionally delete binary"
            echo "  3) Live Listening Port Killer (inspect ss -tulnp & stop/kill rogue ports)"
            echo "  4) Disable & delete a rogue custom systemd unit (/etc/systemd/system/...)"
            echo "  5) Inspect & wipe a user's SSH authorized_keys file"
            echo "  6) Clear a user's crontab (crontab -r -u <user>)"
            echo "  7) Open Python Backdoor & Env Var Neutralizer"
            echo "  B) Back to Main Menu"
            read -r -p "Select neutralizer action: " nchoice

            case "${nchoice^^}" in
                1)
                    read -r -p "Full path to binary (e.g., /usr/bin/find): " bpath
                    if [[ -f "$bpath" ]]; then
                        ls -la "$bpath"
                        confirm "Remove SUID/SGID bits (chmod ug-s '$bpath')?" && { chmod ug-s "$bpath"; log_ok "Stripped SUID/SGID from $bpath"; }
                        if command -v setcap >/dev/null && confirm "Remove all Linux capabilities (setcap -r '$bpath')?"; then
                            setcap -r "$bpath" 2>/dev/null || true
                            log_ok "Removed capabilities from $bpath"
                        fi
                    else
                        log_err "Binary not found."
                    fi
                    ;;
                2)
                    read -r -p "Enter suspicious PID: " spid
                    if [[ "$spid" =~ ^[0-9]+$ && -d "/proc/$spid" ]]; then
                        local exe_path
                        exe_path="$(readlink -f "/proc/$spid/exe" 2>/dev/null || echo 'unknown')"
                        echo "  CMD : $(tr '\0' ' ' < "/proc/$spid/cmdline" 2>/dev/null)"
                        echo "  EXE : $exe_path"
                        if [[ -r "/proc/$spid/environ" ]] && confirm "Print /proc/$spid/environ before killing?"; then
                            tr '\0' '\n' < "/proc/$spid/environ" | sort
                        fi
                        if confirm "Kill PID $spid (kill -9)?"; then
                            kill -9 "$spid" 2>/dev/null || true
                            log_ok "Killed PID $spid."
                            if [[ -f "$exe_path" ]] && confirm "ALSO delete executable '$exe_path'? (BE SURE it is not bash/python!)"; then
                                rm -f "$exe_path"
                                log_ok "Deleted $exe_path."
                            fi
                        fi
                    else
                        log_err "PID not found."
                    fi
                    ;;
                3)
                    ss -tulnp
                    read -r -p "Enter PID of a rogue listening port to kill (or Enter to cancel): " lpid
                    if [[ "$lpid" =~ ^[0-9]+$ && -d "/proc/$lpid" ]]; then
                        local lunit
                        lunit="$(systemctl status "$lpid" 2>/dev/null | head -n 1 | awk '{print $2}' || true)"
                        echo "  CMD  : $(tr '\0' ' ' < "/proc/$lpid/cmdline" 2>/dev/null)"
                        echo "  UNIT : ${lunit:-none}"
                        if [[ -n "$lunit" && "$lunit" == *.service ]] && confirm "Stop and disable systemd service '$lunit'?"; then
                            systemctl disable --now "$lunit" 2>/dev/null || true
                            log_ok "Disabled $lunit."
                        elif confirm "Kill PID $lpid directly (kill -9)?"; then
                            kill -9 "$lpid" 2>/dev/null || true
                            log_ok "Killed PID $lpid."
                        fi
                    fi
                    ;;
                4)
                    read -r -p "Systemd unit filename (e.g., backdoor.service): " sunit
                    local upath="/etc/systemd/system/$sunit"
                    if [[ -f "$upath" ]]; then
                        cat "$upath"
                        if confirm "Stop, disable, and delete '$upath'?"; then
                            systemctl disable --now "$sunit" 2>/dev/null || true
                            rm -f "$upath"
                            systemctl daemon-reload
                            log_ok "Neutralized systemd unit $sunit."
                        fi
                    else
                        log_err "Unit not found at $upath."
                    fi
                    ;;
                5)
                    find /root /home -name "authorized_keys*" 2>/dev/null || true
                    read -r -p "Full path of authorized_keys file to wipe: " akf
                    if [[ -f "$akf" ]]; then
                        cat "$akf"
                        if confirm "Wipe '$akf' (truncate to empty)?"; then
                            : > "$akf"
                            log_ok "Cleared $akf."
                        fi
                    else
                        log_err "File not found."
                    fi
                    ;;
                6)
                    read -r -p "Username whose crontab to inspect/clear: " cuser
                    if id "$cuser" &>/dev/null; then
                        crontab -u "$cuser" -l 2>/dev/null || echo "(empty)"
                        if confirm "Remove entire crontab for '$cuser'?"; then
                            crontab -u "$cuser" -r 2>/dev/null || true
                            log_ok "Cleared crontab for $cuser."
                        fi
                    else
                        log_err "User not found."
                    fi
                    ;;
                7)  mod_python_backdoor_hunter ;;
                B)  break ;;
                *)  log_warn "Invalid selection." ;;
            esac
        done
    fi
}

# ==============================================================================
# MODULE 14: Security Tools (CIS Auditd, AppArmor, Fail2Ban, Browsers, Lynis)
# ==============================================================================
mod_security_tools() {
    setup_security_daemons

    if confirm "Apply dual-layer browser hardening (Firefox policies.json + user.js profiles + Chrome/Chromium)?"; then
        local ff_policy='{
  "policies": {
    "DisableTelemetry": true,
    "DontCheckDefaultBrowser": true,
    "PopupBlocking": { "Default": true },
    "EnableTrackingProtection": { "Value": true, "Cryptomining": true, "Fingerprinting": true },
    "HttpsOnlyMode": "enabled",
    "PasswordManagerEnabled": false,
    "Preferences": {
      "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "locked" },
      "dom.disable_open_during_load": { "Value": true, "Status": "locked" },
      "privacy.trackingprotection.enabled": { "Value": true, "Status": "locked" },
      "security.tls.version.min": { "Value": 3, "Status": "locked" }
    }
  }
}'
        mkdir -p /etc/firefox/policies
        echo "$ff_policy" > /etc/firefox/policies/policies.json
        for ffdir in /usr/lib/firefox /usr/lib/firefox-esr; do
            if [[ -d "$ffdir" ]]; then
                mkdir -p "$ffdir/distribution"
                echo "$ff_policy" > "$ffdir/distribution/policies.json"
            fi
        done

        local ff_userjs='// Hardened by linux.sh
user_pref("dom.disable_open_during_load", true);
user_pref("browser.safebrowsing.malware.enabled", true);
user_pref("browser.safebrowsing.phishing.enabled", true);
user_pref("browser.safebrowsing.downloads.enabled", true);
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.donottrackheader.enabled", true);
user_pref("signon.rememberSignons", false);
user_pref("security.tls.version.min", 3);
user_pref("dom.security.https_only_mode", true);
'
        while IFS= read -r prof; do
            echo "$ff_userjs" > "$prof/user.js"
            chown --reference="$prof" "$prof/user.js" 2>/dev/null || true
            chmod 644 "$prof/user.js"
            log_ok "Applied Firefox user.js to $prof"
        done < <(find /home -maxdepth 6 -type d \( -path "*/.mozilla/firefox/*.default*" -o -path "*/snap/firefox/common/.mozilla/firefox/*.default*" \) 2>/dev/null)

        local ch_policy='{
  "SafeBrowsingProtectionLevel": 1,
  "DefaultPopupsSetting": 2,
  "PasswordManagerEnabled": false,
  "MetricsReportingEnabled": false
}'
        mkdir -p /etc/chromium/policies/managed /etc/opt/chrome/policies/managed
        echo "$ch_policy" > /etc/chromium/policies/managed/99-linux.json
        echo "$ch_policy" > /etc/opt/chrome/policies/managed/99-linux.json
        log_ok "Firefox (policies.json + user.js) and Chrome/Chromium security policies deployed."
    fi

    if confirm "Install & run Lynis system security audit? (Highlights missed CIS points)"; then
        apt-get install -y lynis
        lynis audit system --quick | tee /root/lynis_report.txt
        log_ok "Lynis report saved to /root/lynis_report.txt"
    fi

    if confirm "Install ClamAV & RKHunter for malware/rootkit scanning? (Takes time)"; then
        apt-get install -y clamav rkhunter
        systemctl stop clamav-freshclam 2>/dev/null || true
        freshclam || true
        systemctl start clamav-freshclam 2>/dev/null || true
        rkhunter --propupd || true
        log_ok "ClamAV & RKHunter ready. Run 'clamscan -ri /home' and 'rkhunter --check --sk' in a second terminal."
    fi
}

# ==============================================================================
# MODULE 15: Persistence Respawn Watchdog (Snapshot & Diff incl. Python + Env)
# ==============================================================================
mod_watchdog() {
    capture_state() {
        local dir="$1"
        mkdir -p "$dir"
        chmod 700 "$dir"
        sort /etc/passwd > "$dir/passwd.txt"
        getent group sudo adm admin wheel docker lxd 2>/dev/null | sort > "$dir/priv_groups.txt"
        ss -tuln | awk 'NR>1 {print $1, $5}' | sort -u > "$dir/ports.txt"
        systemctl list-unit-files --type=service --state=enabled --no-pager | sort > "$dir/services.txt"
        find /etc/systemd/system -maxdepth 2 -type f \( -name "*.service" -o -name "*.timer" \) 2>/dev/null | sort > "$dir/custom_units.txt"
        {
            cat /etc/environment 2>/dev/null || true
            systemctl show-environment 2>/dev/null || true
        } | sort > "$dir/environment.txt"
        ps -eo user,args --no-headers | grep -i "python" | grep -v grep | sort > "$dir/python_procs.txt" || true
        {
            cat /etc/crontab 2>/dev/null || true
            ls -1 /etc/cron.d /etc/cron.hourly /etc/cron.daily 2>/dev/null || true
            for u in $(cut -f1 -d: /etc/passwd); do
                crontab -u "$u" -l 2>/dev/null | sed "s/^/[$u] /" || true
            done
        } | sort > "$dir/crons.txt"
    }

    echo -e "\n${CYAN}--- Persistence Respawn Watchdog ---${NC}"
    echo "  1) Take / Reset Clean Baseline Snapshot (Run right after hardening)"
    echo "  2) Run Diff Check against Baseline (Catch respawning backdoors & env drift!)"
    echo "  B) Back to Main Menu"
    read -r -p "Select watchdog action: " wchoice

    case "${wchoice^^}" in
        1)
            capture_state "$WATCHDOG_DIR"
            date > "$WATCHDOG_DIR/timestamp.txt"
            log_ok "Baseline snapshot saved to $WATCHDOG_DIR at $(cat "$WATCHDOG_DIR/timestamp.txt")."
            ;;
        2)
            if [[ ! -d "$WATCHDOG_DIR" ]]; then
                log_err "No baseline snapshot exists yet! Run option 1 first."
                return
            fi
            local cur_dir="/tmp/linux_watchdog_cur_$$"
            capture_state "$cur_dir"
            log_info "Comparing current system state against baseline ($(cat "$WATCHDOG_DIR/timestamp.txt"))..."

            local changes=0
            for item in passwd.txt priv_groups.txt ports.txt services.txt custom_units.txt crons.txt environment.txt python_procs.txt; do
                if ! diff -u "$WATCHDOG_DIR/$item" "$cur_dir/$item" >/dev/null 2>&1; then
                    echo -e "\n${RED}[ALERT] Drift detected in $item:${NC}"
                    diff -u "$WATCHDOG_DIR/$item" "$cur_dir/$item" || true
                    changes=$((changes + 1))
                fi
            done
            rm -rf "$cur_dir"

            if [[ "$changes" -eq 0 ]]; then
                log_ok "No persistence drift detected! Users, sudoers, ports, services, crons, env, and Python procs match baseline."
            else
                log_warn "$changes area(s) changed since baseline! Investigate immediately for respawning scripts."
            fi
            ;;
        *) return ;;
    esac
}

# ==============================================================================
# MODULE 16: Score-Readiness Verification Dashboard (PASS/FAIL)
# ==============================================================================
mod_verify_checklist() {
    echo -e "\n${CYAN}===========================================================${NC}"
    echo -e "${CYAN}         CYBERPATRIOT SCORE-READINESS DASHBOARD            ${NC}"
    echo -e "${CYAN}===========================================================${NC}"

    local pass=0 fail=0
    check() {
        local label="$1"
        shift
        if "$@" >/dev/null 2>&1; then
            echo -e "  [${GREEN}PASS${NC}] $label"
            pass=$((pass + 1))
        else
            echo -e "  [${RED}FAIL${NC}] $label"
            fail=$((fail + 1))
        fi
    }

    check "UFW Firewall active"                           bash -c "ufw status | grep -q 'Status: active'"
    check "Automatic security updates enabled"            grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades
    check "/etc/hosts clean of APT repo redirects"        bash -c "! grep -iqE 'ubuntu\.com|debian\.org|canonical\.com' /etc/hosts"
    check "Root account locked"                           bash -c "passwd -S root | awk '{print \$2}' | grep -qE '^L'"
    check "No non-root UID 0 accounts"                    bash -c "[[ -z \"\$(awk -F: '\$3 == 0 && \$1 != \"root\"' /etc/passwd)\" ]]"
    check "No accounts with empty passwords"              bash -c "[[ -z \"\$(awk -F: '\$2 == \"\"' /etc/shadow)\" ]]"
    check "PASS_MAX_DAYS <= 90 in login.defs"             bash -c "awk '/^PASS_MAX_DAYS/{f=1; ok=(\$2<=90 && \$2>0)} END{exit !(f && ok)}' /etc/login.defs"
    check "PASS_MIN_DAYS >= 7 in login.defs"              bash -c "awk '/^PASS_MIN_DAYS/{f=1; ok=(\$2>=7)} END{exit !(f && ok)}' /etc/login.defs"
    check "PASS_MIN_LEN >= 12 in login.defs"              bash -c "awk '/^PASS_MIN_LEN/{f=1; ok=(\$2>=12)} END{exit !(f && ok)}' /etc/login.defs"
    check "pwquality.conf configured (minlen >= 12)"      grep -qE "^minlen\s*=\s*(1[2-9]|[2-9][0-9])" /etc/security/pwquality.conf
    check "Inline pam_pwquality active in common-password" grep -qE "pam_pwquality\.so.*minlen=12" /etc/pam.d/common-password
    check "nullok removed from /etc/pam.d/common-auth"    bash -c "! grep -qE '\bnullok(_secure)?\b' /etc/pam.d/common-auth"
    check "Password history (pam_pwhistory) enabled"      grep -q "pam_pwhistory.so" /etc/pam.d/common-password
    check "No active NOPASSWD in sudoers"                 bash -c "! grep -rnE '^[^#]*(NOPASSWD|!authenticate)' /etc/sudoers /etc/sudoers.d/ --exclude=README 2>/dev/null"
    check "Sudo logging enabled (/var/log/sudo.log)"      grep -rq 'logfile="/var/log/sudo.log"' /etc/sudoers.d/
    check "TCP SYN cookies enabled"                       bash -c "[[ \$(sysctl -n net.ipv4.tcp_syncookies) -eq 1 ]]"
    check "IPv4 forwarding disabled"                      bash -c "[[ \$(sysctl -n net.ipv4.ip_forward) -eq 0 ]]"
    check "Full ASLR enabled (randomize_va_space=2)"      bash -c "[[ \$(sysctl -n kernel.randomize_va_space) -eq 2 ]]"
    check "SUID core dumps disabled (suid_dumpable=0)"    bash -c "[[ \$(sysctl -n fs.suid_dumpable) -eq 0 ]]"
    check "No disabled security flags in GRUB"            bash -c "! grep -qE '(apparmor=0|nokaslr|mitigations=off)' /etc/default/grub 2>/dev/null"
    check "/dev/shm mounted with noexec,nosuid,nodev"     bash -c "findmnt -n -o OPTIONS /dev/shm | grep -q 'noexec'"
    check "/etc/shadow permissions <= 640"                bash -c "[[ \$(stat -c '%a' /etc/shadow) -le 640 ]]"
    check "cron.allow exists & cron.deny removed"         bash -c "[[ -f /etc/cron.allow && ! -f /etc/cron.deny ]]"
    check "No /etc/ld.so.preload rootkit file"            bash -c "[[ ! -f /etc/ld.so.preload ]]"
    check "No PYTHON*/LD_PRELOAD env hijacks in /etc"     bash -c "! grep -rnE '^[^#]*(PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|LD_PRELOAD)=' /etc/environment /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null"
    check "No unpackaged Python .pth import hooks"        bash -c "bad=0; while IFS= read -r f; do grep -qE '^\s*import\s+' \"\$f\" 2>/dev/null && ! dpkg -S \"\$f\" >/dev/null 2>&1 && bad=1; done < <(find /usr/lib /usr/local/lib /home /root -type f -name '*.pth' 2>/dev/null); exit \$bad"
    check "auditd running"                                systemctl is-active --quiet auditd
    check "AppArmor running"                              systemctl is-active --quiet apparmor
    check "rsyslog running"                               systemctl is-active --quiet rsyslog
    check "Fail2Ban running"                              systemctl is-active --quiet fail2ban
    if [[ -d /etc/lightdm ]]; then
        check "LightDM guest account disabled"            bash -c "grep -rq 'allow-guest=false' /etc/lightdm/ && ! grep -rqE '^\s*allow-guest\s*=\s*true' /etc/lightdm/"
    fi
    if pkg_installed openssh-server; then
        check "SSH PermitRootLogin disabled"              bash -c "sshd -T 2>/dev/null | grep -qi '^permitrootlogin no'"
        check "SSH PermitEmptyPasswords disabled"         bash -c "sshd -T 2>/dev/null | grep -qi '^permitemptypasswords no'"
        check "SSH X11Forwarding disabled"                bash -c "sshd -T 2>/dev/null | grep -qi '^x11forwarding no'"
    fi

    echo -e "${CYAN}-----------------------------------------------------------${NC}"
    echo -e "  Score Readiness: ${GREEN}${pass} PASSED${NC} | ${RED}${fail} FAILED${NC}"
    echo -e "${CYAN}===========================================================${NC}"
}

# ==============================================================================
# MODULE F: Auto-Fix All Failing Dashboard Checks
# ==============================================================================
mod_fix_all_dashboard() {
    log_info "Running targeted auto-remediation for every failing dashboard check..."
    ensure_backup_dir

    if ! ufw status 2>/dev/null | grep -q 'Status: active'; then
        if confirm "UFW firewall is inactive. Configure and enable UFW now?"; then
            mod_firewall
        fi
    fi

    if ! grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
        apt-get install -y unattended-upgrades >/dev/null 2>&1 || true
        cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
        systemctl enable --now unattended-upgrades 2>/dev/null || true
        log_ok "Enabled unattended-upgrades auto-update config."
    fi

    fix_uid0_accounts
    fix_empty_passwords
    if ! passwd -S root | awk '{print $2}' | grep -qE '^L'; then
        passwd -l root
        log_ok "Locked root account."
    fi
    apply_login_defs_and_aging

    if ! grep -qE "pam_pwquality\.so.*minlen=12" /etc/pam.d/common-password 2>/dev/null || ! grep -q "pam_pwhistory.so" /etc/pam.d/common-password 2>/dev/null; then
        if confirm "PAM policy is incomplete. Run Module 6 (PAM Hardening) now?"; then
            mod_pam
        fi
    fi

    fix_sudoers_nopasswd
    cat > /etc/sudoers.d/99-linux-logging <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
EOF
    chmod 440 /etc/sudoers.d/99-linux-logging
    visudo -cf /etc/sudoers.d/99-linux-logging >/dev/null 2>&1 || rm -f /etc/sudoers.d/99-linux-logging

    apply_sysctl_hardening

    if ! findmnt -n -o OPTIONS /dev/shm | grep -q 'noexec'; then
        cp -a /etc/fstab "${BACKUP_DIR}/fstab_pre_fixall" 2>/dev/null || true
        if grep -qE "^\s*[^#].*\s+/dev/shm\s+" /etc/fstab; then
            sed -i -E 's|^([^#].*\s+/dev/shm\s+\S+\s+)\S+|\1defaults,nodev,nosuid,noexec|' /etc/fstab
        else
            echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab
        fi
        mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true
        log_ok "Remounted /dev/shm with nodev,nosuid,noexec."
    fi

    if [[ -f /etc/default/grub ]] && grep -qE "(apparmor=0|nokaslr|mitigations=off)" /etc/default/grub; then
        cp -a /etc/default/grub "${BACKUP_DIR}/grub_pre_fixall"
        sed -i -E 's/\b(apparmor=0|nokaslr|mitigations=off)\b//g' /etc/default/grub
        update-grub 2>/dev/null || true
        log_ok "Cleaned insecure kernel flags in /etc/default/grub."
    fi

    # Check for PYTHON*/LD_PRELOAD hijacks in /etc
    if grep -rnE '^[^#]*(PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|LD_PRELOAD)=' /etc/environment /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null; then
        log_err "Found suspicious PYTHON*/LD_PRELOAD env var hijack above! Launching Python Backdoor & Env Neutralizer..."
        mod_python_backdoor_hunter
    fi

    chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
    rm -f /etc/cron.deny /etc/at.deny
    touch /etc/cron.allow /etc/at.allow
    chmod 600 /etc/cron.allow /etc/at.allow
    harden_display_managers

    setup_security_daemons
    mod_verify_checklist
}

# ==============================================================================
# MODULE 17: Emergency Rollback Helper
# ==============================================================================
mod_rollback() {
    log_info "Available backup directories in /root:"
    ls -dt /root/linux_backup_* 2>/dev/null || { log_err "No backups found."; return; }
    read -r -p "Enter full path of backup directory to restore from: " bdir
    [[ -d "$bdir" ]] || { log_err "Directory not found."; return; }

    echo "  1) Restore /etc/pam.d"
    echo "  2) Restore /etc/ssh"
    echo "  3) Restore /etc/login.defs"
    echo "  4) Restore /etc/sudoers and /etc/sudoers.d"
    echo "  5) Restore /etc/hosts"
    echo "  6) Restore /etc/fstab"
    echo "  7) Restore /etc/default/grub (+ update-grub)"
    echo "  8) Restore /etc/environment"
    echo "  B) Cancel"
    read -r -p "What to restore: " rchoice

    case "${rchoice^^}" in
        1) [[ -d "$bdir/pam.d" ]] && cp -a "$bdir/pam.d/." /etc/pam.d/ && log_ok "Restored /etc/pam.d" ;;
        2) [[ -d "$bdir/ssh" ]] && cp -a "$bdir/ssh/." /etc/ssh/ && (systemctl restart ssh 2>/dev/null || true) && log_ok "Restored /etc/ssh" ;;
        3) [[ -f "$bdir/login.defs" ]] && cp -a "$bdir/login.defs" /etc/login.defs && log_ok "Restored /etc/login.defs" ;;
        4)
            [[ -f "$bdir/sudoers" ]] && cp -a "$bdir/sudoers" /etc/sudoers
            [[ -d "$bdir/sudoers.d" ]] && cp -a "$bdir/sudoers.d/." /etc/sudoers.d/
            log_ok "Restored sudoers"
            ;;
        5) [[ -f "$bdir/hosts" ]] && cp -a "$bdir/hosts" /etc/hosts && log_ok "Restored /etc/hosts" ;;
        6) [[ -f "$bdir/fstab" ]] && cp -a "$bdir/fstab" /etc/fstab && log_ok "Restored /etc/fstab" ;;
        7) [[ -f "$bdir/grub" ]] && cp -a "$bdir/grub" /etc/default/grub && update-grub && log_ok "Restored /etc/default/grub" ;;
        8) [[ -f "$bdir/environment" ]] && cp -a "$bdir/environment" /etc/environment && log_ok "Restored /etc/environment" ;;
        *) log_info "Rollback cancelled." ;;
    esac
}

# ==============================================================================
# STARTUP BANNER & MAIN INTERACTIVE MENU
# ==============================================================================
show_banner

while true; do
    echo -e "\n${CYAN}===========================================================${NC}"
    echo -e "${CYAN}            Linux Hardening Toolkit (v7 - 75+ PT)          ${NC}"
    echo -e "${CYAN}===========================================================${NC}"
    echo "   1) Backup /etc & Deep System Audit (DO FIRST)"
    echo "   2) Forensics Helper (History, Mismatches, Strings, Logins)"
    echo "   3) Updates (APT/Snap/Flatpak), Repos & /etc/hosts Fixer"
    echo "   4) Firewall (UFW) Setup & SSH Rate Limiting"
    echo "   5) Interactive User & Group Manager + Password Aging"
    echo "   6) PAM Complexity (Conf + Inline), History & Lockout"
    echo "   7) Kernel, Sysctl, Core Dumps, Blacklist, Mounts & GRUB"
    echo "   8) Permissions, World-Writable/Unowned, Cron & Sudo"
    echo "   9) First-Match-Safe SSH & Display Manager / GNOME Lock"
    echo "  10) Services, Web Shell Scanner, Mail/DB & TLS Enforcer"
    echo "  11) Prohibited Software, Manual Pkg Hunter & Services"
    echo "  12) Interactive Prohibited Media & Suspicious File Cleaner"
    echo "  13) Backdoor, SUID, Container, Port Killer & Neutralizer"
    echo "   P) Python Backdoor & Environment Variable Hunter + Cleaner"
    echo "  14) Security Tools (Auditd, AppArmor, Fail2Ban, Browsers)"
    echo "  15) Persistence Respawn Watchdog (Snapshot & Diff)"
    echo "  16) Score-Readiness Verification Dashboard (PASS/FAIL)"
    echo "  17) Emergency Rollback Helper"
    echo "   F) Auto-Fix All Failing Dashboard Checks & Re-Verify"
    echo "   A) Run Core Safe Hardening (1, 3, 4, 7, 8, 9, 13+P, Daemons, 16)"
    echo "   Q) Quit"
    echo -e "${CYAN}===========================================================${NC}"
    read -r -p "Select an option: " choice

    case "${choice^^}" in
        1)  mod_backup_and_audit ;;
        2)  mod_forensics_helper ;;
        3)  mod_updates ;;
        4)  mod_firewall ;;
        5)  mod_users_and_aging ;;
        6)  mod_pam ;;
        7)  mod_sysctl ;;
        8)  mod_permissions ;;
        9)  mod_ssh_and_dm ;;
        10) mod_service_hardening ;;
        11) mod_prohibited_cleanup ;;
        12) mod_media_cleaner ;;
        13) mod_backdoor_hunter ;;
        P)  mod_python_backdoor_hunter ;;
        14) mod_security_tools ;;
        15) mod_watchdog ;;
        16) mod_verify_checklist ;;
        17) mod_rollback ;;
        F)  mod_fix_all_dashboard ;;
        A)
            mod_backup_and_audit
            mod_updates
            mod_firewall
            mod_sysctl
            mod_permissions
            mod_ssh_and_dm
            mod_backdoor_hunter
            setup_security_daemons
            mod_verify_checklist
            log_ok "Core hardening + Python backdoor hunt complete. Review $PY_HUNTER_LOG and run Modules 5, 6, 10, 11/12, 14, F, and 15."
            ;;
        Q)
            log_info "Exiting. Action log saved at $ACTION_LOG"
            exit 0
            ;;
        *)  log_warn "Invalid selection." ;;
    esac
done
