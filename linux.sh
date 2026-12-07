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
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root (sudo $0)."
    exit 1
fi

# --- Global Variables & Colors ---
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="/root/linux_backup_${TIMESTAMP}"
AUDIT_LOG="/root/linux_audit_report.txt"
ACTION_LOG="/root/linux_actions_${TIMESTAMP}.log"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC} $1" | tee -a "$ACTION_LOG"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $1" | tee -a "$ACTION_LOG"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1" | tee -a "$ACTION_LOG"; }
log_err()   { echo -e "${RED}[ERR]${NC} $1" | tee -a "$ACTION_LOG"; }

confirm() {
    local prompt="${1:-Proceed?}"
    read -r -p "$prompt [y/N]: " reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

# ==============================================================================
# MODULE 1: Backups & Non-Destructive System Audit
# ==============================================================================
mod_backup_and_audit() {
    log_info "Creating configuration backup in $BACKUP_DIR..."
    mkdir -p "$BACKUP_DIR"
    cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs \
          /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/sysctl.conf \
          /etc/sysctl.d /etc/crontab /etc/apt/sources.list "$BACKUP_DIR/" 2>/dev/null || true
    [[ -d /etc/ssh ]] && cp -a /etc/ssh "$BACKUP_DIR/" 2>/dev/null || true
    chmod 700 "$BACKUP_DIR"
    log_ok "Backups saved to $BACKUP_DIR"

    log_info "Generating full system audit report at $AUDIT_LOG..."
    {
        echo "========================================================"
        echo " LINUX SYSTEM AUDIT REPORT - $(date)"
        echo "========================================================"

        echo -e "\n--- [1] OS & KERNEL ---"
        lsb_release -a 2>/dev/null || cat /etc/os-release
        uname -a

        echo -e "\n--- [2] HUMAN USERS (UID >= 1000) & LOGIN SHELLS ---"
        awk -F: '$3 >= 1000 && $1 != "nobody" {print $1 " (UID:" $3 ", GID:" $4 ", Shell:" $7 ")"}' /etc/passwd

        echo -e "\n--- [3] NON-ROOT UID 0 ACCOUNTS (CRITICAL!) ---"
        awk -F: '$3 == 0 && $1 != "root" {print $0}' /etc/passwd

        echo -e "\n--- [4] ACCOUNTS WITH EMPTY PASSWORDS (CRITICAL!) ---"
        awk -F: '($2 == "" || $2 == "!") {print $1 " -> " $2}' /etc/shadow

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
        for u in $(cut -f1 -d: /etc/passwd); do
            crontab -u "$u" -l 2>/dev/null | sed "s/^/[$u] /"
        done

        echo -e "\n--- [10] WORLD-WRITABLE FILES IN /etc AND /usr ---"
        find /etc /usr/local -xdev -type f -perm -0002 2>/dev/null

        echo -e "\n--- [11] UNUSUAL SUID / SGID BINARIES ---"
        find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null

        echo -e "\n--- [12] UNAUTHORIZED MEDIA FILES IN /home ---"
        find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" \
            -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" \
            -o -iname "*.ogg" -o -iname "*.m4a" -o -iname "*.aac" \) 2>/dev/null

        echo -e "\n--- [13] SUSPICIOUS / HACKING TOOLS DETECTED ---"
        dpkg -l | grep -iE "nmap|zenmap|hydra|john|ophcrack|wireshark|netcat|ncat|nikto|aircrack|kismet|medusa|hashcat|metasploit|sqlmap|ettercap|yersinia|dsniff|hping|minetest|freeciv|aisleriot|telnetd|rsh-server|tftpd|x11vnc|tightvnc|realvnc|samba|vsftpd|pure-ftpd|proftpd|apache2|nginx|mysql|openssh-server" || true

        echo -e "\n--- [14] /etc/hosts CHECK ---"
        cat /etc/hosts

        echo -e "\n--- [15] STARTUP SCRIPTS (/etc/rc.local, .bashrc) ---"
        [[ -f /etc/rc.local ]] && cat /etc/rc.local
        grep -rnE "nc |ncat |bash -i|/dev/tcp|curl |wget " /home/*/.bashrc /root/.bashrc /etc/profile /etc/profile.d/ 2>/dev/null || true

    } > "$AUDIT_LOG"

    log_ok "Audit report written to $AUDIT_LOG"
    log_warn "Review $AUDIT_LOG (e.g., 'less $AUDIT_LOG') before removing users or services!"
}

# ==============================================================================
# MODULE 2: System Updates & Automatic Security Updates
# ==============================================================================
mod_updates() {
    log_info "Configuring automatic security updates and upgrading packages..."
    export DEBIAN_FRONTEND=noninteractive

    apt-get update -y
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

    systemctl enable --now unattended-upgrades 2>/dev/null || true

    if confirm "Run full 'apt-get upgrade' now? (May take several minutes)"; then
        apt-get upgrade -y
        apt-get autoremove -y
        apt-get autoclean -y
        log_ok "System packages upgraded."
    else
        log_warn "Skipped full package upgrade. Run 'apt upgrade -y' manually."
    fi
}

# ==============================================================================
# MODULE 3: Firewall (UFW) Configuration
# ==============================================================================
mod_firewall() {
    log_info "Installing and configuring UFW..."
    apt-get install -y ufw

    ufw --force reset
    ufw default deny incoming
    ufw default allow outgoing
    ufw logging high

    echo ""
    log_warn "Check your README! Allow ONLY required incoming services."
    confirm "Allow SSH (port 22/tcp)?" && ufw allow 22/tcp
    confirm "Allow HTTP (port 80/tcp)?" && ufw allow 80/tcp
    confirm "Allow HTTPS (port 443/tcp)?" && ufw allow 443/tcp
    confirm "Allow FTP (port 21/tcp)?" && ufw allow 21/tcp
    confirm "Allow Samba (ports 139,445/tcp)?" && ufw allow Samba

    read -r -p "Any additional ports to allow (space-separated, e.g. '8080/tcp 53/udp', or Enter to skip): " extra_ports
    for p in $extra_ports; do
        ufw allow "$p"
    done

    ufw --force enable
    ufw status verbose
    log_ok "UFW enabled and configured."
}

# ==============================================================================
# MODULE 4: Users, Root Lock & Password Aging (/etc/login.defs + chage)
# ==============================================================================
mod_users_and_aging() {
    log_info "Hardening login.defs password aging policies..."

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
    set_login_def "LOGIN_RETRIES" "5"
    set_login_def "LOGIN_TIMEOUT" "60"
    set_login_def "FAILLOG_ENAB" "yes"
    set_login_def "LOG_UNKFAIL_ENAB" "yes"
    set_login_def "LOG_OK_LOGINS" "yes"
    set_login_def "UMASK" "027"
    set_login_def "ENCRYPT_METHOD" "SHA512"

    log_info "Applying password aging (min 7, max 90, warn 14) to all human users (UID >= 1000)..."
    while IFS=: read -r user _ uid _ _ _ _; do
        if [[ "$uid" -ge 1000 && "$user" != "nobody" ]]; then
            chage -m 7 -M 90 -W 14 "$user"
            log_ok "Updated aging for $user"
        fi
    done < /etc/passwd

    if confirm "Lock the root account password (passwd -l root)? (Standard CIS/CyberPatriot practice)"; then
        passwd -l root
        log_ok "Root account locked."
    fi

    if confirm "Set a strong uniform password for all human users EXCEPT your current user (${SUDO_USER:-root})?"; then
        read -r -s -p "Enter strong password (e.g., Cyb3rP@triot!2026): " new_pass
        echo ""
        if [[ ${#new_pass} -ge 12 ]]; then
            while IFS=: read -r user _ uid _ _ _ _; do
                if [[ "$uid" -ge 1000 && "$user" != "nobody" && "$user" != "${SUDO_USER:-}" ]]; then
                    echo "${user}:${new_pass}" | chpasswd
                    log_ok "Password updated for $user"
                fi
            done < /etc/passwd
        else
            log_err "Password must be at least 12 characters. Skipped."
        fi
    fi

    log_info "Current human users & sudo group (compare against README manually):"
    awk -F: '$3 >= 1000 && $1 != "nobody" {print "  - " $1}' /etc/passwd
    echo "  Sudoers: $(getent group sudo | cut -d: -f4)"
}

# ==============================================================================
# MODULE 5: PAM Password Complexity, History & Account Lockout
# ==============================================================================
mod_pam() {
    log_info "Installing libpam-pwquality..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y libpam-pwquality

    # Backup PAM before modifying
    mkdir -p "$BACKUP_DIR"
    cp -a /etc/pam.d "${BACKUP_DIR}/pam.d_pre_mod5" 2>/dev/null || true

    # 1. Configure /etc/security/pwquality.conf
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
usercheck = 1
dictcheck = 1
enforcing = 1
enforce_for_root
EOF
    log_ok "Configured /etc/security/pwquality.conf."

    # 2. Configure pam_faillock (Ubuntu 22.04 / 24.04 modern lockout) before manual PAM edits
    if confirm "Configure pam_faillock account lockout (5 attempts, 15 min unlock)?"; then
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
    fi

    # 3. Remove nullok (prevents blank password logins)
    if grep -q "nullok" /etc/pam.d/common-auth; then
        sed -i 's/\bnullok_secure\b//g; s/\bnullok\b//g' /etc/pam.d/common-auth
        log_ok "Removed nullok from /etc/pam.d/common-auth."
    fi

    # 4. Enforce password history (remember=5) in common-password
    if ! grep -q "pam_pwhistory.so" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/i password\trequired\t\t\tpam_pwhistory.so remember=5 use_authtok enforce_for_root' /etc/pam.d/common-password
        log_ok "Added pam_pwhistory (remember=5) to /etc/pam.d/common-password."
    fi

    # Ensure SHA512 or yescrypt is enforced on pam_unix
    if ! grep -qE "pam_unix\.so.*(sha512|yescrypt)" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/ s/$/ sha512/' /etc/pam.d/common-password
    fi

    log_warn "IMPORTANT: Open a SECOND terminal and test 'sudo -v' or 'su - <user>' before closing this root shell!"
}

# ==============================================================================
# MODULE 6: Kernel & Network Sysctl Hardening
# ==============================================================================
mod_sysctl() {
    log_info "Writing hardened sysctl parameters to /etc/sysctl.d/99-linux.conf..."

    cat > /etc/sysctl.d/99-linux.conf <<'EOF'
# --- Network Security ---
# Protect against SYN flood attacks
net.ipv4.tcp_syncookies = 1
# Disable IP forwarding (set to 1 only if system is a router)
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
# Disable source packet routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
# Ignore ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
# Do not send ICMP redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
# Ignore ICMP broadcast requests & bogus error responses
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
# Enable reverse path filtering (anti-spoofing)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# Log martian packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
# Disable TCP timestamps & RFC1337 TIME-WAIT assassination protection
net.ipv4.tcp_rfc1337 = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# --- Kernel Security ---
# Enable full ASLR
kernel.randomize_va_space = 2
# Restrict kernel pointer exposure & dmesg access
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
# Restrict ptrace scope
kernel.yama.ptrace_scope = 1
# Disable SysRq key
kernel.sysrq = 0
# Prevent core dumps for SUID programs
fs.suid_dumpable = 0
# Protect hardlinks and symlinks
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF

    sysctl --system > /dev/null 2>&1
    log_ok "Sysctl kernel and network hardening applied."
}

# ==============================================================================
# MODULE 7: Critical File Permissions & Cron/Sudo Hardening
# ==============================================================================
mod_permissions() {
    log_info "Fixing permissions on critical system files..."

    chown root:root /etc/passwd /etc/group /etc/passwd- /etc/group- 2>/dev/null || true
    chmod 644 /etc/passwd /etc/group 2>/dev/null || true

    chown root:shadow /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true

    chown root:root /etc/crontab
    chmod 600 /etc/crontab
    for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        [[ -d "$dir" ]] && chown root:root "$dir" && chmod 700 "$dir"
    done

    # Restrict cron & at to root (or authorized users in cron.allow)
    rm -f /etc/cron.deny /etc/at.deny
    touch /etc/cron.allow /etc/at.allow
    chmod 600 /etc/cron.allow /etc/at.allow
    chown root:root /etc/cron.allow /etc/at.allow

    # Secure /boot/grub/grub.cfg if present
    [[ -f /boot/grub/grub.cfg ]] && chown root:root /boot/grub/grub.cfg && chmod 400 /boot/grub/grub.cfg

    # Secure home directories (remove world access)
    for homedir in /home/*; do
        [[ -d "$homedir" ]] && chmod 750 "$homedir"
    done

    # Check sudoers for dangerous entries
    if grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        log_warn "Dangerous NOPASSWD or !authenticate rules found above! Edit safely using 'visudo'."
    else
        log_ok "No NOPASSWD or !authenticate entries detected in sudoers."
    fi

    log_ok "Critical file permissions hardened."
}

# ==============================================================================
# MODULE 8: SSH & Display Manager (Guest/Auto-Login) Hardening
# ==============================================================================
mod_ssh_and_dm() {
    # --- SSH ---
    if [[ "$(dpkg-query -W -f='${Status}' openssh-server 2>/dev/null || true)" == "install ok installed" ]]; then
        if confirm "Is SSH a REQUIRED service per the README? (N = remove openssh-server)"; then
            log_info "Hardening SSH via /etc/ssh/sshd_config.d/99-linux.conf..."
            mkdir -p /etc/ssh/sshd_config.d
            cat > /etc/ssh/sshd_config.d/99-linux.conf <<'EOF'
# SSH Hardening
Protocol 2
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication yes
PubkeyAuthentication yes
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 60
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
IgnoreRhosts yes
HostbasedAuthentication no
UsePAM yes
LogLevel VERBOSE
EOF
            chmod 600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/99-linux.conf
            chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d/99-linux.conf

            if sshd -t; then
                systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
                log_ok "SSH configuration validated and restarted."
            else
                log_err "sshd -t failed! Removing drop-in config to prevent lockout."
                rm -f /etc/ssh/sshd_config.d/99-linux.conf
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

    # --- Display Manager (LightDM / GDM3) ---
    if [[ -d /etc/lightdm ]]; then
        log_info "Disabling LightDM guest account and auto-login..."
        mkdir -p /etc/lightdm/lightdm.conf.d
        cat > /etc/lightdm/lightdm.conf.d/99-linux.conf <<'EOF'
[Seat:*]
allow-guest=false
greeter-hide-users=true
greeter-show-manual-login=true
EOF
        log_ok "LightDM hardened."
    fi

    if [[ -f /etc/gdm3/custom.conf ]]; then
        log_info "Disabling GDM3 automatic login..."
        sed -i -E 's/^AutomaticLoginEnable\s*=.*/AutomaticLoginEnable=false/i' /etc/gdm3/custom.conf
        log_ok "GDM3 hardened."
    fi
}

# ==============================================================================
# MODULE 9: Interactive Prohibited Software & Service Cleanup
# ==============================================================================
mod_prohibited_cleanup() {
    local bad_pkgs=(
        nmap zenmap hydra hydra-gtk john john-data ophcrack ophcrack-cli
        wireshark netcat-traditional netcat-openbsd ncat nikto aircrack-ng
        kismet medusa hashcat sqlmap ettercap-common dsniff hping3
        telnet telnetd rsh-server rsh-client tftpd-hpa vsftpd pure-ftpd
        proftpd-basic tightvncserver x11vnc freeciv minetest aisleriot
        transmission-gtk deluge qbittorrent
    )

    log_info "Scanning for commonly prohibited packages..."
    local found=()
    for pkg in "${bad_pkgs[@]}"; do
        if [[ "$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)" == "install ok installed" ]]; then
            found+=("$pkg")
        fi
    done

    if [[ ${#found[@]} -eq 0 ]]; then
        log_ok "None of the standard prohibited packages were found."
    else
        echo -e "${YELLOW}Installed potentially prohibited packages:${NC}"
        printf '  - %s\n' "${found[@]}"
        echo ""
        for pkg in "${found[@]}"; do
            if confirm "Purge package '$pkg'? (Verify README first!)"; then
                apt-get purge -y "$pkg"
                log_ok "Purged $pkg"
            fi
        done
        apt-get autoremove -y
    fi

    log_info "Checking common unnecessary background services (avahi-daemon, cups, bluetooth)..."
    for svc in avahi-daemon cups bluetooth rsync; do
        if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            if confirm "Disable and stop service '$svc'? (Verify README does not need printing/file sync)"; then
                systemctl disable --now "$svc"
                log_ok "Disabled $svc"
            fi
        fi
    done
}

# ==============================================================================
# MODULE 10: Security Services (Auditd, AppArmor, Fail2Ban) & Malware Tools
# ==============================================================================
mod_security_tools() {
    log_info "Installing and enabling auditd, apparmor, and fail2ban..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y auditd audispd-plugins apparmor apparmor-utils fail2ban

    systemctl enable --now auditd
    systemctl enable --now apparmor
    systemctl enable --now fail2ban

    # Enforce AppArmor profiles where available
    aa-enforce /etc/apparmor.d/* 2>/dev/null || true

    # Basic auditd rules for identity & sudoers monitoring
    cat > /etc/audit/rules.d/99-linux.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
EOF
    augenrules --load 2>/dev/null || systemctl restart auditd
    log_ok "auditd, AppArmor, and fail2ban active."

    if confirm "Install & run Lynis system security audit? (Great for finding missed points)"; then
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
        log_ok "ClamAV and RKHunter ready. Run 'clamscan -ri /home' and 'rkhunter --check --sk' in a separate terminal."
    fi
}

# ==============================================================================
# MAIN INTERACTIVE MENU
# ==============================================================================
while true; do
    echo -e "\n${CYAN}======================================================${NC}"
    echo -e "${CYAN}               Linux Hardening Toolkit                ${NC}"
    echo -e "${CYAN}======================================================${NC}"
    echo "  1) Backup /etc & Run Full Non-Destructive Audit (DO FIRST)"
    echo "  2) System Updates & Automatic Security Updates"
    echo "  3) Firewall (UFW) Setup"
    echo "  4) User Accounts, Root Lock & Password Aging"
    echo "  5) PAM Complexity (pwquality), History & Lockout (faillock)"
    echo "  6) Kernel & Network Hardening (sysctl)"
    echo "  7) Critical File Permissions & Cron/Sudo Checks"
    echo "  8) SSH & Display Manager (LightDM/GDM3) Hardening"
    echo "  9) Interactive Prohibited Software & Service Cleanup"
    echo " 10) Security Tools (auditd, AppArmor, Fail2Ban, Lynis, ClamAV)"
    echo "  A) Run Core Safe Hardening (Modules 1, 2, 3, 4, 6, 7, 8)"
    echo "  Q) Quit"
    echo -e "${CYAN}======================================================${NC}"
    read -r -p "Select an option: " choice

    case "${choice^^}" in
        1)  mod_backup_and_audit ;;
        2)  mod_updates ;;
        3)  mod_firewall ;;
        4)  mod_users_and_aging ;;
        5)  mod_pam ;;
        6)  mod_sysctl ;;
        7)  mod_permissions ;;
        8)  mod_ssh_and_dm ;;
        9)  mod_prohibited_cleanup ;;
        10) mod_security_tools ;;
        A)
            mod_backup_and_audit
            mod_updates
            mod_firewall
            mod_users_and_aging
            mod_sysctl
            mod_permissions
            mod_ssh_and_dm
            log_ok "Core hardening complete. Review $AUDIT_LOG and consider Modules 5, 9, and 10."
            ;;
        Q)
            log_info "Exiting. Action log saved at $ACTION_LOG"
            exit 0
            ;;
        *)  log_warn "Invalid selection." ;;
    esac
done
