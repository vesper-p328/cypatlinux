#!/usr/bin/env bash
# ==============================================================================
# linux.sh - CyberPatriot Modular Linux Hardening & Audit Toolkit
# Supported: Ubuntu, Debian, Linux Mint
# ==============================================================================
# SAFETY FIRST:
#   1. Read the Competition README completely before running any module.
#   2. Answer ALL Forensics Questions BEFORE deleting files, users, or logs.
#   3. Run Module 1 (Backup & Audit) first and review /root/linux_audit_report.txt.
# ==============================================================================

set -uo pipefail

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

pkg_installed() {
    [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)" == "install ok installed" ]]
}

ensure_backup_dir() {
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
}

# ==============================================================================
# MODULE 1: Backups & Deep Non-Destructive System Audit
# ==============================================================================
mod_backup_and_audit() {
    log_info "Creating configuration backup in $BACKUP_DIR..."
    ensure_backup_dir
    cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs \
          /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/sysctl.conf \
          /etc/sysctl.d /etc/crontab /etc/apt/sources.list /etc/apt/sources.list.d \
          "$BACKUP_DIR/" 2>/dev/null || true
    for dir in /etc/ssh /etc/apache2 /etc/nginx /etc/samba /etc/mysql; do
        [[ -d "$dir" ]] && cp -a "$dir" "$BACKUP_DIR/" 2>/dev/null || true
    done
    [[ -f /etc/vsftpd.conf ]] && cp -a /etc/vsftpd.conf "$BACKUP_DIR/" 2>/dev/null || true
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
        awk -F: '$3 >= 1000 && $1 != "nobody" {print $1 " (UID:" $3 ", GID:" $4 ", Home:" $6 ", Shell:" $7 ")"}' /etc/passwd

        echo -e "\n--- [3] NON-ROOT UID 0 ACCOUNTS (CRITICAL!) ---"
        awk -F: '$3 == 0 && $1 != "root" {print $0}' /etc/passwd

        echo -e "\n--- [4] SYSTEM ACCOUNTS WITH INTERACTIVE SHELLS ---"
        awk -F: '$3 < 1000 && $1 != "root" && $1 != "sync" && $7 !~ /(nologin|false)$/ {print $1 " (UID:" $3 ", Shell:" $7 ")"}' /etc/passwd

        echo -e "\n--- [5] ACCOUNTS WITH EMPTY / UNSET PASSWORDS ---"
        awk -F: '($2 == "" || $2 == "!") {print $1 " -> " $2}' /etc/shadow

        echo -e "\n--- [6] SUDO & PRIVILEGED GROUP MEMBERS ---"
        getent group sudo admin wheel adm shadow disk docker lxd 2>/dev/null

        echo -e "\n--- [7] SUDOERS NOPASSWD / !AUTHENTICATE ENTRIES ---"
        grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true

        echo -e "\n--- [8] LISTENING NETWORK PORTS & PROCESSES ---"
        ss -tulnp

        echo -e "\n--- [9] ENABLED SYSTEMD SERVICES ---"
        systemctl list-unit-files --type=service --state=enabled --no-pager

        echo -e "\n--- [10] CRON JOBS & TIMERS ---"
        cat /etc/crontab 2>/dev/null || true
        ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null || true
        for u in $(cut -f1 -d: /etc/passwd); do
            crontab -u "$u" -l 2>/dev/null | sed "s/^/[$u] /" || true
        done

        echo -e "\n--- [11] SSH AUTHORIZED_KEYS FILES ---"
        find /root /home -name "authorized_keys*" -exec echo "=== {} ===" \; -exec cat {} \; 2>/dev/null || true

        echo -e "\n--- [12] WORLD-WRITABLE FILES IN /etc AND /usr/local ---"
        find /etc /usr/local -xdev -type f -perm -0002 2>/dev/null || true

        echo -e "\n--- [13] SUID / SGID BINARIES ---"
        find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null || true

        echo -e "\n--- [14] UNAUTHORIZED MEDIA & ARCHIVE FILES IN /home ---"
        find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" \
            -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" \
            -o -iname "*.ogg" -o -iname "*.m4a" -o -iname "*.aac" -o -iname "*.torrent" \
            -o -iname "*.pcap" -o -iname "*.pcapng" \) 2>/dev/null || true

        echo -e "\n--- [15] POTENTIAL HACKING TOOLS / SERVERS / GAMES ---"
        dpkg -l | grep -iE "nmap|zenmap|hydra|john|ophcrack|wireshark|netcat|ncat|nikto|aircrack|kismet|medusa|hashcat|metasploit|sqlmap|ettercap|yersinia|dsniff|hping|minetest|freeciv|aisleriot|telnetd|rsh-server|tftpd|x11vnc|tightvnc|realvnc|samba|vsftpd|pure-ftpd|proftpd|apache2|nginx|mysql|mariadb|openssh-server|bind9|snmpd|postgresql|transmission|deluge|qbittorrent" || true

        echo -e "\n--- [16] /etc/hosts & APT REPOSITORIES ---"
        cat /etc/hosts
        echo "--- APT Sources ---"
        grep -rnEv "^\s*#|^\s*$" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || true

        echo -e "\n--- [17] STARTUP & SHELL PERSISTENCE CHECK ---"
        [[ -f /etc/rc.local ]] && echo "=== /etc/rc.local ===" && cat /etc/rc.local
        [[ -f /etc/ld.so.preload ]] && echo "=== /etc/ld.so.preload (CRITICAL!) ===" && cat /etc/ld.so.preload
        grep -rnE "nc |ncat |bash -i|/dev/tcp|curl |wget |python3? -c|perl -e|alias sudo=" \
            /home/*/.bashrc /home/*/.profile /root/.bashrc /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null || true

    } > "$AUDIT_LOG"

    log_ok "Audit report written to $AUDIT_LOG"
    log_warn "Review $AUDIT_LOG (e.g., 'less $AUDIT_LOG') BEFORE deleting users, files, or services!"
}

# ==============================================================================
# MODULE 2: System Updates, APT Hardening & Automatic Security Updates
# ==============================================================================
mod_updates() {
    log_info "Checking APT security settings and configuring automatic updates..."
    export DEBIAN_FRONTEND=noninteractive

    # Remove insecure AllowUnauthenticated if planted
    if grep -rn "AllowUnauthenticated" /etc/apt/apt.conf* 2>/dev/null; then
        log_warn "Found AllowUnauthenticated in APT config! Review /etc/apt/apt.conf.d/."
    fi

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
    log_ok "Automatic security updates enabled."

    if confirm "Run full 'apt-get upgrade' now? (Recommended; may take several minutes)"; then
        apt-get upgrade -y
        apt-get autoremove -y
        apt-get autoclean -y
        log_ok "System packages upgraded."
    else
        log_warn "Skipped package upgrade. Run 'apt upgrade -y' manually."
    fi
}

# ==============================================================================
# MODULE 3: Firewall (UFW) Setup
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
    confirm "Allow SSH (22/tcp)?" && ufw allow 22/tcp
    confirm "Allow HTTP (80/tcp)?" && ufw allow 80/tcp
    confirm "Allow HTTPS (443/tcp)?" && ufw allow 443/tcp
    confirm "Allow FTP (21/tcp)?" && ufw allow 21/tcp
    confirm "Allow Samba (139,445/tcp)?" && ufw allow Samba
    confirm "Allow DNS (53)?" && ufw allow 53
    confirm "Allow MySQL remotely (3306/tcp)? (Usually NO unless README says remote DB)" && ufw allow 3306/tcp

    read -r -p "Any additional ports (space-separated, e.g. '8080/tcp 53/udp', or Enter to skip): " extra_ports
    for p in $extra_ports; do
        ufw allow "$p"
    done

    ufw --force enable
    ufw status verbose
    log_ok "UFW enabled and configured."
}

# ==============================================================================
# MODULE 4: Interactive User & Group Manager + Password Aging
# ==============================================================================
mod_users_and_aging() {
    while true; do
        echo -e "\n${CYAN}--- User & Group Management ---${NC}"
        echo "Human users (UID >= 1000):"
        awk -F: '$3 >= 1000 && $1 != "nobody" {print "  - " $1 " (UID:" $3 ")"}' /etc/passwd
        echo "Sudo group members: $(getent group sudo | cut -d: -f4)"
        echo "Adm group members : $(getent group adm | cut -d: -f4)"
        echo ""
        echo "  1) Apply login.defs & chage password aging (min 7, max 90, warn 14)"
        echo "  2) Lock root account password (passwd -l root)"
        echo "  3) Set strong uniform password for all human users EXCEPT current user"
        echo "  4) Add a new authorized user"
        echo "  5) Delete an unauthorized user (with home backup option)"
        echo "  6) Manage user group membership (add/remove from sudo or custom group)"
        echo "  7) Lock interactive shells on non-root system accounts (UID < 1000)"
        echo "  B) Back to Main Menu"
        read -r -p "Select user action: " uchoice

        case "${uchoice^^}" in
            1)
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

                while IFS=: read -r user _ uid _ _ _ _; do
                    if [[ "$uid" -ge 1000 && "$user" != "nobody" ]]; then
                        chage -m 7 -M 90 -W 14 "$user"
                        log_ok "Updated aging for $user"
                    fi
                done < /etc/passwd
                ;;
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
            B) break ;;
            *) log_warn "Invalid selection." ;;
        esac
    done
}

# ==============================================================================
# MODULE 5: PAM Password Complexity, History & Account Lockout
# ==============================================================================
mod_pam() {
    log_info "Installing libpam-pwquality..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y libpam-pwquality

    ensure_backup_dir
    cp -a /etc/pam.d "${BACKUP_DIR}/pam.d_pre_mod5" 2>/dev/null || true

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

    if grep -q "nullok" /etc/pam.d/common-auth; then
        sed -i 's/\bnullok_secure\b//g; s/\bnullok\b//g' /etc/pam.d/common-auth
        log_ok "Removed nullok from /etc/pam.d/common-auth."
    fi

    if ! grep -q "pam_pwhistory.so" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/i password\trequired\t\t\tpam_pwhistory.so remember=5 use_authtok enforce_for_root' /etc/pam.d/common-password
        log_ok "Added pam_pwhistory (remember=5) to /etc/pam.d/common-password."
    fi

    if ! grep -qE "pam_unix\.so.*(sha512|yescrypt)" /etc/pam.d/common-password; then
        sed -i '/pam_unix\.so/ s/$/ sha512/' /etc/pam.d/common-password
    fi

    log_warn "IMPORTANT: Open a SECOND terminal and test 'sudo -v' before closing this root shell!"
}

# ==============================================================================
# MODULE 6: Kernel, Network (sysctl), Core Dumps & Kernel Module Blacklist
# ==============================================================================
mod_sysctl() {
    log_info "Applying hardened sysctl parameters (/etc/sysctl.d/99-linux.conf)..."

    cat > /etc/sysctl.d/99-linux.conf <<'EOF'
# --- Network Security ---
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
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# --- Kernel Security ---
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
    sysctl --system > /dev/null 2>&1
    log_ok "Sysctl hardening applied."

    log_info "Disabling core dumps via /etc/security/limits.d/99-no-coredumps.conf..."
    mkdir -p /etc/security/limits.d
    echo "* hard core 0" > /etc/security/limits.d/99-no-coredumps.conf
    log_ok "Core dumps disabled."

    log_info "Blacklisting uncommon filesystems and network protocols..."
    cat > /etc/modprobe.d/99-linux-blacklist.conf <<'EOF'
# Uncommon Filesystems
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install udf /bin/true
# Uncommon Network Protocols
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
EOF
    log_ok "Kernel module blacklist written to /etc/modprobe.d/99-linux-blacklist.conf."
}

# ==============================================================================
# MODULE 7: Critical File Permissions, Sticky Bits, Cron & Sudo Hardening
# ==============================================================================
mod_permissions() {
    log_info "Hardening critical file and directory permissions..."

    chown root:root /etc/passwd /etc/group /etc/passwd- /etc/group- 2>/dev/null || true
    chmod 644 /etc/passwd /etc/group 2>/dev/null || true

    chown root:shadow /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true

    # Sticky bit on world-writable temp directories
    chmod 1777 /tmp /var/tmp 2>/dev/null || true

    # Cron & At permissions
    chown root:root /etc/crontab 2>/dev/null || true
    chmod 600 /etc/crontab 2>/dev/null || true
    for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        [[ -d "$dir" ]] && chown root:root "$dir" && chmod 700 "$dir"
    done

    rm -f /etc/cron.deny /etc/at.deny
    touch /etc/cron.allow /etc/at.allow
    chmod 600 /etc/cron.allow /etc/at.allow
    chown root:root /etc/cron.allow /etc/at.allow

    # GRUB config
    [[ -f /boot/grub/grub.cfg ]] && chown root:root /boot/grub/grub.cfg && chmod 400 /boot/grub/grub.cfg

    # Secure home directories & .ssh folders
    for homedir in /home/*; do
        if [[ -d "$homedir" ]]; then
            chmod 750 "$homedir"
            if [[ -d "$homedir/.ssh" ]]; then
                chmod 700 "$homedir/.ssh"
                chmod 600 "$homedir/.ssh/"* 2>/dev/null || true
            fi
        fi
    done

    # Set secure default UMASK and idle shell timeout
    cat > /etc/profile.d/99-linux-security.sh <<'EOF'
umask 027
readonly TMOUT=900
export TMOUT
EOF
    chmod 644 /etc/profile.d/99-linux-security.sh

    # Audit sudoers for dangerous entries
    if grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        log_warn "Dangerous NOPASSWD or !authenticate rules found above! Edit safely with 'visudo'."
    else
        log_ok "No NOPASSWD or !authenticate entries detected in sudoers."
    fi

    # Enable sudo logging
    cat > /etc/sudoers.d/99-linux-logging <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
EOF
    chmod 440 /etc/sudoers.d/99-linux-logging
    if ! visudo -cf /etc/sudoers.d/99-linux-logging >/dev/null 2>&1; then
        rm -f /etc/sudoers.d/99-linux-logging
        log_err "Sudoers drop-in failed validation and was removed."
    else
        log_ok "Sudo logging enabled at /var/log/sudo.log."
    fi

    log_ok "File permissions and shell defaults hardened."
}

# ==============================================================================
# MODULE 8: SSH & Display Manager (LightDM / GDM3 / GNOME Lock) Hardening
# ==============================================================================
mod_ssh_and_dm() {
    # --- SSH ---
    if pkg_installed openssh-server; then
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
PermitUserEnvironment no
ClientAliveInterval 300
ClientAliveCountMax 2
IgnoreRhosts yes
HostbasedAuthentication no
UsePAM yes
LogLevel VERBOSE
Banner /etc/issue.net
EOF
            echo "Authorized uses only. All activity may be monitored and reported." > /etc/issue.net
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

    # --- Display Managers ---
    if [[ -d /etc/lightdm ]]; then
        log_info "Disabling LightDM guest account and user list..."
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
        sed -i -E 's/^TimedLoginEnable\s*=.*/TimedLoginEnable=false/i' /etc/gdm3/custom.conf
        log_ok "GDM3 hardened."
    fi

    # --- GNOME Idle Lock Screen Policy (dconf) ---
    if [[ -d /etc/dconf ]]; then
        log_info "Setting GNOME screen lock policy (5 min idle)..."
        mkdir -p /etc/dconf/profile /etc/dconf/db/local.d /etc/dconf/db/local.d/locks
        cat > /etc/dconf/profile/user <<'EOF'
user-db:user
system-db:local
EOF
        cat > /etc/dconf/db/local.d/00-screensaver <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
EOF
        cat > /etc/dconf/db/local.d/locks/screensaver <<'EOF'
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
EOF
        dconf update 2>/dev/null || true
        log_ok "GNOME screen lock policy applied."
    fi
}

# ==============================================================================
# MODULE 9: Service-Specific Hardening (Apache, Nginx, PHP, vsftpd, Samba, MySQL)
# ==============================================================================
mod_service_hardening() {
    log_info "Detecting installed server applications..."
    ensure_backup_dir

    # --- Apache2 ---
    if pkg_installed apache2; then
        if confirm "Apache2 detected. Harden Apache2 config? (Checks syntax before reload)"; then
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
    Header always set X-XSS-Protection "1; mode=block"
</IfModule>
EOF
            a2enmod headers 2>/dev/null || true
            a2dismod autoindex userdir status info 2>/dev/null || true
            a2enconf 99-linux-hardening 2>/dev/null || true
            if apache2ctl configtest; then
                systemctl reload apache2
                log_ok "Apache2 hardened and reloaded."
            else
                log_err "Apache2 configtest failed! Disabling drop-in."
                a2disconf 99-linux-hardening 2>/dev/null || true
            fi
        fi
    fi

    # --- Nginx ---
    if pkg_installed nginx; then
        if confirm "Nginx detected. Harden Nginx (hide server tokens & add security headers)?"; then
            cat > /etc/nginx/conf.d/99-linux-hardening.conf <<'EOF'
server_tokens off;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
EOF
            if nginx -t; then
                systemctl reload nginx
                log_ok "Nginx hardened and reloaded."
            else
                log_err "nginx -t failed! Removing drop-in."
                rm -f /etc/nginx/conf.d/99-linux-hardening.conf
            fi
        fi
    fi

    # --- PHP ---
    local php_inis
    php_inis=$(find /etc/php -name "php.ini" 2>/dev/null || true)
    if [[ -n "$php_inis" ]]; then
        if confirm "PHP configs detected. Harden php.ini files (expose_php=Off, allow_url_include=Off, display_errors=Off)?"; then
            for ini in $php_inis; do
                cp -a "$ini" "${BACKUP_DIR}/$(echo "$ini" | tr '/' '_')"
                sed -i -E 's/^;?\s*expose_php\s*=.*/expose_php = Off/' "$ini"
                sed -i -E 's/^;?\s*display_errors\s*=.*/display_errors = Off/' "$ini"
                sed -i -E 's/^;?\s*allow_url_fopen\s*=.*/allow_url_fopen = Off/' "$ini"
                sed -i -E 's/^;?\s*allow_url_include\s*=.*/allow_url_include = Off/' "$ini"
                sed -i -E 's/^;?\s*session\.cookie_httponly\s*=.*/session.cookie_httponly = 1/' "$ini"
                log_ok "Hardened $ini"
            done
        fi
    fi

    # --- vsftpd ---
    if pkg_installed vsftpd && [[ -f /etc/vsftpd.conf ]]; then
        if confirm "vsftpd detected. Harden /etc/vsftpd.conf (disable anonymous login, chroot users, enable logging)?"; then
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
            systemctl restart vsftpd 2>/dev/null || log_warn "vsftpd restart failed; check /etc/vsftpd.conf."
            log_ok "vsftpd hardened."
        fi
    fi

    # --- Samba ---
    if pkg_installed samba && [[ -f /etc/samba/smb.conf ]]; then
        if confirm "Samba detected. Audit & harden /etc/samba/smb.conf (disable guest access, enforce SMB2+)?"; then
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
                log_err "testparm failed! Restoring backup."
                cp -a "${BACKUP_DIR}/smb.conf.bak" /etc/samba/smb.conf
            fi
        fi
    fi

    # --- MySQL / MariaDB ---
    if pkg_installed mysql-server || pkg_installed mariadb-server; then
        if confirm "MySQL/MariaDB detected. Harden bind-address (127.0.0.1) and disable local_infile?"; then
            local myconf="/etc/mysql/conf.d/99-linux-hardening.cnf"
            mkdir -p /etc/mysql/conf.d
            cat > "$myconf" <<'EOF'
[mysqld]
bind-address = 127.0.0.1
local-infile = 0
symbolic-links = 0
EOF
            systemctl restart mysql 2>/dev/null || systemctl restart mariadb 2>/dev/null || true
            log_ok "MySQL/MariaDB drop-in applied. Also consider running 'mysql_secure_installation' manually."
        fi
    fi
}

# ==============================================================================
# MODULE 10: Interactive Prohibited Software & Service Cleanup
# ==============================================================================
mod_prohibited_cleanup() {
    local bad_pkgs=(
        nmap zenmap hydra hydra-gtk john john-data ophcrack ophcrack-cli
        wireshark tshark netcat-traditional netcat-openbsd ncat nikto aircrack-ng
        kismet medusa hashcat sqlmap ettercap-common ettercap-graphical dsniff hping3
        yersinia fcrackzip pdfcrack crunch
        telnet telnetd rsh-server rsh-client talk talkd tftpd-hpa vsftpd pure-ftpd
        proftpd-basic tightvncserver tigervnc-standalone-server x11vnc
        snmpd bind9 samba apache2 nginx
        freeciv minetest aisleriot gnome-mahjongg gnome-mines gnome-sudoku
        transmission-gtk transmission-common deluge qbittorrent
    )

    log_info "Scanning for commonly prohibited packages and unnecessary servers..."
    local found=()
    for pkg in "${bad_pkgs[@]}"; do
        if pkg_installed "$pkg"; then
            found+=("$pkg")
        fi
    done

    if [[ ${#found[@]} -eq 0 ]]; then
        log_ok "No standard prohibited packages detected."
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

    log_info "Checking common unnecessary background services..."
    for svc in avahi-daemon cups cups-browsed bluetooth rsync rpcbind nfs-server; do
        if systemctl is-active --quiet "$svc" 2>/dev/null || systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            if confirm "Disable and stop service '$svc'?"; then
                systemctl disable --now "$svc"
                log_ok "Disabled $svc"
            fi
        fi
    done
}

# ==============================================================================
# MODULE 11: Interactive Prohibited Media & Suspicious File Cleaner
# ==============================================================================
mod_media_cleaner() {
    log_warn "STOP: Make sure ALL Forensics Questions are answered before deleting any files!"
    confirm "Have you finished Forensics Questions and want to scan /home for prohibited files?" || return

    mapfile -t media_files < <(
        find /home -type f \( \
            -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" -o -iname "*.flac" \
            -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" -o -iname "*.ogg" \
            -o -iname "*.m4a" -o -iname "*.aac" -o -iname "*.wmv" -o -iname "*.torrent" \
            -o -iname "*.pcap" -o -iname "*.pcapng" \
        \) 2>/dev/null
    )

    if [[ ${#media_files[@]} -eq 0 ]]; then
        log_ok "No prohibited media/torrent/pcap files found in /home."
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
# MODULE 12: Backdoor & Persistence Hunter
# ==============================================================================
mod_backdoor_hunter() {
    local hunter_log="/root/linux_backdoor_hunt.txt"
    log_info "Running deep backdoor & persistence hunt (output -> $hunter_log)..."

    {
        echo "========================================================"
        echo " BACKDOOR & PERSISTENCE HUNT - $(date)"
        echo "========================================================"

        echo -e "\n--- [1] /etc/ld.so.preload & LD_PRELOAD Checks ---"
        [[ -f /etc/ld.so.preload ]] && cat /etc/ld.so.preload || echo "(Clean: no /etc/ld.so.preload)"
        grep -rn "LD_PRELOAD" /etc/environment /etc/profile /etc/profile.d/ /home/*/.bashrc /root/.bashrc 2>/dev/null || true

        echo -e "\n--- [2] CUSTOM SYSTEMD UNIT FILES (/etc/systemd/system) ---"
        find /etc/systemd/system -maxdepth 2 -type f -name "*.service" -o -name "*.timer" 2>/dev/null || true

        echo -e "\n--- [3] HIDDEN FILES IN /tmp, /var/tmp, /dev/shm ---"
        find /tmp /var/tmp /dev/shm -maxdepth 3 -name ".*" 2>/dev/null || true

        echo -e "\n--- [4] EXECUTABLES IN /tmp, /var/tmp, /dev/shm, /home ---"
        find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null || true
        find /home -type f \( -iname "*.sh" -o -iname "*.py" -o -iname "*.pl" -o -iname "*.elf" \) 2>/dev/null || true

        echo -e "\n--- [5] SUSPICIOUS PROCESSES (nc, python, perl, bash -i, socat) ---"
        ps auxf | grep -iE "nc |ncat|netcat|socat|/dev/tcp|bash -i|sh -i|python.*socket|perl.*socket|meterpreter|xmrig" | grep -v grep || true

        echo -e "\n--- [6] SSH AUTHORIZED_KEYS & RC FILES ---"
        find /root /home -path "*/.ssh/*" -type f 2>/dev/null || true

        echo -e "\n--- [7] PAM MODIFICATIONS CHECK (unexpected pam_exec/pam_permit) ---"
        grep -rnE "pam_exec|pam_permit|pam_script" /etc/pam.d/ 2>/dev/null || true

        echo -e "\n--- [8] RECENTLY MODIFIED FILES IN /etc (last 7 days) ---"
        find /etc -type f -mtime -7 2>/dev/null | head -n 50 || true

        echo -e "\n--- [9] PACKAGE INTEGRITY CHECK (dpkg --verify, binaries only) ---"
        dpkg --verify 2>/dev/null | grep -E "^\?\?5.*/(bin|sbin|usr/bin|usr/sbin)/" || echo "(No altered system binaries detected)"

    } | tee "$hunter_log"

    log_ok "Backdoor hunt complete. Full results saved to $hunter_log"
}

# ==============================================================================
# MODULE 13: Security Tools, Logging, Firefox Policy & Malware Scanners
# ==============================================================================
mod_security_tools() {
    log_info "Installing and enabling auditd, AppArmor, Fail2Ban, and rsyslog..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y auditd audispd-plugins apparmor apparmor-utils fail2ban rsyslog

    systemctl enable --now rsyslog
    systemctl enable --now auditd
    systemctl enable --now apparmor
    systemctl enable --now fail2ban

    aa-enforce /etc/apparmor.d/* 2>/dev/null || true

    cat > /etc/audit/rules.d/99-linux.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /etc/ssh/sshd_config -p wa -k sshd
EOF
    augenrules --load 2>/dev/null || systemctl restart auditd
    log_ok "rsyslog, auditd, AppArmor, and Fail2Ban active."

    if confirm "Apply hardened Firefox security policy (pop-up block, Safe Browsing, HTTPS-Only)?"; then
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
      "dom.disable_open_during_load": { "Value": true, "Status": "locked" }
    }
  }
}'
        mkdir -p /etc/firefox/policies
        echo "$ff_policy" > /etc/firefox/policies/policies.json
        if [[ -d /usr/lib/firefox ]]; then
            mkdir -p /usr/lib/firefox/distribution
            echo "$ff_policy" > /usr/lib/firefox/distribution/policies.json
        fi
        log_ok "Firefox enterprise security policy deployed."
    fi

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
        log_ok "ClamAV & RKHunter ready. Run 'clamscan -ri /home' and 'rkhunter --check --sk' in another terminal."
    fi
}

# ==============================================================================
# MODULE 14: Quick Rollback Helper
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
    echo "  B) Cancel"
    read -r -p "What to restore: " rchoice

    case "${rchoice^^}" in
        1)
            [[ -d "$bdir/pam.d" ]] && cp -a "$bdir/pam.d/." /etc/pam.d/ && log_ok "Restored /etc/pam.d"
            ;;
        2)
            [[ -d "$bdir/ssh" ]] && cp -a "$bdir/ssh/." /etc/ssh/ && systemctl restart ssh 2>/dev/null || true
            log_ok "Restored /etc/ssh"
            ;;
        3)
            [[ -f "$bdir/login.defs" ]] && cp -a "$bdir/login.defs" /etc/login.defs && log_ok "Restored /etc/login.defs"
            ;;
        4)
            [[ -f "$bdir/sudoers" ]] && cp -a "$bdir/sudoers" /etc/sudoers
            [[ -d "$bdir/sudoers.d" ]] && cp -a "$bdir/sudoers.d/." /etc/sudoers.d/
            log_ok "Restored sudoers"
            ;;
        *) log_info "Rollback cancelled." ;;
    esac
}

# ==============================================================================
# MAIN INTERACTIVE MENU
# ==============================================================================
while true; do
    echo -e "\n${CYAN}===========================================================${NC}"
    echo -e "${CYAN}               Linux Hardening Toolkit (v2)                ${NC}"
    echo -e "${CYAN}===========================================================${NC}"
    echo "   1) Backup /etc & Deep System Audit (DO FIRST)"
    echo "   2) System Updates & Automatic Security Updates"
    echo "   3) Firewall (UFW) Setup"
    echo "   4) Interactive User & Group Manager + Password Aging"
    echo "   5) PAM Complexity (pwquality), History & Lockout (faillock)"
    echo "   6) Kernel, Network (sysctl), Core Dumps & Module Blacklist"
    echo "   7) File Permissions, Sticky Bits, Cron & Sudo Hardening"
    echo "   8) SSH & Display Manager (LightDM / GDM3 / GNOME Lock)"
    echo "   9) Service Hardening (Apache, Nginx, PHP, vsftpd, Samba, MySQL)"
    echo "  10) Interactive Prohibited Software & Service Cleanup"
    echo "  11) Interactive Prohibited Media & Suspicious File Cleaner"
    echo "  12) Backdoor & Persistence Hunter (SSH keys, ld.so, dpkg verify)"
    echo "  13) Security Tools (auditd, AppArmor, Fail2Ban, Firefox, Lynis)"
    echo "  14) Emergency Rollback Helper"
    echo "   A) Run Core Safe Hardening (Modules 1, 2, 3, 6, 7, 8, 12)"
    echo "   Q) Quit"
    echo -e "${CYAN}===========================================================${NC}"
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
        9)  mod_service_hardening ;;
        10) mod_prohibited_cleanup ;;
        11) mod_media_cleaner ;;
        12) mod_backdoor_hunter ;;
        13) mod_security_tools ;;
        14) mod_rollback ;;
        A)
            mod_backup_and_audit
            mod_updates
            mod_firewall
            mod_sysctl
            mod_permissions
            mod_ssh_and_dm
            mod_backdoor_hunter
            log_ok "Core hardening + backdoor hunt complete. Next: run Modules 4, 5, 9, 10, 11, and 13 as needed."
            ;;
        Q)
            log_info "Exiting. Action log saved at $ACTION_LOG"
            exit 0
            ;;
        *)  log_warn "Invalid selection." ;;
    esac
done
