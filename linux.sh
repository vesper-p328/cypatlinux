#!/usr/bin/env bash
# ==============================================================================
# linux.sh - CyberPatriot Modular Linux Hardening & Audit Toolkit (v3)
# Supported: Ubuntu 20.04/22.04/24.04, Debian 11/12, Linux Mint
# ==============================================================================
# EXECUTION ORDER:
#   1. Read the README completely.
#   2. Run Module 1 (Backup & Deep Audit) + Module 2 (Forensics Helper).
#   3. Answer ALL Forensics Questions BEFORE deleting any files or users.
#   4. Run Core Safe Hardening (A), then Users (5), PAM (6), Services (10),
#      Cleanup (11/12), Tools (14), and Finish with Verify Dashboard (15).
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
HUNTER_LOG="/root/linux_backdoor_hunt.txt"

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
    echo -e "${BOLD}${TF_BLUE}        linux.sh${NC} ${TF_PINK}-${NC} ${TF_WHITE}Linux Hardening & Audit Toolkit${NC}"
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
# MODULE 1: Backups & Deep Non-Destructive System Audit
# ==============================================================================
mod_backup_and_audit() {
    log_info "Creating full configuration backup in $BACKUP_DIR..."
    ensure_backup_dir
    cp -a /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/login.defs \
          /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/sysctl.conf \
          /etc/sysctl.d /etc/crontab /etc/hosts /etc/apt/sources.list /etc/apt/sources.list.d \
          "$BACKUP_DIR/" 2>/dev/null || true

    for dir in /etc/ssh /etc/apache2 /etc/nginx /etc/samba /etc/mysql /etc/postgresql /etc/bind /etc/proftpd /etc/fail2ban; do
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

        echo -e "\n--- [7] SUDOERS NOPASSWD / !AUTHENTICATE ENTRIES ---"
        grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true

        echo -e "\n--- [8] LISTENING NETWORK PORTS & PROCESSES ---"
        ss -tulnp

        echo -e "\n--- [9] ENABLED SYSTEMD SERVICES & TIMERS ---"
        systemctl list-unit-files --type=service --state=enabled --no-pager
        echo "--- Active Timers ---"
        systemctl list-timers --all --no-pager

        echo -e "\n--- [10] CRON JOBS & AT QUEUE ---"
        cat /etc/crontab 2>/dev/null || true
        ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null || true
        for u in $(cut -f1 -d: /etc/passwd); do
            crontab -u "$u" -l 2>/dev/null | sed "s/^/[$u] /" || true
        done
        atq 2>/dev/null || true

        echo -e "\n--- [11] SSH AUTHORIZED_KEYS & .rhosts / .netrc ---"
        find /root /home -name "authorized_keys*" -exec echo "=== {} ===" \; -exec cat {} \; 2>/dev/null || true
        find / -xdev \( -name ".rhosts" -o -name "hosts.equiv" -o -name ".netrc" \) 2>/dev/null || true

        echo -e "\n--- [12] WORLD-WRITABLE FILES & UNOWNED FILES ---"
        echo "--- World-writable files in /etc, /usr, /opt ---"
        find /etc /usr /opt -xdev -type f -perm -0002 2>/dev/null || true
        echo "--- World-writable dirs missing sticky bit ---"
        find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null || true
        echo "--- Unowned files (-nouser / -nogroup) ---"
        find / -xdev \( -nouser -o -nogroup \) 2>/dev/null | head -n 50 || true

        echo -e "\n--- [13] UNAUTHORIZED MEDIA / TORRENT / PCAP / WORDLISTS IN /home ---"
        find /home -type f \( -iname "*.mp3" -o -iname "*.mp4" -o -iname "*.wav" \
            -o -iname "*.flac" -o -iname "*.avi" -o -iname "*.mkv" -o -iname "*.mov" \
            -o -iname "*.ogg" -o -iname "*.m4a" -o -iname "*.aac" -o -iname "*.wmv" \
            -o -iname "*.torrent" -o -iname "*.pcap" -o -iname "*.pcapng" \
            -o -iname "*rockyou*" -o -iname "*.ovpn" \) 2>/dev/null || true

        echo -e "\n--- [14] POTENTIAL HACKING TOOLS / SERVERS / GAMES (DPKG + SNAP + /usr/local/bin) ---"
        dpkg -l | grep -iE "nmap|zenmap|hydra|john|ophcrack|wireshark|tshark|netcat|ncat|nikto|aircrack|kismet|medusa|hashcat|metasploit|sqlmap|ettercap|yersinia|dsniff|hping|minetest|freeciv|aisleriot|telnetd|rsh-server|tftpd|x11vnc|tightvnc|realvnc|samba|vsftpd|pure-ftpd|proftpd|apache2|nginx|mysql|mariadb|postgresql|openssh-server|bind9|snmpd|transmission|deluge|qbittorrent|tor|proxychains|socat|chisel|gdb|strace" || true
        echo "--- Snap Packages ---"
        command -v snap >/dev/null && snap list 2>/dev/null || true
        echo "--- Flatpak Packages ---"
        command -v flatpak >/dev/null && flatpak list 2>/dev/null || true
        echo "--- Custom Binaries in /usr/local/bin and /opt ---"
        ls -la /usr/local/bin /usr/local/sbin /opt 2>/dev/null || true

        echo -e "\n--- [15] /etc/hosts & APT REPOSITORIES ---"
        cat /etc/hosts
        echo "--- APT Sources ---"
        grep -rnEv "^\s*#|^\s*$" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || true
        echo "--- Held APT Packages ---"
        apt-mark showhold 2>/dev/null || true

        echo -e "\n--- [16] STARTUP & SHELL PERSISTENCE ---"
        [[ -f /etc/rc.local ]] && echo "=== /etc/rc.local ===" && cat /etc/rc.local
        [[ -f /etc/ld.so.preload ]] && echo "=== /etc/ld.so.preload (CRITICAL!) ===" && cat /etc/ld.so.preload
        grep -rnE "nc |ncat |netcat|socat|bash -i|/dev/tcp|curl |wget |python3? -c|perl -e|base64|alias sudo=|alias su=" \
            /home/*/.bashrc /home/*/.profile /home/*/.bash_aliases /root/.bashrc /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null || true

    } > "$AUDIT_LOG"

    log_ok "Audit report written to $AUDIT_LOG"
    log_warn "Review $AUDIT_LOG ('less $AUDIT_LOG') BEFORE deleting users, files, or services!"
}

# ==============================================================================
# MODULE 2: Read-Only Forensics Investigation Helper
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
            B) break ;;
            *) log_warn "Invalid selection." ;;
        esac
    done
}

# ==============================================================================
# MODULE 3: System Updates, Repo Verification & Automatic Security Updates
# ==============================================================================
mod_updates() {
    log_info "Checking APT integrity, held packages, and automatic security updates..."
    export DEBIAN_FRONTEND=noninteractive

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

    systemctl enable --now unattended-upgrades 2>/dev/null || true
    log_ok "Automatic security updates enabled."

    if confirm "Run full 'apt-get full-upgrade' now? (Recommended; installs kernel & security patches)"; then
        apt-get full-upgrade -y
        apt-get autoremove -y
        apt-get autoclean -y
        log_ok "System packages fully upgraded."
    else
        log_warn "Skipped full upgrade. Run 'apt full-upgrade -y' manually."
    fi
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
# MODULE 5: Interactive User & Group Manager + Password Aging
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
# MODULE 6: PAM Complexity, History, Lockout & Backdoor Check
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
        fi
    else
        log_warn "pam_faillock.so not found on this OS version. Enabling pwquality only."
        pam-auth-update --enable pwquality 2>/dev/null || true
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
# MODULE 7: Kernel, Network (sysctl), Core Dumps, Module Blacklist & NTP
# ==============================================================================
mod_sysctl() {
    log_info "Writing hardened sysctl parameters to /etc/sysctl.d/99-linux.conf..."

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
    sysctl --system > /dev/null 2>&1
    log_ok "Sysctl hardening applied."

    mkdir -p /etc/security/limits.d /etc/systemd/coredump.conf.d
    echo "* hard core 0" > /etc/security/limits.d/99-no-coredumps.conf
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
    log_ok "Kernel module blacklist applied."

    timedatectl set-ntp true 2>/dev/null || true
    systemctl enable --now systemd-timesyncd 2>/dev/null || true
    systemctl mask ctrl-alt-del.target 2>/dev/null || true
    log_ok "NTP sync enabled and Ctrl+Alt+Del reboot masked."
}

# ==============================================================================
# MODULE 8: Critical File Permissions, Sticky Bits, Cron, Sudo & Legacy Files
# ==============================================================================
mod_permissions() {
    log_info "Hardening critical file permissions, sticky bits, cron, and sudoers..."

    chown root:root /etc/passwd /etc/group /etc/passwd- /etc/group- 2>/dev/null || true
    chmod 644 /etc/passwd /etc/group /etc/passwd- /etc/group- 2>/dev/null || true

    chown root:shadow /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- 2>/dev/null || true

    chmod 1777 /tmp /var/tmp 2>/dev/null || true

    mapfile -t no_sticky < <(find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null)
    if [[ ${#no_sticky[@]} -gt 0 ]]; then
        log_warn "World-writable directories missing sticky bit: ${no_sticky[*]}"
        if confirm "Apply sticky bit (+t) to all listed directories?"; then
            for d in "${no_sticky[@]}"; do chmod a+t "$d" 2>/dev/null || true; done
            log_ok "Sticky bit applied."
        fi
    fi

    chown root:root /etc/crontab 2>/dev/null || true
    chmod 600 /etc/crontab 2>/dev/null || true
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

    mapfile -t legacy_files < <(find / -xdev \( -name ".rhosts" -o -name "hosts.equiv" -o -name ".netrc" \) 2>/dev/null)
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

    if grep -rnE "NOPASSWD|!authenticate" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        log_warn "Dangerous NOPASSWD or !authenticate rules found above! Edit safely with 'visudo'."
    else
        log_ok "No NOPASSWD or !authenticate entries detected in sudoers."
    fi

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
# CyberPatriot First-Match-Wins SSH Hardening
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
PermitTunnel no
PermitUserEnvironment no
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

    if [[ -d /etc/lightdm ]]; then
        log_info "Hardening LightDM (disable guest, hide user list, disable autologin)..."
        mkdir -p /etc/lightdm/lightdm.conf.d
        cat > /etc/lightdm/lightdm.conf.d/99-linux.conf <<'EOF'
[Seat:*]
allow-guest=false
greeter-hide-users=true
greeter-show-manual-login=true
autologin-user=
EOF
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

# ==============================================================================
# MODULE 10: Expanded Service Hardening (Web, PHP, FTP, Samba, DBs, DNS)
# ==============================================================================
mod_service_hardening() {
    log_info "Detecting installed server applications..."
    ensure_backup_dir

    if pkg_installed apache2; then
        if confirm "Apache2 detected. Harden Apache2?"; then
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
EOF
            a2enmod headers 2>/dev/null || true
            a2dismod autoindex userdir status info 2>/dev/null || true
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
            if nginx -t; then
                systemctl reload nginx
                log_ok "Nginx hardened and reloaded."
            else
                log_err "nginx -t failed! Removing drop-in."
                rm -f /etc/nginx/conf.d/99-linux-hardening.conf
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
        if [[ -f /etc/proftpd/proftpd.conf ]] && confirm "ProFTPD detected. Harden /etc/proftpd/proftpd.conf (DefaultRoot ~, RootLogin off, ServerIdent off)?"; then
            cp -a /etc/proftpd/proftpd.conf "${BACKUP_DIR}/proftpd.conf.bak"
            grep -qi "^DefaultRoot" /etc/proftpd/proftpd.conf || echo "DefaultRoot ~" >> /etc/proftpd/proftpd.conf
            grep -qi "^RootLogin" /etc/proftpd/proftpd.conf || echo "RootLogin off" >> /etc/proftpd/proftpd.conf
            grep -qi "^ServerIdent" /etc/proftpd/proftpd.conf || echo "ServerIdent off" >> /etc/proftpd/proftpd.conf
            systemctl restart proftpd 2>/dev/null || log_warn "proftpd restart failed."
            log_ok "ProFTPD hardened."
        fi
    fi

    if pkg_installed samba && [[ -f /etc/samba/smb.conf ]]; then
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
        if confirm "MySQL/MariaDB detected. Harden bind-address (127.0.0.1) and disable local_infile?"; then
            mkdir -p /etc/mysql/conf.d
            cat > /etc/mysql/conf.d/99-linux-hardening.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
local-infile = 0
symbolic-links = 0
EOF
            systemctl restart mysql 2>/dev/null || systemctl restart mariadb 2>/dev/null || true
            log_ok "MySQL/MariaDB hardened. Also consider running 'mysql_secure_installation' manually."
        fi
    fi

    if pkg_installed postgresql; then
        log_info "PostgreSQL detected. Auditing pg_hba.conf for insecure 'trust' auth..."
        grep -rnE "^\s*(local|host).*\btrust\b" /etc/postgresql/ 2>/dev/null && \
            log_warn "Found 'trust' authentication in pg_hba.conf! Change to scram-sha-256 or md5." || \
            log_ok "No insecure 'trust' auth found in PostgreSQL pg_hba.conf."
    fi

    if pkg_installed bind9 && [[ -f /etc/bind/named.conf.options ]]; then
        log_info "Bind9 detected. Checking for open recursion / version disclosure in /etc/bind/named.conf.options..."
        grep -nE "allow-recursion|allow-transfer|version" /etc/bind/named.conf.options || true
    fi
}

# ==============================================================================
# MODULE 11: Interactive Prohibited Software & Service Cleanup (DPKG + SNAP)
# ==============================================================================
mod_prohibited_cleanup() {
    local bad_pkgs=(
        nmap zenmap hydra hydra-gtk john john-data ophcrack ophcrack-cli
        wireshark tshark netcat-traditional netcat-openbsd ncat socat nikto
        aircrack-ng kismet medusa hashcat sqlmap ettercap-common ettercap-graphical
        dsniff hping3 yersinia fcrackzip pdfcrack crunch proxychains proxychains4
        telnet telnetd rsh-server rsh-client talk talkd tftpd-hpa vsftpd pure-ftpd
        proftpd-basic proftpd-core tightvncserver tigervnc-standalone-server x11vnc
        snmpd bind9 samba apache2 nginx
        freeciv minetest aisleriot gnome-mahjongg gnome-mines gnome-sudoku
        transmission-gtk transmission-common deluge qbittorrent tor
        apport whoopsie
    )

    log_info "Scanning DPKG for commonly prohibited packages and unnecessary servers..."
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

    if command -v snap >/dev/null; then
        log_info "Checking installed Snap packages (review for games/tools):"
        snap list 2>/dev/null || true
    fi

    log_info "Checking common unnecessary background services..."
    for svc in avahi-daemon cups cups-browsed bluetooth rsync rpcbind nfs-server apport whoopsie ModemManager; do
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
            -o -iname "*.pcap" -o -iname "*.pcapng" -o -iname "*rockyou*" \
        \) 2>/dev/null
    )

    if [[ ${#media_files[@]} -eq 0 ]]; then
        log_ok "No prohibited media/torrent/pcap/wordlist files found in /home."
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
# MODULE 13: Overpowered Backdoor, SUID Anomaly & Persistence Hunter
# ==============================================================================
mod_backdoor_hunter() {
    log_info "Running deep backdoor, SUID anomaly & persistence hunt (-> $HUNTER_LOG)..."

    local standard_suid=(
        chfn chsh fusermount fusermount3 gpasswd mount newgrp passwd pkexec
        su sudo umount unix_chkpwd dbus-daemon-launch-helper ssh-keysign
        polkit-agent-helper-1 snap-confine chrome-sandbox ntfs-3g pppd
        expiry chage wall write bsd-write at crontab
    )

    {
        echo "========================================================"
        echo " BACKDOOR, SUID ANOMALY & PERSISTENCE HUNT - $(date)"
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

        echo -e "\n--- [4] CUSTOM SYSTEMD UNITS (/etc/systemd/system) ---"
        find /etc/systemd/system -maxdepth 2 -type f \( -name "*.service" -o -name "*.timer" \) 2>/dev/null || true

        echo -e "\n--- [5] HIDDEN FILES & EXECUTABLES IN /tmp, /var/tmp, /dev/shm ---"
        find /tmp /var/tmp /dev/shm -maxdepth 3 \( -name ".*" -o -executable \) -type f 2>/dev/null || true

        echo -e "\n--- [6] SCRIPTS & BINARIES IN /home ---"
        find /home -type f \( -iname "*.sh" -o -iname "*.py" -o -iname "*.pl" -o -iname "*.elf" \) 2>/dev/null || true

        echo -e "\n--- [7] SUSPICIOUS RUNNING PROCESSES ---"
        ps auxf | grep -iE "nc |ncat|netcat|socat|/dev/tcp|bash -i|sh -i|python.*socket|perl.*socket|meterpreter|xmrig|reverse|bindshell" | grep -v grep || true

        echo -e "\n--- [8] ACTIVE ESTABLISHED CONNECTIONS ---"
        ss -tunp state established 2>/dev/null || true

        echo -e "\n--- [9] PAM BACKDOOR CHECK ---"
        grep -rnE "pam_exec|pam_permit|pam_script" /etc/pam.d/ 2>/dev/null || true

        echo -e "\n--- [10] TAMPERED SYSTEM BINARIES (dpkg --verify) ---"
        dpkg --verify 2>/dev/null | grep -E "^\?\?5.*/(bin|sbin|usr/bin|usr/sbin)/" || echo "(No altered system binaries detected)"

    } | tee "$HUNTER_LOG"

    log_ok "Backdoor hunt complete. Full results saved to $HUNTER_LOG"
}

# ==============================================================================
# MODULE 14: Security Tools (Auditd CIS Rules, AppArmor, Fail2Ban, Browsers, Lynis)
# ==============================================================================
mod_security_tools() {
    log_info "Installing and enabling rsyslog, auditd, AppArmor, and Fail2Ban..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y auditd audispd-plugins apparmor apparmor-utils fail2ban rsyslog

    systemctl enable --now rsyslog
    systemctl enable --now auditd
    systemctl enable --now apparmor
    systemctl enable --now fail2ban

    aa-enforce /etc/apparmor.d/* 2>/dev/null || true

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
-w /etc/issue -p wa -k system_locale
-w /etc/issue.net -p wa -k system_locale
-w /sbin/insmod -p x -k modules
-w /sbin/modprobe -p x -k modules
EOF
    augenrules --load 2>/dev/null || systemctl restart auditd

    cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime = 15m
findtime = 10m
maxretry = 5
backend = systemd

[sshd]
enabled = true
EOF
    systemctl restart fail2ban 2>/dev/null || true
    log_ok "rsyslog, auditd (CIS rules), AppArmor, and Fail2Ban active."

    if confirm "Apply hardened enterprise security policies for Firefox & Chromium/Chrome?"; then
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

        local ch_policy='{
  "SafeBrowsingProtectionLevel": 1,
  "DefaultPopupsSetting": 2,
  "PasswordManagerEnabled": false,
  "MetricsReportingEnabled": false
}'
        mkdir -p /etc/chromium/policies/managed /etc/opt/chrome/policies/managed
        echo "$ch_policy" > /etc/chromium/policies/managed/99-linux.json
        echo "$ch_policy" > /etc/opt/chrome/policies/managed/99-linux.json
        log_ok "Firefox and Chrome/Chromium security policies deployed."
    fi

    if confirm "Install & run Lynis system security audit?"; then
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
# MODULE 15: Pass/Fail Score-Readiness Verification Dashboard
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
    check "Root account locked"                           bash -c "passwd -S root | awk '{print \$2}' | grep -qE '^L'"
    check "No non-root UID 0 accounts"                    bash -c "[[ -z \"\$(awk -F: '\$3 == 0 && \$1 != \"root\"' /etc/passwd)\" ]]"
    check "No accounts with empty passwords"              bash -c "[[ -z \"\$(awk -F: '\$2 == \"\"' /etc/shadow)\" ]]"
    check "PASS_MAX_DAYS <= 90 in login.defs"             bash -c "awk '/^PASS_MAX_DAYS/{exit !(\$2<=90 && \$2>0)}' /etc/login.defs"
    check "PASS_MIN_DAYS >= 7 in login.defs"              bash -c "awk '/^PASS_MIN_DAYS/{exit !(\$2>=7)}' /etc/login.defs"
    check "libpam-pwquality configured (minlen >= 12)"    grep -qE "^minlen\s*=\s*(1[2-9]|[2-9][0-9])" /etc/security/pwquality.conf
    check "nullok removed from /etc/pam.d/common-auth"    bash -c "! grep -qE '\bnullok(_secure)?\b' /etc/pam.d/common-auth"
    check "Password history (pam_pwhistory) enabled"      grep -q "pam_pwhistory.so" /etc/pam.d/common-password
    check "No NOPASSWD in sudoers"                        bash -c "! grep -rnE 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d/ 2>/dev/null"
    check "TCP SYN cookies enabled"                       bash -c "[[ \$(sysctl -n net.ipv4.tcp_syncookies) -eq 1 ]]"
    check "IPv4 forwarding disabled"                      bash -c "[[ \$(sysctl -n net.ipv4.ip_forward) -eq 0 ]]"
    check "Full ASLR enabled (randomize_va_space=2)"      bash -c "[[ \$(sysctl -n kernel.randomize_va_space) -eq 2 ]]"
    check "/etc/shadow permissions <= 640"                bash -c "[[ \$(stat -c '%a' /etc/shadow) -le 640 ]]"
    check "cron.allow exists & cron.deny removed"         bash -c "[[ -f /etc/cron.allow && ! -f /etc/cron.deny ]]"
    check "No /etc/ld.so.preload rootkit file"            bash -c "[[ ! -f /etc/ld.so.preload ]]"
    check "auditd running"                                systemctl is-active --quiet auditd
    check "AppArmor running"                              systemctl is-active --quiet apparmor
    check "rsyslog running"                               systemctl is-active --quiet rsyslog
    check "Fail2Ban running"                              systemctl is-active --quiet fail2ban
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
# MODULE 16: Emergency Rollback Helper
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
        *) log_info "Rollback cancelled." ;;
    esac
}

# ==============================================================================
# STARTUP BANNER & MAIN INTERACTIVE MENU
# ==============================================================================
show_banner

while true; do
    echo -e "\n${CYAN}===========================================================${NC}"
    echo -e "${CYAN}            Linux Hardening Toolkit (v3 - OP)              ${NC}"
    echo -e "${CYAN}===========================================================${NC}"
    echo "   1) Backup /etc & Deep System Audit (DO FIRST)"
    echo "   2) Forensics Investigation Helper (Read-Only)"
    echo "   3) System Updates, Repo Audit & Automatic Updates"
    echo "   4) Firewall (UFW) Setup & SSH Rate Limiting"
    echo "   5) Interactive User & Group Manager + Password Aging"
    echo "   6) PAM Complexity, History, Lockout & Backdoor Check"
    echo "   7) Kernel, Network (sysctl), Core Dumps, Blacklist & NTP"
    echo "   8) Permissions, Sticky Bits, Cron, Sudo & Legacy Trust"
    echo "   9) First-Match-Safe SSH & Display Manager / GNOME Lock"
    echo "  10) Service Hardening (Apache, Nginx, PHP, FTP, SMB, DBs)"
    echo "  11) Interactive Prohibited Software & Service Cleanup"
    echo "  12) Interactive Prohibited Media & Suspicious File Cleaner"
    echo "  13) Backdoor, SUID Anomaly & Persistence Hunter"
    echo "  14) Security Tools (CIS Auditd, AppArmor, Fail2Ban, Browsers)"
    echo "  15) Score-Readiness Verification Dashboard (PASS/FAIL)"
    echo "  16) Emergency Rollback Helper"
    echo "   A) Run Core Safe Hardening (Modules 1, 3, 4, 7, 8, 9, 13, 15)"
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
        14) mod_security_tools ;;
        15) mod_verify_checklist ;;
        16) mod_rollback ;;
        A)
            mod_backup_and_audit
            mod_updates
            mod_firewall
            mod_sysctl
            mod_permissions
            mod_ssh_and_dm
            mod_backdoor_hunter
            mod_verify_checklist
            log_ok "Core hardening + backdoor hunt complete. Next: run Modules 5 (Users), 6 (PAM), 10 (Services), 11/12 (Cleanup), and 14 (Tools)."
            ;;
        Q)
            log_info "Exiting. Action log saved at $ACTION_LOG"
            exit 0
            ;;
        *)  log_warn "Invalid selection." ;;
    esac
done
