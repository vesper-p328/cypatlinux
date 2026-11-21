#!/usr/bin/env bash
# ==============================================================================
# CyberPatriot Automated Linux Hardening & Auditing Script (Ubuntu/Debian)
# File: linux.sh
# ==============================================================================

# Ensure script is run as root
if [[ \$EUID -ne 0 ]]; then
   echo "[-] ERROR: This script must be run as root (use sudo ./linux.sh)" 
   exit 1
fi

# Set up directories and logging
BACKUP_DIR="/root/cypat_backups_\$(date +%F_%H-%M-%S)"
REPORT_FILE="/root/cypat_audit_report.txt"
PROHIBITED_FILE="/root/cypat_prohibited_files.txt"
mkdir -p "\$BACKUP_DIR"
touch "$REPORT_FILE" "$PROHIBITED_FILE"

echo "[+] Starting CyberPatriot Hardening Script (linux.sh)..."
echo "[+] Backups will be stored in: \$BACKUP_DIR"
echo "[+] Audit report will be saved to: \$REPORT_FILE"
echo "[+] Prohibited files list will be saved to: \$PROHIBITED_FILE"

echo "==============================================================================" > "\$REPORT_FILE"
echo "                    CYBERPATRIOT SYSTEM AUDIT REPORT                          " >> "\$REPORT_FILE"
echo "==============================================================================" >> "\$REPORT_FILE"

echo "==============================================================================" > "\$PROHIBITED_FILE"
echo "                 CYBERPATRIOT PROHIBITED FILES SCANNER                        " >> "\$PROHIBITED_FILE"
echo "==============================================================================" >> "\$PROHIBITED_FILE"

# ------------------------------------------------------------------------------
# 1. BACKUP CRITICAL FILES
# ------------------------------------------------------------------------------
echo "[+] Backing up critical configuration files..."
cp -r /etc/pam.d "\$BACKUP_DIR/" 2>/dev/null
cp /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers "\$BACKUP_DIR/" 2>/dev/null
cp /etc/login.defs /etc/default/useradd /etc/sysctl.conf /etc/hosts "\$BACKUP_DIR/" 2>/dev/null
cp -r /etc/ssh "\$BACKUP_DIR/" 2>/dev/null
cp -r /etc/apt "\$BACKUP_DIR/" 2>/dev/null
[[ -d /etc/security ]] && cp -r /etc/security "\$BACKUP_DIR/" 2>/dev/null

# ------------------------------------------------------------------------------
# 2. FIREWALL (UFW) & NETWORK SECURITY
# ------------------------------------------------------------------------------
echo "[+] Configuring Uncomplicated Firewall (UFW)..."
apt-get install -y ufw >/dev/null 2>&1
ufw default deny incoming
ufw default allow outgoing
ufw logging on
ufw logging high
ufw --force enable

echo -e "\n--- /etc/hosts Contents ---" >> "\$REPORT_FILE"
cat /etc/hosts >> "\$REPORT_FILE"

# ------------------------------------------------------------------------------
# 3. FILE PERMISSIONS & OWNERSHIP
# ------------------------------------------------------------------------------
echo "[+] Securing critical system file permissions..."
chown root:root /etc/passwd /etc/group /etc/sudoers /etc/sysctl.conf
chmod 644 /etc/passwd /etc/group /etc/sysctl.conf
chmod 440 /etc/sudoers
chmod 750 /etc/sudoers.d

chown root:shadow /etc/shadow /etc/gshadow
chmod 640 /etc/shadow /etc/gshadow

# Secure cron directories
chown -R root:root /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d 2>/dev/null
chmod -R go-rwx /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d 2>/dev/null

# Disable core dumps
grep -q "^\* hard core 0" /etc/security/limits.conf || echo "* hard core 0" >> /etc/security/limits.conf

# ------------------------------------------------------------------------------
# 4. KERNEL HARDENING (/etc/sysctl.conf)
# ------------------------------------------------------------------------------
echo "[+] Applying kernel hardening parameters (sysctl)..."
cat << 'EOF' >> /etc/sysctl.conf

# --- CyberPatriot Kernel Hardening ---
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF

sysctl -p >/dev/null 2>&1

# ------------------------------------------------------------------------------
# 5. PASSWORD EXPIRY PROCESSES, PAM HARDENING & ACCOUNT LOCKOUT
# ------------------------------------------------------------------------------
echo "[+] Configuring password expiry policies in /etc/login.defs..."

if grep -qE "^#?PASS_MAX_DAYS" /etc/login.defs; then
    sed -i 's/^#*PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
else
    echo -e "PASS_MAX_DAYS\t90" >> /etc/login.defs
fi

if grep -qE "^#?PASS_MIN_DAYS" /etc/login.defs; then
    sed -i 's/^#*PASS_MIN_DAYS.*/PASS_MIN_DAYS\t10/' /etc/login.defs
else
    echo -e "PASS_MIN_DAYS\t10" >> /etc/login.defs
fi

if grep -qE "^#?PASS_WARN_AGE" /etc/login.defs; then
    sed -i 's/^#*PASS_WARN_AGE.*/PASS_WARN_AGE\t7/' /etc/login.defs
else
    echo -e "PASS_WARN_AGE\t7" >> /etc/login.defs
fi

sed -i 's/^#*FAILLOG_ENAB.*/FAILLOG_ENAB\tyes/' /etc/login.defs
sed -i 's/^#*LOG_UNKFAIL_ENAB.*/LOG_UNKFAIL_ENAB\tyes/' /etc/login.defs
sed -i 's/^#*SYSLOG_SU_ENAB.*/SYSLOG_SU_ENAB\tyes/' /etc/login.defs

# Lock inactive accounts 30 days after password expiration by default
useradd -D -f 30

# Apply password expiry processes to root and all existing human users (UID >= 1000)
echo "[+] Enforcing password expiration rules (chage) on existing users..."
chage -M 90 -m 10 -W 7 root 2>/dev/null
for user in \$(awk -F: '\$3 >= 1000 && \$1 != "nobody" {print \$1}' /etc/passwd); do
    chage -M 90 -m 10 -W 7 -I 30 "\$user"
    echo "    -> Applied expiry rules (Max: 90, Min: 10, Warn: 7, Inactive: 30) to \$user"
done

echo "[+] Configuring PAM password complexity and history..."
apt-get update >/dev/null 2>&1
apt-get install -y libpam-pwquality >/dev/null 2>&1 || apt-get install -y libpam-cracklib >/dev/null 2>&1

# Reset PAM configs to clean package defaults first so duplicate/broken rules don't stack
DEBIAN_FRONTEND=noninteractive pam-auth-update --package --force

# Disallow null passwords safely
sed -i 's/\bnullok_secure\b//g; s/\bnullok\b//g' /etc/pam.d/common-auth

# Enforce password history on pam_unix.so (DO NOT add minlen here; that belongs to pwquality)
if grep -q "pam_unix.so" /etc/pam.d/common-password; then
    if ! grep -q "remember=" /etc/pam.d/common-password; then
        sed -i '/pam_
