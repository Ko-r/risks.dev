---
name: hardening-linux-endpoint-with-cis-benchmark
description: >-
  Hardens Linux endpoints using CIS Benchmark recommendations for Ubuntu, RHEL, and CentOS to reduce attack surface, enforce security baselines, and meet compliance requirements. Use when deploying new Linux servers, remediating audit findings, or establishing security baselines for Linux infrastructure. Activates for requests involving Linux hardening, CIS benchmarks for Linux, server security baselines, or Linux configuration compliance.
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- hardening
- linux-security
- CIS-benchmark
- Ubuntu
- RHEL
version: 1.0.0
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
---
# Hardening Linux Endpoint with CIS Benchmark

> **Note from risks.dev:** We changed this guide on December 26, 2026: corrected SSH settings that the server ignored, a firewall that was turned on before SSH was allowed, commands and packages that Ubuntu doesn't have, password rules that were never written to a file and skipped existing accounts, audit rules that missed deleted files, and section numbers from an older benchmark.

## When to Use

Use this skill when:
- Hardening Linux servers (Ubuntu, RHEL, CentOS, Debian) against CIS benchmarks
- Automating Linux security baselines using Ansible, OpenSCAP, or shell scripts
- Meeting compliance requirements (PCI DSS, HIPAA, SOC 2) for Linux endpoints
- Remediating findings from vulnerability scans or security audits

**Do not use** for Windows hardening (use hardening-windows-endpoint-with-cis-benchmark).

## Prerequisites

- Root or sudo access on target Linux endpoints
- CIS Benchmark PDF for target distribution (from cisecurity.org)
- OpenSCAP or CIS-CAT for automated assessment
- Ansible for enterprise-scale remediation (optional)

## Workflow

The commands are for Ubuntu, and the numbers are the sections in CIS's benchmarks for Ubuntu 22.04 and 24.04 (v2.0.0). Other versions and distributions can number them differently.

### Step 1: Filesystem Configuration (Section 1)

```bash
# 1.1.1 Disable unused filesystems. squashfs and udf are Level 2 only. Azure needs udf to set up a VM
cat >> /etc/modprobe.d/CIS.conf << 'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
EOF

# 1.1.2 Ensure /tmp is a separate partition with nodev,nosuid,noexec (from the next restart)
echo "tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0" >> /etc/fstab
systemctl unmask tmp.mount

# 1.1.2.2 Ensure nodev option on /dev/shm
mount -o remount,nodev,nosuid,noexec /dev/shm
echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab

# 1.4 Secure boot settings
chown root:root /boot/grub/grub.cfg
chmod 600 /boot/grub/grub.cfg
# Set GRUB password
grub-mkpasswd-pbkdf2  # Generate the hash
# Add these two lines to the end of /etc/grub.d/40_custom, then run update-grub:
#   set superusers="admin"
#   password_pbkdf2 admin <hash>
# Every start then waits for this password. For servers that must start on their own, first
# add --unrestricted to the CLASS line in /etc/grub.d/10_linux, so that only changes need it
```

### Step 2: Services and Network (Sections 2-4)

```bash
# 2.1 Disable unnecessary services
systemctl disable --now avahi-daemon
systemctl disable --now cups
systemctl disable --now rpcbind
systemctl disable --now xinetd

# 2.3 Ensure NTP is configured
apt install chrony -y  # or systemd-timesyncd
systemctl enable --now chrony

# 3.3 Network parameters (host only, not router)
cat >> /etc/sysctl.d/99-cis.conf << 'EOF'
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
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
sysctl --system

# 4 Configure firewall (UFW or firewalld). Allow SSH before you turn it on
ufw allow ssh
ufw default deny incoming
ufw default allow outgoing
ufw enable
```

### Step 3: Access Control (Section 5)

```bash
# 5.1 SSH Server Configuration. sshd keeps the first value it finds for each setting, and
# sshd_config reads the files in sshd_config.d first, so lines added at its end can be ignored
cat > /etc/ssh/sshd_config.d/00-cis.conf << 'EOF'
LogLevel VERBOSE
MaxAuthTries 4
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
X11Forwarding no
MaxStartups 10:30:60
LoginGraceTime 60
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
EOF
sshd -t && systemctl restart ssh  # On RHEL the service is called sshd
sshd -T | grep -i -E 'permitrootlogin|passwordauthentication|x11forwarding'  # Settings in use

# 5.3 Password policy (PAM)
apt install libpam-pwquality -y
mkdir -p /etc/security/pwquality.conf.d
cat > /etc/security/pwquality.conf.d/50-cis.conf << 'EOF'
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
EOF

# 5.4 User account settings
sed -i -E -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' \
  -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' \
  -e 's/^PASS_WARN_AGE.*/PASS_WARN_AGE 7/' /etc/login.defs

# Lock inactive accounts
useradd -D -f 30

# Both of these only cover accounts made later, so change each existing account too.
# Look at the last change with chage -l first: a password older than 395 days locks the account
chage --maxdays 365 --mindays 1 --warndays 7 --inactive 30 username
```

### Step 4: Audit and Logging (Section 6)

```bash
# Install and configure auditd
apt install auditd audispd-plugins -y
systemctl enable --now auditd

# Make sudo keep its own log, which one of the rules below watches
echo 'Defaults logfile="/var/log/sudo.log"' > /etc/sudoers.d/cis-logfile
chmod 440 /etc/sudoers.d/cis-logfile && visudo -cf /etc/sudoers.d/cis-logfile

# /etc/audit/rules.d/cis.rules
cat > /etc/audit/rules.d/cis.rules << 'EOF'
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/sudo.log -p wa -k actions
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k perm_mod
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rmdir -S rename -S renameat -S renameat2 -k delete
# insmod and modprobe are links to kmod
-w /usr/bin/kmod -p x -k modules
-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k modules
-e 2
EOF
augenrules --load

# Configure rsyslog for remote logging
echo "*.* @@syslog-server.corp.com:514" >> /etc/rsyslog.d/50-remote.conf
systemctl restart rsyslog
```

### Step 5: Assess with OpenSCAP

```bash
# Install OpenSCAP (Ubuntu 22.04 calls the package libopenscap8)
apt install openscap-scanner unzip -y

# Get the CIS rules from the ComplianceAsCode project. Ubuntu has no current package for them.
# On RHEL, install openscap-scanner and scap-security-guide with dnf instead
curl -LO https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/scap-security-guide-0.1.83.zip
curl -LO https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/scap-security-guide-0.1.83.zip.sha512
sha512sum -c scap-security-guide-0.1.83.zip.sha512 && unzip scap-security-guide-0.1.83.zip

# Run CIS benchmark assessment, with the file for your version, such as ssg-ubuntu2404-ds.xml
oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
  --results /tmp/cis_results.xml \
  --report /tmp/cis_report.html \
  scap-security-guide-0.1.83/ssg-ubuntu2204-ds.xml

# View HTML report in browser for detailed results
```

## Key Concepts

| Term | Definition |
|------|-----------|
| **OpenSCAP** | Open-source SCAP (Security Content Automation Protocol) scanner for automated compliance |
| **auditd** | Linux audit framework for monitoring system calls and file access |
| **PAM** | Pluggable Authentication Modules; configurable authentication framework for Linux |
| **sysctl** | Linux kernel parameter configuration for network and system security tuning |
| **AIDE** | Advanced Intrusion Detection Environment; file integrity checker for Linux |

## Tools & Systems

- **OpenSCAP**: Automated CIS benchmark assessment for Linux
- **Ansible Lockdown**: Ansible roles for automated CIS benchmark remediation
- **Lynis**: Open-source security auditing tool for Linux/Unix systems
- **AIDE**: File integrity monitoring for Linux endpoints
- **auditd**: Linux audit framework for system call monitoring

## Common Pitfalls

- **Applying server benchmarks to workstations**: CIS provides separate benchmarks for server and workstation profiles. Server benchmarks disable desktop services.
- **Breaking SSH access**: Misconfiguring sshd_config (especially PermitRootLogin, PasswordAuthentication) can lock out administrators. Always test SSH configuration changes from a second session.
- **Not testing firewall rules**: Enabling UFW without allowing SSH first will disconnect remote sessions permanently.
- **Kernel parameter changes without testing**: Some sysctl settings can break application networking. Test in staging first.
