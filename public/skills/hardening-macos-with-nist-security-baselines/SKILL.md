---
name: hardening-macos-with-nist-security-baselines
description: Harden Macs on macOS 15, 26 and 27 with the free macOS Security Compliance Project (mSCP) by NIST, NASA and DISA. Covers a read-only script that shows how one Mac is protected (FileVault, firewall, Gatekeeper, System Integrity Protection, sharing), choosing a baseline such as CIS, NIST 800-171, 800-53, CMMC or DISA STIG, the settings that can lock people out, a small starter baseline, making configuration profiles, declarations and a check script, exemptions, and fixes that no longer work on new macOS versions. Use when setting up, managing or auditing Macs at work.
domain: cybersecurity
subdomain: endpoint-security
tags:
  - macos
  - mac
  - apple
  - hardening
  - nist
  - mscp
  - cis-benchmark
  - disa-stig
  - configuration-profile
  - mdm
  - filevault
  - compliance
version: '1.0'
author: macOS Security Compliance Project (NIST, NASA, DISA, Los Alamos National Laboratory)
license: CC-BY-4.0
source: https://github.com/usnistgov/macos_security/tree/d7841bffbbcc5adfa97a20845ae4e1fff18a33a0
mitre_attack:
  - T1021.004
  - T1021.005
  - T1078.001
  - T1110.001
  - T1553.001
  - T1685
  - T1686
nist_csf:
  - PR.PS-01
  - PR.PS-02
  - PR.DS-01
  - PR.AA-01
  - PR.IR-01
  - DE.CM-09
---

# Hardening macOS with NIST Security Baselines

> **Note from risks.dev:** This guide was made from the [macOS Security Compliance Project](https://github.com/usnistgov/macos_security) by NIST, NASA, DISA and Los Alamos National Laboratory, used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), in its version of December 23, 2026. We wrote the steps and the starter baseline, and turned some of the project's checks into one short script. We also compared the project's settings with Apple's documentation, which turned up the problems in "What to Watch For". We tested our script with made-up answers and checked the starter baseline against the project's own files, but we didn't try either on a real Mac. NIST hasn't checked or endorsed this guide.

## When to Use

- You look after Macs at work and want one written standard that can be checked
- A customer, an insurer or the law asks for CIS, NIST 800-171, CMMC or a DISA STIG on your Macs
- You want to see quickly how one Mac is protected

For other systems, use `hardening-windows-endpoint-with-cis-benchmark` or `hardening-linux-endpoint-with-cis-benchmark`.

## Prerequisites

- **macOS 15, 26 or 27.** The project covers all three.
- **A spare Mac to test on.** Some settings can lock people out. Never try them first on a Mac someone needs.
- **Device management (MDM)** for more than a few Macs. About half of the settings only work through a configuration profile or a declaration, which a management system sends to the Mac.
- **Python 3.12.1 or newer** on a Mac or Linux, or a program that runs containers, for the project's tool. Step 1 doesn't need it.

## Workflow

### Step 1: Take a quick look at one Mac

Save this as `mac-look.sh` and run it with `sudo sh mac-look.sh`. It only reads settings.

```sh
#!/bin/sh
# A quick look at how a Mac is protected. It reads settings and changes nothing.
# Made from checks in NIST's macOS Security Compliance Project (CC BY 4.0).

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
  echo "Run this with sudo. Without it, some answers are wrong." >&2
  exit 2
fi

looks=0
say() { # say <0 if it's right> <what should be true>
  if [ "$1" -eq 0 ]; then echo "OK    $2"; else echo "LOOK  $2"; looks=$((looks + 1)); fi
}
shows() { printf '%s\n' "$1" | /usr/bin/grep -q -- "$2"; }

mac=$(/usr/libexec/mdmclient QuerySecurityInfo 2>/dev/null)
services=$(/bin/launchctl print-disabled system 2>/dev/null)
off() { # is this service neither switched on nor running?
  ! shows "$services" "\"$1\" => enabled" && [ -z "$(/bin/launchctl print "system/$1" 2>/dev/null)" ]
}

echo "--- macOS itself"
shows "$(/usr/bin/csrutil status 2>/dev/null)" "status: enabled"; say $? "System Integrity Protection is on"
shows "$(/sbin/mount | /usr/bin/grep ' / ')" "sealed"; say $? "The system volume is sealed"
shows "$mac" "SecureBootLevel = full"; say $? "Startup security is set to Full"
last=$(/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate.plist LastFullSuccessfulDate 2>/dev/null | /usr/bin/cut -c1-10 | /usr/bin/tr -d -)
[ "${last:-0}" -ge "$(/bin/date -v-30d +%Y%m%d)" ]; say $? "It looked for updates in the last 30 days"

echo "--- Data and programs"
shows "$(/usr/bin/fdesetup status 2>/dev/null)" "FileVault is On"; say $? "FileVault encrypts the disk"
shows "$(/usr/sbin/spctl --status 2>&1)" "assessments enabled"; say $? "Gatekeeper checks new programs"
[ "$(/usr/bin/xprotect status 2>/dev/null | /usr/bin/grep -c -E '(launch|background) scans: enabled')" -eq 2 ]; say $? "XProtect looks for malware"
[ -z "$(/usr/bin/find /System/Volumes/Data/Users -mindepth 1 -maxdepth 1 -type d ! \( -perm 700 -o -perm 711 \) ! -name Shared ! -name Guest)" ]; say $? "Home folders are closed to other people"
! shows "$(/usr/bin/dscl /Local/Default read /Users/root AuthenticationAuthority 2>/dev/null)" "AuthenticationAuthority"; say $? "Nobody can log in as root"

echo "--- Ways in over the network"
shows "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" "State = [12]"; say $? "The firewall is on"
off com.openssh.sshd; say $? "Remote Login (SSH) is off"
off com.apple.screensharing; say $? "Screen Sharing is off"
off com.apple.smbd; say $? "File Sharing is off"
off com.apple.AEServer; say $? "Remote Apple Events are off"
shows "$mac" "RemoteDesktopEnabled = 0"; say $? "Remote Management is off"

echo "--- For you to judge"
printf 'Administrators:'
for user in $(/usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '$2 > 500 {print $1}'); do
  shows "$(/usr/bin/dsmemberutil checkmembership -U "$user" -G admin 2>/dev/null)" "is a member" && printf ' %s' "$user"
done
printf '\nDevice management:%s\n' "$(/usr/bin/profiles status -type enrollment 2>/dev/null | /usr/bin/awk -F: '/MDM enrollment/ {print $2}')"

echo "$looks to look at"
[ "$looks" -eq 0 ]
```

What to do about each LOOK:

| Marked | What to do |
| --- | --- |
| System Integrity Protection, the system volume, startup security | Find out who changed it and why, because this takes a restart into Recovery. If nobody knows, treat the Mac as tampered with. An old Intel Mac without a T2 chip has no startup security setting |
| Updates | Run `softwareupdate --list` and install what's there |
| FileVault | Switch it on through your management system, so the recovery key is kept there. Without management, use System Settings > Privacy & Security, and store the key somewhere safe that isn't the Mac |
| Gatekeeper, XProtect | Someone switched off a protection that's on by default. Ask why, then look for programs from outside the App Store |
| Home folders | Other accounts on this Mac can open them. `sudo chmod og-rwx /Users/NAME` closes one |
| Root | Switch the root user off in Directory Utility. People can use `sudo` |
| Firewall | System Settings > Network > Firewall |
| Sharing | System Settings > General > Sharing. Leave on what you use, such as Remote Management for your support team, and write that down |

Then read the last two lines. People who work as an administrator all day give every program they run more power, so give them a second account for that. "No" at device management means that you can't send settings to this Mac or wipe it when it's lost.

### Step 2: Choose a baseline

A baseline is a list of settings. If a law or contract names one, take that. If not, take `cis_lvl1` or the starter in step 4.

| Baseline | For | Settings | Switches off |
| --- | --- | --- | --- |
| `cis_lvl1` | Most companies | 96 | |
| `cis_lvl2` | Companies that accept more limits | 114 | |
| `nlmapgov_base`, `nlmapgov_plus` | The Dutch government | 37, 86 | |
| `cisv8` | The CIS Controls | 167 | Password login, Wi-Fi, Bluetooth |
| `cmmc_lvl1` | US defense suppliers, level 1 | 86 | Password login |
| `800-171`, `cmmc_lvl2` | Suppliers with controlled information (CUI) | 194, 196 | Password login, Wi-Fi, Bluetooth. Halts |
| `800-53r5_low`, `800-53r5_moderate`, `800-53r5_high` | US government agencies | 167, 199, 202 | Password login, Wi-Fi, Bluetooth. Halts |
| `disa_stig` | The US military | 161 | Password login, Bluetooth |
| `cnssi-1253_low`, `cnssi-1253_moderate`, `cnssi-1253_high` | US national security systems | 213, 216, 217 | Password login, Wi-Fi, Bluetooth. Halts |
| `hicp_lp` | Health care | 133 | Password login, Wi-Fi, Bluetooth |

The numbers are for macOS 27. They leave out what macOS already does by itself or can't do at all. The last column is why you never use a baseline as it comes:

- **Password login:** `auth_smartcard_enforce` lets people in only with a smart card. Without cards and readers, everyone is locked out.
- **Wi-Fi and Bluetooth:** `system_settings_wifi_disable` and `system_settings_bluetooth_disable`. A laptop without Wi-Fi can't hear from your management system, so you can't undo it from afar. NIST says the Wi-Fi rule doesn't apply if you need Wi-Fi to reach your own network.
- **Halts:** `audit_failure_halt` shuts the Mac down when it can't write its audit log, for example because the disk is full.

### Step 3: Get the project

```bash
git clone https://github.com/usnistgov/macos_security.git
cd macos_security
git log -1 --format='%H %cd'
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade -r requirements.txt
./mscp.py baseline -l
```

Write down the version that `git log` shows, so you can make the same files again later. The last command lists the baselines. On Windows, use the project's container, `ghcr.io/usnistgov/mscp_2.0:latest`.

### Step 4: Leave out what you can't live with

**From an official baseline:**

```bash
./mscp.py --os_version 27.0 baseline -k cis_lvl1 -t
```

It asks for a name, then goes through the settings one by one: keep it or not, and with which value. You find the result in `custom/baselines/`. Keep a list of what you left out, who decided it and why. An auditor will ask for that.

Check these answers with extra care:

- **The four settings above,** if your baseline has them.
- **Password length.** The CIS, DISA and Dutch baselines have their own value. The others that set one use the project's standard, which is only 6 characters in the version we used. Enter 15.
- **Password rules that NIST no longer wants.** Its own advice is a long password, without forced symbols or regular changes. Still, some baselines have `pwpolicy_max_lifetime_enforce`, `pwpolicy_alpha_numeric_enforce` and `pwpolicy_special_character_enforce`. Leave them out unless your contract asks for them.
- **`os_unlock_active_user_session_disable`,** also in CIS. Touch ID stops unlocking the screen unless the Mac also gets the profile that the project makes for it. Never use it together with smart cards and Platform Single Sign-On.

**Or from this starter,** if no rule tells you what to use. Its 30 settings protect against theft, guessed passwords, bad downloads and open doors on the network. None of them needs a smart card or switches off Wi-Fi. Save it as `custom/baselines/starter_macos_27.0.yaml`. For another macOS version, change the number in the title, the version and the file name.

```yaml
title: 'macOS 27.0: Starter Baseline'
description: Basic protection for work Macs.
authors:
  - name: IT Team
    organization: Your Company
parent_values: cis_lvl1
platform:
  os: macOS
  version: 27.0
profile:
  - section: Operating System
    rules:
      - os_sip_enable
      - os_authenticated_root_enable
      - os_secure_boot_verify
      - os_gatekeeper_enable
      - os_anti_virus_installed
      - os_root_disable
      - os_home_folders_secure
      - os_safari_open_safe_downloads_disable
  - section: Password Policy
    rules:
      - pwpolicy_minimum_length_enforce
      - pwpolicy_account_lockout_enforce
      - pwpolicy_account_lockout_timeout_enforce
  - section: System Settings
    rules:
      - system_settings_filevault_enforce
      - system_settings_firewall_enable
      - system_settings_gatekeeper_identified_developers_allowed
      - system_settings_automatic_login_disable
      - system_settings_guest_account_disable
      - system_settings_guest_access_smb_disable
      - system_settings_screensaver_password_enforce
      - system_settings_screensaver_ask_for_password_delay_enforce
      - system_settings_screensaver_timeout_enforce
      - system_settings_critical_update_install_enforce
      - system_settings_software_update_download_enforce
      - system_settings_install_macos_updates_enforce
      - system_settings_softwareupdate_current
      - system_settings_ssh_disable
      - system_settings_screen_sharing_disable
      - system_settings_remote_management_disable
      - system_settings_rae_disable
      - system_settings_smbd_disable
      - system_settings_internet_sharing_disable
```

`parent_values: cis_lvl1` means that values come from CIS level 1: passwords of 15 characters, 5 wrong tries and a locked screen after 15 minutes. After those 5 tries, the account waits for 15 minutes. Take out the sharing settings that you use, such as `system_settings_remote_management_disable`.

### Step 5: Make the files

```bash
./mscp.py guidance custom/baselines/starter_macos_27.0.yaml -p -s -d
```

You get them in `build/starter_macos_27.0/`. Running it again empties that folder first, so keep your own files elsewhere.

| File | Use |
| --- | --- |
| `mobileconfigs/unsigned/*.mobileconfig` | Configuration profiles for your management system |
| `configurations/`, `activations/`, `assets/` | Declarations, for management systems that support declarative management |
| `starter_macos_27.0_compliance.sh` | Checks a Mac, and can fix part of it |
| `starter_macos_27.0_restore.sh` | Puts settings back to Apple's defaults, not to what you had before |
| `preferences/org.starter_macos_27.0.audit.plist` | A template for exemptions |

Read a profile before you send it out. It's a text file.

### Step 6: Test on one Mac

1. Make sure that you can get back in: a backup, a second administrator account and the FileVault recovery key.
2. Check the Mac before you change anything:

   ```bash
   sudo ./starter_macos_27.0_compliance.sh --check
   ```

   The results are in `/Library/Logs/`, in a file that ends in `_baseline.csv`: each rule, whether it passed, what was found and what was expected.
3. Send the profiles and declarations to this one Mac and check again.
4. For what's left, run the script without options. Its menu shows each command and asks before it runs it. `--fix` runs them all without asking, so use that only when you've read them.
5. Restart, log in, and use the Mac for some days: Wi-Fi, printers, video calls, your own programs, remote support.

A rule can fail although the setting is right. Many checks want to know whether a profile forces the setting, so a firewall that someone switched on by hand still counts as a failure.

### Step 7: Roll it out

Start with a few volunteers from different teams, then go on in groups. When someone can't work with a setting, exempt that Mac instead of dropping the rule for everyone:

```bash
sudo /usr/libexec/PlistBuddy -c "Add :RULE_NAME:exempt bool true" /Library/Preferences/org.starter_macos_27.0.audit.plist
sudo /usr/libexec/PlistBuddy -c "Add :RULE_NAME:exempt_reason string 'Why, who approved it, until when'" /Library/Preferences/org.starter_macos_27.0.audit.plist
```

The fix then skips this rule. The profile still applies, so take the Mac out of that profile's group too.

### Step 8: Keep checking

- Let your management system run the script with `--check --quiet=1` every week, collect the results and tell you when a Mac that passed starts to fail.
- When Apple brings out a new macOS or the project a new version, get the project again, compare your baseline with the new one and repeat step 6.

## What to Watch For

We found these when we compared the project's version of December 23, 2026 with Apple's documentation:

- **The firewall fixes do nothing since macOS 15.** `system_settings_firewall_enable` and `system_settings_firewall_stealth_mode_enable` write to `com.apple.alf.plist`. Apple says that the firewall's settings are no longer there. Use the profile, which has the right setting, or `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on`.
- **The old update profile is gone in macOS 27.** Apple removed `com.apple.SoftwareUpdate` there. `os_config_data_install_enforce` and `system_settings_software_update_app_update_enforce` still use only that. The other update rules use the declaration `com.apple.configuration.softwareupdate.settings`, which needs a supervised Mac.
- **Three of the starter's settings aren't in Apple's published lists:** `os_safari_open_safe_downloads_disable`, `system_settings_automatic_login_disable` and `system_settings_internet_sharing_disable`. The check only shows that the profile arrived, so try them on your test Mac. With FileVault on, automatic login is impossible anyway.
- **Removing the FileVault profile doesn't switch FileVault off.** The disk stays encrypted, so keep the recovery keys.
- **A pass isn't proof of safety.** The script looks at settings, not at what's happening on the Mac. You still need updates, backups and something that notices attacks.

## Verification

- [ ] The quick look shows OK, or a written reason for each LOOK
- [ ] You can log in with a password after a restart, and your management system still reaches the Mac
- [ ] The recovery key of one Mac in your management system really opens that Mac
- [ ] The check script passes, or the rest has a written exemption
- [ ] A Mac that you change by hand on purpose shows up in your next check

## References

- macOS Security Compliance Project: https://github.com/usnistgov/macos_security and its [documentation](https://pages.nist.gov/macos_security/)
- NIST SP 800-219, about this project: https://csrc.nist.gov/pubs/sp/800/219/r1/final
- Apple, about this project: https://support.apple.com/guide/certifications/macos-security-compliance-project-apc322685bb2/web
- Apple, managing FileVault: https://support.apple.com/guide/deployment/manage-filevault-with-device-management-dep0a2cb7686/web
- Apple, managing updates: https://support.apple.com/guide/deployment/install-and-enforce-software-updates-depd30715cbb/web
- Apple, macOS 15 release notes, about the firewall: https://developer.apple.com/documentation/macos-release-notes/macos-15-release-notes
- Apple's list of settings for device management: https://github.com/apple/device-management
- NIST SP 800-63B, about passwords: https://pages.nist.gov/800-63-4/sp800-63b.html
