---
name: detecting-clickfix-and-fake-captcha-attacks-with-splunk
description: Detect ClickFix and fake CAPTCHA attacks, where a web page gets someone to paste and run a command on Windows, with 11 Splunk searches that cover commands copied from a browser, the Run dialog history (RunMRU), hidden PowerShell, finger.exe, encoded or disguised commands, Node.js scripts in odd folders, and programs that add themselves to a Run key. Use when hunting for ClickFix in Splunk or building alerts for it.
domain: cybersecurity
subdomain: phishing-defense
tags:
  - splunk
  - spl
  - siem
  - detection
  - clickfix
  - fake-captcha
  - social-engineering
  - clipboard
  - powershell
  - sysmon
  - windows
version: '1.0'
author: Michael Haag, Onur Mustafa Erdogan, Nasreddine Bencherchali, Splunk
license: Apache-2.0
source: https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/stories/fake_captcha_campaigns.yml
mitre_attack:
  - T1027.010
  - T1059
  - T1059.001
  - T1059.003
  - T1059.007
  - T1070.004
  - T1071
  - T1105
  - T1140
  - T1202
  - T1204.001
  - T1218
  - T1547.001
---

# Detecting ClickFix and Fake CAPTCHA Attacks with Splunk

> **Note from risks.dev:** This guide was made from the "Fake CAPTCHA Campaigns" story in [Splunk Security Content](https://github.com/splunk/security_content), version 6.13.0 (Copyright 2026 Splunk Inc., Apache License 2.0). We put its searches in one guide, wrote out Splunk's macros and added the steps around them. What each search looks for is unchanged.

## When to Use

This analytic story addresses the emerging threat of Fake CAPTCHA and ClickFix campaigns that exploit users' familiarity with verification systems to deliver malware through clipboard manipulation techniques. First observed in early 2024 and increasing through 2025, these campaigns use deceptive interfaces that mimic legitimate CAPTCHA systems to trick users into executing malicious commands.

Fake CAPTCHA campaigns represent a sophisticated evolution in social engineering attacks that rely entirely on manipulating user behavior rather than exploiting technical vulnerabilities. These attacks begin with victims landing on malicious websites through phishing emails, malvertising, or compromised legitimate sites. The site presents what appears to be a standard CAPTCHA verification interface with familiar branding from Google reCAPTCHA or Cloudflare. When users interact with the fake CAPTCHA, malicious JavaScript silently copies commands to their clipboard. Users are then instructed to perform additional verification steps such as pressing Windows+R followed by Ctrl+V, unknowingly pasting and executing malicious commands. These commands typically download and run additional malware using PowerShell scripts that operate in hidden windows. Common payloads include information stealers (Lumma, Redline, Vidar, PureLog), Remote Access Trojans (NetSupport, XWorm, AsyncRAT, Quasar), and multi-stage payloads that can deploy multiple malware families from a single infection.

Use it to look back through your logs for this activity, or to build alerts for it.

## Prerequisites

- Splunk Enterprise, Splunk Cloud or Splunk Enterprise Security, and permission to search these logs
- Logs the searches can use: Sysmon EventID 1; Windows Event Log Security 4688; CrowdStrike ProcessRollup2; Cisco Endpoint Visibility Module Process Activity; Sysmon EventID 13 AND Sysmon EventID 24; Cisco Network Visibility Module Flow Data; Sysmon EventID 13
- The detection is based on data that originates from Endpoint Detection and Response (EDR) agents. These agents are designed to provide security-related telemetry from the endpoints where the agent is installed. To implement this search, you must ingest logs that contain the process GUID, process name, and parent process. Additionally, you must ingest complete command-line executions. These logs must be processed using the appropriate Splunk Technology Add-ons that are specific to the EDR product. The logs must also be mapped to the `Processes` node of the `Endpoint` data model. Use the Splunk Common Information Model (CIM) to normalize the field names and speed up the data modeling process.
- This detection requires Sysmon event logs. Configure your environment to ingest Sysmon registry modification (Event ID 13) and clipboard change (Event ID 24) events. Ensure that registry modification events are collected for the RunMRU registry key and clipboard change events are collected from common browser processes. Ingest the data through the appropriate Splunk technology add-on and normalize field names using the Splunk Common Information Model (CIM).
- To successfully implement this search, you need to be ingesting logs with the process name, process path, and command-line executions from your endpoints. If you are using Sysmon, you must have at least Sysmon version 6.0.4 with EventID 1 configured. The full command line arguments are necessary for proper detection.
- This search requires Sysmon logs with a Sysmon configuration that includes EventID 13 (Registry value set) for the CurrentVersion Run keys. If you are using Sysmon, you must have at least version 2.0 of the official Sysmon TA. We strongly recommend that you specify your environment-specific configurations (index, source, sourcetype, etc.) for Windows Sysmon logs. Update the process name exclusion list with software in your environment that legitimately registers itself in the Run key.

## Workflow

### Step 1: Check that the logs are there

```spl
(source=WinEventLog:Microsoft-Windows-Sysmon/Operational OR source=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational)
| stats count by sourcetype, host
```

```spl
| tstats count from datamodel=Endpoint.Processes by sourcetype
```

```spl
| tstats count from datamodel=Endpoint.Registry by sourcetype
```

If nothing comes back, fix the log collection first. Without the logs, an empty result below doesn't mean you're safe. Your source types can have other names, so change them here and in the searches if needed.

### Step 2: Run the searches

Start with the last 30 days, or less where a search says so. The 11 searches are under [Searches](#searches), strongest first. Each is marked:

- **Strong sign**: a known attacker method. Look into every result.
- **Unusual**: can be normal. Compare it with what's usual for you.

### Step 3: Look into each result

1. Write down the time, the system, the account and the command or event.
2. Ask the person responsible whether it was planned work.
3. Run the other searches for the same system and account. Several results together say much more than one.
4. If it looks like an attack, start your incident response plan before you change anything, so evidence isn't lost.

### Step 4: Turn the useful searches into alerts

1. Load Splunk's sample log for the search into a test index. "Source and test" links to it, under `tests`. Check that the search finds it.
2. Save the search as an alert. Splunk's own default is every hour, over the last hour.
3. Leave out normal activity one case at a time, and write down why.
4. Repeat the test after every change to the search or the logs.

## Searches

### Windows Cmd Command Line With Encoded Character Sequences

**Strong sign.** T1027.010, T1140, T1059.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_cmd_command_line_with_encoded_character_sequences.yml)

The following analytic detects cmd.exe command lines that contain long sequences of encoded characters, such as decimal values (12;70;18;...), hexadecimal values (0x41,0x42,...), HTML entities, or Unicode and octal escapes. This activity is significant because loaders, including ClickFix payloads that retrieve commands through finger, hide their next stage as an index list that cmd.exe decodes at runtime using delayed variable expansion before launching PowerShell. If confirmed malicious, this could lead to execution of a hidden payload, such as a download cradle with an AMSI bypass.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
(
    Processes.process_name=cmd.exe
    OR
    Processes.original_file_name=Cmd.Exe
)
NOT Processes.process = "*nmap*"
NOT Processes.process = "* tsx *"
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec Processes.parent_process_guid
   Processes.parent_process_id Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid Processes.process_hash
   Processes.process_id Processes.process_integrity_level Processes.process_name Processes.process_path
   Processes.user Processes.user_id Processes.vendor_product
| rename "Processes.*" as "*"
| regex process="(?i)(?:\\d{1,3}[;\\s,]){12,}|(?:0x[A-Fa-f0-9]{2}[;\\s,]?){12,}|(?:&#x?[A-Za-z0-9]{2,3}[;\\s,]?){12,}|(?:\\\\u[A-Fa-f0-9]{4}[;\\s,]?){12,}|(?:\\\\u\\{[A-Fa-f0-9]+\\}[;\\s,]?){12,}|(?:\\\\\\d{3}[;\\s,]?){12,}"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Scripts that legitimately pass long lists of numbers, byte values or escaped characters to cmd.exe (for example network scanners, build tooling or data processing batch files) may be returned. Filter by parent process or command line as needed.

### Windows Command Line Obfuscation Via Superscript Characters

**Strong sign.** T1027.010, T1218. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_command_line_obfuscation_via_superscript_characters.yml)

The following analytic detects Windows system binaries executed with command line arguments that contain superscript or modifier letter characters (for example the Unicode characters used in "/ᵖᵃckᵃge") in place of regular ASCII letters. Windows command line parsers such as msiexec.exe normalize these look-alike characters, so the argument still works while evading string-based detections. This technique has been observed in ClickFix-style campaigns where victims paste a command into the Run dialog that silently installs a remote MSI package with msiexec.exe.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
Processes.process_path = "*:\\Windows\\*"
NOT Processes.process_name IN (
        "backgroundTaskHost.exe",
        "csrss.exe",
        "csrss.exe",
        "dllhost.exe",
        "lsass.exe",
        "msedgewebview2.exe",
        "RuntimeBroker.exe",
        "SensorRuntimeBroker.exe",
        "services.exe",
        "sihost.exe",
        "smss.exe",
        "svchost.exe",
        "taskhostw.exe",
        "wininit.exe",
        "winlogon.exe",
        "WmiPrvSE.exe",
        "WUDFHost.exe"
    )
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec Processes.parent_process_guid
   Processes.parent_process_id Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid Processes.process_hash
   Processes.process_id Processes.process_integrity_level Processes.process_name Processes.process_path
   Processes.user Processes.user_id Processes.vendor_product
| rename "Processes.*" as "*"
| regex process="(?:\\-\\-|/)(?:[a-zA-Z0-9]+)?[\\x{1D00}-\\x{1D7F}\\x{02B0}-\\x{02FF}\\x{1D80}-\\x{1DBF}\\x{2070}-\\x{209F}\\x{FF00}-\\x{FFEF}]+(?:[a-zA-Z0-9]+)?"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Legitimate use of superscript or modifier characters in arguments to Windows binaries is very rare. Locales or applications that pass fullwidth characters (for example East Asian input methods) in command line switches may generate false positives. Filter by process or parent process as needed.

### Windows Content Copied from Browser was Executed

**Strong sign.** T1202, T1059.001, T1059.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_content_copied_from_browser_was_executed.yml)

The following analytic correlates modifications to the Windows RunMRU registry key with clipboard content changes initiated by browsers. It aims to detect ClickFix scenarios in which commands copied from a browser are subsequently executed on the Windows system through the Run dialog box.

```spl
(source=WinEventLog:Microsoft-Windows-Sysmon/Operational OR source=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational)
EventID IN (13, 24)
(
    registry_key_name=*RunMRU*
    OR
    process_name IN (
    "360se.exe", "arc.exe", "atlas.exe", "avastbrowser.exe", "avgbrowser.exe", "blpbrowser.exe", "brave.exe", "braveupdate.exe",
    "chrome.exe", "chromium.exe", "coccoc.exe", "dragon.exe", "duckduckgo.exe", "epic.exe", "firefox.exe", "ghost.exe",
    "iexplore.exe", "iridium.exe", "iron.exe", "maxthon.exe", "microsoftedge.exe", "microsoftedgeupdate.exe", "msedge.exe",
    "msedgewebview2.exe", "opera.exe", "opera_autoupdate.exe", "perplexity.exe", "rave.exe", "safari.exe", "shift.exe",
    "sidekick.exe", "thorium.exe", "torch.exe", "vivaldi.exe", "wavebrowser.exe", "whale.exe", "zen.exe"
    )
)
| eval trimmed_command = rtrim(registry_value_data, "\1")
| eval utf16le_command = urldecode(replace(trimmed_command, "(.)", "\1%00"))
| eval sha256_process=upper(sha256(utf16le_command))
| eval hash_command=coalesce(SHA256,sha256_process)
| stats min(_time) as firstTime max(_time) as lastTime values(process_name) as process_name
    values(trimmed_command) as process values(EventID) as EventID dc(EventID) as dc_EventID count
    by hash_command dest user
| search dc_EventID>1
| eval process_name = mvfilter(
    process_name IN (
    "360se.exe", "arc.exe", "atlas.exe", "avastbrowser.exe", "avgbrowser.exe", "blpbrowser.exe", "brave.exe", "braveupdate.exe",
    "chrome.exe", "chromium.exe", "coccoc.exe", "dragon.exe", "duckduckgo.exe", "epic.exe", "firefox.exe", "ghost.exe",
    "iexplore.exe", "iridium.exe", "iron.exe", "maxthon.exe", "microsoftedge.exe", "microsoftedgeupdate.exe", "msedge.exe",
    "msedgewebview2.exe", "opera.exe", "opera_autoupdate.exe", "perplexity.exe", "rave.exe", "safari.exe", "shift.exe",
    "sidekick.exe", "thorium.exe", "torch.exe", "vivaldi.exe", "wavebrowser.exe", "whale.exe", "zen.exe"
    )
  )
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.

### Windows Finger.exe Connecting to a Remote Host

**Strong sign.** T1071. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_finger_exe_connecting_to_a_remote_host.yml)

The following analytic identifies the `finger.exe` utility being spawned with a command line containing an `@` character, indicating a remote host/server was specified. The Finger protocol utility is largely obsolete in modern environments and has been abused by adversaries as a living-off-the-land binary (LOLBIN) to retrieve encoded payloads or establish covert command-and-control communication with an attacker-controlled finger server. This behavior is uncommon in legitimate enterprise usage and warrants investigation.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
(
    Processes.process_name="finger.exe"
    OR
    Processes.original_file_name="finger.exe"
)
Processes.process="*@*"
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec
   Processes.parent_process_guid Processes.parent_process_id
   Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid
   Processes.process_hash Processes.process_id
   Processes.process_integrity_level Processes.process_name
   Processes.process_path Processes.user Processes.user_id
   Processes.vendor_product
| rename "Processes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

### Windows Node.exe Executing JS Script In Immediate Folder

**Strong sign.** T1059.007. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_node_exe_executing_js_script_in_immediate_folder.yml)

The following analytic identifies `node.exe` directly executing a single `.js` script located in the same directory it was launched from, where that directory is an unusual location such as a user profile, PerfLogs, ProgramData, or Temp folder. Legitimate Node.js application, module, and package manager directories are excluded. This pattern is commonly associated with malware loaders and second-stage payloads that leverage the Node.js runtime to execute JavaScript outside of a typical development or application context.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
(
    Processes.process_name="node.exe"
    OR
    Processes.original_file_name="node.exe"
)
Processes.process="*js"
Processes.process_path IN (
    "*:\\PerfLogs\\*",
    "*:\\ProgramData\\*",
    "*:\\Temp\\*",
    "*:\\Users\\*"
)
(
    NOT Processes.process_path IN (
        "*\\AppData\\Roaming\\*",
        "*\\node\\*",
        "*\\nodejs\\*",
        "*\\nvm\\*"
    )
    AND
    (
        NOT Processes.process_path = "*\\AppData\\Local\\*"
        OR
        Processes.process_path = "*\\AppData\\Local\\Temp\\*"
    )
)
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec
   Processes.parent_process_guid Processes.parent_process_id
   Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid
   Processes.process_hash Processes.process_id
   Processes.process_integrity_level Processes.process_name
   Processes.process_path Processes.user Processes.user_id
   Processes.process_current_directory Processes.vendor_product
| rename "Processes.*" as "*"
| eval process_args=split(process, " ")
| eval script_name=mvindex(process_args, 1)
| eval process_args_count=mvcount(process_args)
| regex script_name="(?i)^[^\\\/]+\.js$"
| where like(process_path, process_current_directory.process_name) AND process_args_count=2
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Legitimate custom Node.js tooling or utility scripts that are intentionally placed and executed from a user profile, PerfLogs, ProgramData, or Temp directory may trigger this analytic.

### Windows PowerShell FakeCAPTCHA Clipboard Execution

**Strong sign.** T1059.001, T1204.001, T1059.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_powershell_fakecaptcha_clipboard_execution.yml)

This detection identifies potential FakeCAPTCHA/ClickFix clipboard hijacking campaigns by looking for PowerShell execution with hidden window parameters and distinctive strings related to fake CAPTCHA verification. These campaigns use social engineering to trick users into pasting malicious PowerShell commands from their clipboard, typically delivering information stealers or remote access trojans.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count min(_time) as firstTime max(_time) as lastTime FROM datamodel=Endpoint.Processes
  WHERE (Processes.process_name=pwsh.exe OR Processes.process_name=powershell.exe OR Processes.original_file_name=pwsh.dll OR Processes.original_file_name=PowerShell.EXE OR Processes.original_file_name=powershell_ise.EXE OR Processes.process_name=powershell_ise.exe)
    AND
    Processes.process="*-w*h*"
    AND
    ( (Processes.process IN ("*robot*", "*captcha*", "*verify*", "*security check*", "*complete verification*"))
    OR
    ( (Processes.process IN ("*iwr *", "*Invoke-WebRequest*", "*wget *", "*curl *", "*Net.WebClient*", "*DownloadString*", "*[Convert]::FromBase64String*"))
    AND
    (Processes.process IN ("*iex*", "*Invoke-Expression*"))
    AND
    (Processes.process IN ("*click*", "*verify*", "*check*", "*human*", "*bot*", "*token*", "*challenge*")) )
    OR
    ( Processes.process="*clipboard*"
    AND
    Processes.process="*iex*"
    AND
    (Processes.process="*FromBase64String*"
    OR
    Processes.process="*decode*") ) )
  BY Processes.action Processes.dest Processes.original_file_name
     Processes.parent_process Processes.parent_process_exec Processes.parent_process_guid
     Processes.parent_process_id Processes.parent_process_name Processes.parent_process_path
     Processes.process Processes.process_exec Processes.process_guid
     Processes.process_hash Processes.process_id Processes.process_integrity_level
     Processes.process_name Processes.process_path Processes.user
     Processes.user_id Processes.vendor_product
| rename "Processes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Legitimate PowerShell commands that use hidden windows for automation tasks may trigger this detection. The search specifically looks for patterns typical of FakeCAPTCHA campaigns.

### Windows Run Key Self Registration From User Writable Path

**Strong sign.** T1547.001. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_run_key_self_registration_from_user_writable_path.yml)

The following analytic detects a binary located in a user-writable directory (C:\Users, C:\ProgramData or C:\PerfLogs) that registers itself for persistence by writing its own path into a CurrentVersion Run registry key. This activity is significant because malware delivered through ClickFix-style remote MSI installations (such as NodeJS based loaders or DeElevate64.exe) commonly drops its payload into the user profile and then adds itself to the Run key to survive reboots. If confirmed malicious, this could allow an attacker to maintain persistent access to the endpoint every time the user logs in.

```spl
(source=WinEventLog:Microsoft-Windows-Sysmon/Operational OR source=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational)
EventCode=13
registry_path = "*\\Microsoft\\Windows\\CurrentVersion\\Run*"
process_path IN ("*:\\Users\\*", "*:\\ProgramData\\*", "*:\\PerfLogs\\*")
NOT process_name IN (
        "Amazon WorkDocs Companion.exe",
        "Balto.exe",
        "GoToForTeams.exe",
        "IWDesktop.exe",
        "JTTray.exe",
        "Microsoft.SharePoint.exe",
        "OfficeAtHandForTeams.exe",
        "OneDrive.Sync.Service.exe",
        "opera.exe",
        "Print to Fax.exe",
        "QSHelper.exe",
        "RingCentralForTeams.exe",
        "UniKeyNT.exe"
    )
| where lower(process_path)=lower(replace(registry_value_data,"[\x22\x27]",""))
| stats count min(_time) as firstTime
              max(_time) as lastTime
  by dest user process_guid process_id process_name process_path
     registry_path registry_value_name registry_value_data
     vendor_product
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Per-user installed software (for example collaboration clients, browsers, VPN clients and updaters) commonly installs into the user profile and registers itself in the Run key. Such software will be returned by this analytic and should be added to the process name exclusion list after validation.

### Windows CMD Evasive Patterns Through Native Commands

**Unusual.** T1027.010, T1070.004, T1059.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_cmd_evasive_patterns_through_native_commands.yml)

The following analytic detects cmd.exe being used to evade defenses with nothing but built-in commands, a pattern frequently seen in ClickFix-style social engineering and malware loader activity. Adversaries abuse native cmd.exe features such as call combined with variable assignment to assemble commands piece by piece, hiding the real payload from static inspection and string-based detections. They also chain native utilities such as timeout and del to erase the dropped executable shortly after it has run, which removes evidence and complicates forensic analysis. Because these techniques need no additional tooling, they let attackers blend into routine command shell activity. If confirmed malicious, this could indicate a staged loader concealing its intent or cleaning up after execution.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
(
    Processes.process_name=cmd.exe
    OR
    Processes.original_file_name=Cmd.Exe
)
Processes.process IN ("*call *", "*timeout *")
NOT Processes.user IN ("SYSTEM", "*\\SYSTEM")
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec Processes.parent_process_guid
   Processes.parent_process_id Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid Processes.process_hash
   Processes.process_id Processes.process_integrity_level Processes.process_name Processes.process_path
   Processes.user Processes.user_id Processes.vendor_product
| rename "Processes.*" as "*"
| eval process_lower=lower(process)
| eval call_set_obfuscation=if(
    like(process_lower, "%call %")
    AND match(process, "(?i)set\\s+[\\x22\\x27]?[\\w\\-\\_]+\\s?\\="), 1, 0)
| eval timeout_self_deletion=if(
    like(process_lower, "%timeout %")
    AND like(process_lower, "%del %")
    AND (like(process_lower, "% /f%") OR like(process_lower, "% /q%"))
    AND like(process_lower, "% exit%"), 1, 0)
| where call_set_obfuscation=1 OR timeout_self_deletion=1
| fields - process_lower
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Legitimate batch scripts and installers may use call with variable assignment, or may delete themselves after a delay using timeout and del. Filter by parent process, user or script path as needed.

### Windows For Loop Usage Within Cmd.exe To Execute Commands

**Unusual.** T1059.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_for_loop_usage_within_cmd_exe_to_execute_commands.yml)

The following analytic identifies the use of a `for /f` loop with the `delims=` option within `cmd.exe`, a technique commonly used to parse and extract data from the output of other commands. Adversaries and malicious scripts leverage this pattern to programmatically process command output for discovery, data extraction, or execution purposes while evading simpler detection logic.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
Processes.parent_process="*for /f*"
Processes.parent_process="*delims=*"
NOT Processes.user="SYSTEM"
NOT Processes.user="*$"
NOT Processes.parent_process IN (
    "*__VIARelease*",
    "*:\\Program Files\\Microsoft SQL Server\\*",
    "*^| findstr *"
)
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec
   Processes.parent_process_guid Processes.parent_process_id
   Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid
   Processes.process_hash Processes.process_id
   Processes.process_integrity_level Processes.process_name
   Processes.process_path Processes.user Processes.user_id
   Processes.vendor_product
| rename "Processes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Administrators or power users may use `for /f` loops with `delims=` in legitimate scripts for automation or troubleshooting purposes.

### Windows Process Accessing IronLanguages Repository On GitHub

**Unusual.** T1059, T1105. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_process_accessing_ironlanguages_repository_on_github.yml)

The following analytic identifies a process command line referencing the IronLanguages GitHub repository, which hosts .NET implementation of popular scripting engines. Adversaries have downloaded these .NET implementations to avoid getting detected by security controls while executing their payloads. This activity is uncommon in typical enterprise environments outside of software development contexts.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null
  count min(_time) as firstTime
        max(_time) as lastTime
FROM datamodel=Endpoint.Processes WHERE
Processes.process="*/ironlanguages/*"
Processes.process="*github.com*"
by Processes.action Processes.dest Processes.original_file_name
   Processes.parent_process Processes.parent_process_exec
   Processes.parent_process_guid Processes.parent_process_id
   Processes.parent_process_name Processes.parent_process_path
   Processes.process Processes.process_exec Processes.process_guid
   Processes.process_hash Processes.process_id
   Processes.process_integrity_level Processes.process_name
   Processes.process_path Processes.user Processes.user_id
   Processes.vendor_product
| rename "Processes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Software developers or DevOps personnel may legitimately clone or download the IronPython repository from GitHub for development purposes. Filter as needed based on known developer hosts or users in your environment.

### Windows RunMRU Command Execution

**Unusual.** T1202. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/windows_runmru_command_execution.yml)

The following analytic detects modifications to the Windows RunMRU registry key, which stores a history of commands executed through the Run dialog box (Windows+R). It leverages Endpoint Detection and Response (EDR) telemetry to monitor registry events targeting this key. This activity is significant as malware often uses the Run dialog to execute malicious commands while attempting to appear legitimate. If confirmed malicious, this could indicate an attacker using indirect command execution techniques for defense evasion or persistence. The detection excludes MRUList value changes to focus on actual command entries.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where Registry.registry_path="*\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU*" NOT Registry.registry_value_name="MRUList" NOT Registry.registry_value_data="unknown" by Registry.dest Registry.registry_value_data Registry.action Registry.process_guid Registry.process_id Registry.registry_key_name Registry.user Registry.registry_path Registry.registry_hive Registry.registry_value_name Registry.status Registry.vendor_product
| rename "Registry.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** This detection may generate a few false positives, such as legitimate software updates or legitimate system maintenance activities that modify the RunMRU key. However, the exclusion of MRUList value changes helps reduce the number of false positives by focusing only on actual command entries.

## Left Out

These searches belong to the same story but aren't here:

- [LOLBAS Network Connection On Uncommon Port](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/lolbas_network_connection_on_uncommon_port.yml): to keep this guide short
- [LOLBAS Rare Network Connection](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/endpoint/lolbas_rare_network_connection.yml): to keep this guide short

## Verification

- [ ] Step 1 returns recent logs from every system you expect
- [ ] Every search you use as an alert finds Splunk's sample log
- [ ] Every result has been explained or passed to incident response
- [ ] Every exclusion has a reason and an owner

## References

- [Splunk Security Content: Fake CAPTCHA Campaigns](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/stories/fake_captcha_campaigns.yml)
- https://urlhaus.abuse.ch/
- https://www.proofpoint.com/us/blog/threat-insight/security-brief-clickfix-social-engineering-technique-floods-threat-landscape
- https://reliaquest.com/blog/using-captcha-for-compromise/
- https://attack.mitre.org/techniques/T1204/001/
- https://github.com/MHaggis/ClickGrab
