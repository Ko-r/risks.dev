---
name: detecting-okta-account-takeover-with-splunk
description: Detect stolen or misused Okta accounts with 15 Splunk searches that cover MFA fatigue, MFA turned off, failed MFA challenges, new devices and API tokens, password spraying, locked accounts, reused session cookies, logins from several cities, and Okta ThreatInsight warnings. Use when hunting for Okta account takeover in Splunk or building alerts for it.
domain: cybersecurity
subdomain: identity-access-management
tags:
  - splunk
  - spl
  - siem
  - detection
  - okta
  - identity
  - account-takeover
  - mfa
  - mfa-fatigue
  - sso
version: '1.0'
author: Michael Haag, Mauricio Velazco, Bhavin Patel, John Murphy, Jordan Ruocco, Okta, Scott Dermott, Felicity Robson, Marissa Bower, Splunk
license: Apache-2.0
source: https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/stories/okta_account_takeover.yml
mitre_attack:
  - T1078.001
  - T1078.004
  - T1087.004
  - T1098.005
  - T1110
  - T1110.003
  - T1539
  - T1556.006
  - T1586.003
  - T1621
---

# Detecting Okta Account Takeover with Splunk

> **Note from risks.dev:** This guide was made from the "Okta Account Takeover" story in [Splunk Security Content](https://github.com/splunk/security_content), version 6.13.0 (Copyright 2026 Splunk Inc., Apache License 2.0). We put its searches in one guide, wrote out Splunk's macros and added the steps around them. What each search looks for is unchanged.

## When to Use

The Okta Account Takeover analytic story encompasses a comprehensive suite of detections aimed at identifying unauthorized access and potential takeover attempts of Okta accounts. This collection leverages diverse data points and behavioral analytics to safeguard user identities and access within cloud environments. Monitor for activities and techniques associated with Account Takeover attacks against Okta tenants.

Okta is a cloud-based identity management service that provides organizations with a secure way to manage user access to various applications and services. It enables single sign-on (SSO), multi-factor authentication (MFA), lifecycle management, and more, helping organizations streamline the user authentication process. Account Takeover (ATO) is an attack whereby cybercriminals gain unauthorized access to online accounts by using different techniques like brute force, social engineering, phishing & spear phishing, credential stuffing, etc. By posing as the real user, cyber-criminals can change account details, send out phishing emails, access sensitive applications, or use any stolen information to access further accounts within the organization. This analytic story groups detections that can help security operations teams identify the potential compromise of Okta accounts.

Use it to look back through your logs for this activity, or to build alerts for it.

## Prerequisites

- Splunk Enterprise, Splunk Cloud or Splunk Enterprise Security, and permission to search these logs
- Logs the searches can use: Okta
- The analytic leverages Okta OktaIm2 logs to be ingested using the Splunk Add-on for Okta Identity Cloud (https://splunkbase.splunk.com/app/6553).
- This detection utilizes logs from Okta Identity Management (IM) environments. It requires the ingestion of OktaIm2 logs through the Splunk Add-on for Okta Identity Cloud (https://splunkbase.splunk.com/app/6553). Additionally, it necessitates the activation of suspicious activity reporting and training for associates to report such activities.

## Workflow

### Step 1: Check that the logs are there

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log")
| stats count by sourcetype, host
```

```spl
| tstats count from datamodel=Authentication by sourcetype
```

```spl
| tstats count from datamodel=Change by sourcetype
```

If nothing comes back, fix the log collection first. Without the logs, an empty result below doesn't mean you're safe. Your source types can have other names, so change them here and in the searches if needed.

### Step 2: Run the searches

Start with the last 30 days, or less where a search says so. The 15 searches are under [Searches](#searches), strongest first. Each is marked:

- **Strong sign**: a known attacker method. Look into every result.
- **Unusual**: can be normal. Compare it with what's usual for you.
- **Broad**: meant for hunting. Expect many normal results.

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

### Okta Authentication Failed During MFA Challenge

**Strong sign.** T1078.004, T1586.003, T1621. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_authentication_failed_during_mfa_challenge.yml)

The following analytic identifies failed authentication attempts during the Multi-Factor Authentication (MFA) challenge in an Okta tenant. It uses the Authentication datamodel to detect specific failed events where the authentication signature is `user.authentication.auth_via_mfa`. This activity is significant as it may indicate an adversary attempting to authenticate with compromised credentials on an account with MFA enabled. If confirmed malicious, this could suggest an ongoing attempt to bypass MFA protections, potentially leading to unauthorized access and further compromise of the affected account.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count min(_time) as firstTime max(_time) as lastTime  values(Authentication.app) as app values(Authentication.reason) as reason values(Authentication.signature) as signature  values(Authentication.method) as method FROM datamodel=Authentication
  WHERE Authentication.signature=user.authentication.auth_via_mfa Authentication.action = failure
  BY _time Authentication.src Authentication.user
     Authentication.dest Authentication.action
| rename "Authentication.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
| iplocation src
```

**False alarms:** A user may have accidentally entered the wrong credentials during the MFA challenge. If the user is new to MFA, they may have trouble authenticating. Ensure that the user is aware of the MFA process and has the correct credentials.

### Okta Mismatch Between Source and Response for Verify Push Request

**Strong sign.** T1621. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_mismatch_between_source_and_response_for_verify_push_request.yml)

The following analytic identifies discrepancies between the source and response events for Okta Verify Push requests, indicating potential suspicious behavior. It leverages Okta System Log events, specifically `system.push.send_factor_verify_push` and `user.authentication.auth_via_mfa` with the factor "OKTA_VERIFY_PUSH." The detection groups events by SessionID, calculates the ratio of successful sign-ins to push requests, and checks for session roaming and new device/IP usage. This activity is significant as it may indicate push spam or unauthorized access attempts. If confirmed malicious, attackers could bypass MFA, leading to unauthorized access to sensitive systems.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType IN (system.push.send_factor_verify_push) OR (eventType IN (user.authentication.auth_via_mfa) debugContext.debugData.factor="OKTA_VERIFY_PUSH")
  | eval groupby="authenticationContext.externalSessionId"
  | eval group_push_time=_time
  | bin span=2s group_push_time
  | fillnull value=NULL
  | stats min(_time) as _time
    BY authenticationContext.externalSessionId eventType debugContext.debugData.factor
       outcome.result actor.alternateId client.device
       client.ipAddress client.userAgent.rawUserAgent debugContext.debugData.behaviors
       group_push_time
  | iplocation client.ipAddress
  | fields - lat, lon, group_push_time
  | stats min(_time) as _time dc(client.ipAddress) as dc_ip sum(eval(if(eventType="system.push.send_factor_verify_push" AND $outcome.result$="SUCCESS", 1, 0))) as total_pushes sum(eval(if(eventType="user.authentication.auth_via_mfa" AND $outcome.result$="SUCCESS", 1, 0))) as total_successes sum(eval(if(eventType="user.authentication.auth_via_mfa" AND $outcome.result$="FAILURE", 1, 0))) as total_rejected sum(eval(if(eventType="system.push.send_factor_verify_push" AND $debugContext.debugData.behaviors$ LIKE "%New Device=POSITIVE%", 1, 0))) as suspect_device_from_source sum(eval(if(eventType="system.push.send_factor_verify_push" AND $debugContext.debugData.behaviors$ LIKE "%New IP=POSITIVE%", 1, 0))) as suspect_ip_from_source values(eval(if(eventType="system.push.send_factor_verify_push", $client.ipAddress$, ""))) as src values(eval(if(eventType="user.authentication.auth_via_mfa", $client.ipAddress$, ""))) as dest values(*) as *
    BY authenticationContext.externalSessionId
  | eval ratio = round(total_successes / total_pushes, 2)
  | search ((ratio < 0.5 AND total_pushes > 1) OR (total_rejected > 0)) AND dc_ip > 1 AND suspect_device_from_source > 0 AND suspect_ip_from_source > 0
  | rename actor.alternateId as user
```

**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.

**False alarms:** False positives may be present based on organization size and configuration of Okta. Monitor, tune and filter as needed.

### Okta Multi-Factor Authentication Disabled

**Strong sign.** T1556.006. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_multi_factor_authentication_disabled.yml)

The following analytic identifies an attempt to disable multi-factor authentication (MFA) for an Okta user. It leverages OktaIM2 logs to detect when the 'user.mfa.factor.deactivate' command is executed. This activity is significant because disabling MFA can allow an adversary to maintain persistence within the environment using a compromised valid account. If confirmed malicious, this action could enable attackers to bypass additional security layers, potentially leading to unauthorized access to sensitive information and prolonged undetected presence in the network.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count max(_time) as lastTime, min(_time) as firstTime FROM datamodel=Change
  WHERE sourcetype="OktaIM2:log" All_Changes.object_category=User
    AND
    All_Changes.action=modified All_Changes.command=user.mfa.factor.deactivate
  BY All_Changes.user All_Changes.result All_Changes.command
     sourcetype All_Changes.src All_Changes.dest
| rename "All_Changes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Legitimate use case may require for users to disable MFA. Filter lightly and monitor for any unusual activity.

### Okta New API Token Created

**Strong sign.** T1078.001. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_new_api_token_created.yml)

The following analytic detects the creation of a new API token within an Okta tenant. It uses OktaIm2 logs ingested via the Splunk Add-on for Okta Identity Cloud to identify events where the `system.api_token.create` command is executed. This activity is significant because creating a new API token can indicate potential account takeover attempts or unauthorized access, allowing an adversary to maintain persistence. If confirmed malicious, this could enable attackers to execute API calls, access sensitive data, and perform administrative actions within the Okta environment.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count max(_time) as lastTime, min(_time) as firstTime FROM datamodel=Change
  WHERE All_Changes.action=created
    AND
    All_Changes.command=system.api_token.create
  BY _time span=5m All_Changes.user
     All_Changes.result All_Changes.command sourcetype
     All_Changes.src All_Changes.action All_Changes.object_category
     All_Changes.dest
| rename "All_Changes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** False positives may be present. Tune Okta and tune the analytic to ensure proper fidelity. Modify risk score as needed.

### Okta New Device Enrolled on Account

**Strong sign.** T1098.005. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_new_device_enrolled_on_account.yml)

The following analytic identifies when a new device is enrolled on an Okta account. It uses OktaIm2 logs ingested via the Splunk Add-on for Okta Identity Cloud to detect the creation of new device enrollments. This activity is significant as it may indicate a legitimate user setting up a new device or an adversary adding a device to maintain unauthorized access. If confirmed malicious, this could lead to potential account takeover, unauthorized access, and persistent control over the compromised Okta account. Monitoring this behavior is crucial for detecting and mitigating unauthorized access attempts.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count max(_time) as lastTime, min(_time) as firstTime FROM datamodel=Change
  WHERE All_Changes.action=created All_Changes.command=device.enrollment.create
  BY _time span=5m All_Changes.user
     All_Changes.result All_Changes.command sourcetype
     All_Changes.src All_Changes.action All_Changes.object_category
     All_Changes.dest
| rename "All_Changes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** It is possible that the user has legitimately added a new device to their account. Please verify this activity.

### Okta Suspicious Activity Reported

**Strong sign.** T1078.001. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_suspicious_activity_reported.yml)

The following analytic identifies when an associate reports a login attempt as suspicious via an email from Okta. It leverages Okta Identity Management logs, specifically the `user.account.report_suspicious_activity_by_enduser` event type. This activity is significant as it indicates potential unauthorized access attempts, warranting immediate investigation to prevent possible security breaches. If confirmed malicious, the attacker could gain unauthorized access to sensitive systems and data, leading to data theft, privilege escalation, or further compromise of the environment.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType=user.account.report_suspicious_activity_by_enduser
  | stats count min(_time) as firstTime max(_time) as lastTime values(displayMessage)
    BY user dest src
       eventType client.userAgent.rawUserAgent client.userAgent.browser
       client.geographicalContext.city client.geographicalContext.country
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** False positives should be minimal, given the high fidelity of this detection.

### Okta Multiple Accounts Locked Out

**Unusual.** T1110. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_multiple_accounts_locked_out.yml)

The following analytic detects multiple Okta accounts being locked out within a short period. It uses the user.account.lock event from Okta logs, aggregated over a 5-minute window, to identify this behavior. This activity is significant as it may indicate a brute force or password spraying attack, where an adversary attempts to guess passwords, leading to account lockouts. If confirmed malicious, this could result in potential account takeovers or unauthorized access to sensitive Okta accounts, posing a significant security risk.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count max(_time) as lastTime, min(_time) as firstTime values(All_Changes.user) as user FROM datamodel=Change
  WHERE All_Changes.change_type=AAA All_Changes.object_category=User
    AND
    All_Changes.action=lockout
    AND
    All_Changes.command=user.account.lock
  BY _time span=5m All_Changes.result
     All_Changes.command sourcetype All_Changes.src
     All_Changes.dest
| where count > 5
| rename "All_Changes.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Multiple account lockouts may be also triggered by an application malfunction. Filter as needed, and monitor for any unusual activity.

### Okta Multiple Failed MFA Requests For User

**Unusual.** T1621. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_multiple_failed_mfa_requests_for_user.yml)

The following analytic identifies multiple failed multi-factor authentication (MFA) requests for a single user within an Okta tenant. It triggers when more than 10 MFA attempts fail within 5 minutes, using Okta event logs to detect this pattern. This activity is significant as it may indicate an adversary attempting to bypass MFA by bombarding the user with repeated authentication requests, a technique used by threat actors like Lapsus and APT29. If confirmed malicious, this could lead to unauthorized access, potentially compromising sensitive information and systems.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType=user.authentication.auth_via_mfa outcome.result=FAILURE debugContext.debugData.factor!=PASSWORD_AS_FACTOR
  | bucket _time span=5m
  | stats count min(_time) as firstTime max(_time) as lastTime values(displayMessage) values(src_ip) as src_ip values(debugContext.debugData.factor) values(dest) as dest
    BY _time src_user
  | where count >= 10
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** Multiple Failed MFA requests may also be a sign of authentication or application issues. Filter as needed and monitor for any unusual activity.

### Okta Multiple Users Failing To Authenticate From Ip

**Unusual.** T1110.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_multiple_users_failing_to_authenticate_from_ip.yml)

The following analytic identifies instances where more than 10 unique user accounts have failed to authenticate from a single IP address within a 5-minute window in an Okta tenant. This detection uses OktaIm2 logs ingested via the Splunk Add-on for Okta Identity Cloud. Such activity is significant as it may indicate brute-force attacks or password spraying attempts. If confirmed malicious, this behavior suggests an external entity is attempting to compromise multiple user accounts, potentially leading to unauthorized access to organizational resources and data breaches.

```spl
| tstats summariesonly=false allow_old_summaries=true fillnull_value=null count max(_time) as lastTime, min(_time) as firstTime dc(Authentication.user) as unique_accounts values(Authentication.signature) as signature values(Authentication.user) as user values(Authentication.app) as app values(Authentication.authentication_method) as authentication_method values(Authentication.dest) as dest FROM datamodel=Authentication
  WHERE Authentication.action="failure"
    AND
    Authentication.signature=user.session.start
  BY _time span=5m Authentication.src
     sourcetype
| where unique_accounts > 9
| rename "Authentication.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** A source Ip failing to authenticate with multiple users in a short period of time is not common legitimate behavior.

### Okta Successful Single Factor Authentication

**Unusual.** T1078.004, T1586.003, T1621. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_successful_single_factor_authentication.yml)

The following analytic identifies successful single-factor authentication events against the Okta Dashboard for accounts without Multi-Factor Authentication (MFA) enabled. It detects this activity by analyzing Okta logs for successful authentication events where "Okta Verify" is not used. This behavior is significant as it may indicate a misconfiguration, policy violation, or potential account takeover. If confirmed malicious, an attacker could gain unauthorized access to the account, potentially leading to data breaches or further exploitation within the environment.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log")  action=success src_user_type = User eventType = user.authentication.verify OR eventType = user.authentication.auth_via_mfa
  | stats dc(eventType) values(eventType) as eventType values(target{}.displayName) as targets values(debugContext.debugData.url) min(_time) as firstTime max(_time) as lastTime values(authentication_method)
    BY src_ip user action
       dest
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
  | search targets !="Okta Verify"
```

**False alarms:** Although not recommended, certain users may be exempt from multi-factor authentication.

### Okta Suspicious Use of a Session Cookie

**Unusual.** T1539. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_suspicious_use_of_a_session_cookie.yml)

The following analytic identifies suspicious use of a session cookie by detecting multiple client values (IP, User Agent, etc.) changing for the same Device Token associated with a specific user. It leverages policy evaluation events from successful authentication logs in Okta. This activity is significant as it may indicate an adversary attempting to reuse a stolen web session cookie, potentially bypassing authentication mechanisms. If confirmed malicious, this could allow unauthorized access to user accounts, leading to data breaches or further exploitation within the environment.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType IN (policy.evaluate_sign_on) outcome.result IN (ALLOW, SUCCESS)
  | stats earliest(_time) as _time, values(client.ipAddress) as src_ip, values(client.userAgent.rawUserAgent) as user_agent, values(client.userAgent.os) as userAgentOS_list, values(client.geographicalContext.city) as city, values(client.userAgent.browser) as userAgentBrowser_list, values(device.os_platform) as okta_device_os, dc(client.userAgent.browser) as dc_userAgentBrowser, dc(client.userAgent.os) as dc_userAgentOS, dc(client.ipAddress) as dc_src_ip, values(outcome.reason) as reason values(dest) as dest
    BY debugContext.debugData.dtHash, user
  | where dc_src_ip>1 AND (dc_userAgentOS>1 OR dc_userAgentBrowser>1)
```

**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.

**False alarms:** False positives may occur, depending on the organization's size and the configuration of Okta.

### Okta ThreatInsight Threat Detected

**Unusual.** T1078.004. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_threatinsight_threat_detected.yml)

The following analytic identifies threats detected by Okta ThreatInsight, such as password spraying, login failures, and high counts of unknown user login attempts. It leverages Okta Identity Management logs, specifically focusing on security.threat.detected events. This activity is significant for a SOC as it highlights potential unauthorized access attempts and credential-based attacks. If confirmed malicious, these activities could lead to unauthorized access, data breaches, and further exploitation of compromised accounts, posing a significant risk to the organization's security posture.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType = security.threat.detected
  | rename client.geographicalContext.country as country, client.geographicalContext.state as state, client.geographicalContext.city as city
  | stats count min(_time) as firstTime max(_time) as lastTime
    BY app src_ip dest
       signature eventType displayMessage
       client.device city state
       country user_agent outcome.reason
       outcome.result severity
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
  | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
```

**False alarms:** False positives may occur. It is recommended to fine-tune Okta settings and the analytic to ensure high fidelity. Adjust the risk score as necessary.

### Okta Unauthorized Access to Application

**Unusual.** T1087.004. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_unauthorized_access_to_application.yml)

The following analytic identifies attempts by users to access Okta applications that have not been assigned to them. It leverages Okta Identity Management logs, specifically focusing on failed access attempts to unassigned applications. This activity is significant for a SOC as it may indicate potential unauthorized access attempts, which could lead to exposure of sensitive information or disruption of services. If confirmed malicious, such activity could result in data breaches, non-compliance with data protection laws, and overall compromise of the IT environment.

```spl
| tstats values(Authentication.app) as app values(Authentication.action) as action values(Authentication.user) as user values(Authentication.reason) as reason FROM datamodel=Authentication
  WHERE Authentication.signature=app.generic.unauth_app_access_attempt Authentication.action="failure"
  BY _time Authentication.src Authentication.user
     Authentication.dest
| rename "Authentication.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
| iplocation src
```

**False alarms:** There is a possibility that a user may accidentally click on the wrong application, which could trigger this event. It is advisable to verify the location from which this activity originates.

### Okta User Logins from Multiple Cities

**Unusual.** T1586.003. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_user_logins_from_multiple_cities.yml)

The following analytic identifies instances where the same Okta user logs in from different cities within a 24-hour period. This detection leverages Okta Identity Management logs, analyzing login events and their geographic locations. Such behavior is significant as it may indicate a compromised account, with an attacker attempting unauthorized access from multiple locations. If confirmed malicious, this activity could lead to account takeovers and data breaches, allowing attackers to access sensitive information and potentially escalate their privileges within the environment.

```spl
| tstats  summariesonly=false allow_old_summaries=true fillnull_value=null values(Authentication.app) as app values(Authentication.action) as action values(Authentication.user) as user values(Authentication.reason) as reason values(Authentication.dest) as dest values(Authentication.signature) as signature  values(Authentication.method) as method FROM datamodel=Authentication
  WHERE Authentication.signature=user.session.start
  BY _time Authentication.src
| rename "Authentication.*" as "*"
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
| iplocation src
| stats count min(_time) as firstTime max(_time) as lastTime dc(src) as distinct_src dc(City) as distinct_city values(src) as src values(City) as City values(Country) as Country values(action) as action
  BY user
| where distinct_city > 1
```

**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.

**False alarms:** It is uncommon for a user to log in from multiple cities simultaneously, which may indicate a false positive.

### Okta MFA Exhaustion Hunt

**Broad.** T1110. [Source and test](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_mfa_exhaustion_hunt.yml)

The following analytic detects patterns of successful and failed Okta MFA push attempts to identify potential MFA exhaustion attacks. It leverages Okta event logs, specifically focusing on push verification events, and uses statistical evaluations to determine suspicious activity. This activity is significant as it may indicate an attacker attempting to bypass MFA by overwhelming the user with push notifications. If confirmed malicious, this could lead to unauthorized access, compromising the security of the affected accounts and potentially the entire environment.

```spl
(eventtype=okta_log OR sourcetype = "OktaIM2:log") eventType=system.push.send_factor_verify_push OR ((legacyEventType=core.user.factor.attempt_success) AND (debugContext.debugData.factor=OKTA_VERIFY_PUSH)) OR ((legacyEventType=core.user.factor.attempt_fail) AND (debugContext.debugData.factor=OKTA_VERIFY_PUSH))
  | stats count(eval(legacyEventType="core.user.factor.attempt_success"))  as successes count(eval(legacyEventType="core.user.factor.attempt_fail")) as failures count(eval(eventType="system.push.send_factor_verify_push")) as pushes
    BY user,_time
  | stats latest(_time) as lasttime earliest(_time) as firsttime sum(successes) as successes sum(failures) as failures sum(pushes) as pushes
    BY user
  | eval seconds=lasttime-firsttime
  | eval lasttime=strftime(lasttime, "%c")
  | search (pushes>1)
  | eval totalattempts=successes+failures
  | eval finding="Normal authentication pattern"
  | eval finding=if(failures==pushes AND pushes>1,"Authentication attempts not successful because multiple pushes denied",finding)
  | eval finding=if(totalattempts==0,"Multiple pushes sent and ignored",finding)
  | eval finding=if(successes>0 AND pushes>3,"Probably should investigate. Multiple pushes sent, eventual successful authentication!",finding)
```

**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.

**False alarms:** False positives may be present. Tune Okta and tune the analytic to ensure proper fidelity. Modify risk score as needed. Drop to anomaly until tuning is complete.

## Left Out

These searches belong to the same story but aren't here:

- [Okta Multiple Failed Requests to Access Applications](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_multiple_failed_requests_to_access_applications.yml): Splunk marks it as experimental
- [Okta Phishing Detection with FastPass Origin Check](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_phishing_detection_with_fastpass_origin_check.yml): Splunk marks it as experimental
- [Okta Risk Threshold Exceeded](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/detections/application/okta_risk_threshold_exceeded.yml): it needs results from other searches in Splunk Enterprise Security

## Verification

- [ ] Step 1 returns recent logs from every system you expect
- [ ] Every search you use as an alert finds Splunk's sample log
- [ ] Every result has been explained or passed to incident response
- [ ] Every exclusion has a reason and an owner

## References

- [Splunk Security Content: Okta Account Takeover](https://github.com/splunk/security_content/blob/1d523b347980a00e43745917f99547c0a5b14911/stories/okta_account_takeover.yml)
- https://attack.mitre.org/techniques/T1586/
- https://www.imperva.com/learn/application-security/account-takeover-ato/
- https://www.barracuda.com/glossary/account-takeover
- https://www.okta.com/customer-identity/
