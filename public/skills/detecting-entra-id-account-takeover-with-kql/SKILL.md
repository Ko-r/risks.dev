---
name: detecting-entra-id-account-takeover-with-kql
description: Detect stolen Microsoft Entra ID (Azure AD) accounts with KQL queries for Microsoft Sentinel and Defender XDR. Covers adversary-in-the-middle phishing, device code phishing, sign-ins from new countries, password spraying, risky users who add accounts or apps, changed Conditional Access policies, new admin roles, Microsoft Graph permissions and break-glass accounts, and then lists what a stolen account did. Use when hunting for Entra ID account takeover, writing Sentinel or Defender detection rules for it, or looking into a suspicious cloud account.
domain: cybersecurity
subdomain: identity-access-management
tags:
  - kql
  - microsoft-sentinel
  - defender-xdr
  - entra-id
  - azure-ad
  - account-takeover
  - device-code-phishing
  - aitm
  - conditional-access
  - password-spraying
version: '1.0'
author: Bert-Jan (Bert-JanP), Erik Gruetter
license: BSD-3-Clause
source: https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/tree/82f52292bebe08384a7d7d0fc811a25a45aa306f
mitre_attack:
  - T1078.004
  - T1098.003
  - T1110.003
  - T1136.003
  - T1556.009
  - T1557
  - T1566.002
nist_csf:
  - DE.CM-03
  - DE.AE-02
  - RS.AN-03
---

# Detecting Entra ID Account Takeover with KQL

> **Note from risks.dev:** Unless a query is marked as ours, it's an unchanged copy from [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) by Bert-Jan ([@Bert-JanP](https://github.com/Bert-JanP)), used under the BSD 3-Clause license at the end of this guide. We picked them, put them in order and wrote the text around them. Microsoft's KQL parser accepts every query with the columns in Microsoft's table reference. We haven't run them on live data, so try each one before you rely on it.

## When to Use

- You want to find Entra ID accounts that someone else is using, through a stolen password, session or token
- You're writing Microsoft Sentinel or Defender XDR detection rules for account takeover
- You have a suspicious account and need a list of what it did

For the person's mailbox, continue with `investigating-compromised-microsoft-365-mailboxes-with-kql`. For their computer, use `investigating-compromised-devices-with-defender-xdr`.

## Prerequisites

- **Microsoft Sentinel:** the Microsoft Entra ID connector sending sign-in logs, non-interactive sign-in logs, audit logs, risky users and Microsoft Graph activity logs. The Azure Activity connector is needed for the last query in step 4.
- **Defender XDR:** advanced hunting. The `EntraIdSignInEvents` table needs Microsoft Entra ID P2. It took the place of `AADSignInEventsBeta` on October 19, 2026.
- Permission to read these logs

If a query has no `ago()` in it, it uses the time range chosen above the query editor. Set that first.

## Workflow

### Step 1: Check that the logs are there

A query that finds nothing only means something if its table has data. In Sentinel, this query of ours lists how many records each table received in the last seven days, and when the newest one arrived:

```kql
union isfuzzy=true withsource=TableName SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, AADRiskyUsers, MicrosoftGraphActivityLogs, AzureActivity
| where TimeGenerated > ago(7d)
| summarize Records = count(), Newest = max(TimeGenerated) by TableName
```

A table that isn't in the result received nothing, or isn't connected.

### Step 2: Find sign-ins that look stolen

#### Phishing pages that steal the session

In adversary-in-the-middle phishing, a fake sign-in page passes everything on to the real one and keeps the session cookie, so MFA doesn't stop it. Several phishing kits then sign in to the app called `OfficeHome`. These queries list `OfficeHome` sign-ins from devices your organization doesn't know.

Defender XDR:

```kql
EntraIdSignInEvents
| where Application == "OfficeHome"
| where AccountUpn has "@"
| where isempty(EntraIdDeviceId)
| summarize RiskLevels = make_set(RiskLevelDuringSignIn), ResultTypes = make_set(ErrorCode), IPs = make_set(IPAddress), Useragents = make_set(UserAgent) by CorrelationId, AccountUpn, IPAddress
// Optional to only filter on events with a RiskLevel during the sign-in
//| where RiskLevels has_any (10, 50, 100)
```

Sentinel:

```kql
SigninLogs
| where AppDisplayName == "OfficeHome"
| where UserPrincipalName has "@"
| extend deviceId = tostring(DeviceDetail.deviceId), displayName = tostring(DeviceDetail.displayName)
| where isempty(deviceId)
| summarize RiskLevels = make_set(RiskLevelDuringSignIn), ResultTypes = make_set(ResultType), IPs = make_set(IPAddress), Useragents = make_set(UserAgent) by CorrelationId, UserPrincipalName, IPAddress
// Optional to only filter on events with a RiskLevel during the sign-in
//| where RiskLevels has_any ("low", "medium", "high")
```

- **Look for:** `ResultTypes` containing 0, which means a sign-in worked, together with an IP address or browser the person doesn't normally use.
- **Normal causes:** personal devices and private browser windows, which don't send a device ID. This is most useful where only managed devices should sign in.

#### Device code phishing

The attacker starts a sign-in on their own device and gets the person to type the code into Microsoft's real page. The attacker's device is then signed in.

Defender XDR:

```kql
EntraIdSignInEvents
// Filter only successful sign-ins
| where ErrorCode == 0
| where EndpointCall == "Cmsi:Cmsi"
// Filter on unmanaged devices
| where isempty(EntraIdDeviceId)
// Optionally filter only on sign-ins with a risklevel associated with the sign-in
//| where RiskLevelDuringSignIn in(10, 50, 100)
| project-reorder TimeGenerated, AccountUpn, EndpointCall, ErrorCode, RiskLevelDuringSignIn, Application, ApplicationId, Country, IPAddress
```

Sentinel:

```kql
SigninLogs
// Filter only successful sign-ins
| where ResultType == 0
| where AuthenticationProtocol == "deviceCode"
// Filter on unmanaged devices
| where isempty(DeviceDetail.deviceId)
| extend operatingSystem = tostring(DeviceDetail.operatingSystem)
// Optionally filter only on sign-ins with a risklevel associated with the sign-in
//| where RiskLevelDuringSignIn != "none"
| project-reorder TimeGenerated, UserPrincipalName, AuthenticationProtocol, ResultType, RiskLevelDuringSignIn, AppDisplayName, AppId, Location, IPAddress
```

- **Look for:** people who have no reason to use device codes, and an `IPAddress` that isn't theirs.
- **Normal causes:** meeting-room screens, command-line tools, and device setup through Microsoft Authentication Broker (app ID `29d9ed98-a469-4536-ade2-f981bc1d605e`), which you can filter out.
- **Defender version:** `Cmsi` is the page that asks someone to confirm a sign-in. Other kinds of sign-in can show it too, so expect a few that aren't device codes.

#### Sign-ins from a new country

These compare the last 3 days with the 30 days before (Defender) or the 90 days before (Sentinel).

Defender XDR:

```kql
let KnownCountries = EntraIdSignInEvents
    | where Timestamp > ago(30d) and Timestamp < ago(3d)
    // Only filter on successful logins
    | where ErrorCode == 0
    | where isnotempty(Country)
    | distinct Country;
EntraIdSignInEvents
| where Timestamp > ago(3d)
| where ErrorCode == 0
| where isnotempty(Country)
| where Country !in (KnownCountries)
| project Timestamp, Country, UserAgent, ErrorCode, AccountObjectId,AccountDisplayName, IPAddress
```

Sentinel:

```kql
let KnownCountries = SigninLogs
  | where TimeGenerated > ago(90d) and TimeGenerated < ago(3d)
    //Only filter on successful logins
    | where ResultType == 0
    | where isnotempty(Location)
    | distinct Location;
SigninLogs
| where TimeGenerated > ago(3d)
| where ResultType == 0
| where isnotempty(Location)
| where Location !in (KnownCountries)
| project TimeGenerated, Location, UserAgent, ResultType, Identity, UserPrincipalName, IPAddress
```

- **Normal causes:** travel, a new office, or a VPN or mobile network that exits in another country.
- **What it misses:** it looks at the whole organization, not each person. If one colleague already signs in from a country, nobody else's sign-ins from there are listed.

#### Password spraying

This lists each IP address that ran into three or more locked accounts within 15 minutes. Error 50053 means the account was locked after too many wrong passwords, or that Microsoft blocked an IP address with malicious activity.

```kql
let Threshold = 3;
let TimeFrame = 15m;
SigninLogs
| where ResultType == 50053
| summarize TotalAccounts = dcount(UserPrincipalName), Accounts = make_set(UserPrincipalName), UserAgentDetails = make_set(UserAgent) by bin(TimeGenerated, TimeFrame), IPAddress
| where TotalAccounts >= Threshold
| extend GeoIPInfo = geo_info_from_ip_address(IPAddress)
| extend country = tostring(parse_json(GeoIPInfo).country), state = tostring(parse_json(GeoIPInfo).state), city = tostring(parse_json(GeoIPInfo).city)
```

- **Normal causes:** an office or VPN address shared by many people, or an old password saved in an app.
- **Next:** check whether the same IP address also signed in successfully.

### Step 3: Look for changes that keep an attacker in

#### Risky users who add accounts, devices or apps

```kql
// Define PersistenceEvents, list can be appended with other events or your choosing
let PersistenceEvents = dynamic(["add member", "add device", "register device", "add service principal", "update service principal", "add user", "enable account", "add group", "Invite external user", "Add application", "add app", "User registered security info"]);
let RiskyUsers = AADRiskyUsers
     | where TimeGenerated > ago(90d)
     | summarize arg_max(TimeGenerated, *) by Id
     // Only user active risky users. If you want to look for all users that have been risky, remove the line below.
     | where RiskState in~ ('atRisk', 'confirmedCompromised')
     | distinct UserDisplayName;
AuditLogs
// Filter only on the RiskyUsers defined
| where Identity in~ (RiskyUsers)
// Filter on DiscoveryEvents
| where OperationName has_any (PersistenceEvents)
| project TimeGenerated, Identity, OperationName, Category, ResultDescription, Result
```

- **Normal causes:** an administrator who was marked as risky and then did ordinary work.
- **Check the person:** the query matches people by display name, so two people with the same name are mixed up.

#### Security alerts about risky users

```kql
let RiskyUsers = AADRiskyUsers
     | where TimeGenerated > ago(90d)
     // Only user active risky users. If you want to look for all users that have been risky, remove the line below.
     | where RiskState in~ ('atRisk', 'confirmedCompromised')
     | distinct UserPrincipalName;
SecurityAlert
// Only get the latest status of each alert
| summarize arg_max(TimeGenerated, *) by SystemAlertId
// Filter only on RiskyUsers
| where Entities has_any (RiskyUsers)
// Collect the user from the entities
| extend
     DisplayName = extract(@',"DisplayName":"(.*?)"', 1, Entities),
     Upn = extract(@'"Upn":"(.*?)"', 1, Entities),
     UserPrincipalName = extract(@'"UserPrincipalName":"(.*?)"', 1, Entities)
// Combine the entity fields into one field
| extend User = iff(isnotempty(DisplayName), DisplayName, iff(isnotempty(Upn), Upn, iff(isnotempty(UserPrincipalName), UserPrincipalName, 'See Entities')))
| project AlertName, AlertSeverity, User, Entities
```

- **Who it includes:** everyone who was at risk at some point in the last 90 days, even if that has been cleared since. To keep only people who are at risk now, add `| summarize arg_max(TimeGenerated, *) by Id` above the line with `RiskState`, as in the query before this one.

#### Changed Conditional Access policies

An attacker with an admin account can weaken a policy so that MFA is no longer asked for.

```kql
AuditLogs
| where OperationName == "Update conditional access policy"
| extend DeletedPolicy = TargetResources.[0].displayName, Actor = InitiatedBy.user.userPrincipalName
| project TimeGenerated, Actor, DeletedPolicy, TargetResources
```

- **Name of the column:** `DeletedPolicy` is the policy that was changed. For deleted or new policies, use the same query with `"Delete conditional access policy"` or `"Add conditional access policy"`.
- **Next:** ask the person in `Actor` whether they made the change, and open `TargetResources` to see the old and new settings.

#### New admin roles

```kql
AuditLogs
| where OperationName == 'Add member to role'
// If you do want to show PIM activations remove this filter
| where Identity != 'MS-PIM'
| extend RoleLine = tostring(extract(@'Role.DisplayName(.*?)"}', 1, tostring(TargetResources)))
| extend Role = tostring(extract(@'newValue":"\\"(.*?)\\', 1, RoleLine)), userPrincipalName = parse_json(TargetResources).[0].userPrincipalName
| project TimeGenerated, Role, OperationName, userPrincipalName, Identity
```

- **Look for first:** Global Administrator, Privileged Role Administrator, Security Administrator and Exchange Administrator.
- **What it leaves out:** roles turned on through Privileged Identity Management (PIM). Remove the line with `MS-PIM` to see those.

#### Warnings from Privileged Identity Management

```kql
AuditLogs
| where OperationName =~ "Triggered PIM alert"
| where Category =~ "RoleManagement"
| extend AlertDescription = TargetResources[0].displayName
| extend Severity = case(
	AlertDescription =~ "Roles are being assigned outside of Privileged Identity Management" or AlertDescription =~ "Role assigned outside of PIM", "High",
	AlertDescription =~ "Potential stale accounts in a privileged role", "Medium",
	AlertDescription =~ "Administrators aren't using their privileged roles", "Low",
	AlertDescription =~ "Roles don't require multifactor authentication for activation", "Low",
	AlertDescription =~ "The organization doesn't have Microsoft Entra ID P2 or Microsoft Entra ID Governance", "Low",
	AlertDescription =~ "There are too many Global Administrators", "Low",
	AlertDescription =~ "Roles are being activated too frequently", "Low",
	"Unknown"
)
| project-reorder TimeGenerated, OperationName, Category, AlertDescription, Severity
```

- **Look for first:** roles assigned outside PIM, which skip approval and time limits.

#### Apps with wide Microsoft Graph permissions

An app that holds a permission ending in `.All` can reach everyone's data, and keeps that access after a password reset.

```kql
AuditLogs
| where Category == "ApplicationManagement"
| where ActivityDisplayName in ("Add delegated permission grant", "Add app role assignment to service principal")
| mv-expand TargetResources
| where TargetResources.displayName == "Microsoft Graph"
| mv-expand TargetResources.modifiedProperties
| extend InitiatedByUserPrincipalName = InitiatedBy.user.userPrincipalName
| extend AddedPermission = replace_string(tostring(TargetResources_modifiedProperties.newValue),'"','')
| extend IP = todynamic(InitiatedBy).user.ipAddress
| extend ServicePrincipalAppId = replace_string(tostring(todynamic(TargetResources).modifiedProperties[5].newValue),'"','')
| where AddedPermission has ".All"
| project-reorder TimeGenerated, InitiatedByUserPrincipalName, ActivityDisplayName, AddedPermission, IP, ServicePrincipalAppId
```

- **Known gap:** for delegated permissions, `ServicePrincipalAppId` can show the wrong value, because Microsoft stores the app's ID in another place in those records. Open the record to see which app it was.
- **Next:** find out who approved the app and what it's for. Remove the permission if nobody can say.

#### Break-glass accounts

Emergency accounts are left out of most policies, so every sign-in with one needs an explanation. Put the account's display name in the second line. These two are by Erik Gruetter.

Defender XDR:

```kql
EntraIdSignInEvents
| where AccountDisplayName  == "Input display name of account here"
| project AccountDisplayName,
     Country,
     IPAddress,
     Timestamp,
     Application,
     DeviceName,
     ReportId,
     LogonType,
     SessionId,
     OSPlatform,
     AccountObjectId,
     AccountUpn
```

Sentinel:

```kql
SigninLogs
| where UserDisplayName  == "Input display name of account here"
| project UserDisplayName,
     Location,
     IPAddress,
     TimeGenerated,
     AppDisplayName,
     DeviceDetail,
     UserPrincipalName
```

### Step 4: List what a suspicious account did

Replace the sample account with the real one, and set `SearchWindow` to cover the whole time someone may have had access. Where a query uses `==` for the account, upper and lower case have to match. Change it to `=~` if you find nothing.

**Its sign-ins**, including the ones apps make in the background:

```kql
let CompromisedAccountUPN = "test@test.com";
let SearchWindow = 48h; //Customizable h = hours, d = days
let aadFunc = (tableName: string, email: string) {
    table(tableName)
    | where TimeGenerated > ago(SearchWindow)
    | where ResultType == 0
    | where UserPrincipalName == email
};
let aadSignin = aadFunc("SigninLogs", CompromisedAccountUPN);
let aadNonInt = aadFunc("AADNonInteractiveUserSignInLogs", CompromisedAccountUPN);
union isfuzzy=true aadSignin, aadNonInt
// In case of all details remove line below
| project TimeGenerated, Category, Location, AppDisplayName, ClientAppUsed, RiskState
```

**Changes it made in Entra ID:**

```kql
let AccountUPN = "test@kqlquery.com";
let SearchWindow = 48h; //Customizable h = hours, d = days
AuditLogs
| where TimeGenerated > ago(SearchWindow)
| extend InitiatingUser = parse_json(InitiatedBy.user)
| extend InitatingUPN = parse_json(InitiatingUser).userPrincipalName
| where InitatingUPN == AccountUPN
| project-reorder TimeGenerated, InitatingUPN, OperationName, ResultDescription, ActivityDisplayName, Resource, Result
```

**Its Microsoft Graph requests.** Use the account's object ID here. The names come from the `IdentityInfo` table, which needs user and entity behavior analytics (UEBA) turned on in Sentinel:

```kql
let SuspiciousUserId = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxx";
let SearchWindow = 48h; //Customizable h = hours, d = days
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(SearchWindow)
| where UserId  == SuspiciousUserId
| lookup kind=leftouter (IdentityInfo
    | where TimeGenerated > ago(30d)
    | summarize arg_max(TimeGenerated, *) by AccountObjectId
    | project AccountObjectId, AccountDisplayName, AccountUPN)
    on $left.UserId == $right.AccountObjectId
| project-reorder AccountDisplayName, AccountUPN, RequestMethod, RequestUri
```

**What it did in Azure:**

```kql
let CompromisedAccountUPN = "test@test.com";
let SearchWindow = 48h; //Customizable h = hours, d = days
AzureActivity
| where Caller =~ CompromisedAccountUPN
| where TimeGenerated > ago(SearchWindow)
| summarize TotalEvents = count() by OperationNameValue
| sort by TotalEvents desc 
```

Write down the first and last suspicious sign-in, the IP addresses and the session. You need them to check other accounts for the same attacker.

### Step 5: Shut the attacker out

Agree on these with whoever leads the incident, because they lock a real person out.

1. Block sign-in for the account and select **Revoke sessions** in the Microsoft Entra admin center. Access tokens that were already issued last for one hour by default, and an app that uses its own session may stay open longer.
2. Reset the password.
3. Remove MFA methods, registered devices, app permissions and admin roles that the person doesn't recognize. A password reset doesn't undo any of these.
4. Check the mailbox for forwarding and rules.
5. Search for the attacker's IP addresses in everyone's sign-ins.
6. If nobody needs device codes, block them with a Conditional Access policy. Start in report-only mode.

## Verification

- Step 1 shows recent records for every table you use
- A test account signing in to `office.com` from a private browser window shows up in the first query
- The next planned test of a break-glass account shows up in its query
- Each query has been tried over a period with known activity, and the normal causes in your organization are written down

## References

- [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules), the source of the queries
- [Bert-Jan's KQL blog](https://kqlquery.com/)
- [Revoke user access in an emergency in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Block authentication flows with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)
- [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)
- [Microsoft Entra error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes)
- [EntraIdSignInEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table)
- [Device code phishing by Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)

## License

The parts of this guide that come from Hunting Queries & Detection Rules are used under this license:

```text
BSD 3-Clause License

Copyright (c) 2026, Bert-Jan

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
