---
name: investigating-compromised-microsoft-365-mailboxes-with-kql
description: Investigate a compromised Microsoft 365 mailbox with KQL queries for Microsoft Sentinel and Defender XDR. Shows what the account did in Exchange, SharePoint and Teams, new inbox and forwarding rules, which messages were read (MailItemsAccessed), whole mailboxes synced from a new address, attachments and phishing sent to others, files copied through OneDrive, and apps that can read mail. Use when working out what a business email compromise attacker saw, sent or left behind.
domain: cybersecurity
subdomain: incident-response
tags:
  - kql
  - microsoft-365
  - exchange-online
  - microsoft-sentinel
  - defender-xdr
  - business-email-compromise
  - mailitemsaccessed
  - mailbox-forensics
  - mailbox-investigation
  - oauth-apps
  - onedrive
version: '1.0'
author: Bert-Jan (Bert-JanP)
license: BSD-3-Clause
source: https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/tree/82f52292bebe08384a7d7d0fc811a25a45aa306f
mitre_attack:
  - T1090
  - T1098.002
  - T1114.002
  - T1114.003
  - T1530
  - T1534
  - T1564.008
  - T1566.002
nist_csf:
  - DE.CM-03
  - DE.AE-02
  - RS.AN-03
  - RS.AN-08
---

# Investigating Compromised Microsoft 365 Mailboxes with KQL

> **Note from risks.dev:** Unless a query is marked as ours, it's an unchanged copy from [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) by Bert-Jan ([@Bert-JanP](https://github.com/Bert-JanP)), used under the BSD 3-Clause license at the end of this guide. We picked them, put them in order and wrote the text around them. Microsoft's KQL parser accepts every query with the columns in Microsoft's table reference. We haven't run them on live data, so try each one before you rely on it.

## When to Use

- Someone's mailbox was taken over, or sent mail they didn't write
- You need to know which messages an attacker read, for example to decide who has to be told
- You want to find apps that can read mail in your organization

Start with `detecting-entra-id-account-takeover-with-kql` to find the attacker's sign-ins, IP addresses and dates. `detecting-email-account-compromise` explains the usual signs.

## Prerequisites

| Data | Table | Needed for |
| --- | --- | --- |
| Microsoft 365 connector in Sentinel | `OfficeActivity` | Steps 1, 2 and 3 |
| Microsoft Entra ID connector in Sentinel | `SigninLogs`, `AuditLogs` | Steps 3, 5 and 6 |
| Defender for Cloud Apps | `CloudAppEvents` | Steps 3 and 5 |
| App governance turned on in Defender for Cloud Apps | `OAuthAppInfo` | Step 6 |
| Defender for Office 365 | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `UrlClickEvents` | Steps 3 and 4 |
| Defender for Endpoint | `DeviceFileEvents` | Step 4, to see which devices have an attachment |

`MailItemsAccessed` is recorded by default for people with an Office 365 or Microsoft 365 E3 or E5 license. If the mailbox had no such license, you may not be able to tell which messages were read.

Queries marked Defender XDR use `Timestamp`. If those tables are sent to Sentinel, change it to `TimeGenerated` there. If a query has no `ago()` in it, it uses the time range chosen above the query editor.

## Workflow

### Step 1: See everything the account did

This first counts each kind of action in Exchange, SharePoint, OneDrive and Teams, then lists them all (Sentinel):

```kql
// Preferably use ObjectID
let AccountObjectID = "00000000000";
let AccountUPN = "test@test.com";
let SearchWindow = 48h; //Customizable h = hours, d = days
// Collect the statistics for the office activities by the user
let OfficeStats = OfficeActivity
    | where TimeGenerated > ago(SearchWindow)
    | where ((not(isempty(AccountObjectID)) and UserKey == AccountObjectID) or (isempty(AccountObjectID) and tolower(UserId) == tolower(AccountUPN)))
    | summarize TotalActivities = count() by Operation, RecordType;
// Collect the details for the office activities by the user. If this is to much do not show all results.
let Details = OfficeActivity
    | where TimeGenerated > ago(SearchWindow)
    | where ((not(isempty(AccountObjectID)) and UserKey == AccountObjectID) or (isempty(AccountObjectID) and tolower(UserId) == tolower(AccountUPN)));
// Join results of previous queries together into one and first show the statistics, followed by the details.
union isfuzzy=true
 (OfficeStats),
 (Details)
| sort  by TotalActivities
```

- **Search by email address:** set `AccountObjectID` to `""` and fill in `AccountUPN`. The original prefers the object ID, but Microsoft says `UserKey` holds a different ID (the PUID) for Exchange, SharePoint and OneDrive. Searching by object ID can miss those.
- **Look for:** actions the person can't explain, and IP addresses that match the attacker's sign-ins.

### Step 2: Look for rules that hide or forward mail

Attackers often add a rule that forwards mail, or moves replies to a folder nobody opens, so that the owner doesn't notice. The source has no query for this, so this one is **ours** (Sentinel):

```kql
let AccountUPN = "test@test.com";
let SearchWindow = 30d; //Customizable h = hours, d = days
OfficeActivity
| where TimeGenerated > ago(SearchWindow)
| where UserId =~ AccountUPN
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| project TimeGenerated, Operation, UserId, ClientIP, Client_IPAddress, Parameters, OperationProperties
| sort by TimeGenerated desc
```

- **Which action is which:** `New-InboxRule` and `Set-InboxRule` come from Outlook on the web. `UpdateInboxRules` comes from the Outlook program. `Set-Mailbox` can turn on forwarding for the whole mailbox.
- **Look for:** `ForwardTo`, `RedirectTo`, `ForwardingSmtpAddress`, `DeleteMessage` and `MarkAsRead`, and rules with very short names.
- **What it misses:** rules made before the logs start, and changes made by another account. To see the rules that exist now, including hidden ones, use Exchange Online PowerShell:

```powershell
Get-InboxRule -Mailbox jason@contoso.com -IncludeHidden | Format-List Name,Enabled,RedirectTo,Forward*,Identity
Get-Mailbox -Identity jason@contoso.com | Format-List Forwarding*Address,DeliverTo*
```

### Step 3: Find out which mail was read

`MailItemsAccessed` records two kinds of access:

- **Bind:** someone opened single messages. The record lists them.
- **Sync:** a mail program, usually Outlook on a computer, downloaded a folder. The record only names the folder, so treat every message in it as read.

#### Single messages that were opened

Defender XDR. Use the account's object ID:

```kql
let InputEmailDirection = pack_array("Inbound","Outbound","Intra-org","Unknown");
let SearchWindow = 48h; //Customizable h = hours, d = days;
let AccountObjectIdInput = "c0a9a020-xxxx-xxxx-xxxx-2b5f0f5aa860";
CloudAppEvents
| where Timestamp > ago(SearchWindow)
| where ActionType == "MailItemsAccessed"
| where AccountObjectId =~ AccountObjectIdInput
| extend Folders = parse_json(RawEventData).Folders
| extend FolderItems = Folders[0].FolderItems, OperationCount = tostring(RawEventData.OperationCount)
| mv-expand FolderItems
| extend InternetMessageId = tostring(FolderItems.InternetMessageId)
| project InternetMessageId, AccountObjectId, AccountDisplayName, DeviceType, MailAccessedTime = Timestamp, OperationCount
// Include MailItemsAccessed accessed mails that can and cannot be enriched with EmailEvents info
| join kind=leftouter (EmailEvents 
    | where EmailDirection in (InputEmailDirection) 
    | project EmailRecieveTime = Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, InternetMessageId, NetworkMessageId) on InternetMessageId
| project-reorder MailAccessedTime, EmailRecieveTime, SenderFromAddress, RecipientEmailAddress, Subject, OperationCount
```

- **Treat the list as a minimum:** the query only reads the first folder in each record. It also shows the owner's own reading, so compare the times and addresses with the attacker's sign-ins.
- **Empty subjects:** the message was read, but Defender has no email record for it. Most likely it's older than the email data Defender keeps.

#### Whole mailboxes that were synced

This finds an address that synced eight or more folders within 30 minutes and has few successful sign-ins for that account (Sentinel). It's named after the rule that first showed the 2023 break-in at the US State Department:

```kql
let DefaultInboxFolders = pack_array("Inbox", "Drafts", "Sent Items", "Archive", "rss", "Inbox", "Deleted Items", "Junk Email");
let BinSize = 30m;
let TimeFrame = 14d;
let MaxSuccess = 10;
let MailBoxSyncOperations =  OfficeActivity
// List all MailItemsAccessed that are created because of a sync audit activity.
// The audit volume for sync operations is huge. So, instead of generating an audit record for each mail item that's synched, we generate an audit event for the mail folder containing items that were synched and assume that all mail items in the synched folder have been compromised.
// Info: https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts?view=o365-worldwide#auditing-sync-access
| where Operation == "MailItemsAccessed"
| extend MailAccessType = tostring(parse_json(OperationProperties[0]).Value), IsThrottled = tostring(parse_json(OperationProperties[1]).Value)
| where MailAccessType == "Sync"
// Parse synchronised folders. All FolderNames should be considered compromised.
| extend ParentFolder = parse_json(Item).ParentFolder
| extend SyncedFolder = tostring(ParentFolder.Name), Path = tostring(ParentFolder.Path)
| summarize TotalFolers = dcount(SyncedFolder), Folders = make_set(SyncedFolder) by bin(TimeGenerated, BinSize), UserId, Client_IPAddress, MailboxGuid;
let LargeSyncOperations = MailBoxSyncOperations
// Filter & enrich results
| where TotalFolers >= array_length(DefaultInboxFolders)
| extend GeoIPInfo = geo_info_from_ip_address(Client_IPAddress)
| extend country = tostring(parse_json(GeoIPInfo).country);
LargeSyncOperations
| join kind=inner (SigninLogs | where TimeGenerated > startofday(ago(TimeFrame)) | project ResultType, UserPrincipalName, IPAddress | summarize TotalSuccess = countif(ResultType == 0), TotalFailed = countif(ResultType != 0) by UserPrincipalName, IPAddress) on $left.Client_IPAddress == $right.IPAddress, $left.UserId == $right.UserPrincipalName
// Filter only on IPs with low successrate 
| where TotalSuccess <= MaxSuccess
```

- **Normal causes:** a new computer, or Outlook being set up again. A new phone may show up too. One Microsoft page says that only the Outlook desktop program's syncs are recorded, and another also names the protocols phones use.
- **If it matches the attacker:** assume they have a copy of the whole mailbox.

### Step 4: Find mail that was sent to others

The four queries in this step are for Defender XDR.

#### Attachments the account sent, and which devices have them

```kql
let CompromisedMailbox = "test@test.com";
let SearchWindow = 48h; //Customizable h = hours, d = days
EmailEvents
| where Timestamp > ago(SearchWindow)
| where SenderFromAddress == CompromisedMailbox
| where AttachmentCount > 0
| join kind=leftouter EmailAttachmentInfo on NetworkMessageId
| project
     Timestamp,
     NetworkMessageId,
     SenderFromAddress,
     RecipientEmailAddress,
     Subject,
     ThreatTypes,
     SHA256
| join kind=leftouter DeviceFileEvents on SHA256
| summarize
     EmailReciepients = make_set(RecipientEmailAddress),
     Subject= make_set(Subject),
     FileOnDevices = make_set(DeviceName)
     by SHA256, NetworkMessageId
| extend
     TotalReciepients = array_length(EmailReciepients),
     DeviceWithFileInteraction = array_length(FileOnDevices)
```

- **Ignore rows with an empty `SHA256`:** Microsoft doesn't fill in this value for every attachment. An empty one matches every other file with an empty one, so the devices listed in that row have nothing to do with the message.

#### Similar messages

Defender gives messages with similar content the same `EmailClusterId`, even if the sender or a few words differ. Copy it from one bad message to find the rest:

```kql
let MaliciousEmailCluseriId = "3163234347533"; // Input the EmailClusterId here
EmailEvents
| where EmailClusterId == MaliciousEmailCluseriId
```

#### Clicks that Safe Links blocked

```kql
UrlClickEvents
| where ActionType == 'ClickBlocked'
// Only filter on Safe Links actions from mail
| where Workload == 'Email'
// join the email events
| join kind=leftouter (EmailEvents | project NetworkMessageId, Subject, SenderFromAddress) on NetworkMessageId
| project Timestamp, AccountUpn, Product = Workload, Url, ThreatTypes, Subject, SenderFromAddress, UrlChain
```

- **Next:** look for the same address with other values of `ActionType`, because some people may have clicked before it was blocked.

#### Campaigns from rarely seen domains

This groups messages with links from domains that sent you 20 messages or fewer:

```kql
let RareDomainThreshold = 20;
let TotalSenderThreshold = 1;
let RareDomains = EmailEvents
| summarize TotalDomainMails = count() by SenderFromDomain
| where TotalDomainMails <= RareDomainThreshold
| project SenderFromDomain;
EmailEvents
| where EmailDirection == "Inbound"
| where SenderFromDomain in (RareDomains)
| where isnotempty(EmailClusterId)
| join kind=inner EmailUrlInfo on NetworkMessageId
| summarize Subjects = make_set(Subject), Senders = make_set(SenderFromAddress) by EmailClusterId
| extend TotalSenders = array_length(Senders)
| where TotalSenders >= TotalSenderThreshold
```

- **Adjust it:** the two numbers at the top depend on how much mail you get. Raise `TotalSenderThreshold` to see only campaigns that use several senders.

### Step 5: Check files and hidden connections

#### Many files uploaded through OneDrive from a rare address

Sentinel. It needs both the sign-in logs and the Defender for Cloud Apps data:

```kql
let Threshold = 1500; // Change depeding on org needs.
let TimeFrame = 10m;
let EntraUserIPInfo = SigninLogs
    // Filter only successful logins
    | where ResultType == 0
    | summarize IPEventCount = count() by IPAddress, UserId
    | where IPEventCount < 500;
CloudAppEvents
| where ActionType == "FileSyncUploadedFull"
| extend BaseFolder = split(parse_url(ObjectName).Path, "/")[3]
| summarize TotalEvents = count(), BaseFolders = make_set(BaseFolder, 25) by bin(TimeGenerated, TimeFrame), AccountId, AccountDisplayName, DeviceType, OSPlatform, IPAddress
| where TotalEvents >= Threshold
// Filter if the activity happens in combination with a rare IP
| join kind=inner EntraUserIPInfo on $left.AccountId == $right.UserId
| project TimeGenerated, TotalEvents, BaseFolders,  AccountId, AccountDisplayName, DeviceType, OSPlatform, IPAddress, IPEventCount
```

- **Normal causes:** a new computer or a home connection the person has just started using.
- **Adjust it:** 1,500 files in 10 minutes is only a starting point.

#### Actions through an anonymous proxy

Defender XDR:

```kql
CloudAppEvents
| where IsAnonymousProxy == 1
| extend UserId = tostring(parse_json(RawEventData).UserId)
| summarize
     TotalActivities = count(),
     ActionsPerformed = make_set(ActionType),
     OSUsed = make_set(OSPlatform),
     IPsUsed = make_set(IPAddress)
     by AccountId, UserId
| project AccountId, UserId, TotalActivities, ActionsPerformed, OSUsed, IPsUsed
| sort by TotalActivities
```

- **Normal causes:** iCloud Private Relay on Apple devices, and privacy VPNs.

### Step 6: Check apps that can read mail

An app keeps its access after a password reset, so attackers like to add one.

**Apps with a mail permission** (Defender XDR):

```kql
OAuthAppInfo
| where Permissions has "Mail."
| summarize arg_max(Timestamp, *) by OAuthAppId
| mv-expand Permissions
| extend PermissionValue = tostring(Permissions.PermissionValue), InUse = tobool(Permissions.InUse), PrivilegeLevel = tostring(Permissions.PrivilegeLevel)
| where PermissionValue startswith "Mail."
| summarize TotalMailPermissions = dcount(PermissionValue), Permissions = make_set(PermissionValue) by OAuthAppId, AppName, AppOrigin
```

**Outside apps that most people agreed to** (Defender XDR):

```kql
let PrivilegeLevelInput = pack_array('Medium', 'High');
OAuthAppInfo
| where AppOrigin == "External"
| where ConsentedUsersCount > 0
| summarize arg_max(Timestamp, *) by OAuthAppId
| where PrivilegeLevel in (PrivilegeLevelInput)
| extend PublisherName = tostring(VerifiedPublisher.displayName), DateAdded = todatetime(VerifiedPublisher.addedDateTime)
| project AppName, OAuthAppId, ServicePrincipalId, AddedOnTime, PublisherName, AppOwnerTenantId, ConsentedUsersCount
| top 10 by ConsentedUsersCount
```

**Mail permissions given recently, and by whom** (Sentinel):

```kql
AuditLogs
| where Category == "ApplicationManagement"
| where ActivityDisplayName in ("Add delegated permission grant", "Add app role assignment to service principal")
| mv-expand TargetResources
| where TargetResources.displayName == "Microsoft Graph"
| mv-expand TargetResources.modifiedProperties
| extend InitiatedByUserPrincipalName = tostring(InitiatedBy.user.userPrincipalName)
| extend AddedPermission = replace_string(tostring(TargetResources_modifiedProperties.newValue),'"','')
| extend IP = tostring(todynamic(InitiatedBy).user.ipAddress)
| extend ServicePrincipalAppId = iff(OperationName == "Add delegated permission grant", replace_string(tostring(todynamic(TargetResources).modifiedProperties[2].newValue),'"','') , replace_string(tostring(todynamic(TargetResources).modifiedProperties[5].newValue),'"',''))
| where AddedPermission has_all ("Mail", ".")
| summarize Permissions = make_set(AddedPermission) by ServicePrincipalAppId, IP, InitiatedByUserPrincipalName
| extend TotalPermissions = array_length(Permissions)
| project TotalPermissions, ServicePrincipalAppId, InitiatedByUserPrincipalName, IP, Permissions
| sort by TotalPermissions
```

- **Look for:** apps added on or after the first bad sign-in, apps with no verified publisher, and `Mail.ReadWrite` or `Mail.Send` on an app that has no reason to use mail.

### Step 7: Shut the attacker out

Agree on these with whoever leads the incident. Microsoft recommends this order:

1. Disable the account until you've finished looking into it.
2. Revoke its sessions.
3. Remove MFA methods and devices that the person doesn't recognize.
4. Remove apps that shouldn't have access.
5. Remove admin roles that the person shouldn't have.
6. Remove forwarding and inbox rules that the person didn't make.

Then reset the password and turn the account back on. Warn the people who got mail from it. If the attacker could read personal data, ask your privacy or legal team whether you have to report it.

## Verification

- You know when the attacker first and last got in, and from which addresses
- You can list the messages and folders they could have read, with "all of the folder" for every sync
- `Get-InboxRule` and `Get-Mailbox` show no rule or forwarding the person doesn't recognize
- No new sign-ins or actions come from the attacker's addresses after step 7

## References

- [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules), the source of the queries
- [Bert-Jan's article on the unified audit log](https://kqlquery.com/posts/ual/)
- [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)
- [Respond to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account)
- [Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities)
- [What UserKey means in the audit log](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)
- [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
- [Review of the Summer 2023 Exchange Online intrusion (CISA)](https://www.cisa.gov/resources-tools/resources/CSRB-Review-Summer-2023-MEO-Intrusion)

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
