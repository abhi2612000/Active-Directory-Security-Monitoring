# Active Directory security monitoring

**Windows Server 2022 · Active Directory Domain Services · Group Policy · PowerShell · VirtualBox**

I built a Windows domain and tested whether its Security log could explain a failed network sign-in followed by a successful retry. On DC01, four records captured **two attempts, 58 seconds apart**. The credential validation records explained why the first attempt failed.

## Lab design

| Component | Role |
|---|---|
| DC01 | Windows Server 2022 domain controller and DNS server for `corp.lab` |
| Domain network | VirtualBox NAT Network, DC01 at `192.168.10.10/24` |
| Test connection | VirtualBox host-only network from `192.168.56.1` to `192.168.56.101` on TCP 445 |
| Client | Standalone Windows 11 Home laptop using explicit domain credentials |

I used the physical host to keep the lab within an 8 GB RAM budget. The test covered SMB authentication. The client stayed outside the domain, so this exercise did not test client Group Policy application or interactive domain sign-in.

## 1. Establish the account and group membership

I organized users into Security, IT, HR, Sales and Finance organizational units. I created a global security group for each team and queried Active Directory to verify the group scope and category.

![PowerShell lists the five global security groups](evidence/groups.png)

I added `CORP\abhi.pasula` from the Security OU to `SOC-Team`. Event **4728** identifies both the member and the destination group. This record establishes a membership change. The OU path alone would only tell me where the account was stored.

![Event 4728 records the addition to SOC-Team](evidence/membership.png)

## 2. Configure and verify auditing

I linked the security audit policy to the Domain Controllers OU and enabled success and failure auditing for logons.

![Group Policy Management shows the enabled link on Domain Controllers](evidence/policy.png)

![Audit Logon configured for both success and failure](evidence/auditing.png)

I also enabled process creation auditing and command-line capture. As a separate check, I inspected event **4688** on December 23. It recorded the Edge updater executable, its command line and its parent process, svchost.exe. This earlier record verifies the logging configuration and falls outside the sign-in timeline.

![Process creation event with parent executable and command line](evidence/process.png)

## 3. Test the network path and credentials

From the laptop I verified connectivity to DC01. The TCP test showed the source address I expected to find in the Security log.

![TCP 445 reachable from the host-only address](evidence/network.png)

I used an incorrect lab password once and then retried with the correct password. The asterisk prompted for credentials without including a password in the command.

```cmd
net use \\192.168.56.101\IPC$ /user:CORP\abhi.pasula *
```

![Client confirms the IPC$ connection succeeded](evidence/session.png)

## 4. Correlate the Security events

**December 28, 2026 · DC01 local time**

| Time | Logon record | Credential validation | Interpretation |
|---|---|---|---|
| 19:41:03 | 4625 · Type 3 | 4776 · 0xC000006A | Incorrect password |
| 19:42:01 | 4624 · Type 3 | 4776 · 0x0 | Credentials accepted and session created |

I matched the username, workstation and timestamp across each pair. Events 4625 and 4624 also showed the same source IP. I counted each pair once because credential validation and logon describe different stages of the same attempt.

### Failed attempt

Event 4625 gave a generic failure status of `0xC000006D`. Its substatus `0xC000006A` matched the validation error in 4776 and identified the incorrect password.

![4625 shows type 3, the source IP and the failure substatus](evidence/failed.png)

![4776 confirms the bad password at the same second](evidence/rejected.png)

### Successful retry

Event 4624 recorded a network logon for the same account. The **New Logon ID** was `0x21D5CB`. I would use this value to trace the session on DC01. The Subject Logon ID of `0x0` belongs to a different field.

![4624 shows the new session and client address](evidence/success.png)

![Detailed authentication fields identify NTLMv2](evidence/protocol.png)

![4776 shows successful validation with code 0x0](evidence/validated.png)

## 5. Investigation outcome

**Closed as an authorized test.** I initiated both attempts from the known laptop and verified that the recorded source and timing matched my actions. A successful retry alone would be insufficient to close a real alert. I would confirm the activity with the user, check for failures across other accounts and review subsequent activity on DC01.

**Open observation.** The successful event shows an elevated token. The available group listing does not establish effective administrative rights. A follow-up review would check nested memberships, delegated rights and any event 4672 with the same session ID.

## Reproduce the log review

Run this read-only query in elevated PowerShell on DC01. It filters the Security log using the named target account field, which helps exclude background computer-account logons.

```powershell
$filter = @{ LogName = 'Security'; Id = 4624,4625,4776 }
Get-WinEvent -FilterHashtable $filter |
    Where-Object {
        $fields = ([xml]$_.ToXml()).Event.EventData.Data
        $fields | Where-Object {
            $_.Name -eq 'TargetUserName' -and $_.'#text' -eq 'abhi.pasula'
        }
    } |
    Select-Object -First 10 TimeCreated, Id, Message |
    Format-List
```

*Evidence handling — Screenshots are excerpts from the lab. Gray bars mask the physical workstation name and account SID. The lab username and private IP addresses remain visible for correlation.*
