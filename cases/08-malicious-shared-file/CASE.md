# Case 08: Malicious "birthday pictures" in OneDrive

| | |
|---|---|
| **Alert** | Antivirus finds `Backdoor.PsEmpire` in a user's OneDrive folder |
| **Severity** | Critical: the file ran on three computers, two were remotely controlled |
| **Verdict** | True positive |
| **Status** | Escalated to L2 / incident response |
| **Data source** | Splunk BOTS v3: Microsoft 365 audit log, email trace, Symantec, Windows and Sysmon logs |
| **Event date** | 2018-08-20, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
The antivirus deleted the file on one computer, so the alert looks solved. It was not: the original stayed online, and the stolen account of case 07 sent
a link to the whole company. Three colleagues opened it. On `FYODOR-L` the attacker became administrator and scanned the server network.

## Timeline
| Time | Event | Source |
|---|---|---|
| 09:55:12 | First try: email with an infected Excel file, removed by the mail filter | Email trace |
| 09:57:33 | `BRUCE BIRTHDAY HAPPY HOUR PICS.lnk` uploaded from Hong Kong | Microsoft 365 |
| 09:58:02 | Link created that works without signing in | Microsoft 365 |
| 09:58:21 | Antivirus deletes the synchronised copy on `BGIST-L` | Symantec |
| 09:58:40 | "Wild Birthday Extravaganza!!!" sent to the all-hands list | Email trace |
| 09:59:48 to 10:01:41 | Hidden PowerShell starts on `BSTOLL-L`, `ABUNGST-L`, `FYODOR-L` | Windows log |
| 10:07:05 | `FYODOR-L`: Windows approval prompt bypassed with `fodhelper.exe` | Sysmon |
| 10:08:17 | New account `svcvnc`, made administrator 18 seconds later | Windows log |
| 10:09:44 | Scheduled task `Updater` runs PowerShell as SYSTEM | Sysmon |
| 10:43:10 | `hdoor.exe` starts scanning 192.168.9.1 to 192.168.9.50 | Sysmon |

## Evidence
**1. Where did the file come from?**
```spl
index=botsv3 sourcetype=ms:o365:management Workload=OneDrive SourceFileName="*.lnk"
| stats count dc(ClientIP) as addresses min(_time) as first max(_time) as last
  by Operation UserId
| sort first | convert ctime(first) ctime(last)
```
Uploaded by the stolen account, then opened 11 times through the open link. A `.lnk` is a shortcut that can start a program, not a picture.

**2. Who ran it?**
```spl
index=botsv3 sourcetype=wineventlog:security EventCode=4688 "-noP -sta -w 1 -enc"
| table _time host Creator_Process_Name | sort _time
```
Three computers. The options hide the window and the content (`-w 1`, `-enc`). The parent is the browser's download helper, so it was opened from a download.

**3. Who is under remote control?**
```spl
index=botsv3 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=3 DestinationIp=45.77.53.176
| stats count min(_time) as first max(_time) as last by Computer Image DestinationPort
| convert ctime(first) ctime(last)
```
`FYODOR-L` and `ABUNGST-L` call the attacker's server again and again for two hours. `BSTOLL-L` does not appear,
although the file was opened there a second time at 11:28:40.

**4. What did the attacker do on FYODOR-L?**
```spl
index=botsv3 host=FYODOR-L sourcetype=wineventlog:security EventCode=4688
  (New_Process_Name="*fodhelper.exe" OR New_Process_Name="*net.exe" OR
  New_Process_Name="*schtasks.exe" OR New_Process_Name="*whoami.exe")
| rex mode=sed field=Process_Command_Line "s/(user \/add \S+) \S+/\1 (hidden)/"
| eval command=substr(Process_Command_Line,1,110) | table _time command | sort _time
```

![Attacker commands on FYODOR-L](../../docs/screenshots/08-malicious-shared-file.jpg)

**5. What did the task run, and what was scanned?**
```spl
index=botsv3 host=FYODOR-L
  sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  (CommandLine="*TN Updater*" OR Image="*hdoor.exe")
| table _time ParentImage CommandLine | sort _time
```
The task reads hidden code from the registry value `HKLM\Software\Microsoft\Network\debug` and runs it every day as SYSTEM.
`hdoor.exe` gets the address range 192.168.9.1 to 192.168.9.50, the network of the servers.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1534 Internal Spearphishing | Sent from a colleague's real account |
| T1204.002 User Execution: Malicious File | Three people opened the shortcut |
| T1059.001 PowerShell | Hidden, encoded commands |
| T1071.001 Web Protocols | Control traffic on port 443 |
| T1548.002 Bypass User Account Control | `fodhelper.exe` |
| T1136.001 Create Account: Local Account | `svcvnc` |
| T1053.005 Scheduled Task | `Updater` |
| T1112 Modify Registry | Code stored in the registry and read by the task |
| T1046 Network Service Discovery | `hdoor.exe` scan |

## Verdict and reasoning
Confirmed. The antivirus name, the encoded PowerShell and the regular calls to one server fit PowerShell Empire, a public remote-control tool.

**Limits**
- `BSTOLL-L` started the PowerShell command but shows no contact with the attacker's server. It may have failed. Treat the computer as infected until checked.
- No login with `svcvnc` was found.
- The task `Updater` was deleted at 10:16:53. The account was not seen being deleted.

## Containment and escalation
1. Isolate the three computers. Block 45.77.53[.]176.
2. Delete the file and its open link in OneDrive, and remove the email from all mailboxes.
3. Remove `svcvnc`, then rebuild the computers. Reset the passwords of all three users.
4. Escalate at once: the scan reached the servers ([case 12](../12-linux-server/CASE.md)).

## Lesson
"Cleaned by deletion" closes the alert for one computer, not the incident. Always ask where the file came from and who else has it.
