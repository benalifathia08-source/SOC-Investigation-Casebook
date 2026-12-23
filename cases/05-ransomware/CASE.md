# Case 05: Ransomware from a USB stick

| | |
|---|---|
| **Alert** | "Ransomware/Cerber" network alert from a workstation |
| **Severity** | Critical: files encrypted on the workstation and on a file server |
| **Verdict** | True positive |
| **Status** | Escalated to L2 / incident response |
| **Data source** | Splunk BOTS v1: Sysmon, Windows registry and security logs, DNS, Suricata |
| **Event date** | 2016-08-24, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
The user `bob.smith` opened a Word file from a USB stick on `we8105desk`. It started a script that downloaded the Cerber ransomware.
About 21 minutes later, files on the workstation and on a shared folder of `we9041srv` were encrypted.

## Timeline
| Time | Event | Source |
|---|---|---|
| 16:42:17 | USB stick `MIRANDA_PRI` plugged in | Registry |
| 16:43:12 | Word opens `D:\Miranda_Tate_unveiled.dotm` | Sysmon |
| 16:43:21 | Word starts `cmd.exe`, which writes and runs `20429.vbs` | Sysmon |
| 16:48:12 | Lookup of `solidaritedeproximite[.]org` | DNS |
| 16:48:13 | This site answers "not found" for `/mhtr.jpg` | Web traffic |
| 16:48:14 | 92.222.104[.]182 delivers `/mhtr.jpg`, about 240 KB | Web traffic |
| 16:48:21 | Downloaded program `121214.tmp` runs | Sysmon |
| 16:49:23 | Windows backup copies deleted | Sysmon |
| 16:49:24 | First "Cerber" alert | Suricata |
| 17:04:31 | The malware starts changing the user's files on the workstation | Sysmon |
| 17:04:33 | First `.cerber` file on the server | Security log |
| 17:15:12 | Ransom page looked up | DNS |

## Evidence
**1. Was there a USB stick?**
```spl
index=botsv1 sourcetype=winregistry host=we8105desk MIRANDA_PRI
| table _time registry_type data | sort _time
```
Windows registers a storage device with this name 55 seconds before the document is opened from drive `D:`.

**2. How did it start?**
```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1 Computer="we8105desk*"
  (CommandLine="*Miranda_Tate*" OR CommandLine="*20429.vbs*" OR
  CommandLine="*121214.tmp*")
| eval parent=mvindex(split(ParentImage,"\\"),-1), command=substr(CommandLine,1,110)
| table _time parent command | sort _time
```
Word starting a command prompt that runs a script from a user folder is not normal document behaviour.

![Processes started by the document](../../docs/screenshots/05-ransomware.jpg)

**3. Where did the malware come from?**
```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.100 uri_path="/mhtr.jpg"
| table _time site dest_ip status bytes_out | sort _time
```
Two requests. The first site answers 404. One second later 92.222.104[.]182 delivers the file. **This second address is the one that matters.**
Seven seconds after that, the program `121214.tmp` runs.

**4. Was recovery blocked?**
```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1 Computer="we8105desk*"
  (CommandLine="*shadow*" OR CommandLine="*bcdedit*")
| table _time ParentImage CommandLine | sort _time
```
`vssadmin` and `wmic` delete the backup copies, `bcdedit` turns off repair at start-up. Together these are typical of ransomware.

**5. What did the network sensor say?**
```spl
index=botsv1 sourcetype=suricata event_type=alert src_ip=192.168.250.100 cerber
| stats count min(_time) as first by alert.signature alert.signature_id
| convert ctime(first)
```
This names the family: Cerber.

**6. Were files on the workstation changed?**
```spl
index=botsv1 host=we8105desk
  sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=2 Image="*osk.exe" TargetFilename="*bob.smith*"
  earliest="08/24/2016:17:00:00" latest="08/24/2016:18:00:00"
| stats count dc(TargetFilename) as files min(_time) as first max(_time) as last
  by Image
| convert ctime(first) ctime(last)
```
Yes. 1,002 files in the user's folders between 17:04:31 and 17:15:11. The program is called `osk.exe`, like the Windows on-screen
keyboard, but runs from the user's `AppData` folder.

**7. Did it reach other machines?**
```spl
index=botsv1 host=we9041srv sourcetype=wineventlog:security EventCode=5145 "*.cerber*"
  Account_Name=bob.smith
| stats count dc(Relative_Target_Name) as files min(_time) as first max(_time) as last
  by Source_Address
| convert ctime(first) ctime(last)
```
Yes. 970 different `.cerber` names on the file server, all written from the workstation with the rights of `bob.smith`.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1091 Replication Through Removable Media | Arrived on a USB stick |
| T1204.002 User Execution: Malicious File | The user opened the document |
| T1059.005 Visual Basic | `20429.vbs` |
| T1105 Ingress Tool Transfer | Program downloaded as a `.jpg` |
| T1070.004 File Deletion | The first copy deletes itself |
| T1490 Inhibit System Recovery | Backup copies deleted |
| T1036.005 Match Legitimate Resource Name or Location | Malware named `osk.exe` |
| T1486 Data Encrypted for Impact | Files renamed to `.cerber` |

## Verdict and reasoning
Confirmed ransomware. The process chain, the deleted backups, the network alert and the renamed files all agree.

**Limits**
- On the workstation, Sysmon shows that the malware changed file dates (event 2), not the encryption itself. The start and end match the server to within
  two seconds, so encryption is a safe conclusion.
- That `/mhtr.jpg` contained the program is likely from the timing. The file itself is not in the logs.
- The firewall and the web filter let the download pass, and there is no sign that files were stolen before encryption.
- Four `.cerber` names were also touched by 192.168.69[.]103 with the Administrator account. A backup or admin tool is likely. This must be confirmed.
- The logs do not show who prepared the USB stick or whether the user knew.

## Containment and escalation
1. Isolate `we8105desk` now, and take the shared folder offline.
2. Disable the account `bob.smith` until its sessions and password are reset.
3. Block 92.222.104[.]182 and the domains. Search all machines for them, the file names and the USB serial number. Keep the USB stick as evidence.
4. Restore files from an offline backup. Rebuild the workstation.

## Lesson
There were 15 minutes between the first Cerber alert (16:49:24) and the first encrypted file on the server (17:04:33).
Isolating the workstation in that time would have saved the shared files.

Built from this ticket: [alert A2](../../docs/ALERTS.md#a2-windows-recovery-is-being-removed).
