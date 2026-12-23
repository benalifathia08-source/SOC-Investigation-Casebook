# Case 04: Public website taken over

| | |
|---|---|
| **Alert** | Web server process starts a command prompt and an unknown program |
| **Severity** | Critical: the attacker runs commands on a public server |
| **Verdict** | True positive |
| **Status** | Escalated to L2 / incident response |
| **Data source** | Splunk BOTS v1: Sysmon, web traffic, FortiGate, Suricata |
| **Event date** | 2016-08-10, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
After logging in with the guessed password ([case 03](../03-password-guessing/CASE.md)), the attacker uploaded a web shell and a backdoor to the web server
`we1149srv`, ran commands for about 25 minutes and brought in an image, probably to replace the website's front picture. Isolate the server.

## Timeline
| Time | Event | Source |
|---|---|---|
| 21:48:05 | Admin login from 40.80.148[.]42 | Web traffic |
| 21:50:31 | Hidden PHP code uploaded through the extension installer | Web traffic |
| 21:52:47 | `3791.exe` and `agent.php` uploaded with a file manager extension | Web traffic, Suricata |
| 21:55:22 | Web server starts `cmd.exe`; first command from the shell | Sysmon |
| 21:56:18 | `3791.exe` runs | Sysmon |
| 21:56:19 | It connects to 23.22.63[.]114 on port 3791 | Sysmon |
| 21:58:23 | Commands to list users, shares and connections begin | Sysmon |
| 22:06:21, 22:13:46 | Server downloads an image from `prankglassinebracket.jumpingcrab[.]com:1337` | Web traffic |
| 22:20:33 | Image renamed to `imnotbatman.jpg` | Sysmon |

## Evidence
**1. What was uploaded?**
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST "3791.exe"
| table _time src_ip uri_path status
```
The upload comes from 40.80.148[.]42, the scanner of case 02.

**2. What did the web server start?**
```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1 Computer="we1149srv*"
  (Image="*3791.exe" OR ParentImage="*3791.exe" OR ParentCommandLine="*3791.exe*" OR
  CommandLine="*imnotbatman*" OR CommandLine="*3791.exe*")
| table _time User ParentImage CommandLine | sort _time
```
`php-cgi.exe` starts `cmd.exe`, which starts the backdoor. A web server has no normal reason to do this.
SHA-256 `EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D`

![Processes started from the web server](../../docs/screenshots/04-website-compromise.jpg)

**3. Where does the server connect?** A web server should receive connections, not open them.
```spl
index=botsv1 sourcetype=fgt_traffic srcip=192.168.250.70 dstip=23.22.63.114
| stats count sum(sentbyte) as sent sum(rcvdbyte) as received by dstport action
```
Port 3791 is the backdoor. Port 1337 is the image download.

**4. The image**
```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70 dest_ip=23.22.63.114
| table _time site uri_path status
```
`/poisonivy-is-coming-for-you-batman.jpeg`. FortiGate rated the site as malicious but let it pass.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1505.003 Web Shell | `agent.php`, called 194 times |
| T1059.003 Windows Command Shell | Commands through `cmd.exe` |
| T1105 Ingress Tool Transfer | Backdoor and image brought in |
| T1571 Non-Standard Port | Connections to ports 3791 and 1337 |
| T1033, T1049, T1135 Discovery | `whoami`, `net use`, `net view` |
| T1491.002 External Defacement | Probable aim, see limits |

## Verdict and reasoning
A confirmed takeover. Three separate log sources each show one part of it: the upload (web traffic), the process start (Sysmon) and
the outgoing connection (Sysmon and FortiGate).

**Limits**
- The logs show the image being downloaded and renamed, but no visitor loading it. The changed front page is likely, not proven.
- The server moved a file `1.jpeg` and gave it the new name. That this is the downloaded image is likely, but no log links the two names.
- No new accounts, services or cleared logs were found. That does not prove there are none.
- Firewall times are minutes later than Sysmon times, because the firewall writes a line when a connection *ends*.

## Containment and escalation
1. Take the server off the network, but keep it on so that memory can be saved.
2. Block 23.22.63[.]114, 40.80.148[.]42 and the domain. Search all other machines for them and for the file hash.
3. Rebuild from a clean backup. Deleting the known files is not enough.
4. Change every password stored on the server, including the database password.

## Lesson
Two simple alerts would have caught this early: "web server process starts a command prompt" and "web server opens a connection to the internet".

Built from this ticket: [alert A1](../../docs/ALERTS.md#a1-web-server-starts-a-command-shell).
