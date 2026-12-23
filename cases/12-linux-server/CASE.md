# Case 12: Linux web server taken over from inside

| | |
|---|---|
| **Alert** | New account with root rights (`UID=0`) on the Linux server `hoth` |
| **Severity** | Critical: attacker has full control of a server |
| **Verdict** | True positive |
| **Status** | Escalated to L2 / incident response |
| **Data source** | Splunk BOTS v3: osquery, syslog, web traffic, Cisco ASA, Sysmon |
| **Event date** | 2018-08-20, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run. Passwords are hidden.

## Summary
From the infected computer `FYODOR-L` ([case 08](../08-malicious-shared-file/CASE.md)), the attacker used a weakness in a web application on `hoth`
(192.168.9.30) to run commands, became root with a second weakness, and left three ways to come back.

## Timeline
| Time | Event | Source |
|---|---|---|
| 11:05:43 | First command, `whoami`, sent inside a web form | Web traffic |
| 11:07:04 | Tries to add user `tomcat7`, no sign that it worked | Web traffic |
| 11:08:37 | Exploit code sent as text and saved in `/tmp/colonel` | Web traffic, osquery |
| 11:13:57 | The server opens a remote shell to 45.77.53[.]176, port 8088 | Web traffic, ASA |
| 11:15 to 11:17 | Exploit compiled and run, a root shell appears | osquery |
| 11:24:44 | Account `tomcat7` created with `UID=0` | Syslog |
| 11:25:53 | Start-up file changed so that the account comes back | osquery |
| 11:27:53 | `netcat` waits on port 1337 and gives a root shell | osquery |
| 11:29:21 | First remote shell ends, 1,140,885 bytes transferred | ASA |
| 11:34:01 | Second remote shell | Web traffic, ASA |

## Evidence
**1. The alert**
```spl
index=botsv3 host=hoth sourcetype=syslog "new user"
| table _time _raw
```
`name=tomcat7, UID=0`. The name looks like a normal service account, but UID 0 means root.

**2. How did the attacker get in?**
```spl
index=botsv3 sourcetype=stream:http uri_path="*saveGangster.action" http_method=POST
| rex field=form_data "#cmd='(?<command>[^']*)"
| rex mode=sed field=command "s/-p \S+/-p (hidden)/"
| eval command=substr(command,1,70)
| table _time src_ip http_user_agent command
| sort _time
```
17 requests with a command inside the form. The page and the format match the public exploit for Apache Struts, CVE-2017-9791.

![Commands sent through the web form](../../docs/screenshots/12-linux-server.jpg)

**3. From which computer?** The source 192.168.8.103 is `FYODOR-L`:
```spl
index=botsv3 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1 Computer="FYODOR-L*" CommandLine="*192.168.9.30:8080*"
| stats count min(_time) as first max(_time) as last by Image
| convert ctime(first) ctime(last)
```
The program is called `iexeplorer.exe`, almost like the browser.

**4. Did the attacker become root?**
```spl
index=botsv3 host=hoth sourcetype=osquery:results
  name="pack_process-monitoring_proc_events"
  (columns.cmdline="*colonel*" OR columns.cmdline="*\"1337\"*" OR
  columns.cmdline="*loot*" OR columns.cmdline="\"/bin/bash\"")
  earliest="08/20/2018:11:05:00" latest="08/20/2018:11:30:00"
| eval command=substr('columns.cmdline',1,90)
| table _time columns.uid command
| sort _time
```
`./colonelnew` runs as user 111 (the web application). In the same minute a shell runs as user 0 (root). Decoded, the code calls itself an
"Ubuntu 16.04.4 kernel priv esc" and matches the public exploit for CVE-2017-16995.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1190 Exploit Public-Facing Application | Commands through the web form. The server was attacked from inside, but the method is the same |
| T1059.004 Unix Shell | Commands and remote shells |
| T1027.004 Compile After Delivery | Code sent as text and compiled on the server |
| T1068 Exploitation for Privilege Escalation | From user 111 to root |
| T1136.001 Create Account: Local Account | `tomcat7` with `UID=0` |

## Verdict and reasoning
Confirmed. The web traffic and the process log on the server show the same commands. The firewall confirms the connection that followed.

**Limits**
- About 1.1 MB left or entered through the remote shell, and a file `/tmp/loot.txt` was read. Its content is not in the logs. Assume that data was stolen.
- The version of the web application is not visible, so both CVE numbers rest on matching the attack, not the software.
- osquery reports up to about a minute late. Web and firewall times are more exact.

## Containment and escalation
1. Isolate `hoth` and `FYODOR-L` together. Block 45.77.53[.]176.
2. Save memory and `/tmp` before switching anything off.
3. Rebuild the server. Three back doors are known: the account, the start-up file and port 1337. There may be more.
4. Update the web application and the kernel. Change the passwords stored on the server.
5. Stop servers from opening connections to the internet, and workstations from reaching server ports they do not need.

## Lesson
A simple daily check finds this: only `root` should have UID 0.

Built from this ticket: [alert A4](../../docs/ALERTS.md#a4-new-linux-account-with-root-rights).
