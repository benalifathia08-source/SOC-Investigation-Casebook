# Alerts

Four Splunk alerts that come from the tickets. Each one looks for a *behaviour*, not for the address or file name of one attacker,
so it can also catch the next attack of the same kind.

| | Alert | From | Would have fired | What was still to come |
|---|---|---|---|---|
| A1 | Web server starts a command shell | [Case 04](../cases/04-website-compromise/CASE.md) | 22:00, first shell 21:55:22 | Image download at 22:06:21 |
| A2 | Windows recovery is being removed | [Case 05](../cases/05-ransomware/CASE.md) | 16:55, first command 16:49:23 | Files encrypted from 17:04:31 |
| A3 | One machine contacts hundreds of addresses | [Case 06](../cases/06-firewall-traffic/CASE.md) | 16:55, first burst 16:52 (firewall time) | Second burst at 17:18 |
| A4 | New Linux account with root rights | [Case 12](../cases/12-linux-server/CASE.md) | 11:30, account made 11:24:44 | Second remote shell at 11:34:01 |

An alert only helps if somebody acts on it. The last column shows the time that was available, not damage that was prevented.

## How they run
| Setting | Value | Why |
|---|---|---|
| Schedule | Every 5 minutes | Fast enough for these attacks, light for a small server |
| Time range | From 7 to 2 minutes ago | Exactly 5 minutes, without gaps or overlap. Logs get 2 minutes to arrive |
| Trigger | One alert per result line | Two infected machines give two alerts |
| Repeat | Silent for 1 hour for the same machine (A3: and port, A4: and account) | One attack should not fill the list |
| Severity | Critical for A1, A2 and A4, high for A3 | A3 can have harmless causes |
| State | Installed switched **off** | The training data is old, so there is nothing to watch until you point them at live logs |

The searches live in [`savedsearches.conf`](../splunk/soc_casebook/default/savedsearches.conf). The indexes are set in one place, in
[`macros.conf`](../splunk/soc_casebook/default/macros.conf).
To switch one on:
1. Open *Settings > Searches, reports, and alerts*.
2. Choose the app *SOC casebook settings* and the owner *All*. With another owner the list is empty.
3. Next to the alert, choose *Edit > Enable*.

## A1: Web server starts a command shell
```spl
`casebook_data` sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1
  ParentImage IN ("*\\w3wp.exe", "*\\php-cgi.exe", "*\\php.exe", "*\\httpd.exe",
  "*\\nginx.exe", "*\\tomcat*.exe")
  Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe", "*\\wscript.exe",
  "*\\cscript.exe")
| stats count as starts min(_time) as first max(_time) as last
  values(ParentImage) as web_process values(CommandLine) as commands by Computer
| eval commands=mvindex(commands,0,4)
| convert ctime(first) ctime(last)
```
- **Why:** a web server answers requests. It has almost no reason to open a command prompt.
- **ATT&CK:** T1505.003 Web Shell, T1059 Command and Scripting Interpreter
- **Result:** 1 server, 17 shell starts. The other 1,053 shell starts in the data are ignored.
- **Possible false alarms:** web applications that call system tools on purpose. Exclude the exact command, not the whole server.
- **Does not see:** Linux web servers, Java programs started as `java.exe`, or a web shell that never opens a command prompt.
- **First step:** read the commands, then look for new files in the web folder.

## A2: Windows recovery is being removed
```spl
`casebook_data` sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
  EventCode=1
  CommandLine IN ("*vssadmin*delete*shadows*", "*wmic*shadowcopy*delete*",
  "*wbadmin*delete*catalog*", "*bcdedit*recoveryenabled*no*",
  "*bcdedit*bootstatuspolicy*ignoreallfailures*")
| stats count as commands min(_time) as first max(_time) as last
  values(User) as user values(ParentImage) as started_by
  values(CommandLine) as command by Computer
| convert ctime(first) ctime(last)
```
- **Why:** ransomware removes the backup copies so that the victim has to pay. Users never do this.
- **ATT&CK:** T1490 Inhibit System Recovery
- **Result:** 1 computer, 4 commands within 2 seconds. 476 harmless `wmic` commands in the data are ignored.
- **Possible false alarms:** backup software and administrators who clean up disk space.
- **Does not see:** the same action done through PowerShell or directly through Windows, without these commands.
- **First step:** isolate the computer at once, then ask questions. Minutes matter.

## A3: One machine contacts hundreds of addresses
```spl
`casebook_data` sourcetype=fgt_traffic
  (srcip=10.0.0.0/8 OR srcip=172.16.0.0/12 OR srcip=192.168.0.0/16)
| bin _time span=1m
| stats dc(dstip) as addresses values(action) as action
  by _time srcip dstport proto
| where addresses>=300
| stats max(addresses) as most_per_minute min(_time) as first_minute
  values(action) as action by srcip dstport proto
| convert ctime(first_minute)
```
- **Why:** no person opens 300 connections to different addresses in a minute.
- **ATT&CK:** T1571 Non-Standard Port, T1046 Network Service Discovery (if the targets are scanned)
- **Result:** 1 workstation, 9,772 addresses in its busiest minute.
- **Why 300:** the next highest value in this log is 197, name lookups on port 137 from the same workstation. In the web traffic of BOTS v3 the highest is 116.
  300 is above both and far below the attack. In a real network, measure two normal weeks first.
- **Possible false alarms:** vulnerability scanners, file sharing, busy DNS or mail servers.
- **Does not see:** slow scans, or many ports on one address.
- **First step:** find out which program sends the traffic. If the firewall log is all you have, isolate first.

## A4: New Linux account with root rights
```spl
`casebook_data` sourcetype IN (syslog, linux_secure) useradd "new user"
| rex "new user: name=(?<account>[^,]+), UID=(?<uid>\d+)"
| where uid=0
| stats min(_time) as first by host account uid
| convert ctime(first)
```
- **Why:** only `root` should have user ID 0. A second one is a hidden administrator.
- **ATT&CK:** T1136.001 Create Account: Local Account
- **Result:** 1 account, `tomcat7`. The 12 normal new accounts in the data are ignored.
- **Possible false alarms:** almost none.
- **Does not see:** an existing account changed to ID 0, or a line written directly into `/etc/passwd`. A daily check of that file covers both.
- **First step:** treat the server as fully taken over. Whoever made this account was already root.

## How they were tested
1. **All data.** Each search ran over both data sets, 2.9 million events. Each returned exactly one line, the attack.
2. **The right five minutes.** Each search ran on the time window of its first hit and on the window before. It found the attack in the first and nothing in the second.
3. **Live, with the real schedule.** The attack events and normal activity around them were copied into a temporary index with the current date, and the
   alerts were switched on without changing a search or the schedule. Only the index name in `macros.conf` was different.
   Among 38,444 firewall lines, 387 Windows program starts and 9 new Linux accounts, 32 scheduled runs gave **4 alerts, one per attack**.
   Five repeats were held back by the one-hour silence. The temporary index was then deleted.

![The four alerts in Splunk's list of triggered alerts](screenshots/alerts-fired.jpg)

## Limits
- The data holds mostly attacks and few normal days, so a real false alarm rate **cannot** be given.
- Each alert was tested on one attack, the one it was built from. A different attacker may work differently.
- A1 and A2 need Sysmon with process logging on every Windows machine.
