# Case 03: Password guessing on the website admin page

| | |
|---|---|
| **Alert** | Hundreds of login attempts on the Joomla admin page |
| **Severity** | High: the password was found and used |
| **Verdict** | True positive, successful |
| **Status** | Escalated to L2 |
| **Data source** | Splunk BOTS v1: web traffic |
| **Event date** | 2016-08-10, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run. The password is hidden on purpose.

## Summary
A script at 23.22.63[.]114 tried 412 passwords for the user `admin` in 90 seconds. 92 seconds after the script
found the right one, another address used the same password from a normal browser. The website admin account must be treated as stolen.

## Timeline
| Time | Event | Source |
|---|---|---|
| 21:45:21 | First guess | Web traffic |
| 21:46:33 | The correct password is tried by the script | Web traffic |
| 21:46:51 | Last guess | Web traffic |
| 21:48:05 | 40.80.148[.]42 sends the same password from a browser | Web traffic |

## Evidence
**1. Who sends passwords to the admin page?**
```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=192.168.250.70
  uri_path="/joomla/administrator/index.php"
| rex field=form_data "passwd=(?<pw>[^&]+)" | where isnotnull(pw)
| stats count dc(pw) as passwords min(_time) as first max(_time) as last
  values(http_user_agent) as agent by src_ip
| convert ctime(first) ctime(last)
```
23.22.63[.]114: 412 attempts, 412 different passwords, browser name `Python-urllib/2.7`. That is a script with a word list.
40.80.148[.]42: one attempt, normal browser.

![Password attempts per source address](../../docs/screenshots/03-password-guessing.jpg)

**2. Which password was found?** The server answers `303` to every attempt, so the answer code does not show success.
A password that a second person uses later does.
```spl
index=botsv1 sourcetype=stream:http http_method=POST dest_ip=192.168.250.70
  uri_path="/joomla/administrator/index.php"
| rex field=form_data "passwd=(?<pw>[^&]+)" | where isnotnull(pw)
| stats count dc(src_ip) as addresses min(_time) as first max(_time) as last by pw
| where addresses>1
| eval pw="(hidden)", gap=round(last-first,1)
| convert ctime(first) ctime(last)
```
Exactly one password was sent by both addresses, 92 seconds apart.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1110.001 Brute Force: Password Guessing | Many passwords, one account |
| T1078 Valid Accounts | The found password was then used |

## Verdict and reasoning
A real and successful attack. The second address is the scanner from [case 02](../02-web-scan/CASE.md), and it installs files on the website two
minutes later ([case 04](../04-website-compromise/CASE.md)), which only a logged-in admin can do. That is the best proof that the login worked.

**Limits:** the website's own login log is not in the data. That both addresses belong to one attacker is a strong conclusion, not a recorded fact.

## Containment and escalation
1. Reset the admin password and end all admin sessions.
2. Escalate now: check what the account did after 21:48:05.
3. Lock the account after a few wrong passwords, add a second factor, and allow the admin page only from the office network.

## Lesson
When the answer code is the same for right and wrong passwords, look for what happens after the guessing stops.
