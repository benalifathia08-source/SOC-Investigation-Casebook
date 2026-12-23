# Case 02: Web server scanned for weaknesses

| | |
|---|---|
| **Alert** | Many intrusion alerts from one address against the public web server |
| **Severity** | Medium at first, raised to High: the same address later logged in ([case 04](../04-website-compromise/CASE.md)) |
| **Verdict** | True positive |
| **Status** | Escalated to L2 |
| **Data source** | Splunk BOTS v1: web traffic, Suricata, FortiGate |
| **Event date** | 2016-08-10, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
40.80.148[.]42 sent about 21,000 web requests in 46 minutes to `imreallynotbatman[.]com` (192.168.250.70), using the Acunetix vulnerability scanner.
The firewall and the intrusion sensor saw the attacks but blocked none of them.

## Timeline
| Time | Event | Source |
|---|---|---|
| 21:36:45 | First request from the scanner | Web traffic |
| 21:48:05 | The same address logs in to the admin page with a normal browser | Web traffic, case 03 |
| 22:22:27 | Last request | Web traffic |

## Evidence
**1. Who talks to the web server?**
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70
| stats count dc(uri_path) as paths min(_time) as first max(_time) as last by src_ip
| convert ctime(first) ctime(last) | sort -count
```
40.80.148[.]42 sent 20,996 requests to 1,881 different paths. No person browses like that.

![Requests per source address](../../docs/screenshots/02-web-scan.jpg)

**2. Which tool?**
```spl
index=botsv1 sourcetype=stream:http src_ip=40.80.148.42 dest_ip=192.168.250.70 acunetix
| stats count
```
20,901 of the 20,996 requests contain the name Acunetix, a commercial scanner.

**3. What did the sensor see?**
```spl
index=botsv1 sourcetype=suricata event_type=alert src_ip=40.80.148.42
  dest_ip=192.168.250.70
| stats count by alert.signature alert.action | sort 15 -count
```
SQL injection, cross-site scripting, XXE and Shellshock (CVE-2014-6271) attempts. The action is always `allowed`.

**4. Did the firewall stop it?**
```spl
index=botsv1 sourcetype=fgt_utm subtype=ips srcip=40.80.148.42 dstip=192.168.250.70
| stats count by attack severity action | sort 10 -count
```
4,486 events, all `detected`, none blocked. 4,229 of them are the Acunetix signature.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1595.002 Active Scanning: Vulnerability Scanning | Acunetix against one website |
| T1190 Exploit Public-Facing Application | Real attack strings were sent. No proof here that one of them worked |

## Verdict and reasoning
A real scan. An approved security test would look the same, so the first step is to ask the website owner. In this data there is no sign of
approval, and the same address used a guessed password 11 minutes later.

**Limits:** a `200` or `303` answer does not prove that an attack worked. These logs do not show which weakness the scanner reported.

## Containment and escalation
1. Block the address at the firewall. It can change, so this only buys time.
2. Set the intrusion rules for this server from *detect* to *block*, after a check for false alarms.
3. Escalate: look for what the address did next (cases 03 and 04).

## Lesson
A scan is not "just noise". The useful question is what the same address did afterwards.
