# Case 06: One workstation contacts thousands of addresses

| | |
|---|---|
| **Alert** | Unusual outgoing traffic on the firewall |
| **Severity** | High: automated traffic to unknown addresses, all of it allowed |
| **Verdict** | True positive |
| **Status** | Escalated to L2, merged with [case 05](../05-ransomware/CASE.md) |
| **Data source** | Splunk BOTS v1: FortiGate traffic log |
| **Event date** | 2016-08-24, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
In 26 minutes, 192.168.250.100 sent traffic to more than 13,000 internet addresses on UDP port 6892. The firewall allowed it.
This ticket uses the firewall log only, as an analyst without access to the workstation would have to.

## Timeline
| Time (firewall) | Event | Source |
|---|---|---|
| 16:52:24 | First connection to port 6892 | FortiGate |
| 16:52 to 16:53 | First wave, about 24,000 log lines | FortiGate |
| 17:18 | Second wave, about 11,000 log lines | FortiGate |
| 17:18:29 | Last connection | FortiGate |

## Evidence
**1. Which port is new?**
```spl
index=botsv1 sourcetype=fgt_traffic srcip=192.168.250.100
| stats count dc(dstip) as addresses by dstport proto | sort 8 -addresses
```
Port 6892 goes to 13,252 addresses. The next highest port reaches 408, and web traffic about 45.

**2. How much, and was it blocked?**
```spl
index=botsv1 sourcetype=fgt_traffic srcip=192.168.250.100 dstport=6892
| stats count dc(dstip) as addresses min(_time) as first max(_time) as last by action
| convert ctime(first) ctime(last)
```
Nothing was denied.

**3. A person or a program?**
```spl
index=botsv1 sourcetype=fgt_traffic srcip=192.168.250.100 dstport=6892
  earliest="08/24/2016:16:45:00" latest="08/24/2016:17:25:00"
| timechart span=1m count dc(dstip) as addresses
```
Up to 9,772 addresses in one minute, in two short waves. Only a program does that.

![Connections per minute to port 6892](../../docs/screenshots/06-firewall-traffic.jpg)

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1571 Non-Standard Port | UDP 6892 has no business use here |

## Verdict and reasoning
From the firewall alone: the machine is very probably infected. The addresses are neighbours in one large range (85.93.x.x), which fits a program working
through a list. File sharing also uses many addresses, but they would be spread over the world.

The workstation log confirms it: the sender is the Cerber ransomware of case 05, which is known to report over this port.

**Limits**
- The firewall does not name the program. Without case 05 the cause would stay a well-founded guess.
- Firewall times are about 3 minutes later than Sysmon times for the same traffic.
- Sysmon recorded 16,384 addresses, the firewall fewer. The firewall log is not complete for such a short burst.

## Containment and escalation
1. Isolate 192.168.250.100 and escalate. Do not wait to learn the malware name.
2. Block outgoing UDP 6892, and allow workstations only the ports they need.
3. Search for other machines with the same pattern. In this data there are none:
```spl
index=botsv1 sourcetype=fgt_traffic dstport=6892 | stats dc(dstip) as addresses by srcip
```

## Lesson
A useful alert: one workstation contacting more than a few hundred different addresses on one port within a minute.

Built from this ticket: [alert A3](../../docs/ALERTS.md#a3-one-machine-contacts-hundreds-of-addresses).
