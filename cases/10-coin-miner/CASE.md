# Case 10: Coin miner blocked on one PC, running on another

| | |
|---|---|
| **Alert** | Symantec: "Web Attack: JSCoinminer Download" blocked on `BTUN-L` |
| **Severity** | Medium: computing power stolen, no sign of stolen data |
| **Verdict** | True positive |
| **Status** | Escalated to the website owner |
| **Data source** | Splunk BOTS v3: Symantec, DNS, Windows performance counters, web traffic |
| **Event date** | 2018-08-20, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
The alert says "blocked", so `BTUN-L` is fine. Searching for the same cause on other computers shows a second one, `BSTOLL-L`, with no alert:
a browser tab used a full processor core there for about 26 minutes. The source is the forum `www.brewertalk[.]com`.

## Timeline
| Time | Event | Source |
|---|---|---|
| 13:27:17 | `MKRAEUS-L` looks up coinhive names | DNS |
| 13:37:33 | `BSTOLL-L` opens the forum and looks up `coinhive[.]com` in the same second | Web traffic, DNS |
| 13:37:40 | First block on `BTUN-L` | Symantec |
| 13:38:30 | One Chrome process on `BSTOLL-L` reaches 100 % | Performance counters |
| 13:46:47 | Last block on `BTUN-L` | Symantec |
| 14:04:11 | Load on `BSTOLL-L` ends | Performance counters |

## Evidence
**1. What did the antivirus block?**
```spl
index=botsv3 sourcetype=symantec:ep:security:file
| rex "^[^,]+,[^,]+,(?<pc>[^,]+)," | rex "\[SID: (?<sid>\d+)\] (?<attack>[^.]+)\."
| stats count min(_time) as first max(_time) as last by pc sid attack
| convert ctime(first) ctime(last)
```
46 blocks, all on `BTUN-L`. The remote address, 54.67.127[.]227, is the forum.

**2. Who else contacted the mining service?**
```spl
index=botsv3 sourcetype=stream:dns coinhive
| stats count min(_time) as first max(_time) as last by host
| convert ctime(first) ctime(last)
```
`BSTOLL-L` and `MKRAEUS-L`. Neither had an alert.

**3. Did the miner run?** First, search all computers for a browser process that stays above 90 %:
```spl
index=botsv3 sourcetype=perfmonmk:process instance="chrome*"
| stats sum(eval(if('%_Processor_Time'>90,1,0))) as over_90 by host instance
| where over_90>10
```
Only one: `chrome#4` on `BSTOLL-L`, with 136 measurements. Then its load over time:
```spl
index=botsv3 sourcetype=perfmonmk:process host=BSTOLL-L instance="chrome#4"
  earliest="08/20/2018:13:30:00" latest="08/20/2018:14:15:00"
| timechart span=1m avg("%_Processor_Time") as cpu
```
Yes. From almost 0 to 100 % just after the visit, and back to 0 at 14:04.

![Processor use of one Chrome process on BSTOLL-L](../../docs/screenshots/10-coin-miner.jpg)

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1189 Drive-by Compromise | Visiting a website was enough |
| T1496.001 Compute Hijacking | Processor used to mine cryptocurrency |

## Verdict and reasoning
A real miner. The page visit, the lookup and the load follow each other within a minute on `BSTOLL-L`. A heavy web page would not contact a mining service.

**Limits**
- The page content was not captured, so it is not known how the script got onto the forum.
- `MKRAEUS-L` made the lookups, but no high load was found.
- `BSTOLL-L` and `MKRAEUS-L` show the same private address in the logs. They were told apart by name. Searching by address would have mixed them up.

## Containment and escalation
1. Close the browser tab. The script runs only while the page is open, so no rebuild is needed for this alone.
2. Block `coinhive[.]com` and its sub-domains.
3. Tell the forum owner to find and remove the script, and to check how it got there.
4. Find out why `BSTOLL-L` had no antivirus alert.

## Lesson
A "blocked" alert is a good starting point for a search. The computer without an alert was the one with the problem.
