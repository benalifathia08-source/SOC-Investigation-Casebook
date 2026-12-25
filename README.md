# SOC Investigation Casebook

12 security alerts investigated from first alert to verdict, each written as a short SOC ticket:
timeline, the key evidence with its queries, MITRE ATT&CK, verdict, next steps, and what the logs could **not** show.

**Tools:** Splunk (SPL), Microsoft Sentinel (KQL), Sysmon, Windows logs, FortiGate, Suricata, Azure AD, Microsoft 365, AWS CloudTrail, osquery

> These are training and lab cases, not incidents from a real company. 10 cases use Splunk's public "Boss of the SOC" data,
> one uses an email from a public honeypot, and one comes from a personal Azure lab.

## Results
- **11 true positives and 1 false positive.** The false positive led to a corrected and re-tested detection rule.
- **42 Splunk queries**, all tested on the public data, so that anyone can repeat them ([how they were checked](docs/METHOD.md#how-the-numbers-were-checked)).
- **4 Splunk alerts** built from the tickets, each tested on the attack and on normal activity ([details](docs/ALERTS.md)).
- **Three groups of tickets turned out to be one incident each**, as the diagram below shows.

## The cases
| # | Ticket | Severity | Verdict | Main logs |
|---|---|---|---|---|
| 01 | [Phishing email with two brand names](cases/01-phishing-email/CASE.md) | Medium | True positive | Email headers |
| 02 | [Web server scanned for weaknesses](cases/02-web-scan/CASE.md) | High | True positive | Web traffic, Suricata, FortiGate |
| 03 | [Password guessing on an admin page](cases/03-password-guessing/CASE.md) | High | True positive | Web traffic |
| 04 | [Public website taken over](cases/04-website-compromise/CASE.md) | Critical | True positive | Sysmon, web traffic, FortiGate |
| 05 | [Ransomware from a USB stick](cases/05-ransomware/CASE.md) | Critical | True positive | Sysmon, Windows, DNS, Suricata |
| 06 | [One workstation contacts thousands of addresses](cases/06-firewall-traffic/CASE.md) | High | True positive | FortiGate only |
| 07 | [Two cloud accounts used from Hong Kong](cases/07-cloud-sign-in/CASE.md) | High | True positive | Azure AD, Microsoft 365 |
| 08 | [Malicious "birthday pictures" in OneDrive](cases/08-malicious-shared-file/CASE.md) | Critical | True positive | Microsoft 365, Symantec, Sysmon |
| 09 | [Leaked AWS key used by strangers](cases/09-aws-key/CASE.md) | High | True positive | CloudTrail, email |
| 10 | [Coin miner blocked on one PC, running on another](cases/10-coin-miner/CASE.md) | Medium | True positive | Symantec, DNS, performance data |
| 11 | ["New credential added to an app"](cases/11-sentinel-false-positive/CASE.md) | Informational | **False positive** | Sentinel, Entra ID |
| 12 | [Linux web server taken over from inside](cases/12-linux-server/CASE.md) | Critical | True positive | osquery, syslog, web traffic, Cisco ASA |

**Good starting points:** [08](cases/08-malicious-shared-file/CASE.md) (an alert that looks solved but is not),
[06](cases/06-firewall-traffic/CASE.md) (firewall log only) and [11](cases/11-sentinel-false-positive/CASE.md) (a false alarm and its fix).

## How the tickets connect
```mermaid
flowchart LR
  subgraph C["Cloud to server, 20 Aug 2018"]
    C07["07 Accounts stolen"] --> C08["08 Malicious file shared"] --> C12["12 Linux server taken over"]
  end
  subgraph B["Ransomware, 24 Aug 2016"]
    C05["05 Seen on the workstation"] --- C06["06 Seen on the firewall"]
  end
  subgraph A["Website attack, 10 Aug 2016"]
    C02["02 Scan"] --> C03["03 Password found"] --> C04["04 Website taken over"]
  end
```
Cases 01, 09, 10 and 11 stand alone.

## Example
Case 10: the antivirus blocked a coin miner on one computer. Searching for the same cause elsewhere found a second computer with **no alert**,
where one browser process used a full processor core for about 26 minutes.

![Processor use of one browser process, from 0 to 100 percent and back](docs/screenshots/10-coin-miner.jpg)

## Documentation
- [Method and decisions](docs/METHOD.md): how a ticket is investigated, why these tools and data, how the numbers were checked, known limits
- [Alerts](docs/ALERTS.md): four alerts that would catch these attacks, how they were tested, and what they miss
- [Setup](docs/SETUP.md): build the same Splunk lab and run every query
- [Splunk app](splunk/soc_casebook): the small configuration that makes the fields readable and holds the alerts
- [Ticket template](_template/CASE.md)

## Data and credits
| Data | Source | Licence |
|---|---|---|
| BOTS v1 and v3 | Splunk: [botsv1](https://github.com/splunk/botsv1), [botsv3](https://github.com/splunk/botsv3) | CC0 1.0 |
| Email in case 01 | [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | [CC BY-NC 4.0](https://github.com/rf-peixoto/phishing_pot/blob/main/LICENSE). Only findings and short quotes are used, not the raw email |
| Case 11 | Personal Azure lab, account names removed | - |

No dataset is stored in this repository. The tickets, documents and configuration are under the [MIT licence](LICENSE); material from the sources above keeps its own licence.

---
**Author:** Fathia Ben Ali · [LinkedIn](https://www.linkedin.com/in/fathia-ben-ali) · [All projects](https://github.com/benalifathia08-source)
