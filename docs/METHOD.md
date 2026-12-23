# Method and decisions

## How each ticket is investigated
1. **Read the alert** and write down what it claims.
2. **Check the claim** in the log that raised it.
3. **Widen the search:** same address, same user, same file, other computers.
4. **Build the timeline** from at least two log sources where the data allows it.
5. **Decide:** true or false positive, severity, close or escalate.
6. **Write the limits:** what is proven, what is only likely, what the logs cannot show.

A fact and a conclusion are never mixed. "Likely" and "probable" mean that no log proves it.

## Decisions
| Decision | Why | What it costs |
|---|---|---|
| Public Splunk data (BOTS) instead of closed training platforms | Anyone can repeat the queries. The licence (CC0) allows publishing results | The data is well known and solutions exist online, so the value is in the reasoning, not in the discovery |
| BOTS v1 *and* v3 | v1 covers web, Windows and firewall. v3 adds Azure AD, Microsoft 365, AWS and Linux | Two data sets to load |
| BOTS v1 "attack only" version | 135 MB instead of several GB, fits a small virtual machine | Little normal traffic, so false alarm rates cannot be measured |
| One small custom Splunk app instead of the many add-ons BOTS lists | Every setting is visible in this repository and there is less to install | Field names can differ from other BOTS write-ups |
| Two cases outside Splunk (01, 11) | Email and Sentinel are daily SOC work | They cannot be repeated from this repository alone |
| One false positive included | Most real alerts are not attacks. Closing one correctly is a skill of its own | - |
| Case 06 uses the firewall log only | An analyst often has no access to the computer | The cause stays a guess until case 05 confirms it |
| Same ticket layout everywhere | A reader finds the verdict in seconds | Some sections are short |
| Alerts look for behaviour, not for known addresses | Addresses and file names change with every attack | Harmless programs can behave the same way, so each alert lists its possible false alarms |
| ATT&CK sub-technique only when the log shows it | A wrong precise label is worse than a correct general one | Case 07 stays at "Phishing" |

## Safety rules
- All times are in UTC.
- Harmful addresses and domains are **defanged** in the text (`example[.]com`) so that nobody clicks them. Queries keep the real values, or they would not run.
- Passwords that appear in the training data are hidden, in the text and in the screenshots.
- No harmful link was opened and no harmful file was run. Everything comes from logs and email headers.
- Case 01: the raw email is not published, because its headers identify the person who received it.

## How the numbers were checked
- All 42 Splunk queries were run on the data set as printed. Differences were corrected in the ticket.
- A second review looked for claims that the logs do not support. It led to corrections in cases 04, 05, 07, 08 and 12.
- The queries cover the key findings, not every line of a timeline. For the other lines, the *Source* column names the log.
- Screenshots were taken from those same queries. They are cropped to the search and its result, and long results are cut off.
- A script ([`check_tickets.py`](../scripts/check_tickets.py)) runs on every change. It checks that each ticket has all sections, that links and
  pictures exist, and that no public address is left clickable in the text. It cannot check whether a conclusion is right.

## Limits of the data
- **BOTS v3 mixes days.** Its authors moved events recorded on different days to 20 August 2018. In case 09 the CloudTrail file names are from July 2018 and an
  email header is from September 2018. The order of events *between* log sources is therefore not always real. The tickets say so where it matters.
- **Clocks and log types differ.** FortiGate writes a line when a connection ends, and osquery reports up to a minute late. Small differences are expected.
- **Mostly attack data.** The alerts did not have to be found among thousands of normal ones, there was no time pressure, and there was no user to call.
- **"Nothing found" is not "nothing there".** It means that these logs do not show it.
