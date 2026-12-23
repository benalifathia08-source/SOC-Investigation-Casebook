# Case 09: Leaked AWS key used by strangers

| | |
|---|---|
| **Alert** | "AWS apikey exposed on GitHub" and an urgent AWS support case |
| **Severity** | High: a valid key was used by strangers. No server was started |
| **Verdict** | True positive |
| **Status** | Contained in 20 minutes, escalated to L2 for the clean-up |
| **Data source** | Splunk BOTS v3: AWS CloudTrail, email, osquery |
| **Event date** | 2018-08-20, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run. The key is not shown.

## Summary
A key of the AWS user `web_admin` was published on GitHub. Strangers used it, and tried 576 times to start servers in
15 regions. Every try failed. The key was turned off at 09:36:12.

## Timeline
| Time | Event | Source |
|---|---|---|
| 09:16:12 | First use, from 35.153.154[.]221: tries to create a user and a second key, denied | CloudTrail |
| 09:16:14 | Calls begin from 139.198.18[.]205 | CloudTrail |
| 09:16:18 | GitGuardian warns `bstoll` by email | Email |
| 09:16:22 | First try to start servers | CloudTrail |
| 09:16:55 | AWS opens an urgent support case | Email |
| 09:28:54 | Last try | CloudTrail |
| 09:30:53 | The company runs the response tool `aws_ir` | osquery |
| 09:36:12 | Key set to *Inactive* | CloudTrail |

## Evidence
**1. Who used the key?**
```spl
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin
| stats count dc(awsRegion) as regions min(_time) as first max(_time) as last
  values(userAgent) as tool by sourceIPAddress
| sort first | convert ctime(first) ctime(last)
```
Four addresses with different tools. 139.198.18[.]205 made 637 of the 646 calls.

**2. What did they try, and did it work?**
```spl
index=botsv3 sourcetype=aws:cloudtrail userIdentity.userName=web_admin
| fillnull value="SUCCESS" errorCode
| stats count dc(awsRegion) as regions by eventName errorCode | sort -count
```
576 `RunInstances` calls, none successful. The calls that worked are only `GetCallerIdentity` and `GetSessionToken`.

![Calls made with the leaked key](../../docs/screenshots/09-aws-key.jpg)

**3. When was it stopped?**
```spl
index=botsv3 sourcetype=aws:cloudtrail eventName=UpdateAccessKey
| table _time userIdentity.userName requestParameters.userName requestParameters.status
  sourceIPAddress
```

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1552.001 Credentials In Files | The key was in a public GitHub project |
| T1078.004 Valid Accounts: Cloud Accounts | Real key, wrong person |
| T1098.001 Additional Cloud Credentials | Tried to create a second key, denied |
| T1578.002 Create Cloud Instance | Tried to start servers, failed |

## Verdict and reasoning
Real misuse. Starting servers in every region within minutes is typical of people who mine cryptocurrency on someone else's bill. That aim is an
interpretation: no server ever ran, so its purpose cannot be seen.

It was close. 280 calls failed because of the *instance limit*, not because of missing rights. The user was allowed to start servers. The limit saved the money.

**Limits**
- The order of the first events cannot be trusted. The CloudTrail file names are from July 2018 and the email header is from September 2018: the authors of the
  training data moved both to one day. So it is not proven that the key was used before the warning came.
- Calls that only read data inside services may not be in CloudTrail. The GitHub page itself was not checked.

## Containment and escalation
1. Turn off the key (done). Also block the temporary session with a deny policy on the user, because it can outlive the key.
2. Check all regions for new servers, users, keys and roles. For this user there are none in the log.
3. Delete the key and make a new one. Removing it from the latest version on GitHub is not enough, it stays in the history.
4. Give `web_admin` only the rights it needs. Turn on secret scanning before code is pushed.

## Lesson
Turn a leaked key off first and investigate second. Low limits on new servers are a cheap safety net.
