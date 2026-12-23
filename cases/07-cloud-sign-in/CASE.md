# Case 07: Two cloud accounts used from Hong Kong

| | |
|---|---|
| **Alert** | Sign-in from an unusual country |
| **Severity** | High: two accounts taken over, one of them an administrator |
| **Verdict** | True positive |
| **Status** | Escalated to L2 |
| **Data source** | Splunk BOTS v3: Azure AD sign-ins, Microsoft 365 audit log, email trace |
| **Event date** | 2018-08-20, times in UTC |

> Indicators are defanged in the text. Queries keep the real values so that they run.

## Summary
`bgist@froth[.]ly` signed in from Denver and 52 seconds later from Hong Kong. The same Hong Kong address later used the administrator account `fyodor`.
Three minutes before the first sign-in, both had received an email from a look-alike domain. No second factor was asked for.

## Timeline
| Time | Event | Source |
|---|---|---|
| 09:48:17 | "Quarentined email" sent to four employees from `it@frothly[.]com` (the real domain is `froth[.]ly`) | Email trace |
| 09:50:17 | bgist signs in from Denver | Sign-ins |
| 09:51:09 | bgist signs in from Hong Kong, 104.207.83[.]63 | Sign-ins |
| 09:57 to 09:58 | The account shares a malicious file ([case 08](../08-malicious-shared-file/CASE.md)) | Microsoft 365 |
| 10:40:46 | fyodor signs in from the same Hong Kong address | Sign-ins |
| 10:48:28 | Search over company mailboxes named "SOX" | Microsoft 365 |
| 11:10:00 | Access given to the mailbox of `ghoppy` | Microsoft 365 |
| 14:52 | bgist sign-ins fail: account disabled by an administrator | Sign-ins |

## Evidence
**1. Where do these users sign in from?**
```spl
index=botsv3 sourcetype=ms:aad:signin userPrincipalName=bgist@froth.ly
| stats count min(_time) as first max(_time) as last by ipAddress location.city location.country loginStatus
| sort first | convert ctime(first) ctime(last)
```
Denver at 09:50:17, Hong Kong at 09:51:09. Nobody travels that fast. A VPN could explain it, so the next step is the address itself.

![Sign-ins of bgist by place](../../docs/screenshots/07-cloud-sign-in.jpg)

**2. Who else uses this address?**
```spl
index=botsv3 sourcetype=ms:aad:signin ipAddress=104.207.83.63
| stats count min(_time) as first max(_time) as last values(mfaRequired) as mfa by userPrincipalName
| convert ctime(first) ctime(last)
```
Two accounts, one after the other. A shared company VPN would show more people, on more days.

**3. What did it do?**
```spl
index=botsv3 sourcetype=ms:o365:management ClientIP="104.207.83.63*"
| stats count min(_time) as first by UserId Operation ObjectId | sort first | convert ctime(first)
```
File sharing as bgist, then mailbox searches and new mailbox rights as fyodor.

**4. How did it begin?**
```spl
index=botsv3 sourcetype=ms:o365:reporting:messagetrace SenderAddress="it@frothly.com" RecipientAddress="*@froth.ly"
| table _time SenderAddress RecipientAddress Subject Status FromIP | sort _time
```
A look-alike domain, a spelling mistake in the subject, four targets. The sending server 45.77.53[.]176 is the attacker's control server in case 08.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1566 Phishing | The look-alike email. The trace does not show a link or a file, so no sub-technique is chosen |
| T1078.004 Valid Accounts: Cloud Accounts | Real accounts used by someone else |
| T1114.002 Remote Email Collection | Search over company mailboxes |
| T1098.002 Additional Email Delegate Permissions | Rights on another mailbox |

## Verdict and reasoning
Both accounts were taken over. One strange country alone would be weak. Impossible travel, one address on two accounts, the malicious file and the
link to the phishing server together are not.

**Limits**
- The email content is not in the trace. That the passwords were typed into a fake page is likely, not proven.
- The browser name sent from Hong Kong is that of a North Korean browser. Anyone can fake this field, so it says nothing about who the attacker is.
- After 11:15 fyodor signs in from Canada, Britain and the US, and creates a mail rule. This may be the real user or the attacker. Ask the user before undoing it.

## Containment and escalation
1. For both users: end all sessions, reset the password, turn on a second factor. A reset alone does not end open sessions.
2. Remove the mailbox rights and the search made from the Hong Kong address. Review the later changes with the real user.
3. Block `frothly[.]com`, 45.77.53[.]176 and 104.207.83[.]63. Check the other two people who got the email (`bstoll`, `ghoppy`).
4. Escalate: an administrator account was used.

## Lesson
Search the suspicious address, not only the reported user. That one step turned "one odd sign-in" into two stolen accounts.
