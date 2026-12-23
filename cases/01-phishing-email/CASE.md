# Case 01: "Your Samsung account has been locked"

| | |
|---|---|
| **Alert** | Suspicious email reported by a user |
| **Severity** | Medium: a password-stealing link reached the inbox, no click known |
| **Verdict** | True positive, phishing |
| **Status** | Closed after blocking, reopen if a click is found |
| **Data source** | phishing_pot, emails collected by a public honeypot |
| **Event date** | 2026-08-18, times in UTC |

> Indicators are defanged. Do not visit them. The raw email is not published, because its headers identify the recipient.

## Summary
An email shown as "Microsoft Activity" says a *Samsung* account is locked and gives a deadline. Its button leads to an unrelated website.
It passed every sender check and landed in the inbox. Remove it from all mailboxes and block the two domains.

## Timeline
| Time | Event | Source |
|---|---|---|
| 17:20:15 | Email written (18:20:15 +0100) | `Date` header |
| 17:20:17 | Received by the mail service | `Received` header |
| 17:20:22 | Delivered to the inbox | `Received` header, `dest:I` |

## Evidence
| Finding | Value | Meaning |
|---|---|---|
| Shown sender name | Microsoft Activity | Claims to be Microsoft |
| Real sender | noreply@mailer.chicle[.]com[.]hk | Not Microsoft and not Samsung |
| Subject and body | "Your Account Requires a Quick Review", Samsung account locked, deadline 20 Aug | Two brands in one email, and pressure to act |
| Button link | link.dewagear[.]com/aglce, with a personal token | Not a Samsung site. The token can show the sender who clicked |
| Support link | help.content.samsung[.]com | Real Samsung page, added to look trustworthy. **Do not block it** |
| SPF, DKIM, DMARC | All pass, for the chicle domain | The domain allowed this email. It does not make the content honest |
| Sending server | 8.219.24[.]161, Alibaba Cloud DirectMail | Shared bulk-mail server: blocking the IP could block other companies |
| Spam score | SCL 1, inbox | The filter did not catch it |

File: 20,459 bytes, SHA-256 `43f7a58d4bb5f16f150150338dcfe37d296eb5f8954e5d28cac97acb7f98b453`

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1566.002 Phishing: Spearphishing Link | The goal is to make the reader click the button |

## Verdict and reasoning
Phishing. The shown name, the brand in the text, the real sender and the link belong to four different parties, and there is a deadline.
The passed sender checks do not change this: they prove who sent it, not that it is honest.

**Not checked:** the link was not opened, so the page behind it was not seen. There are no proxy logs, so nobody can say whether it was clicked.

## Containment and escalation
1. Search all mailboxes for the sender domain and subject, and remove the email.
2. Block `link.dewagear[.]com` and `mailer.chicle[.]com[.]hk`.
3. Search proxy and DNS logs for the link domain.
4. **Escalate if someone clicked:** reset the password, end the sessions, review the sign-ins.

## Lesson
"SPF, DKIM and DMARC pass" is not a reason to close a ticket. Compare the shown name, the real domain and the link.
