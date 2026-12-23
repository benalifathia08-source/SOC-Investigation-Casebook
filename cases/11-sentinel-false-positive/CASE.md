# Case 11: "New credential added to an app", a false alarm

| | |
|---|---|
| **Alert** | Microsoft Sentinel rule D08, "New credential added to an app", incident 13 |
| **Severity** | High by default, lowered to Informational after the check |
| **Verdict** | False positive |
| **Status** | Closed, rule corrected and tested again |
| **Data source** | Personal Azure lab: Microsoft Entra ID audit log in Sentinel |
| **Event date** | 2026-12-22, times in UTC |

> Account names, addresses and tenant details are left out.

## Summary
Sentinel reported a new credential on a cloud app. The credential belonged to a *managed identity* that Azure had just created for the lab's own
playbook. Azure adds and manages that certificate itself. Nothing was attacked. The rule was corrected so that it skips exactly this event.

## Timeline
| Time | Event | Source |
|---|---|---|
| 12:38:05 | "Add service principal" recorded | Entra audit log |
| 12:47:25 | Incident 13 opened | Sentinel |
| 12:58 to 13:20 | Corrected rule tested with one harmless action and two attacks | Sentinel |
| 13:21:04 | Incident closed as false positive | Sentinel |

## Evidence
**1. Which event caused the alert?**
```kql
AuditLogs
| where TimeGenerated between (
    datetime(2026-12-22 12:30) .. datetime(2026-12-22 12:50))
| where OperationName == "Add service principal"
| project TimeGenerated, OperationName, Result, AdditionalDetails
```
One event, at 12:38:05. Its details contain `ManagedServiceIdentity`, a value filled in by Azure.

**2. Was there a reason for it?** Yes. A playbook with a managed identity was being installed in the lab at that time.

**3. The correction**
```kql
| where not(OperationName == "Add service principal"
    and tostring(AdditionalDetails) has "ManagedServiceIdentity")
```
Both conditions must be true. A credential added to an *existing* app still raises the alert.

**4. Does the rule still work?** The harmless action was repeated, then attacks D01 (new Owner role) and D08 (new credential) were run.
Exactly two incidents opened, both for the attacks.

## MITRE ATT&CK
| Technique | Why |
|---|---|
| T1098.001 Additional Cloud Credentials | What the rule looks for. It did not happen here |

## Verdict and reasoning
A false positive: the rule matched, but the event is normal Azure behaviour and no person added a credential.
It would have been a true positive if the event had been a change to an existing app, or if nobody had been installing anything.

**Accepted gap:** a new managed identity no longer raises this alert. Giving one Owner-level or other high-risk rights still raises alerts D01 and D10.

## Containment and escalation
None needed. No escalation.

## Lesson
Closing a false positive is half the work. The other half is a narrow correction, and a test that the rule still catches the real attack.
