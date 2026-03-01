# Lab 06: M365 phishing email investigation and remediation (message trace, headers, Defender hunting)

## Recruiter friendly summary

- Took a single user reported email and ran a full investigation workflow: **intake, message trace, header analysis, Defender hunting pivots, containment, and validation**.
- Extracted stable pivot points like **NetworkMessageId**, then used Microsoft 365 Defender Advanced Hunting to enumerate **URLs, delivery context, and related message activity**.
- Executed and documented a containment action (**remove message from mailbox**), then captured post action validation screenshots that prove the response worked.

## Overview

This lab simulates a common SOC scenario: a user reports a suspicious invoice themed email, and I need to quickly determine what happened, who is impacted, and what actions reduce risk.

**Why it matters:** Many real world compromises start with email. A SOC analyst needs to move from one reported message to tenant wide scoping, then to remediation, then to validation, with evidence that a SOC lead can review fast.

---

## Objectives

- Confirm delivery facts and scope using **Exchange Online message trace**
- Retrieve and analyze full headers to understand authentication and routing context
- Pivot in Microsoft 365 Defender Advanced Hunting to extract indicators
  - EmailEvents
  - EmailUrlInfo
  - EmailAttachmentInfo
- Contain the threat by removing the message, then validate the outcome
- Package artifacts so the investigation is auditable and repeatable

---

## Lab environment

**Baseline Setup**
- M365 developer tenant or test tenant with Exchange Online enabled
- Microsoft 365 Defender portal access
- Licensing varies across tenants, so the write up includes a primary remediation path and a fallback path

**Tools and data sources**
- Exchange admin center, message trace
- Outlook, user report, and header collection
- Microsoft 365 Defender, Explorer and Advanced Hunting
- Evidence sources:
  - message trace results
  - full message headers
  - Advanced Hunting tables (EmailEvents, EmailUrlInfo, EmailAttachmentInfo)


---

## Investigation workflow, what I did

1) **Intake**
   - captured sender, subject, recipient, and visible URL
   - confirmed the user report action occurred

2) **Message trace**
   - confirmed delivery facts, delivery time, and recipient scope

3) **Header analysis**
   - validated SPF, DKIM, DMARC results
   - reviewed the Received chain for routing context

4) **Defender hunting pivots**
   - located the email in EmailEvents using recipient, sender, and subject filters
   - extracted stable pivot fields:
     - NetworkMessageId
     - InternetMessageId
     - delivery action and location
   - pivoted to URLs and attachments using NetworkMessageId

5) **Containment**
   - removed the message from the mailbox using Defender response actions when available
   - documented the action name and description for tracking

6) **Validation**
   - confirmed the message was no longer in Inbox and the containment action took effect
   - captured post remediation proof

Full procedure with queries and expected output: `docs/Lab-Writeup.md`

---

## Key findings and indicators I captured

| Category | Value | Why it matters |
|---|---|---|
| Sender | `vendor.billing.test.dev@gmail.com` | Starting point for scoping and block decisions |
| Recipient | `lab.usera@***.onmicrosoft.com` | Confirms impacted mailbox |
| Subject | `Action required: Invoice discrepancy – January` | Useful for clustering similar campaigns |
| NetworkMessageId | `eaf0d3e6-1e6a-45a7-4f4f-08de60f314e9` | Best pivot for Defender email tables |
| URL observed | `https://example.com/invoice/104882` | URL pivot for scoping across recipients |
| Header auth results | SPF pass, DKIM pass, DMARC pass | Reduces spoofing likelihood, supports social engineering or compromised sender theory |
| Delivery state | Delivered to Inbox folder | Confirms user exposure |
| Attachments | None observed in this run | Confirms link based lure, still high risk |

Note: In your tenant, values like URL and NetworkMessageId will differ. The workflow stays the same.

---

## Evidence highlights

(Screenshot: 06_reported_message_outlook.png)  
![Reported suspicious email in Outlook](screenshots/06_reported_message_outlook.png)

(Screenshot: 06_reported_message_outlook_confirmation.png)  
![Report phishing confirmation](screenshots/06_reported_message_outlook_confirmation.png)

(Screenshot: 06_message_trace_results.png)  
![Message trace results](screenshots/06_message_trace_results.png)

(Screenshot: 06_trace_result_detail.png)  
![Message trace detail](screenshots/06_trace_result_detail.png)

(Screenshot: 06_prepare_message_trace.png)  
![Prepare message trace report](screenshots/06_prepare_message_trace.png)

(Screenshot: 06_header_analysis_outlook.png)  
![Header analysis, Outlook](screenshots/06_header_analysis_outlook.png)

(Screenshot: 06_header_analysis_spf_dkim_dmarc.png)  
![Header analysis, SPF, DKIM, DMARC](screenshots/06_header_analysis_spf_dkim_dmarc.png)

(Screenshot: 06_defender_hunt_email_events.png)  
![Defender hunting, EmailEvents](screenshots/06_defender_hunt_email_events.png)

(Screenshot: 06_defender_hunt_urls.png)  
![Defender hunting, URLs](screenshots/06_defender_hunt_urls.png)

(Screenshot: 06_defender_hunt_attachments_hashes.png)  
![Defender hunting, attachment hashes](screenshots/06_defender_hunt_attachments_hashes.png)

(Screenshot: 06_remediation_quarantine_or_purge.png)  
![Remediation action, remove or quarantine](screenshots/06_remediation_quarantine_or_purge.png)

(Screenshot: 06_post_remediation_validation.png)  
![Post remediation validation](screenshots/06_post_remediation_validation.png)

---

## Detection content, copy and paste ready

Hunt queries used in this lab are stored here:

- `detections/06_email_hunts.kql`

Example pivot query (EmailEvents):

```kql
EmailEvents
| where Timestamp > ago(2d)
| where RecipientEmailAddress =~ "lab.usera@***.onmicrosoft.com"
| where SenderFromAddress =~ "vendor.**.*.dev@gmail.com"
| where Subject has "Invoice discrepancy"
| project Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderIPv4,
          RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes
| order by Timestamp desc
```

---

## Artifacts and repo contents

| Artifact | Location | What it proves |
|---|---|---|
| Full lab write up | `docs/Lab-Writeup.md` | Step by step investigation and remediation |
| Preflight checklist | `docs/Preflight-Checklist.md` | Tenant readiness validation |
| Detection hunts | `detections/06_email_hunts.kql` | Repeatable scoping queries |
| Raw headers | `evidence/headers/06_email_headers.txt` | Forensic header evidence |
| Header analysis notes | `evidence/headers/06_header_analysis.md` | SPF, DKIM, DMARC conclusion and next pivots |
| Screenshots | `screenshots/` | Proof of investigation workflow and outcome |

---

## Key takeaways

- Message trace gives fast delivery facts and recipient scope, which prevents guessing.
- Passing SPF, DKIM, and DMARC does not mean the email is safe. It often means the sender infrastructure is legitimate, so social engineering and compromised senders are still on the table.
- Capturing NetworkMessageId early makes hunting pivots cleaner and repeatable.
- Containment is not done until you validate and capture proof.

---

## Next steps

- Extend this workflow into mailbox persistence checks:
  - inbox rules, forwarding, and OAuth consent pivots
- Add an identity pivot into Entra sign in logs around the reported time to rule out account compromise
- Export message trace results to CSV and store as `evidence/exports/06_message_trace.csv` to create a portable timeline artifact

---

## MITRE ATT&CK mapping, applicable

- **T1566.002** Phishing, Spearphishing Link
- **T1566.001** Phishing, Spearphishing Attachment (not observed in this run)
- **T1078** Valid Accounts (only if the investigation pivots to compromised identity)

---

## Links

- Write up: `docs/Lab-Writeup.md`
- Detection queries: `detections/06_email_hunts.kql`
- Evidence: `evidence/`
- Screenshots: `screenshots/`
