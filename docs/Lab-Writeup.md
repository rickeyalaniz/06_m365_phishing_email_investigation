# Lab 06: Microsoft 365 phishing email investigation and remediation

## Executive summary

This lab simulates a common SOC scenario: a user reports a suspicious email, and I must quickly determine what happened, who is impacted, and what actions reduce risk. I validated a repeatable workflow using Exchange Online message trace, full header analysis, and Microsoft 365 Defender Advanced Hunting to extract indicators, scope related messages, and perform containment. I captured screenshots and exported artifacts so the investigation is auditable and easy to reproduce.

## Scenario and context

A user reports an invoice themed email containing an external link. The objective is to treat the message as potential phishing, confirm delivery facts, extract indicators, scope impact across mailboxes, execute containment, and validate results.

**Minimal assumptions**
- The suspicious email exists in a test mailbox and can be opened to retrieve full headers.
- Tenant licensing varies, so remediation steps include a primary path (Defender response actions) and a fallback path (manual containment plus mail flow controls).

## Architecture and data flow

1) Email enters Exchange Online.
2) Exchange Online Protection (EOP) and Microsoft Defender for Office (if enabled) evaluate the message.
3) The user reports the message from Outlook.
4) The analyst pivots into:
   - Message trace for delivery facts and scope
   - Full headers for authentication and routing
   - Advanced Hunting for URLs, attachments, hashes, and related messages
5) The analyst performs containment (remove or quarantine), then validates.

## Environment

**Portals and tooling**
- Exchange admin center, message trace
- Microsoft 365 Defender portal, Explorer, Advanced Hunting, response actions
- Outlook, reported message intake and header collection

**Telemetry sources**
- Exchange Online message trace
- Full message headers
- Advanced Hunting tables:
  - EmailEvents
  - EmailUrlInfo
  - EmailAttachmentInfo

## Preflight checklist

Before running the lab, I confirmed these items so results were not blocked by licensing or missing telemetry:

1) Mail flow works (test users can send and receive)
2) Message trace returns results
3) Advanced Hunting opens and can query EmailEvents
4) Response actions are available (if not, use the fallback remediation path)


## Step by step procedure

### 1) Capture the reported email (intake)

**Goal:** preserve the starting point so pivots are consistent.

Captured:
- Sender display name and address
- Recipient
- Subject
- Received time
- Visible URL in the body

**Evidence**

![Reported message in Outlook](../screenshots/06_reported_message_outlook.png?raw=1)

![Report phishing confirmation](../screenshots/06_reported_message_outlook_confirmation.png?raw=1)

### 2) Confirm delivery facts with message trace

**Goal:** separate assumptions from facts.

In the Exchange admin center, I ran message trace over a tight time window around the reported received time.

Captured:
- Delivery status
- Delivery time (UTC)
- Recipient scope

**Evidence**

![Message trace results](../screenshots/06_message_trace_results.png?raw=1)

![Message trace detail](../screenshots/06_trace_result_detail.png?raw=1)

**Optional evidence pack step**

To create a downloadable artifact, I generated the enhanced summary report from message trace.

![Prepare message trace report](../screenshots/06_prepare_message_trace.png?raw=1)

**Expected output**
- A delivered result for the target mailbox
- If the message was sent broadly, additional recipients appear in trace results

### 3) Retrieve and analyze full headers

**Goal:** determine whether the message was spoofed or came from legitimate infrastructure.

From Outlook, I copied full headers and analyzed:
- SPF result
- DKIM result
- DMARC result
- Return Path vs From alignment
- Received chain and originating sending infrastructure

**Evidence**

![Header analysis in Outlook](../screenshots/06_header_analysis_outlook.png?raw=1)

![Header authentication results](../screenshots/06_header_analysis_spf_dkim_dmarc.png?raw=1)

**Artifacts**
- `evidence/headers/06_email_headers.txt`
- `evidence/headers/06_header_analysis.md`

**Conclusion**

SPF, DKIM, and DMARC passed, which reduced the likelihood of simple spoofing. I treated this as likely social engineering, or a sender account that could be compromised, and continued with indicator based scoping.

### 4) Extract stable identifiers in Defender (Advanced Hunting)

**Goal:** capture stable pivot points that scale.

In Microsoft 365 Defender Advanced Hunting, I searched for the message by recipient, sender, and subject, then extracted:
- NetworkMessageId
- InternetMessageId
- DeliveryAction and DeliveryLocation
- ThreatTypes (if present)

**Example KQL: find the email event**

```kql
EmailEvents
| where Timestamp > ago(2d)
| where RecipientEmailAddress =~ "lab.usera@**.onmicrosoft.com"
| where SenderFromAddress =~ "vendor.**.**.dev@gmail.com"
| where Subject has "Invoice discrepancy"
| project Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderIPv4,
          RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes
| order by Timestamp desc
```

**Evidence**

![Defender hunting, EmailEvents](../screenshots/06_defender_hunt_email_events.png?raw=1)

**Notes**
- In my tenant, the hunting UI displayed a schema load warning in the editor, but queries still executed and returned results. I documented a troubleshooting note for this later.

### 5) Extract URLs and scope them

**Goal:** extract links and determine who else received them.

**Example KQL: extract URLs for one message (pivot by NetworkMessageId)**

```kql
let nmid = "eaf0d3e6-1e6a-45a7-4f4f-08de60f314e9";
EmailUrlInfo
| where Timestamp > ago(2d)
| where NetworkMessageId == nmid
| where isnotempty(Url)
| project Timestamp, Url, UrlDomain, UrlLocation, NetworkMessageId, ReportId
| order by Timestamp desc
```

**Evidence**

![Defender hunting, URLs](../screenshots/06_defender_hunt_urls.png?raw=1)

**Scope query: find other recipients who received the same URL**

```kql
let suspiciousUrl = "https://example.com/invoice/104882";
EmailUrlInfo
| where Timestamp > ago(7d)
| where Url == suspiciousUrl
| summarize RecipientCount=dcount(RecipientEmailAddress), Recipients=make_set(RecipientEmailAddress, 500)
  by Url, UrlDomain
| order by RecipientCount desc
```

**Assumption:** the exact URL string will vary based on your test message content.

### 6) Extract attachments and hashes

**Goal:** confirm whether an attachment exists, and capture hashes for scoping.

**Example KQL: attachment details for one message**

```kql
let nmid = "eaf0d3e6-1e6a-45a7-4f4f-08de60f314e9";
EmailAttachmentInfo
| where Timestamp > ago(7d)
| where NetworkMessageId == nmid
| project Timestamp, RecipientEmailAddress, FileName, SHA256, NetworkMessageId
| order by Timestamp desc
```

**Evidence**

![Defender hunting, attachments and hashes](../screenshots/06_defender_hunt_attachments_hashes.png?raw=1)

**Note:** If no attachment is present, EmailAttachmentInfo returns no rows. That is still a useful result because it confirms the message is link based.

## Response and remediation

### Decision

The email was treated as suspicious based on user report and social engineering content. Authentication passed, so this was less consistent with a basic spoofing attempt. Containment focused on removing the message and preventing additional exposure.

### Primary remediation path (Defender response actions)

Actions used in the lab:
- Remove the message from the mailbox (move to Deleted Items)
- Document the action name and description for tracking

**Evidence**

![Response action, remove message](../screenshots/06_remediation_quarantine_or_purge.png?raw=1)

### Fallback remediation path

If advanced actions are not available:

1) Identify recipients via message trace.
2) Manually remove the message from each mailbox.
3) Add a mail flow control to reduce repeat delivery (block sender address or domain).
4) Document which tenant feature was missing and what I would use in a fully licensed environment (search and purge, tenant wide quarantine, ZAP).

### Post remediation validation

Validation steps:
- Confirm the message no longer appears in the Inbox
- Confirm it appears in Deleted Items (or in Quarantine if that action was used)
- Re run hunting or Explorer pivots to confirm the message state

**Evidence**

![Post remediation validation](../screenshots/06_post_remediation_validation.png?raw=1)

## Detection content

The following hunts are designed to be copy paste ready and are stored as `detections/06_email_hunts.kql`.

### Hunt 1: find similar subjects across the tenant

```kql
EmailEvents
| where Timestamp > ago(7d)
| where Subject has "Invoice discrepancy"
| summarize Count=count(), Recipients=dcount(RecipientEmailAddress)
  by SenderFromAddress, SenderIPv4
| order by Count desc
```

### Hunt 2: sender domain hitting many recipients

```kql
EmailEvents
| where Timestamp > ago(7d)
| extend SenderFromDomain=tostring(split(SenderFromAddress, "@")[1])
| summarize RecipientCount=dcount(RecipientEmailAddress), Total=count()
  by SenderFromDomain, bin(Timestamp, 1h)
| where RecipientCount >= 5
| order by Timestamp desc
```

### Hunt 3: suspicious URL observed across multiple recipients

```kql
EmailUrlInfo
| where Timestamp > ago(7d)
| summarize RecipientCount=dcount(RecipientEmailAddress), Total=count()
  by Url, UrlDomain, bin(Timestamp, 1h)
| where RecipientCount >= 3
| order by Timestamp desc
```

### Hunt 4: attachment hash delivered to more than one mailbox

```kql
EmailAttachmentInfo
| where Timestamp > ago(7d)
| summarize RecipientCount=dcount(RecipientEmailAddress), Total=count()
  by SHA256, FileName
| where RecipientCount >= 2
| order by RecipientCount desc
```

## Evidence and artifacts

| Artifact | Repo location | What it proves |
|---|---|---|
| Reported message screenshot | `screenshots/06_reported_message_outlook.png` | Starting point, user reported message |
| Report confirmation screenshot | `screenshots/06_reported_message_outlook_confirmation.png` | User report action occurred |
| Message trace results screenshot | `screenshots/06_message_trace_results.png` | Delivery facts and recipient scope |
| Message trace detail screenshot | `screenshots/06_trace_result_detail.png` | Delivery status detail and timestamps |
| Prepare trace report screenshot | `screenshots/06_prepare_message_trace.png` | Evidence pack generation step |
| Header analysis screenshots | `screenshots/06_header_analysis_outlook.png`, `screenshots/06_header_analysis_spf_dkim_dmarc.png` | Authentication and routing context |
| Hunting screenshots | `screenshots/06_defender_hunt_email_events.png`, `screenshots/06_defender_hunt_urls.png`, `screenshots/06_defender_hunt_attachments_hashes.png` | Indicator extraction and pivots |
| Response action screenshot | `screenshots/06_remediation_quarantine_or_purge.png` | Containment action executed |
| Validation screenshot | `screenshots/06_post_remediation_validation.png` | Post remediation confirmation |
| Full headers export | `evidence/headers/06_email_headers.txt` | Raw headers for audit |
| Header analysis notes | `evidence/headers/06_header_analysis.md` | Summary of SPF, DKIM, DMARC and next actions |
| Detection queries | `detections/06_email_hunts.kql` | Reusable hunts for scoping |

## Troubleshooting notes

- **Schema load warning in Advanced Hunting:** if the editor shows schema errors but queries still run, refresh the page, open a new hunting tab, or sign out and sign back in. If the issue persists, confirm the account has a security role that allows hunting, such as Security Reader, and confirm the tenant has the required Defender features.
- **Licensing differences:** if response actions or hunting tables are missing, document the limitation and use the fallback path. Message trace plus headers still allows credible triage and manual containment.

## Lessons learned

- Capturing NetworkMessageId and InternetMessageId early saves time and avoids fragile pivots.
- Passing SPF, DKIM, and DMARC does not mean the email is safe. It often means the sender infrastructure is legitimate, so the threat could be social engineering or a compromised sender.
- Containment is not complete until you validate and capture proof.

## Future enhancements

- Export message trace results to CSV and store as `evidence/exports/06_message_trace.csv` for a portable timeline artifact.



- Add mailbox persistence pivots, inbox rules, forwarding, and OAuth consent investigation.
- Add identity pivots into Entra sign in logs near the reported time if compromise is suspected.
- Automate evidence packaging by exporting trace results and hunting results into a consistent case folder.
