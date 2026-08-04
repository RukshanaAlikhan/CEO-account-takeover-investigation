# CEO ACCOUNT TAKEOVER - An investigation using Microsoft Sentinel 

So think of this , it was 4 AM, and you woke up to a password spray that turns into a BEC (business email compromise), investigation is done end to end in Microsoft Sentinel , with real KQL rules and one detection that doesnt work , which turned out to be the interesting bit. 

Current Status -- Infrastructure, ingestion, and detection logics are hypothetical for lab purpose , and it is complete. Validation of those data are complete as well. Next, the focus is on Analytics rules , the writeup and a custom built response playbook, which are in progress.

## well why did i built this ? 
Most portfolio projects are the same walkthroughs, on microsoft's sample data. But I wanted an incident that was mine, and I wanted to find out whether the detections I write actually fires up when pointed at something that is realistic.

## The scenario

Kestrel Water, a made up UK water utility, Over three consecutive nights someone sprays 36 accounts from four rotating Nigerian IPs , roughly one guess per account per hour. On the 4th night they got access in, the CEO's password was weak enough to be on their list .

#What happens next

- 03:00 - Successful sign-in from an unnamed device where the Conditional access is not applied
- 03:12 - Attacker registers their OWN MFA method
- 03:19 - Adds a recovery email they control
- 03:24 - an inbox rule named `...` files with bank details into RSS subscriptions were marked as read.
- 03:31 - second rule , this one filtrng mail from Siemens , Schneider Electric, Rockwell, and Yokogawa
- 03:33 - mailbox searches for invoices, wire transfers, but also SCADA upgrade, remote access amd VPN credentials
- 04:22 - payment diverson email to the Finance Manager
- 09:52 - tries to authenticate as OT engineering lead but thankfully Blocked by conditional access.

## What's in here
 
| Path | What it is |
|---|---|
| `generate_logs.py` | Seeded generator producing 30 days of Entra ID sign-in baseline plus the incident. Matches production schema exactly — `ResultType` as a string, `DeviceDetail` as dynamic, all of it. |
| `validate.py` | 24 assertions that the dataset actually supports every claim in the report. Including one asserting the naive rule misses the attacker. |
| `schema.py`, `deploy.py`, `ingest.py` | Stands up the Azure side and pushes the data in through a Data Collection Rule. |
(More coming in future) 

## Running it 
Seeded, so the incident comes out identical for anyone who clones this:
 
```bash
python generate_logs.py
python validate.py          # 24/24
```
 
For the Azure side you need a subscription and the CLI. Costs effectively
nothing therefore the dataset is about 2 MB, a new workspace gets a 31-day Sentinel
free trial, and `deploy.py` sets a 1 GB daily cap before doing anything else.
 
```bash
az login
python deploy.py --resource-group ceo-ato-lab --location uksouth
python ingest.py
```
 
Then add this to the top of any query and the rest runs unchanged:
 
```kusto
let SigninLogs = SigninLogs_CL | where isnotempty(EventTime) | extend TimeGenerated = EventTime;
let AuditLogs = AuditLogs_CL | where isnotempty(EventTime) | extend TimeGenerated = EventTime;
let OfficeActivity = OfficeActivity_CL | where isnotempty(EventTime) | extend TimeGenerated = EventTime;
```

## Still to do
 
- Deploy the four detections as scheduled analytics rules with entity mapping
- Work the incident through the investigation graph and write it up properly
- A Logic App playbook: revoke sessions, notify, comment back on the incident
- Lower the spray threshold to 8 and measure how much more of the campaign it recovers
## Disclaimer
Entirely synthetic. No real organisation, person or mailbox involved. The
source IPs are from real allocated ranges for realism and are not indicators of
anything.
