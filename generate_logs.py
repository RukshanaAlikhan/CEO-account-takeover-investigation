#!/usr/bin/env python3

import argparse
import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Scenario constants
TENANT = "kestrelwater.co.uk"
TENANT_ID = "8f2b1c4e-7a93-4d61-b2f8-3e9c5a1d7042"

# Victim organisation: a mid-size UK water utility. The OT/engineering
# accounts matter - this is what turns a generic BEC into an incident with
# an operational-technology blast radius.
CEO = {
    "upn": f"margaret.hale@{TENANT}",
    "name": "Margaret Hale",
    "id": "a1c9e740-5b2d-4f18-9e63-0d7a4b8c2f31",
    "title": "Chief Executive Officer",
}

STAFF = [
    ("david.crane", "David Crane", "Chief Financial Officer"),
    ("priya.raman", "Priya Raman", "Finance Manager"),
    ("owen.mcgrath", "Owen McGrath", "Head of Operations"),
    ("lucy.ferris", "Lucy Ferris", "OT Engineering Lead"),
    ("sam.okonkwo", "Sam Okonkwo", "SCADA Administrator"),
    ("helen.doyle", "Helen Doyle", "Control Systems Engineer"),
    ("tomas.novak", "Tomas Novak", "Network Engineer"),
    ("aisha.bello", "Aisha Bello", "Procurement Officer"),
    ("greg.dunlop", "Greg Dunlop", "Plant Manager"),
    ("mary.quinn", "Mary Quinn", "Executive Assistant"),
    ("john.reilly", "John Reilly", "IT Support"),
    ("nina.petrova", "Nina Petrova", "HR Business Partner"),
    ("carl.hughes", "Carl Hughes", "Field Technician"),
    ("emma.walsh", "Emma Walsh", "Compliance Officer"),
    ("raj.mehta", "Raj Mehta", "Data Analyst"),
    ("fiona.bell", "Fiona Bell", "Water Quality Lead"),
    ("peter.lynch", "Peter Lynch", "Maintenance Supervisor"),
    ("sofia.rossi", "Sofia Rossi", "Legal Counsel"),
    ("andrew.kerr", "Andrew Kerr", "Asset Manager"),
    ("beth.armstrong", "Beth Armstrong", "Customer Ops Manager"),
]

# Corporate egress ranges (UK ISP + office NAT)
CORP_IPS = ["86.164.22.140", "86.164.22.141", "51.148.71.9", "51.148.71.10"]
CEO_HOME_IP = "82.19.204.77"
CEO_MOBILE_IPS = ["188.28.113.42", "188.28.115.6", "188.28.117.201"]

# Attacker infrastructure
SPRAY_IPS = [
    "154.113.42.66",
    "154.113.42.71",
    "197.210.85.19",
    "102.89.34.157",
]
ATO_IP = "154.113.42.23"  # the successful 03:00 login

UK_LOC = {"city": "Belfast", "state": "Northern Ireland", "countryOrRegion": "GB"}
LDN_LOC = {"city": "London", "state": "England", "countryOrRegion": "GB"}
LAGOS_LOC = {"city": "Lagos", "state": "Lagos", "countryOrRegion": "NG"}
DUBAI_LOC = {"city": "Dubai", "state": "Dubai", "countryOrRegion": "AE"}

CEO_LAPTOP = {
    "deviceId": "d4f81a67-3c29-4b05-8e17-9a6d2f0b5c83",
    "displayName": "KW-LAP-MHALE",
    "operatingSystem": "Windows 11",
    "browser": "Edge 138.0",
    "isCompliant": True,
    "isManaged": True,
    "trustType": "Azure AD joined",
}
CEO_PHONE = {
    "deviceId": "b7e2c519-8d34-4a71-96f2-1c8b3e5d7409",
    "displayName": "KW-IOS-MHALE",
    "operatingSystem": "Ios 18.4",
    "browser": "Mobile Safari",
    "isCompliant": True,
    "isManaged": True,
    "trustType": "Azure AD registered",
}
UNKNOWN_DEVICE = {
    "deviceId": "",
    "displayName": "",
    "operatingSystem": "Windows 10",
    "browser": "Chrome 121.0",
    "isCompliant": False,
    "isManaged": False,
    "trustType": "",
}

UA_EDGE = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36 Edg/138.0.0.0")
UA_IOS = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) "
          "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile Safari/605.1.15")
UA_ATTACKER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36")

APPS = [
    ("Office365 Shell WCSS-Client", "89bee1f7-5e6e-4d8a-9f3d-ecd601259da7"),
    ("Microsoft Teams", "1fec8e78-bce4-4aaf-ab1b-5451cc387264"),
    ("Outlook Web App", "00000002-0000-0ff1-ce00-000000000000"),
    ("SharePoint Online", "00000003-0000-0ff1-ce00-000000000000"),
]

RESULT_CODES = {
    0: "",
    50126: "Error validating credentials due to invalid username or password.",
    50053: "Account is locked because the user tried to sign in too many times "
           "with an incorrect user ID or password.",
    50076: "Due to a configuration change made by your administrator, or because "
           "you moved to a new location, you must use multi-factor authentication.",
    50140: "This error occurred due to 'Keep me signed in' interrupt.",
}


# Helpers

def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def signin(dt, upn, name, oid, ip, loc, result, app=None, device=None,
           ua=UA_EDGE, ca_status="success", auth_req="multiFactorAuthentication",
           risk="none", risk_state="none", risk_detail="none"):
    app_name, app_id = app or APPS[0]
    dev = device if device is not None else UNKNOWN_DEVICE
    return {
        "TimeGenerated": iso(dt),
        "Id": str(uuid.uuid4()),
        "CorrelationId": str(uuid.uuid4()),
        "TenantId": TENANT_ID,
        "UserPrincipalName": upn,
        "UserDisplayName": name,
        "UserId": oid,
        "AppDisplayName": app_name,
        "AppId": app_id,
        "IPAddress": ip,
        "LocationDetails": {"city": loc["city"], "state": loc["state"],
                            "countryOrRegion": loc["countryOrRegion"]},
        "Location": loc["countryOrRegion"],
        # Production SigninLogs stores ResultType as a string, not an int.
        # Kept as string here so the same KQL works against a real tenant.
        "ResultType": str(result),
        "ResultDescription": RESULT_CODES.get(result, ""),
        "ClientAppUsed": "Browser",
        "UserAgent": ua,
        "DeviceDetail": dev,
        "ConditionalAccessStatus": ca_status,
        "AuthenticationRequirement": auth_req,
        "RiskLevelDuringSignIn": risk,
        "RiskState": risk_state,
        "RiskDetail": risk_detail,
        "IsInteractive": True,
    }


def audit(dt, operation, category, result, actor_upn, actor_ip,
          target_type, target_name, target_id, props=None):
    return {
        "TimeGenerated": iso(dt),
        "Id": str(uuid.uuid4()),
        "CorrelationId": str(uuid.uuid4()),
        "TenantId": TENANT_ID,
        "OperationName": operation,
        "Category": category,
        "Result": result,
        "ResultReason": "",
        "ActivityDisplayName": operation,
        "InitiatedBy": {"user": {"userPrincipalName": actor_upn,
                                 "displayName": actor_upn.split("@")[0],
                                 "ipAddress": actor_ip}},
        "TargetResources": [{
            "type": target_type,
            "displayName": target_name,
            "id": target_id,
            "modifiedProperties": props or [],
        }],
    }


def office(dt, operation, user_upn, ip, params=None, extra=None):
    rec = {
        "TimeGenerated": iso(dt),
        "Id": str(uuid.uuid4()),
        "OfficeWorkload": "Exchange",
        "RecordType": "ExchangeItem",
        "Operation": operation,
        "UserId": user_upn,
        "ClientIP": ip,
        "ResultStatus": "Succeeded",
        "Parameters": params or [],
    }
    if extra:
        rec.update(extra)
    return rec


# Generators


def ceo_baseline(rng, start, days, incident_day):
    """Normal CEO behaviour: UK only, 07:00-19:00, managed devices."""
    out = []
    for d in range(days):
        day = start + timedelta(days=d)
        if day.date() >= incident_day.date():
            continue
        if day.weekday() >= 5 and rng.random() < 0.6:
            continue  # mostly quiet at weekends

        # Morning laptop sign-in from home or office
        hour = rng.choice([7, 8, 8, 9, 9])
        t = day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))
        ip = CEO_HOME_IP if rng.random() < 0.4 else rng.choice(CORP_IPS)
        loc = UK_LOC if ip != CORP_IPS[2] else LDN_LOC
        out.append(signin(t, CEO["upn"], CEO["name"], CEO["id"], ip, loc, 0,
                          app=APPS[0], device=CEO_LAPTOP, ua=UA_EDGE))

        # A handful of app sign-ins through the day
        for _ in range(rng.randint(2, 5)):
            t2 = day.replace(hour=rng.randint(9, 18), minute=rng.randint(0, 59),
                             second=rng.randint(0, 59))
            use_phone = rng.random() < 0.35
            out.append(signin(
                t2, CEO["upn"], CEO["name"], CEO["id"],
                rng.choice(CEO_MOBILE_IPS) if use_phone else ip,
                UK_LOC, 0, app=rng.choice(APPS),
                device=CEO_PHONE if use_phone else CEO_LAPTOP,
                ua=UA_IOS if use_phone else UA_EDGE))

        # Occasional genuine typo -> single failure, immediately followed by success
        if rng.random() < 0.12:
            t3 = day.replace(hour=rng.randint(9, 17), minute=rng.randint(0, 59))
            out.append(signin(t3, CEO["upn"], CEO["name"], CEO["id"], ip, UK_LOC,
                              50126, device=CEO_LAPTOP))
            out.append(signin(t3 + timedelta(seconds=41), CEO["upn"], CEO["name"],
                              CEO["id"], ip, UK_LOC, 0, device=CEO_LAPTOP))
    return out


def staff_noise(rng, start, days, incident_day):
    """Background sign-in traffic, including a benign 'impossible travel'
    false positive: the CFO is legitimately in Dubai."""
    out = []
    dubai_window = (incident_day - timedelta(days=6), incident_day - timedelta(days=2))

    for d in range(days):
        day = start + timedelta(days=d)
        if day.weekday() >= 5 and rng.random() < 0.7:
            continue
        for handle, name, _title in STAFF:
            if rng.random() < 0.25:
                continue
            upn = f"{handle}@{TENANT}"
            oid = str(uuid.uuid5(uuid.NAMESPACE_DNS, upn))
            n = rng.randint(1, 4)
            for _ in range(n):
                t = day.replace(hour=rng.randint(7, 19), minute=rng.randint(0, 59),
                                second=rng.randint(0, 59))
                # CFO in Dubai for a few days — the textbook false positive
                if handle == "david.crane" and dubai_window[0] <= day <= dubai_window[1]:
                    t = day.replace(hour=rng.randint(5, 15), minute=rng.randint(0, 59))
                    out.append(signin(t, upn, name, oid, "94.203.66.14", DUBAI_LOC, 0,
                                      app=rng.choice(APPS), device=CEO_LAPTOP.copy()
                                      | {"displayName": "KW-LAP-DCRANE",
                                         "deviceId": "c3a8f261-4e70-42bd-a5c9-8f2107d6b4e5"}))
                    continue
                out.append(signin(t, upn, name, oid, rng.choice(CORP_IPS), UK_LOC, 0,
                                  app=rng.choice(APPS),
                                  device=UNKNOWN_DEVICE | {"isManaged": True,
                                                           "isCompliant": True}))
            if rng.random() < 0.08:
                t = day.replace(hour=rng.randint(8, 18), minute=rng.randint(0, 59))
                out.append(signin(t, upn, name, oid, rng.choice(CORP_IPS), UK_LOC, 50126))
    return out


def password_spray(rng, incident_day):
    """Three nights of low-and-slow spraying: one attempt per account per
    pass, spread across many accounts, from a small pool of IPs."""
    out = []
    all_targets = [(f"{h}@{TENANT}", n) for h, n, _ in STAFF]
    all_targets.append((CEO["upn"], CEO["name"]))
    # Attacker also guesses at accounts that do not exist — user enumeration noise
    all_targets += [(f"{h}@{TENANT}", h) for h in
                    ["admin", "administrator", "scada", "hmi.operator", "backup",
                     "svc_backup", "helpdesk", "info", "accounts", "payroll",
                     "engineering", "ot.support", "vpn", "remote", "test"]]

    for night in (3, 2, 1):
        base = (incident_day - timedelta(days=night)).replace(
            hour=1, minute=0, second=0, microsecond=0)
        passes = rng.randint(4, 6)
        for p in range(passes):
            pass_start = base + timedelta(minutes=p * rng.randint(50, 70))
            rng.shuffle(all_targets)
            for i, (upn, name) in enumerate(all_targets):
                # Real operators drop accounts between passes — lists get
                # trimmed, timeouts happen. Perfectly uniform counts per
                # account are a tell that data is synthetic.
                if rng.random() < 0.18:
                    continue
                # Paced ~30-50s between accounts: keeps per-IP hourly volume
                # well under any volumetric brute-force threshold.
                t = pass_start + timedelta(seconds=i * rng.randint(30, 50))
                oid = str(uuid.uuid5(uuid.NAMESPACE_DNS, upn))
                # Proxy rotation: the operator cycles source IPs so no single
                # address accumulates enough volume to trip a rate threshold.
                out.append(signin(t, upn, name, oid, SPRAY_IPS[i % len(SPRAY_IPS)],
                                  LAGOS_LOC, 50126, app=APPS[0], ua=UA_ATTACKER,
                                  ca_status="notApplied", risk="medium",
                                  risk_state="atRisk", risk_detail="none"))
        # A couple of accounts hit smart lockout on the last night
        if night == 1:
            for upn, name in all_targets[:3]:
                oid = str(uuid.uuid5(uuid.NAMESPACE_DNS, upn))
                out.append(signin(base + timedelta(hours=3, minutes=rng.randint(0, 40)),
                                  upn, name, oid, rng.choice(SPRAY_IPS), LAGOS_LOC,
                                  50053, ua=UA_ATTACKER, ca_status="notApplied",
                                  risk="medium", risk_state="atRisk"))
    return out


def compromise(rng, incident_day):
    """Day 0: successful 03:00 login, MFA device registration, hidden inbox
    rule, mailbox reconnaissance."""
    signins, audits, offices = [], [], []
    t0 = incident_day.replace(hour=3, minute=0, second=17, microsecond=0)

    # 03:00:17 — successful sign-in, unmanaged device, MFA satisfied by
    # a session token the attacker replayed after the password worked.
    signins.append(signin(t0, CEO["upn"], CEO["name"], CEO["id"], ATO_IP, LAGOS_LOC, 0,
                          app=APPS[2], device=UNKNOWN_DEVICE, ua=UA_ATTACKER,
                          ca_status="notApplied",
                          auth_req="singleFactorAuthentication",
                          risk="high", risk_state="atRisk",
                          risk_detail="unfamiliarFeatures"))

    # 03:04 — Entra ID risk detection would fire here in a licensed tenant
    signins.append(signin(t0 + timedelta(minutes=4), CEO["upn"], CEO["name"], CEO["id"],
                          ATO_IP, LAGOS_LOC, 0, app=APPS[0], device=UNKNOWN_DEVICE,
                          ua=UA_ATTACKER, ca_status="notApplied",
                          auth_req="singleFactorAuthentication",
                          risk="high", risk_state="atRisk",
                          risk_detail="unfamiliarFeatures"))

    # 03:12 — attacker registers their own MFA method (persistence)
    audits.append(audit(
        t0 + timedelta(minutes=12), "User registered security info",
        "UserManagement", "success", CEO["upn"], ATO_IP,
        "User", CEO["upn"], CEO["id"],
        props=[{"displayName": "StrongAuthenticationMethod",
                "oldValue": '[{"MethodType":"PhoneAppNotification"}]',
                "newValue": '[{"MethodType":"PhoneAppNotification"},'
                            '{"MethodType":"PhoneAppOTP","Device":"Authenticator-NG"}]'}]))

    # 03:19 — attacker adds an alternate email for self-service password reset
    audits.append(audit(
        t0 + timedelta(minutes=19), "Update user", "UserManagement", "success",
        CEO["upn"], ATO_IP, "User", CEO["upn"], CEO["id"],
        props=[{"displayName": "AlternateEmailAddress", "oldValue": "null",
                "newValue": '"m.hale.recovery@mail-secure-uk.com"'}]))

    # 03:24 — hidden inbox rule: anything mentioning invoice/payment/bank is
    # moved to RSS Subscriptions and marked read. Classic BEC staging.
    offices.append(office(
        t0 + timedelta(minutes=24), "New-InboxRule", CEO["upn"], ATO_IP,
        params=[
            {"Name": "Name", "Value": "..."},
            {"Name": "SubjectOrBodyContainsWords",
             "Value": "invoice;payment;remittance;bank details;IBAN;sort code;"
                      "purchase order;contract"},
            {"Name": "MoveToFolder", "Value": "RSS Subscriptions"},
            {"Name": "MarkAsRead", "Value": "True"},
            {"Name": "StopProcessingRules", "Value": "True"},
        ],
        extra={"RecordType": "ExchangeAdmin"}))

    # 03:31 — second rule targeting the OT supply chain. This is the detail
    # that escalates the incident beyond finance.
    offices.append(office(
        t0 + timedelta(minutes=31), "New-InboxRule", CEO["upn"], ATO_IP,
        params=[
            {"Name": "Name", "Value": ".."},
            {"Name": "FromAddressContainsWords",
             "Value": "siemens;schneider-electric;rockwellautomation;yokogawa"},
            {"Name": "MoveToFolder", "Value": "Conversation History"},
            {"Name": "MarkAsRead", "Value": "True"},
        ],
        extra={"RecordType": "ExchangeAdmin"}))

    # 03:33-04:10 — mailbox reconnaissance
    searches = ["invoice", "bank details", "wire transfer", "SCADA upgrade",
                "Siemens contract", "remote access", "VPN credentials",
                "board pack", "acquisition"]
    for i, term in enumerate(searches):
        offices.append(office(
            t0 + timedelta(minutes=33 + i * 4), "MailItemsAccessed", CEO["upn"], ATO_IP,
            params=[{"Name": "SearchQuery", "Value": term}],
            extra={"RecordType": "ExchangeItemAggregated",
                   "Folder": "Inbox", "OperationCount": rng.randint(3, 40)}))

    # 04:22 — attacker sends a payment-diversion email to Finance from the CEO
    offices.append(office(
        t0 + timedelta(minutes=82), "Send", CEO["upn"], ATO_IP,
        params=[
            {"Name": "Recipients", "Value": f"priya.raman@{TENANT}"},
            {"Name": "Subject",
             "Value": "URGENT - updated bank details for Northbridge PLC"},
        ],
        extra={"RecordType": "ExchangeItem"}))

    # 09:47 — attacker returns during business hours to blend in
    t1 = incident_day.replace(hour=9, minute=47, second=3)
    signins.append(signin(t1, CEO["upn"], CEO["name"], CEO["id"], ATO_IP, LAGOS_LOC, 0,
                          app=APPS[2], device=UNKNOWN_DEVICE, ua=UA_ATTACKER,
                          ca_status="notApplied",
                          auth_req="singleFactorAuthentication",
                          risk="high", risk_state="atRisk",
                          risk_detail="unfamiliarFeatures"))

    # 09:52 — attacker attempts lateral movement toward the OT engineering lead
    lucy = f"lucy.ferris@{TENANT}"
    signins.append(signin(t1 + timedelta(minutes=5), lucy, "Lucy Ferris",
                          str(uuid.uuid5(uuid.NAMESPACE_DNS, lucy)),
                          ATO_IP, LAGOS_LOC, 50076, app=APPS[2],
                          device=UNKNOWN_DEVICE, ua=UA_ATTACKER,
                          ca_status="failure", risk="high", risk_state="atRisk"))

    # 10:03 — the CEO's genuine session continues from Belfast: the
    # "impossible travel" pair that generated the original alert.
    signins.append(signin(incident_day.replace(hour=10, minute=3, second=44),
                          CEO["upn"], CEO["name"], CEO["id"], CEO_HOME_IP, UK_LOC, 0,
                          app=APPS[0], device=CEO_LAPTOP, ua=UA_EDGE))

    return signins, audits, offices
# Main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30,
                    help="days of baseline before the incident (default 30)")
    ap.add_argument("--seed", type=int, default=8095)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    incident_day = (now - timedelta(days=1)).replace(hour=0)
    start = incident_day - timedelta(days=args.days)

    signins = []
    signins += ceo_baseline(rng, start, args.days, incident_day)
    signins += staff_noise(rng, start, args.days, incident_day)
    signins += password_spray(rng, incident_day)

    atk_signins, audits, offices = compromise(rng, incident_day)
    signins += atk_signins

    signins.sort(key=lambda r: r["TimeGenerated"])
    audits.sort(key=lambda r: r["TimeGenerated"])
    offices.sort(key=lambda r: r["TimeGenerated"])

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in (("SigninLogs", signins), ("AuditLogs", audits),
                       ("OfficeActivity", offices)):
        # Pretty array — human readable, good for the repo.
        (out / f"{name}.json").write_text(json.dumps(rows, indent=1))
        # Newline-delimited — this is what KQL externaldata(...) reads.
        (out / f"{name}.ndjson").write_text(
            "\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n")
        print(f"{out}/{name}.[nd]json  {len(rows):>6} records")

    print(f"\nIncident date (Day 0): {incident_day.date()}")
    print(f"Spray nights:          {(incident_day - timedelta(days=3)).date()} "
          f"-> {(incident_day - timedelta(days=1)).date()}")
    print(f"Attacker ATO IP:       {ATO_IP}")
    print(f"Victim:                {CEO['upn']}")


if __name__ == "__main__":
    main()
