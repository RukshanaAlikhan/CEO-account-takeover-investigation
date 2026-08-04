#!/usr/bin/env python3

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

DATA = Path("data")
ATTACKER_IPS = {"154.113.42.23", "154.113.42.66", "154.113.42.71",
                "197.210.85.19", "102.89.34.157"}
VICTIM = "margaret.hale@kestrelwater.co.uk"

results = []


def check(name, condition, detail=""):
    results.append((bool(condition), name, detail))


def load(name):
    return json.loads((DATA / f"{name}.json").read_text())


def main():
    signins = load("SigninLogs")
    audits = load("AuditLogs")
    office = load("OfficeActivity")

    # Step 1: triage
    ng_success = [r for r in signins
                  if r["ResultType"] == "0" and r["Location"] == "NG"]
    check("Successful sign-in exists from attacker geography",
          len(ng_success) >= 1, f"{len(ng_success)} events")
    check("All successful NG sign-ins are the victim account",
          all(r["UserPrincipalName"] == VICTIM for r in ng_success))
    check("Compromise sign-in bypassed Conditional Access",
          all(r["ConditionalAccessStatus"] == "notApplied" for r in ng_success))
    check("Compromise sign-in used an unmanaged device",
          all(not r["DeviceDetail"]["isManaged"] for r in ng_success))

    # Step 2: baseline
    baseline = [r for r in signins
                if r["UserPrincipalName"] == VICTIM
                and r["ResultType"] == "0" and r["Location"] == "GB"]
    hours = {int(r["TimeGenerated"][11:13]) for r in baseline}
    check("Victim has a substantial UK baseline", len(baseline) >= 50,
          f"{len(baseline)} sign-ins")
    check("Baseline contains no overnight activity (03:00 is anomalous)",
          not (hours & {0, 1, 2, 3, 4, 5}), f"hours seen: {min(hours)}-{max(hours)}")
    check("Baseline uses only managed devices",
          all(r["DeviceDetail"]["isManaged"] for r in baseline))

    # False positive must be present and must be distinguishable
    dubai = [r for r in signins if r["Location"] == "AE" and r["ResultType"] == "0"]
    check("Benign foreign-travel false positive present", len(dubai) >= 3,
          f"{len(dubai)} events")
    check("False positive is distinguishable by device trust",
          all(r["DeviceDetail"]["isManaged"] for r in dubai))

    # Step 3: spray detection
    fails = [r for r in signins if r["ResultType"] in ("50126", "50053", "50076")]
    buckets = defaultdict(list)
    for r in fails:
        buckets[(r["IPAddress"], r["TimeGenerated"][:13])].append(
            r["UserPrincipalName"])

    fired = {ip for (ip, _), users in buckets.items()
             if len(set(users)) >= 10 and len(users) / len(set(users)) <= 3}
    check("Spray rule fires on attacker infrastructure",
          fired and fired <= ATTACKER_IPS, f"fired on {sorted(fired)}")
    check("Spray rule produces no false positives on corporate egress",
          not (fired - ATTACKER_IPS))

    # Spray = credential-guessing only. The 50076 MFA challenge on Day 0
    # is lateral movement, not spray, so it is excluded here.
    spray = [r for r in fails if r["IPAddress"] in ATTACKER_IPS
             and r["ResultType"] in ("50126", "50053")]
    per_user = Counter(r["UserPrincipalName"] for r in spray)
    check("Spray is broad", len(per_user) >= 25, f"{len(per_user)} accounts")
    check("Spray is low-volume per account (evades naive count threshold)",
          max(per_user.values()) < 20, f"max {max(per_user.values())} per account")
    nights = {r["TimeGenerated"][:10] for r in spray}
    check("Spray spans three nights", len(nights) == 3, sorted(nights))

    # Naive rule must MISS — this is the point of the exercise
    naive = {ip for (ip, _), users in buckets.items() if len(users) > 20}
    check("Naive per-IP volume rule (>20/hr) misses this actor",
          not naive, f"naive fired on {sorted(naive) or 'nothing'}")

    # Step 4: persistence
    mfa_reg = [r for r in audits
               if "registered security info" in r["OperationName"]
               and r["InitiatedBy"]["user"]["ipAddress"] in ATTACKER_IPS]
    check("Attacker MFA registration present in AuditLogs", len(mfa_reg) == 1)

    rules = [r for r in office if r["Operation"] == "New-InboxRule"]
    check("Two concealment inbox rules created", len(rules) == 2)
    check("Inbox rules use blank-style names",
          all(set(p["Value"]) <= {"."} for r in rules
              for p in r["Parameters"] if p["Name"] == "Name"))
    check("At least one rule filters on finance keywords",
          any("invoice" in p["Value"].lower() for r in rules
              for p in r["Parameters"] if "Contains" in p["Name"]))
    check("At least one rule filters on ICS vendor correspondence",
          any("siemens" in p["Value"].lower() for r in rules
              for p in r["Parameters"] if "Contains" in p["Name"]))

    accessed = [r for r in office if r["Operation"] == "MailItemsAccessed"]
    check("Mailbox reconnaissance recorded", len(accessed) >= 5,
          f"{len(accessed)} events, "
          f"{sum(r.get('OperationCount', 0) for r in accessed)} items")
    check("Fraudulent outbound message present",
          any(r["Operation"] == "Send" for r in office))

    # Step 5: scope
    blocked = [r for r in signins
               if r["IPAddress"] in ATTACKER_IPS and r["ResultType"] == "50076"]
    check("Lateral movement attempt blocked by Conditional Access",
          len(blocked) >= 1, [r["UserPrincipalName"] for r in blocked])

    compromised = {r["UserPrincipalName"] for r in signins
                   if r["IPAddress"] in ATTACKER_IPS and r["ResultType"] == "0"}
    check("Exactly one account confirmed compromised",
          compromised == {VICTIM}, sorted(compromised))

    # Report
    width = max(len(n) for _, n, _ in results)
    failed = 0
    for ok, name, detail in results:
        mark = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        extra = f"   {detail}" if detail else ""
        print(f"[{mark}] {name:<{width}}{extra}")

    print(f"\n{len(results) - failed}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
