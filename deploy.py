#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from schema import TABLES, stream_name  # noqa: E402

HERE = Path(__file__).resolve().parent
APP_NAME = "ceo-ato-lab-ingest"


def az(*args, check=True, capture=True):
    """Run an az command, returning parsed JSON where there is any."""
    cmd = [shutil.which("az") or "az", *args]
    proc = subprocess.run(cmd, capture_output=capture, text=True)
    if check and proc.returncode != 0:
        print(f"\n  command failed: {' '.join(cmd)}", file=sys.stderr)
        print(f"  {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    if not capture or not proc.stdout.strip():
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.stdout.strip()


def step(message):
    print(f"→ {message}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--resource-group", default="ceo-ato-lab")
    ap.add_argument("--location", default="uksouth")
    ap.add_argument("--workspace", default="ceo-ato-lab-ws")
    ap.add_argument("--daily-cap-gb", type=float, default=1.0,
                    help="hard ingestion cap. The dataset is ~2 MB, so 1 GB is "
                         "generous. This is the guard rail; do not remove it.")
    args = ap.parse_args()

    if not shutil.which("az"):
        print("az CLI not found. Install from "
              "https://learn.microsoft.com/cli/azure/install-azure-cli",
              file=sys.stderr)
        return 1

    account = az("account", "show", "-o", "json")
    sub_id = account["id"]
    tenant_id = account["tenantId"]
    print(f"subscription: {account['name']} ({sub_id})\n")

    rg, loc, ws = args.resource_group, args.location, args.workspace

    #resource group
    step(f"resource group {rg}")
    az("group", "create", "-n", rg, "-l", loc, "-o", "none", capture=False)

    #workspace
    step(f"log analytics workspace {ws}")
    existing = az("monitor", "log-analytics", "workspace", "show",
                  "-g", rg, "-n", ws, "-o", "json", check=False)
    if not existing:
        existing = az("monitor", "log-analytics", "workspace", "create",
                      "-g", rg, "-n", ws, "-l", loc, "-o", "json")
    workspace_id = existing["id"]

    step(f"daily ingestion cap: {args.daily_cap_gb} GB")
    az("monitor", "log-analytics", "workspace", "update",
       "-g", rg, "-n", ws, "--quota", str(args.daily_cap_gb), "-o", "none",
       capture=False)

    #data collection endpoint
    dce_name = f"{ws}-dce"
    step(f"data collection endpoint {dce_name}")
    dce = az("monitor", "data-collection", "endpoint", "show",
             "-g", rg, "-n", dce_name, "-o", "json", check=False)
    if not dce:
        dce = az("monitor", "data-collection", "endpoint", "create",
                 "-g", rg, "-n", dce_name, "-l", loc,
                 "--public-network-access", "Enabled", "-o", "json")
    dce_id = dce["id"]
    ingest_url = dce["logsIngestion"]["endpoint"]

    #custom tables
    for table, spec in TABLES.items():
        step(f"table {table}")
        found = az("monitor", "log-analytics", "workspace", "table", "show",
                   "-g", rg, "--workspace-name", ws, "-n", table,
                   "-o", "json", check=False)
        if found:
            print(f"    exists, leaving alone")
            continue
        columns = [f"{name}={typ}" for name, typ in spec["columns"].items()]
        az("monitor", "log-analytics", "workspace", "table", "create",
           "-g", rg, "--workspace-name", ws, "-n", table,
           "--columns", *columns, "-o", "none", capture=False)

    #data collection rule
    dcr_name = f"{ws}-dcr"
    step(f"data collection rule {dcr_name}")
    rule = {
        "location": loc,
        "properties": {
            "dataCollectionEndpointId": dce_id,
            "streamDeclarations": {
                stream_name(t): {
                    "columns": [{"name": n, "type": ty}
                                for n, ty in spec["columns"].items()]
                } for t, spec in TABLES.items()
            },
            "destinations": {
                "logAnalytics": [{
                    "workspaceResourceId": workspace_id,
                    "name": "law",
                }]
            },
            "dataFlows": [{
                "streams": [stream_name(t)],
                "destinations": ["law"],
                # 'source' passes records through unmodified. Any enrichment
                # or filtering would go here as KQL, and would then apply
                # before billing rather than after.
                "transformKql": "source",
                "outputStream": stream_name(t),
            } for t in TABLES],
        },
    }
    rule_file = HERE / "dcr.generated.json"
    rule_file.write_text(json.dumps(rule, indent=2))

    dcr = az("monitor", "data-collection", "rule", "create",
             "-g", rg, "-n", dcr_name, "-l", loc,
             "--rule-file", str(rule_file), "-o", "json")
    dcr_id = dcr["id"]
    dcr_immutable_id = dcr["immutableId"]

    #identity
    step(f"app registration {APP_NAME}")
    apps = az("ad", "app", "list", "--display-name", APP_NAME, "-o", "json")
    if apps:
        app = apps[0]
        print("    exists, resetting credential")
    else:
        app = az("ad", "app", "create", "--display-name", APP_NAME, "-o", "json")
    client_id = app["appId"]

    sp = az("ad", "sp", "list", "--filter", f"appId eq '{client_id}'", "-o", "json")
    if not sp:
        sp = [az("ad", "sp", "create", "--id", client_id, "-o", "json")]
    sp_object_id = sp[0]["id"]

    cred = az("ad", "app", "credential", "reset", "--id", client_id,
              "--years", "1", "-o", "json")
    client_secret = cred["password"]

    step("role assignment: Monitoring Metrics Publisher on the DCR")
    for attempt in range(6):
        result = az("role", "assignment", "create",
                    "--assignee-object-id", sp_object_id,
                    "--assignee-principal-type", "ServicePrincipal",
                    "--role", "Monitoring Metrics Publisher",
                    "--scope", dcr_id, "-o", "json", check=False)
        if result:
            break
        time.sleep(10)
        print(f"    waiting for principal to propagate ({attempt + 1}/6)")
    else:
        print("    could not assign the role automatically. Assign "
              "'Monitoring Metrics Publisher' to the app on the DCR by hand.",
              file=sys.stderr)

    # output
    env = HERE / ".env"
    env.write_text("\n".join([
        f"AZURE_TENANT_ID={tenant_id}",
        f"AZURE_CLIENT_ID={client_id}",
        f"AZURE_CLIENT_SECRET={client_secret}",
        f"DCE_INGEST_URL={ingest_url}",
        f"DCR_IMMUTABLE_ID={dcr_immutable_id}",
        f"WORKSPACE_NAME={ws}",
        f"RESOURCE_GROUP={rg}",
    ]) + "\n")
    env.chmod(0o600)

   
    return 0


if __name__ == "__main__":
    sys.exit(main())
