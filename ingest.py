#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from schema import TABLES, prepare, stream_name  # noqa: E402

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"

MAX_BATCH_BYTES = 700_000
MAX_BATCH_RECORDS = 500


def load_env() -> dict:
    env_file = HERE / ".env"
    if not env_file.exists():
        sys.exit("azure/.env not found. Run: python3 azure/deploy.py")
    env = {}
    for line in env_file.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip()
    env.update({k: v for k, v in os.environ.items() if k in env})
    return env


def batches(records: list[dict]):
    """Yield batches under both the size and count limits."""
    batch: list[dict] = []
    size = 2  # the enclosing []
    for record in records:
        encoded = len(json.dumps(record, separators=(",", ":"))) + 1
        if batch and (size + encoded > MAX_BATCH_BYTES
                      or len(batch) >= MAX_BATCH_RECORDS):
            yield batch
            batch, size = [], 2
        batch.append(record)
        size += encoded
    if batch:
        yield batch


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--table", action="append",
                    help="ingest only this table; repeatable")
    ap.add_argument("--dry-run", action="store_true",
                    help="prepare and validate every record, send nothing")
    args = ap.parse_args()

    targets = args.table or list(TABLES)
    unknown = set(targets) - set(TABLES)
    if unknown:
        sys.exit(f"unknown table(s): {sorted(unknown)}")

    env = {} if args.dry_run else load_env()

    session = None
    if not args.dry_run:
        try:
            import requests
            from azure.identity import ClientSecretCredential
        except ImportError:
            sys.exit("pip install azure-identity requests")

        credential = ClientSecretCredential(
            tenant_id=env["AZURE_TENANT_ID"],
            client_id=env["AZURE_CLIENT_ID"],
            client_secret=env["AZURE_CLIENT_SECRET"])
        token = credential.get_token("https://monitor.azure.com/.default").token
        session = requests.Session()
        session.headers.update({"Authorization": f"Bearer {token}",
                                "Content-Type": "application/json"})

    total = 0
    for table in targets:
        source = DATA / TABLES[table]["source"]
        if not source.exists():
            sys.exit(f"{source} not found. Run: python3 generate_logs.py")

        raw = [json.loads(line) for line in
               source.read_text().splitlines() if line.strip()]
        records = [prepare(r, table) for r in raw]

        if args.dry_run:
            columns = set()
            for r in records:
                columns |= set(r)
            print(f"{table:20} {len(records):>5} records  "
                  f"columns present: {len(columns)}/"
                  f"{len(TABLES[table]['columns'])}")
            total += len(records)
            continue

        url = (f"{env['DCE_INGEST_URL']}/dataCollectionRules/"
               f"{env['DCR_IMMUTABLE_ID']}/streams/{stream_name(table)}"
               f"?api-version=2023-01-01")

        sent = 0
        for i, batch in enumerate(batches(records), 1):
            for attempt in range(5):
                response = session.post(url, data=json.dumps(batch), timeout=60)
                if response.status_code in (200, 202, 204):
                    break
                if response.status_code == 429:
                    wait = int(response.headers.get("Retry-After", 2 ** attempt))
                    print(f"  throttled, waiting {wait}s")
                    time.sleep(wait)
                    continue
                sys.exit(f"\n{table} batch {i} failed: "
                         f"{response.status_code} {response.text[:400]}")
            else:
                sys.exit(f"{table} batch {i}: gave up after 5 attempts")
            sent += len(batch)
            print(f"  {table}: {sent}/{len(records)}", end="\r", flush=True)

        print(f"  {table}: {sent}/{len(records)} sent      ")
        total += sent

    if args.dry_run:
        print(f"\ndry run OK — {total} records would be sent")
        return 0

    print(f"""
{total} records sent.

Give it 5-10 minutes, then check in Log Analytics:
If the tables are empty after 15 minutes, the usual causes are the role
assignment not having propagated, or the DCR stream name not matching the
table. Both show as a 204 on the way in.
""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
