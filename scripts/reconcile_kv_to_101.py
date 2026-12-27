#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server_store.db import connect
from server_store.runtime import build_client


USER_KEY = re.compile(r"^school:([^:]+):user:([^:]+)$")


def list_keys(kv, prefix: str) -> list[str]:
    cursor = ""
    names: list[str] = []
    while True:
        params = {"prefix": prefix, "limit": 1000}
        if cursor:
            params["cursor"] = cursor
        response = kv.session.get(f"{kv.base_url}/keys", params=params, timeout=kv.timeout)
        response.raise_for_status()
        payload = response.json()
        names.extend(str(row.get("name") or "") for row in payload.get("result") or [])
        cursor = str((payload.get("result_info") or {}).get("cursor") or "")
        if not cursor:
            return names


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--retry-missing", action="store_true")
    args = parser.parse_args()

    conn = connect()
    try:
        canonical = {
            (str(row["school_id"]), str(row["user_id"]))
            for row in conn.execute("SELECT school_id, user_id FROM users")
        }
    finally:
        conn.close()

    kv = build_client()
    keys = list_keys(kv, "school:")
    user_keys = {}
    schools = {school_id for school_id, _ in canonical}
    for key in keys:
        match = USER_KEY.match(key)
        if match:
            identity = match.groups()
            user_keys[identity] = key
            schools.add(identity[0])
        elif key.endswith(":users") or key.endswith(":users:full"):
            schools.add(key.split(":", 2)[1])

    missing = canonical - set(user_keys)
    if args.retry_missing:
        print({"missingFromKv": len(missing), "retry": True})
        if len(missing) != 1:
            raise SystemExit("expected exactly one interrupted deletion")
        api_key = os.getenv("SERVER_DISPATCH_API_KEY", "").strip()
        if not api_key:
            raise SystemExit("SERVER_DISPATCH_API_KEY missing")
        school_id, user_id = next(iter(missing))
        response = requests.post(
            "http://127.0.0.1:8090/api/internal/user-delete",
            headers={"X-API-Key": api_key},
            json={"schoolId": school_id, "userId": user_id},
            timeout=60,
        )
        response.raise_for_status()
        if not response.json().get("ok"):
            raise SystemExit("internal deletion failed")
        print({"deleted": 1, "ok": True})
        return

    index_entries: set[tuple[str, str]] = set()
    snapshot_entries: set[tuple[str, str]] = set()
    for school_id in schools:
        for user_id in kv.get_json(f"school:{school_id}:users") or []:
            index_entries.add((school_id, str(user_id)))
        for user in kv.get_json(f"school:{school_id}:users:full") or []:
            if isinstance(user, dict) and str(user.get("id") or ""):
                snapshot_entries.add((school_id, str(user["id"])))

    extras = (set(user_keys) | index_entries | snapshot_entries) - canonical
    print({
        "canonical": len(canonical),
        "kvUserKeys": len(user_keys),
        "kvIndexEntries": len(index_entries),
        "kvSnapshotEntries": len(snapshot_entries),
        "extraUsers": len(extras),
        "missingFromKv": len(canonical - set(user_keys)),
        "applied": args.apply,
    })
    if not args.apply or not extras:
        return

    by_school: dict[str, set[str]] = {}
    for school_id, user_id in extras:
        by_school.setdefault(school_id, set()).add(user_id)
        kv.delete_key(f"school:{school_id}:user:{user_id}")
    for school_id, user_ids in by_school.items():
        kv.put_json(
            f"school:{school_id}:users",
            [value for value in kv.get_json(f"school:{school_id}:users") or [] if str(value) not in user_ids],
        )
        kv.put_json(
            f"school:{school_id}:users:full",
            [user for user in kv.get_json(f"school:{school_id}:users:full") or [] if not isinstance(user, dict) or str(user.get("id") or "") not in user_ids],
        )
    paused = kv.get_json("meta:paused_users") or []
    kv.put_json(
        "meta:paused_users",
        [row for row in paused if not isinstance(row, dict) or (str(row.get("schoolId") or ""), str(row.get("userId") or "")) not in extras],
    )


if __name__ == "__main__":
    main()
