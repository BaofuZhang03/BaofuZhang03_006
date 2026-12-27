#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server_store.db import connect
from server_store.runtime import build_client, load_env_file


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    load_env_file()
    kv = build_client()
    conn = connect()
    try:
        rows = conn.execute("SELECT school_id, user_id FROM users").fetchall()
        school_ids = {str(row["school_id"]) for row in rows}
        kv_users = {
            (school_id, str(user.get("id") or ""))
            for school_id in school_ids
            for user in (kv.get_json(f"school:{school_id}:users:full") or [])
            if isinstance(user, dict) and str(user.get("id") or "")
        }
        missing = [
            (str(row["school_id"]), str(row["user_id"]))
            for row in rows
            if (str(row["school_id"]), str(row["user_id"])) not in kv_users
        ]
    finally:
        conn.close()

    print({"missingFromKv": len(missing), "applied": args.apply})
    if not args.apply:
        return
    if len(missing) != 1:
        raise SystemExit("expected exactly one interrupted deletion")
    api_key = os.getenv("SERVER_DISPATCH_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("SERVER_DISPATCH_API_KEY missing")
    school_id, user_id = missing[0]
    response = requests.post(
        "http://127.0.0.1:8090/api/internal/user-delete",
        headers={"X-API-Key": api_key},
        json={"schoolId": school_id, "userId": user_id},
        timeout=60,
    )
    response.raise_for_status()
    payload = response.json()
    if not payload.get("ok"):
        raise SystemExit("internal deletion failed")
    print({"deleted": 1, "ok": True})


if __name__ == "__main__":
    main()
