#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server_store.db import connect
from server_store.repository import purge_user_data
from server_store.runtime import load_env_file


SIGN_DB = Path(__file__).resolve().parents[1] / "sign" / "current_reservations.sqlite3"


def purge_sign_user(school_id: str, user_id: str) -> None:
    if not SIGN_DB.exists():
        return
    conn = sqlite3.connect(SIGN_DB)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("BEGIN IMMEDIATE")
        for table in (
            "scheduled_sign_requests",
            "collection_attempts",
            "current_reservation_collections",
            "user_collection_settings",
            "user_sign_feature_settings",
            "legacy_account_handoffs",
            "source_users",
        ):
            conn.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    load_env_file()
    api_key = os.getenv("SERVER_DISPATCH_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("SERVER_DISPATCH_API_KEY missing")

    conn = connect()
    rows = conn.execute("SELECT school_id, user_id, phone FROM users").fetchall()
    extras = []
    for row in rows:
        response = requests.post(
            "http://101.43.25.136/api/internal/user-access",
            headers={"X-API-Key": api_key},
            json={"schoolId": row["school_id"], "userId": row["user_id"], "phone": row["phone"]},
            timeout=20,
        )
        if response.status_code == 404:
            extras.append((str(row["school_id"]), str(row["user_id"]), str(row["phone"])))
        elif response.status_code != 200:
            raise SystemExit(f"101 validation failed with HTTP {response.status_code}")

    print({"localUsers": len(rows), "extraUsers": len(extras), "applied": args.apply})
    if not args.apply:
        conn.close()
        return
    try:
        conn.execute("BEGIN IMMEDIATE")
        for school_id, user_id, phone in extras:
            purge_sign_user(school_id, user_id)
            purge_user_data(conn, school_id, user_id, phone)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print({"deleted": len(extras), "ok": True})


if __name__ == "__main__":
    main()
