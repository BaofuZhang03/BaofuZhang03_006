#!/usr/bin/env python3
"""Merge a consistent 101 snapshot into the new main server database.

The source snapshot is authoritative for identities shared by both servers.
Users that only exist on the target are preserved. Operational sync queues and
administrator accounts are intentionally left untouched.
"""

from __future__ import annotations

import argparse
import sqlite3


MAIN_TABLES_WITH_ID = ("renewal_events", "renewal_daily_logs", "reserve_results", "service_audits")


def columns(conn: sqlite3.Connection, database: str, table: str) -> list[str]:
    return [row[1] for row in conn.execute(f"PRAGMA {database}.table_info({table})")]


def common_columns(conn: sqlite3.Connection, left: str, right: str, table: str) -> list[str]:
    right_columns = set(columns(conn, right, table))
    return [name for name in columns(conn, left, table) if name in right_columns]


def insert_rows(
    conn: sqlite3.Connection,
    target: str,
    source: str,
    table: str,
    *,
    conflict: str = "IGNORE",
    where: str = "",
    columns_override: list[str] | None = None,
) -> int:
    names = columns_override or common_columns(conn, target, source, table)
    quoted = ", ".join(f'"{name}"' for name in names)
    sql = (
        f'INSERT OR {conflict} INTO {target}."{table}" ({quoted}) '
        f'SELECT {quoted} FROM {source}."{table}"'
    )
    if where:
        sql += f" WHERE {where}"
    before = conn.total_changes
    conn.execute(sql)
    return conn.total_changes - before


def upsert_rows(conn: sqlite3.Connection, target: str, source: str, table: str, key: str) -> int:
    names = common_columns(conn, target, source, table)
    quoted = ", ".join(f'"{name}"' for name in names)
    updates = ", ".join(
        f'"{name}"=excluded."{name}"' for name in names if name != key
    )
    sql = (
        f'INSERT INTO {target}."{table}" ({quoted}) '
        f'SELECT {quoted} FROM {source}."{table}" WHERE 1=1 '
        f'ON CONFLICT("{key}") DO UPDATE SET {updates}'
    )
    before = conn.total_changes
    conn.execute(sql)
    return conn.total_changes - before


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-main", required=True)
    parser.add_argument("--source-main", required=True)
    parser.add_argument("--target-sign", required=True)
    parser.add_argument("--source-sign", required=True)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()

    conn = sqlite3.connect(args.target_main, timeout=60)
    conn.execute("PRAGMA busy_timeout=60000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("ATTACH DATABASE ? AS src", (args.source_main,))
    conn.execute("ATTACH DATABASE ? AS sign", (args.target_sign,))
    conn.execute("ATTACH DATABASE ? AS src_sign", (args.source_sign,))

    needs_kv_cleanup_column = "kv_cleanup_pending" not in set(
        columns(conn, "main", "renewal_profiles")
    )

    counts = {}
    for database, table in (
        ("main", "users"), ("src", "users"),
        ("main", "renewal_profiles"), ("src", "renewal_profiles"),
        ("main", "renewal_events"), ("src", "renewal_events"),
        ("main", "renewal_daily_logs"), ("src", "renewal_daily_logs"),
        ("main", "reserve_results"), ("src", "reserve_results"),
        ("sign", "user_collection_settings"), ("src_sign", "user_collection_settings"),
        ("sign", "user_sign_feature_settings"), ("src_sign", "user_sign_feature_settings"),
    ):
        counts[f"{database}.{table}"] = conn.execute(
            f'SELECT COUNT(*) FROM {database}."{table}"'
        ).fetchone()[0]
    print({"before": counts})
    if args.report_only:
        return

    conn.execute("BEGIN IMMEDIATE")
    try:
        if needs_kv_cleanup_column:
            conn.execute(
                "ALTER TABLE main.renewal_profiles "
                "ADD COLUMN kv_cleanup_pending INTEGER NOT NULL DEFAULT 0"
            )
        source_school_ids = [
            row[0] for row in conn.execute("SELECT school_id FROM src.schools")
        ]
        source_user_ids = [
            row[0] for row in conn.execute("SELECT user_id FROM src.users")
        ]
        if not source_school_ids or not source_user_ids:
            raise RuntimeError("source snapshot has no schools or users")

        upsert_rows(conn, "main", "src", "schools", "school_id")
        upsert_rows(conn, "main", "src", "users", "user_id")

        user_placeholders = ",".join("?" for _ in source_user_ids)
        conn.execute(
            f"DELETE FROM main.user_schedules WHERE user_id IN ({user_placeholders})",
            source_user_ids,
        )
        insert_rows(
            conn,
            "main",
            "src",
            "user_schedules",
            conflict="IGNORE",
            columns_override=[
                name for name in common_columns(conn, "main", "src", "user_schedules")
                if name != "id"
            ],
        )

        upsert_rows(conn, "main", "src", "renewal_profiles", "phone")
        for table in MAIN_TABLES_WITH_ID:
            insert_rows(conn, "main", "src", table, conflict="IGNORE")

        conn.execute(
            "DELETE FROM main.school_reading_zones WHERE school_id IN "
            "(SELECT school_id FROM src.schools)"
        )
        insert_rows(
            conn,
            "main",
            "src",
            "school_reading_zones",
            conflict="IGNORE",
            columns_override=[
                name for name in common_columns(conn, "main", "src", "school_reading_zones")
                if name != "id"
            ],
        )
        conn.execute(
            "DELETE FROM main.room_seat_ranges WHERE scope_key IN "
            "(SELECT DISTINCT scope_key FROM src.room_seat_ranges)"
        )
        insert_rows(conn, "main", "src", "room_seat_ranges", conflict="IGNORE")

        insert_rows(
            conn,
            "sign",
            "src_sign",
            "source_schools",
            conflict="REPLACE",
            where="school_id IN (SELECT school_id FROM main.schools)",
        )

        insert_rows(
            conn,
            "sign",
            "src_sign",
            "source_users",
            conflict="REPLACE",
            where="user_id IN (SELECT user_id FROM main.users)",
        )
        for table in ("user_collection_settings", "user_sign_feature_settings"):
            insert_rows(
                conn,
                "sign",
                "src_sign",
                table,
                conflict="REPLACE",
                where="user_id IN (SELECT user_id FROM main.users)",
            )
        insert_rows(conn, "sign", "src_sign", "sign_control_audit_log", conflict="IGNORE")

        conn.commit()
    except Exception:
        conn.rollback()
        raise

    after = {}
    for database, table in (
        ("main", "users"), ("main", "schools"), ("main", "user_schedules"),
        ("main", "renewal_profiles"), ("main", "renewal_events"),
        ("main", "renewal_daily_logs"), ("main", "reserve_results"),
        ("main", "service_audits"), ("main", "room_seat_ranges"),
        ("main", "school_reading_zones"), ("sign", "source_schools"),
        ("sign", "source_users"), ("sign", "user_collection_settings"),
        ("sign", "user_sign_feature_settings"), ("sign", "sign_control_audit_log"),
    ):
        after[f"{database}.{table}"] = conn.execute(
            f'SELECT COUNT(*) FROM {database}."{table}"'
        ).fetchone()[0]
    checks = {
        "missing_source_users": conn.execute(
            "SELECT COUNT(*) FROM src.users s LEFT JOIN main.users t "
            "ON t.user_id=s.user_id WHERE t.user_id IS NULL"
        ).fetchone()[0],
        "missing_source_renewals": conn.execute(
            "SELECT COUNT(*) FROM src.renewal_profiles s LEFT JOIN main.renewal_profiles t "
            "ON t.phone=s.phone WHERE t.phone IS NULL"
        ).fetchone()[0],
        "foreign_key_errors": len(conn.execute("PRAGMA main.foreign_key_check").fetchall()),
        "integrity": conn.execute("PRAGMA main.integrity_check").fetchone()[0],
    }
    print({"after": after, "checks": checks})
    if checks["missing_source_users"] or checks["missing_source_renewals"]:
        raise RuntimeError("post-migration source records are missing")
    if checks["foreign_key_errors"] or checks["integrity"] != "ok":
        raise RuntimeError("post-migration database integrity check failed")


if __name__ == "__main__":
    main()
