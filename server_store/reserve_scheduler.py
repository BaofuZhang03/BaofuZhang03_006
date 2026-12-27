#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
import json
import os
import random
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from server_store.repository import list_schools, list_users_by_school, open_repo
from server_store.primary_server import load_primary_server_config, load_primary_server_environment
from utils.time_utils import infer_use_custom_day


BEIJING_TZ = dt.timezone(dt.timedelta(hours=8))
WEEK_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
STATE_DB = Path(os.getenv("RESERVE_SCHEDULER_STATE_DB", str(PROJECT_ROOT / "server_store" / "reserve_scheduler.sqlite3"))).expanduser()
LOCAL_PRIMARY_API_URL = os.getenv(
    "RESERVE_SCHEDULER_API_URL",
    "http://127.0.0.1:8090",
).rstrip("/")
ENV_FILE = Path(os.getenv("PRIMARY_SERVER_ENV_FILE", "/etc/seat-qianduan.env")).expanduser()
POLL_SECONDS = max(2, int(os.getenv("RESERVE_SCHEDULER_POLL_SECONDS", "5") or "5"))
TRIGGER_GRACE_SECONDS = max(30, int(os.getenv("RESERVE_SCHEDULER_TRIGGER_GRACE_SECONDS", "120") or "120"))


def now_beijing() -> dt.datetime:
    return dt.datetime.now(BEIJING_TZ)


def text(value) -> str:
    return str(value or "").strip()


def primary_runtime_config() -> tuple[bool, str]:
    configured = load_primary_server_environment()
    config = load_primary_server_config()
    primary_url = text(config.get("primaryUrl"))
    local_ip = text(configured.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP"))
    api_key = text(
        configured.get("PRIMARY_SERVER_API_KEY")
        or configured.get("SERVER_DISPATCH_API_KEY")
        or os.getenv("PRIMARY_SERVER_API_KEY")
        or os.getenv("SERVER_DISPATCH_API_KEY")
    )
    primary_host = urlparse(primary_url).hostname or ""
    return (
        config.get("state") == "active" and bool(primary_host and local_ip and primary_host == local_ip),
        api_key,
    )


def parse_seconds(value) -> int | None:
    parts = text(value).replace("：", ":").split(":")
    if len(parts) not in {2, 3}:
        return None
    try:
        hour, minute = int(parts[0]), int(parts[1])
        second = int(parts[2]) if len(parts) == 3 else 0
    except ValueError:
        return None
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return None
    return hour * 3600 + minute * 60 + second


def reserve_day_offset(school: dict) -> int:
    value = school.get("reserve_day_offset")
    try:
        if value not in (None, ""):
            return max(0, int(value))
    except (TypeError, ValueError):
        pass
    return 0 if school.get("reserve_next_day") is False else 1


def active_slots(school: dict, user: dict, today: dt.date) -> list[dict]:
    offset = reserve_day_offset(school)
    reserve_date = today + dt.timedelta(days=offset)
    schedule_date = today + dt.timedelta(days=offset) if school.get("schedule_store_by_reserve_date") is True else today
    day_config = (user.get("schedule") or {}).get(WEEK_DAYS[schedule_date.weekday()]) or {}
    if not isinstance(day_config, dict) or day_config.get("enabled") is not True:
        return []
    slots = day_config.get("slots")
    if not isinstance(slots, list):
        slots = [day_config]
    result = []
    for slot in slots:
        if not isinstance(slot, dict) or not text(slot.get("roomid")) or not text(slot.get("times")):
            continue
        range_start = text(slot.get("reserveDateStart"))
        range_end = text(slot.get("reserveDateEnd"))
        if range_start and reserve_date.isoformat() < range_start:
            continue
        if range_end and reserve_date.isoformat() > range_end:
            continue
        result.append(
            {
                "roomid": text(slot.get("roomid")),
                "seatid": (
                    [item.strip() for item in str(slot.get("seatid") or "").split(",") if item.strip()]
                    if not isinstance(slot.get("seatid"), list)
                    else slot.get("seatid")
                ),
                "times": slot.get("times"),
                "seatPageId": text(slot.get("seatPageId") or slot.get("roomid")),
                "fidEnc": text(slot.get("fidEnc") or school.get("fidEnc")),
                "backupSeats": slot.get("backupSeats") or "",
                "backupSlots": slot.get("backupSlots") or [],
                "reserveDateStart": range_start,
                "reserveDateEnd": range_end,
                "use_custom_day": infer_use_custom_day(slot.get("times"), slot.get("use_custom_day")),
            }
        )
    return result


def _parse_range(value, fallback: int) -> tuple[int, int]:
    if isinstance(value, (list, tuple)) and len(value) >= 2:
        try:
            return int(value[0]), int(value[1])
        except (TypeError, ValueError):
            return fallback, fallback
    if isinstance(value, str) and "," in value:
        parts = value.split(",", 1)
        try:
            return int(parts[0].strip()), int(parts[1].strip())
        except (TypeError, ValueError):
            return fallback, fallback
    return fallback, fallback


def _random_unique(lo: int, hi: int, used: set[int]) -> int:
    low, high = min(lo, hi), max(lo, hi)
    available = [value for value in range(low, high + 1) if value not in used]
    value = random.choice(available) if available else random.randint(low, high)
    used.add(value)
    return value


def _dispatch_strategy(school: dict, user: dict, used: dict[str, set[int]]) -> dict:
    base = school.get("strategy") if isinstance(school.get("strategy"), dict) else {}
    top = user.get("user_top_config") if user.get("user_top_config_enabled") is True else {}
    top = top if isinstance(top, dict) else {}
    strategy = dict(base)
    overrides = {
        "mode": top.get("mode"),
        "first_token_date_mode": top.get("first_token_date_mode"),
        "pre_fetch_token_range_ms": top.get("pre_fetch_token_range_ms"),
        "first_submit_offset_range_ms": top.get("first_submit_offset_range_ms"),
        "fast_probe_start_range_ms": top.get("fast_probe_start_range_ms"),
        "slider_lead_seconds_range": top.get("slider_lead_seconds_range"),
    }
    for key, value in overrides.items():
        if value not in (None, ""):
            strategy[key] = value

    login_lo, login_hi = _parse_range(strategy.get("login_lead_seconds_range"), int(strategy.get("login_lead_seconds") or 18))
    probe_lo, probe_hi = _parse_range(strategy.get("fast_probe_start_range_ms"), int(strategy.get("fast_probe_start_offset_ms") or 14))
    prefetch_lo, prefetch_hi = _parse_range(strategy.get("pre_fetch_token_range_ms"), int(strategy.get("pre_fetch_token_ms") or 1531))
    first_lo, first_hi = _parse_range(strategy.get("first_submit_offset_range_ms"), int(strategy.get("first_submit_offset_ms") or 9))
    strategy["login_lead_seconds"] = _random_unique(login_lo, login_hi, used["login"])
    strategy["fast_probe_start_offset_ms"] = random.randint(min(probe_lo, probe_hi), max(probe_lo, probe_hi))
    strategy["pre_fetch_token_ms"] = _random_unique(prefetch_lo, prefetch_hi, used["prefetch"])
    strategy["first_submit_offset_ms"] = _random_unique(first_lo, first_hi, used["first"])
    if "slider_lead_seconds_range" in strategy:
        slider_lo, slider_hi = _parse_range(strategy.get("slider_lead_seconds_range"), 10)
        slider_lo = max(5000, slider_lo * 1000 if 0 <= slider_lo < 30 else slider_lo)
        slider_hi = max(5000, slider_hi * 1000 if 0 <= slider_hi < 30 else slider_hi)
        slider = _random_unique(slider_lo, slider_hi, used["slider"])
        strategy["slider_lead_seconds_range"] = [slider, slider]
    strategy.pop("burst_offsets_ms", None)
    strategy.pop("burst_jitter_range_ms", None)
    return strategy


def build_users(school: dict, today: dt.date) -> list[dict]:
    users = []
    with open_repo() as conn:
        source_users = list_users_by_school(conn, text(school.get("id")))
    used = {"login": set(), "slider": set(), "prefetch": set(), "first": set()}
    for user in source_users:
        if text(user.get("status") or "active") != "active":
            continue
        slots = active_slots(school, user, today)
        if not slots:
            continue
        top_config = user.get("user_top_config") if isinstance(user.get("user_top_config"), dict) else {}
        users.append(
            {
                "id": text(user.get("id")),
                "username": text(user.get("phone") or user.get("username")),
                "password": text(user.get("password")),
                "remark": text(user.get("remark") or user.get("username") or user.get("phone")),
                "nickname": text(user.get("username") or user.get("remark")),
                "user_top_config_enabled": user.get("user_top_config_enabled") is True,
                "user_top_config": user.get("user_top_config") if isinstance(user.get("user_top_config"), dict) else {},
                "slots": slots,
                "trigger_time": text(school.get("trigger_time")),
                "endtime": text(
                    school.get("endtime")
                    if school.get("test_time_override_active") is True
                    else top_config.get("endtime") or school.get("endtime")
                ),
                "seat_api_mode": text(school.get("seat_api_mode") or "auto"),
                "reserve_next_day": reserve_day_offset(school) != 0,
                "reserve_day_offset": reserve_day_offset(school),
                "enable_slider": school.get("enable_slider") is True,
                "enable_textclick": school.get("enable_textclick") is True,
                "enable_iconclick": school.get("enable_iconclick") is True,
                "iconclick_ocr_provider": text(school.get("iconclick_ocr_provider")),
                "enable_rotate": school.get("enable_rotate") is True,
                "rotate_ocr_provider": text(school.get("rotate_ocr_provider")),
                "strategy": _dispatch_strategy(school, user, used),
            }
        )
    return users


def github_token(school: dict) -> str:
    key = text(school.get("github_token_key")).upper()
    environment = load_primary_server_environment()
    if key:
        value = text(environment.get(f"GH_TOKEN_{key}", os.getenv(f"GH_TOKEN_{key}")))
        if value:
            return value
    return text(environment.get("GH_TOKEN", os.getenv("GH_TOKEN")))


def init_state() -> None:
    STATE_DB.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(STATE_DB) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS reserve_dispatch_runs (dispatch_key TEXT PRIMARY KEY, status TEXT NOT NULL, updated_at TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')")
        conn.execute("CREATE TABLE IF NOT EXISTS reserve_test_overrides (school_id TEXT PRIMARY KEY, trigger_time TEXT NOT NULL, endtime TEXT NOT NULL, reserve_day_offset INTEGER NOT NULL, expires_at TEXT NOT NULL)")

        conn.execute("""CREATE TABLE IF NOT EXISTS executor_batches (
            dispatch_id TEXT PRIMARY KEY, sent_at TEXT NOT NULL, school TEXT, batch_no INTEGER,
            expected INTEGER, deadline TEXT, target TEXT, route TEXT, state TEXT, run_id TEXT)""")


def save_test_override(school_id: str, trigger_time: str, endtime: str, reserve_day_offset_value: int, ttl_seconds: int = 180) -> dict:
    init_state()
    expires_at = now_beijing() + dt.timedelta(seconds=ttl_seconds)
    with sqlite3.connect(STATE_DB) as conn:
        conn.execute(
            "INSERT INTO reserve_test_overrides (school_id, trigger_time, endtime, reserve_day_offset, expires_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(school_id) DO UPDATE SET trigger_time=excluded.trigger_time, endtime=excluded.endtime, reserve_day_offset=excluded.reserve_day_offset, expires_at=excluded.expires_at",
            (text(school_id), text(trigger_time), text(endtime), int(reserve_day_offset_value), expires_at.isoformat()),
        )
    return {
        "active": True,
        "triggerTime": text(trigger_time),
        "endTime": text(endtime),
        "reserveDayOffset": int(reserve_day_offset_value),
        "expiresAt": expires_at.isoformat(),
    }


def get_test_override(school_id: str) -> dict | None:
    init_state()
    with sqlite3.connect(STATE_DB) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT trigger_time, endtime, reserve_day_offset, expires_at FROM reserve_test_overrides WHERE school_id = ?",
            (text(school_id),),
        ).fetchone()
        if not row:
            return None
        try:
            expires_at = dt.datetime.fromisoformat(row["expires_at"])
        except ValueError:
            conn.execute("DELETE FROM reserve_test_overrides WHERE school_id = ?", (text(school_id),))
            return None
        if expires_at <= now_beijing():
            conn.execute("DELETE FROM reserve_test_overrides WHERE school_id = ?", (text(school_id),))
            return None
        return {
            "active": True,
            "triggerTime": row["trigger_time"],
            "endTime": row["endtime"],
            "reserveDayOffset": int(row["reserve_day_offset"]),
            "expiresAt": row["expires_at"],
        }


def clear_test_override(school_id: str) -> None:
    init_state()
    with sqlite3.connect(STATE_DB) as conn:
        conn.execute("DELETE FROM reserve_test_overrides WHERE school_id = ?", (text(school_id),))


def already_dispatched(dispatch_key: str) -> bool:
    with sqlite3.connect(STATE_DB) as conn:
        row = conn.execute("SELECT status FROM reserve_dispatch_runs WHERE dispatch_key = ?", (dispatch_key,)).fetchone()
    return bool(row and row[0] == "ok")


def mark_dispatch(dispatch_key: str, status: str, detail: str = "") -> None:
    with sqlite3.connect(STATE_DB) as conn:
        conn.execute(
            "INSERT INTO reserve_dispatch_runs (dispatch_key, status, updated_at, detail) VALUES (?, ?, ?, ?) ON CONFLICT(dispatch_key) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at, detail=excluded.detail",
            (dispatch_key, status, now_beijing().isoformat(), text(detail)[:500]),
        )


def dispatch_school(
    school: dict,
    now: dt.datetime,
    primary_api_key: str,
    *,
    force: bool = False,
    user_id: str = "",
) -> dict:
    school_id = text(school.get("id"))
    trigger_seconds = parse_seconds(school.get("trigger_time"))
    if not school_id or trigger_seconds is None:
        return {"ok": False, "error": "学校缺少有效开始时间"}
    current_seconds = now.hour * 3600 + now.minute * 60 + now.second
    delta = current_seconds - trigger_seconds
    if not force and (delta < 0 or delta > TRIGGER_GRACE_SECONDS):
        return {"ok": True, "skipped": True, "reason": "outside_trigger_window"}
    dispatch_key = (
        f"manual:{now.isoformat()}:{school_id}"
        if force
        else f"{now.date().isoformat()}:{school_id}:{trigger_seconds}"
    )
    if not force and already_dispatched(dispatch_key):
        return {"ok": True, "skipped": True, "reason": "already_dispatched"}
    users = build_users(school, now.date())
    if user_id:
        users = [user for user in users if text(user.get("id")) == text(user_id)]
        if not users:
            return {"ok": False, "error": "用户不存在、已暂停或今天没有有效计划"}
    if not users:
        if not force:
            mark_dispatch(dispatch_key, "ok", "没有符合今天计划的用户")
        return {"ok": True, "triggeredUsers": 0, "okBatches": 0, "totalBatches": 0}
    target = text(school.get("dispatch_target") or "server_relay").lower()
    if target == "server":
        target = "server_relay"
    max_concurrency = max(1, int(school.get("server_max_concurrency") or school.get("server_concurrency") or 13))
    batch_size = max_concurrency if target == "server_relay" else 10
    batches = [users[index:index + batch_size] for index in range(0, len(users), batch_size)]
    default_executor_url = load_primary_server_config().get("primaryUrl", "")
    responses = []
    endpoint = "/api/internal/executor-dispatch" if target == "server_relay" else "/api/internal/reserve-dispatch"
    for index, batch in enumerate(batches, start=1):
        payload = {
            "dispatch_id": f"primary-{dispatch_key.replace(':', '-')}-{index:02d}",
            "school_id": school_id,
            "school_name": text(school.get("name")),
            "trigger_date": now.date().isoformat(),
            "batch_index": index,
            "batch_total": len(batches),
            "dispatch_target": target,
            "server_max_concurrency": max_concurrency,
            "reserve_day_offset": reserve_day_offset(school),
            "schedule_mapping": {
                "enabled": school.get("schedule_store_by_reserve_date") is True,
                "day_offset": reserve_day_offset(school),
            },
            "dispatch_context": {"source": "primary_scheduler_manual" if force else "primary_scheduler", "scope": "school"},
            "users": batch,
        }
        body = {
            "payload": payload,
            "dispatchTarget": target,
            "serverUrl": text(school.get("server_url")) or f"{default_executor_url}/dispatch",
            "serverApiKey": text(school.get("server_api_key")) or primary_api_key,
            "githubToken": github_token(school),
            "repo": text(school.get("repo")),
            "githubTokenKey": text(school.get("github_token_key")),
        }
        try:
            response = requests.post(
                f"{LOCAL_PRIMARY_API_URL}{endpoint}",
                headers={"Content-Type": "application/json", "X-API-Key": primary_api_key},
                json=body,
                timeout=30,
            )
            data = response.json() if response.content else {}
            accepted = (
                response.ok
                and isinstance(data, dict)
                and data.get("ok") is True
                and (target != "server_relay" or data.get("acknowledged") is True)
            )
            responses.append(data)
            if not accepted:
                detail = json.dumps(data, ensure_ascii=False)
                mark_dispatch(dispatch_key, "failed", detail)
                response_detail = data.get("response") if isinstance(data, dict) else None
                if isinstance(response_detail, dict) and response_detail.get("ignored"):
                    error_message = "该用户已有预约任务正在执行，本次未新建任务" if user_id else "该批次的用户已有预约任务正在执行"
                else:
                    error_message = text(data.get("error")) if isinstance(data, dict) else ""
                    if not error_message and isinstance(response_detail, dict):
                        error_message = text(response_detail.get("error"))
                    error_message = error_message or "主服务器未确认任务分发"
                return {"ok": False, "error": error_message, "triggeredUsers": len(users), "okBatches": index - 1, "totalBatches": len(batches), "response": data}
        except Exception as exc:
            mark_dispatch(dispatch_key, "failed", str(exc))
            return {"ok": False, "error": str(exc), "triggeredUsers": len(users), "okBatches": index - 1, "totalBatches": len(batches)}

    mark_dispatch(dispatch_key, "ok", json.dumps(responses, ensure_ascii=False))
    return {"ok": True, "triggeredUsers": len(users), "okBatches": len(batches), "totalBatches": len(batches), "dispatchId": f"primary-{dispatch_key.replace(':', '-')}", "response": responses[-1] if responses else {}}


def main() -> int:
    if text(os.getenv("PRIMARY_RESERVE_SCHEDULER_ENABLED", "0")).lower() not in {"1", "true", "yes", "on"}:
        return 0
    init_state()
    while True:
        is_primary, primary_api_key = primary_runtime_config()
        if not is_primary:
            time.sleep(POLL_SECONDS)
            continue
        if not primary_api_key:
            print("PRIMARY_SERVER_API_KEY 未配置", flush=True)
            time.sleep(POLL_SECONDS)
            continue
        now = now_beijing()
        with open_repo() as conn:
            schools = list_schools(conn)
        for school in schools:
            try:
                dispatch_school(school, now, primary_api_key)
            except Exception as exc:
                print(f"reserve scheduler school={school.get('id', '')} failed: {exc}", flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
