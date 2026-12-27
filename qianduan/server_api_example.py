#!/usr/bin/env python3
from __future__ import annotations

import concurrent.futures
import base64
import json
import hashlib
import hmac
import ipaddress
import os
import re
import queue
import secrets
import signal
import shutil
import subprocess
import sys
import sqlite3
import threading
import time
import uuid
import zlib
from datetime import datetime, timezone, timedelta, date
from pathlib import Path
from urllib.parse import urlencode, urlparse

import requests
from flask import Flask, Response, jsonify, request, session, send_from_directory
from flask.sessions import SecureCookieSessionInterface

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from utils import reserve as ChaoxingReserve
from utils.encrypt import AES_Decrypt, AES_Encrypt
from server_store.db import get_db_path, init_db
from server_store.kv_sync_meta import put_school_sync_meta
from server_store.renewal_repository import (
    RENEWAL_AUTO_PAUSED_EXPIRES_FIELD,
    RENEWAL_AUTO_PAUSED_FLAG,
    RENEWAL_AUTO_PAUSED_ON_FIELD,
    extend_profile as renewal_extend_profile,
    end_profile_for_deleted_user as renewal_end_profile_for_deleted_user,
    get_preferred_user_by_phone as renewal_get_preferred_user_by_phone,
    get_profile as renewal_get_profile,
    initialize_default_profiles as renewal_initialize_default_profiles,
    cleanup_manual_missing_profiles as renewal_cleanup_manual_missing_profiles,
    list_dashboard_rows as renewal_list_dashboard_rows,
    scan_due_profiles as renewal_scan_due_profiles,
    settle_resumed_pause_streak as renewal_settle_resumed_pause_streak,
    set_profile_expiry as renewal_set_profile_expiry,
    reconcile_profile_phone_changes as renewal_reconcile_profile_phone_changes,
    update_contact as renewal_update_contact,
    update_purchase_channel as renewal_update_purchase_channel,
)
from server_store.repository import (
    add_sync_job as repo_add_sync_job,
    delete_user as repo_delete_user,
    purge_user_data as repo_purge_user_data,
    get_school_snapshot as repo_get_school_snapshot,
    get_user as repo_get_user,
    get_user_by_phone as repo_get_user_by_phone,
    list_recent_sync_jobs as repo_list_recent_sync_jobs,
    list_recent_user_sync_states as repo_list_recent_user_sync_states,
    list_schools as repo_list_schools,
    list_users_by_phone as repo_list_users_by_phone,
    list_users_by_school as repo_list_users_by_school,
    mark_user_sync_result as repo_mark_user_sync_result,
    open_repo,
    replace_school as repo_replace_school,
    replace_user as repo_replace_user,
    strip_user_local_state_for_kv as repo_strip_user_local_state_for_kv,
)
from server_store.result_repository import (
    cleanup_expired_results as result_cleanup_expired_results,
    delete_result as result_delete_result,
    get_admin_result as result_get_admin_result,
    list_admin_result_school_groups as result_list_admin_result_school_groups,
    list_admin_results as result_list_admin_results,
    list_user_results as result_list_user_results,
    upsert_result as result_upsert_result,
)
from server_store.primary_server import (
    HTTPS_PRIMARY_ALIAS,
    SERVER_URLS as PRIMARY_SERVER_URLS,
    discover_active_primary_url,
    is_primary_server_request,
    load_primary_server_environment,
    load_primary_server_config,
    normalize_server_url,
    save_primary_server_config,
    save_primary_server_environment,
    update_environment_file,
)
from server_store.primary_migration import (
    PRIMARY_ENVIRONMENT_KEYS,
    export_primary_database,
    import_primary_database,
    pack_primary_migration,
    unpack_primary_migration,
)
from server_store import reserve_scheduler
from server_store.dispatch_payload_crypto import (
    decrypt_dispatch_payload,
    derive_dispatch_payload_key,
    encrypt_dispatch_payload,
)
from server_store.sync_pull import pull_full as sync_pull_full
from server_store.kv_write_lock import kv_write_lock
from server_store.db_write_lock import db_write_lock
from server_store.schedule_mapping import account_change_blocked_until, build_grab_run_status, build_status_impact, legacy_handoff_cycle_date, resolve_school_reserve_day_offset, user_for_kv
from server_store.schedule_rules import (
    normalize_plan_extract_max_hours as _normalize_plan_extract_max_hours,
    schedule_duration_error as _schedule_duration_error,
)
from sign.current_reservations import (
    API_FAMILIES as SIGN_API_FAMILIES,
    DEFAULT_OUTPUT_DB as SIGN_DEFAULT_OUTPUT_DB,
    DEFAULT_SOURCE_DB as SIGN_DEFAULT_SOURCE_DB,
    now_beijing as sign_now_beijing,
    collect_all as sign_collect_all,
    configured_enabled_sign_server_id,
    configured_sign_server_id as sign_configured_server_id,
    init_output_db as sign_init_output_db,
    load_source_users as sign_load_source_users,
    save_legacy_account_handoff,
    save_and_bind_legacy_account_handoff,
    sign_enabled_here,
    sync_source_references as sign_sync_source_references,
    sync_authoritative_sign_preferences,
)
from sign.scheduled_collect import schedule_sign_requests as sign_schedule_sign_requests
from sign.execute_sign_requests import sign_user_now, sign_user_payload_now
from sign.sign_timer_schedule import configure_next_timer as sign_configure_next_timer

DAY_OPTIONS = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
]
MAX_USER_SCHEDULE_UPDATES = 5
MAX_USER_ACCOUNT_UPDATES_PER_WEEK = 7
DEFAULT_ADMIN_USERNAME = "admin"
LEGACY_DEFAULT_ADMIN_PASSWORD = "zqwzqw"
ADMIN_BOOTSTRAP_PASSWORD_ENV = "ADMIN_BOOTSTRAP_PASSWORD"
ADMIN_MIN_PASSWORD_LENGTH = 12
ADMIN_PASSWORD_HASH_ITERATIONS = 260_000
ADMIN_LOGIN_MAX_FAILURES = 5
ADMIN_LOGIN_BLOCK_SECONDS = 15 * 60
ADMIN_PASSWORD_REVEAL_SECONDS = 20 * 60
USER_LOGIN_MAX_FAILURES = 8
USER_LOGIN_BLOCK_SECONDS = 15 * 60
BEIJING_TZ = timezone(timedelta(hours=8))
SERVER_RUN_RETENTION_DAYS = 5
SERVER_RUN_LIST_LIMIT = 200
SERVER_RUN_ID_PATTERN = re.compile(r"^(\d{8})_(\d{6})(?:_(\d{1,6}))?$")
SERVER_RUN_LOG_SEQUENCE_PATTERN = re.compile(r"^(\d+)")
SERVER_RESOURCE_MONITOR_FILE_NAME = "00_resource_monitor.json"
SERVER_RESOURCE_SAMPLE_LIMIT = 240
PROCESS_STOP_GRACE_SECONDS = 2.0
RESERVE_RESULT_RETENTION_DAYS = 3
RESERVE_RESULT_REPORT_LIMIT = 200
RESERVE_RESULT_ADMIN_LIMIT = 500
RESERVE_RESULT_ADMIN_CACHE_TTL_SECONDS = 30


class AdminPersistentSessionInterface(SecureCookieSessionInterface):
    def get_expiration_time(self, app, flask_session):
        if flask_session.get("admin_authed") is True:
            return datetime.now(timezone.utc) + app.config["ADMIN_SESSION_LIFETIME"]
        return super().get_expiration_time(app, flask_session)

    def get_cookie_secure(self, app):
        if not app.config["SESSION_COOKIE_SECURE"]:
            return False
        forwarded_proto = (
            request.headers.get("X-User-Service-Proto")
            or request.headers.get("X-Forwarded-Proto", "")
        ).split(",", 1)[0].strip().lower()
        return request.is_secure or forwarded_proto == "https"


SELF_SERVICE_ENABLED_ENV = "ENABLE_SELF_SERVICE"

_reserve_result_admin_cache: dict[str, dict] = {}
_reserve_result_admin_cache_lock = threading.Lock()
_reserve_result_write_lock = threading.Lock()
_primary_server_switch_lock = threading.Lock()
_info_probe_jobs: dict[str, dict] = {}
_info_probe_jobs_lock = threading.Lock()


def _beijing_now() -> datetime:
    return datetime.now(BEIJING_TZ)


def _beijing_iso_now() -> str:
    return _beijing_now().isoformat()


def _beijing_today_key(now: datetime | None = None) -> str:
    current = now or _beijing_now()
    return current.date().isoformat()


def _beijing_next_midnight_iso(now: datetime | None = None) -> str:
    current = now or _beijing_now()
    tomorrow = current.date() + timedelta(days=1)
    next_midnight = datetime.combine(tomorrow, datetime.min.time(), tzinfo=BEIJING_TZ)
    return next_midnight.isoformat()


def _beijing_week_key(now: datetime | None = None) -> str:
    current = now or _beijing_now()
    monday = current.date() - timedelta(days=current.weekday())
    return monday.isoformat()


def _beijing_next_week_iso(now: datetime | None = None) -> str:
    current = now or _beijing_now()
    next_monday = current.date() + timedelta(days=7 - current.weekday())
    return datetime.combine(next_monday, datetime.min.time(), tzinfo=BEIJING_TZ).isoformat()


def _json_error(message: str, status: int = 400):
    return jsonify({"ok": False, "error": message}), status


def _executor_response_payload(response) -> dict:
    try:
        payload = response.json() if response.content else {}
    except ValueError as exc:
        raise ValueError("执行服务器返回了无效响应") from exc
    if not isinstance(payload, dict):
        raise ValueError("执行服务器返回了无效响应")
    if not response.ok:
        return payload
    decoded = decrypt_dispatch_payload(payload.get("encrypted_receipt"))
    return decoded


def _dispatch_to_executor_node(server_url: str, server_api_key: str, payload: dict) -> dict:
    parsed = urlparse(server_url)
    allowed_hosts = {urlparse(item).hostname for item in PRIMARY_SERVER_URLS}
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in allowed_hosts:
        return {"ok": False, "status": 400, "error": "执行节点地址不在允许列表"}
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return {"ok": False, "status": 400, "error": "执行节点地址无效"}
    if parsed.path not in {"", "/", "/dispatch"}:
        return {"ok": False, "status": 400, "error": "执行节点路径必须是 /dispatch"}
    try:
        port = parsed.port
    except ValueError:
        return {"ok": False, "status": 400, "error": "执行节点端口无效"}
    expected_port = 443 if parsed.scheme == "https" else 80
    if port and port != expected_port:
        return {"ok": False, "status": 400, "error": "执行节点端口无效"}
    target = f"{parsed.scheme}://{parsed.netloc}/dispatch"
    if not server_api_key:
        return {"ok": False, "status": 503, "error": "执行节点 API Key 未配置"}
    users = payload.get("users")
    if not isinstance(users, list) or not users:
        return {"ok": False, "status": 400, "error": "payload.users 必须是非空数组"}
    try:
        transport = {
            "encrypted_payload": encrypt_dispatch_payload(
                {"api_key": server_api_key, "payload": payload}
            ),
            "dispatch_id": str(payload.get("dispatch_id") or ""),
        }
    except RuntimeError as exc:
        return {"ok": False, "status": 503, "error": str(exc)}
    try:
        target_host = parsed.hostname
        local_host = _normalize_secret(load_primary_server_environment().get("SERVER_PUBLIC_IP"))
        if local_host and target_host == local_host:
            target = f"http://127.0.0.1:{int(os.getenv('SERVER_DISPATCH_PORT', '8788'))}/dispatch"
        response = requests.post(target, json=transport, timeout=20, allow_redirects=False)
        result = _executor_response_payload(response)
    except requests.ConnectTimeout:
        return {"ok": False, "status": 503, "retryElsewhere": True, "error": "执行节点未建立连接"}
    except requests.RequestException as exc:
        return {"ok": False, "status": 502, "retryElsewhere": "Connection refused" in str(exc), "error": f"执行节点连接失败：{exc}"}
    except ValueError:
        return {"ok": False, "status": 502, "error": "执行节点返回了无效响应"}
    accepted = isinstance(result, dict) and result.get("accepted") is True
    return {
        "ok": response.ok and isinstance(result, dict) and result.get("ok") is True and accepted,
        "status": response.status_code,
        "acknowledged": accepted,
        "runId": result.get("run_id") or result.get("runId") or "" if isinstance(result, dict) else "",
        "userCount": result.get("user_count") if isinstance(result, dict) else None,
        "response": result,
    }


def _normalize_secret(value: str | None) -> str:
    return str(value or "").strip()


def remote_access_refresh_reasons(session_data: dict, request_path: str, now_epoch: float, today) -> tuple[bool, bool]:
    """Return (check_identity, refresh_renewal) for an existing user session."""
    cached_expires_on = _normalize_secret(session_data.get("renewal_expires_on"))
    try:
        cached_renewal_due = (
            datetime.fromisoformat(cached_expires_on[:10]).date() - today
        ).days <= 10
    except ValueError:
        cached_renewal_due = False
    refresh_renewal = (
        "renewal_expires_on" not in session_data
        or (
            request_path == "/api/me"
            and cached_renewal_due
            and now_epoch - float(session_data.get("renewal_checked_at") or 0) >= 60
        )
    )
    check_identity = now_epoch - float(session_data.get("identity_checked_at") or 0) >= 300
    return check_identity, refresh_renewal


def remote_access_rejection(access: dict) -> tuple[str, int] | None:
    if not access.get("ok"):
        if int(access.get("_status_code") or 0) == 404:
            return "账号不存在，请重新登录", 401
        return str(access.get("error") or "暂时无法校验账号有效期，请稍后重试"), 502
    if not access.get("allowed"):
        return str(access.get("message") or "账号已过期，请联系管理员续费"), 403
    return None


def _normalize_hms(value) -> str:
    text = _normalize_secret(value)
    match = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", text)
    if not match:
        return ""
    hour, minute, second = (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))
    if hour > 23 or minute > 59 or second > 59:
        return ""
    return f"{hour:02d}:{minute:02d}:{second:02d}"


def _shift_hms(value, seconds: int) -> str:
    normalized = _normalize_hms(value)
    if not normalized:
        return ""
    hour, minute, second = (int(part) for part in normalized.split(":"))
    total = (hour * 3600 + minute * 60 + second + int(seconds)) % (24 * 3600)
    return f"{total // 3600:02d}:{total % 3600 // 60:02d}:{total % 60:02d}"


def _hms_second(value) -> int | None:
    normalized = _normalize_hms(value)
    return int(normalized.rsplit(":", 1)[1]) if normalized else None


def _normalize_optional_int_range(value, label: str) -> tuple[list[int] | None, str | None]:
    if value is None or value == "":
        return None, None
    raw = value if isinstance(value, (list, tuple)) else str(value).split(",")
    if len(raw) != 2:
        return None, f"{label}必须填写两个整数"
    try:
        normalized = [int(str(item).strip()) for item in raw]
    except Exception:
        return None, f"{label}必须填写两个整数"
    return [min(normalized), max(normalized)], None


def _resolve_user_config_mode(
    school: dict | None,
    user_endtime: str = "",
    user_mode: str = "",
) -> str:
    explicit_mode = _normalize_secret(user_mode).upper()
    if explicit_mode in {"A", "B", "C"}:
        return explicit_mode
    school_strategy = (school or {}).get("strategy")
    school_strategy = school_strategy if isinstance(school_strategy, dict) else {}
    school_mode = _normalize_secret(school_strategy.get("mode")).upper()
    if school_mode in {"A", "B", "C"}:
        return school_mode
    effective_endtime = _normalize_hms(user_endtime) or _normalize_hms((school or {}).get("endtime"))
    effective_start_time = _shift_hms(effective_endtime, -40)
    start_second = _hms_second(effective_start_time)
    return "A" if start_second is not None and start_second >= 1 else "C"


def _build_user_config_payload(school: dict | None, user: dict | None) -> dict:
    enabled = (user or {}).get("user_top_config_enabled") is True
    config = (user or {}).get("user_top_config")
    config = config if enabled and isinstance(config, dict) else {}
    stored_endtime = _normalize_hms(config.get("endtime"))
    mode = _resolve_user_config_mode(school, stored_endtime, config.get("mode"))
    range_field = "first_submit_offset_range_ms" if mode == "A" else "fast_probe_start_range_ms"
    submit_range, _ = _normalize_optional_int_range(config.get(range_field), "提交毫秒偏移数")
    prefetch_range, _ = _normalize_optional_int_range(config.get("pre_fetch_token_range_ms"), "预取 token 随机范围")
    school_strategy = (school or {}).get("strategy")
    school_strategy = school_strategy if isinstance(school_strategy, dict) else {}
    first_token_date_mode = _normalize_secret(
        config.get("first_token_date_mode") or school_strategy.get("first_token_date_mode")
    )
    first_submit_range, _ = _normalize_optional_int_range(
        config.get("first_submit_offset_range_ms"), "首枪毫秒偏移数"
    )
    fast_probe_range, _ = _normalize_optional_int_range(
        config.get("fast_probe_start_range_ms"), "轻探测毫秒偏移数"
    )
    slider_lead_range, _ = _normalize_optional_int_range(
        config.get("slider_lead_seconds_range"), "验证码预热毫秒偏移数"
    )
    return {
        "mode": mode,
        "modeOverride": _normalize_secret(config.get("mode")).upper() if _normalize_secret(config.get("mode")).upper() in {"A", "B", "C"} else "",
        "startTime": _shift_hms(stored_endtime, -40),
        "suggestedEndtime": _normalize_hms((school or {}).get("endtime")),
        "suggestedStartTime": _shift_hms((school or {}).get("endtime"), -40),
        "storedEndtime": stored_endtime,
        "submitOffsetRangeMs": submit_range,
        "firstSubmitOffsetRangeMs": first_submit_range,
        "fastProbeStartRangeMs": fast_probe_range,
        "sliderLeadSecondsRangeMs": slider_lead_range,
        "preFetchTokenRangeMs": prefetch_range,
        "firstTokenDateMode": first_token_date_mode if first_token_date_mode in {"today", "submit_date"} else "submit_date",
        "firstTokenDateModeOverride": _normalize_secret(config.get("first_token_date_mode")) if _normalize_secret(config.get("first_token_date_mode")) in {"today", "submit_date"} else "",
        "enabled": enabled,
    }


def _env_flag_enabled(name: str) -> bool:
    return _normalize_secret(os.getenv(name)).lower() in {"1", "true", "yes", "on"}


def _tail_text_file(path: Path, max_lines: int = 200) -> str:
    if not path.exists() or not path.is_file():
        return ""
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        return "".join(lines[-max_lines:])
    except Exception:
        return ""


def _log_excerpt(path: Path, max_lines: int = 3000) -> str:
    if not path.exists() or not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        if len(lines) <= max_lines:
            return "".join(lines)
        head_lines = max_lines * 2 // 3
        tail_lines = max_lines - head_lines
        marker = f"\n... 中间 {len(lines) - max_lines} 行日志已省略 ...\n\n"
        return "".join(lines[:head_lines]) + marker + "".join(lines[-tail_lines:])
    except Exception:
        return ""


def _server_project_roots() -> list[Path]:
    candidates = [
        os.getenv("SERVER_PROJECT_ROOT", "").strip(),
        str(PROJECT_ROOT),
        "/opt/Main_ChaoXingReserveSeat",
        "/root/Main_ChaoXingReserveSeat",
    ]
    roots: list[Path] = []
    seen: set[str] = set()
    for raw in candidates:
        if not raw:
            continue
        try:
            path = Path(raw).expanduser().resolve()
        except Exception:
            continue
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        roots.append(path)
    return roots


def _read_dispatch_receipts(run_id: str = "", limit: int | None = 5) -> tuple[list[dict], int, str]:
    """Read only the local accepted receipts, without exposing task payloads."""
    if run_id and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}", run_id):
        return [], 0, "任务编号格式无效"
    runs_dir = Path(os.getenv("SERVER_PROJECT_ROOT") or PROJECT_ROOT) / "server_runs"
    receipts = []
    unreadable = 0
    try:
        if not runs_dir.is_dir():
            return [], 0, "本机任务目录不可用"
        entries = [runs_dir / run_id] if run_id else runs_dir.iterdir()
        for entry in entries:
            receipt = entry / "accepted.json"
            try:
                if entry.is_symlink() or receipt.is_symlink():
                    raise ValueError("unexpected link")
                if not entry.is_dir():
                    continue
                if not receipt.is_file():
                    if receipt.exists():
                        raise ValueError("unexpected receipt type")
                    continue
                with receipt.open("rb") as stream:
                    raw = stream.read(4097)
                if len(raw) > 4096:
                    raise ValueError("oversized receipt")
                record = json.loads(raw)
                if not isinstance(record, dict) or record.get("run_id") != entry.name:
                    raise ValueError("receipt ID mismatch")
                stamp = datetime.fromisoformat(record["accepted_at"].replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("missing timezone")
                receipts.append({"runId": entry.name, "acceptedAt": stamp.astimezone(BEIJING_TZ).isoformat()})
            except FileNotFoundError:
                continue
            except (OSError, ValueError, AttributeError, TypeError, KeyError, OverflowError):
                unreadable += 1
    except OSError:
        return [], 0, "本机回执目录读取失败"
    receipts.sort(key=lambda item: item["acceptedAt"], reverse=True)
    if run_id and unreadable:
        return [], unreadable, "该任务的回执无法核验"
    return receipts[:limit], unreadable, ""


def _iso_from_timestamp(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=BEIJING_TZ).isoformat()


def _parse_server_run_iso(value: object) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=BEIJING_TZ)
    return parsed.timestamp()


def _server_run_sort_timestamp(run_dir: Path, run_stat: os.stat_result) -> float:
    for file_name, key in (("accepted.json", "accepted_at"), ("summary.json", "started_at")):
        data = _read_json_file(run_dir / file_name)
        timestamp = _parse_server_run_iso(data.get(key) if data else "")
        if timestamp is not None:
            return timestamp
    match = SERVER_RUN_ID_PATTERN.match(run_dir.name)
    if match:
        date_part, time_part, micro_part = match.groups()
        micro_text = (micro_part or "0")[:6].ljust(6, "0")
        try:
            parsed = datetime.strptime(
                f"{date_part}{time_part}{micro_text}",
                "%Y%m%d%H%M%S%f",
            ).replace(tzinfo=BEIJING_TZ)
            return parsed.timestamp()
        except ValueError:
            pass
    return run_stat.st_mtime


def _server_run_log_sequence(file_name: str) -> int:
    match = SERVER_RUN_LOG_SEQUENCE_PATTERN.match(file_name)
    if not match:
        return 999999
    try:
        return int(match.group(1))
    except ValueError:
        return 999999


def _server_run_cutoff_ts() -> float:
    return (datetime.now(BEIJING_TZ) - timedelta(days=SERVER_RUN_RETENTION_DAYS)).timestamp()


def _cleanup_expired_server_runs() -> dict[str, int]:
    cutoff_ts = _server_run_cutoff_ts()
    deleted_runs = 0
    deleted_logs = 0
    for root in _server_project_roots():
        runs_dir = root / "server_runs"
        if not runs_dir.exists() or not runs_dir.is_dir():
            continue
        try:
            entries = list(runs_dir.iterdir())
        except Exception:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            try:
                stat = entry.stat()
            except Exception:
                continue
            if stat.st_mtime >= cutoff_ts:
                continue
            try:
                deleted_logs += sum(1 for item in entry.rglob("*.log") if item.is_file())
            except Exception:
                pass
            try:
                shutil.rmtree(entry)
                deleted_runs += 1
            except Exception:
                continue
    return {"deletedRuns": deleted_runs, "deletedLogs": deleted_logs}


def _list_recent_server_run_logs(limit: int = SERVER_RUN_LIST_LIMIT) -> dict:
    cleanup = _cleanup_expired_server_runs()
    cutoff_ts = _server_run_cutoff_ts()
    now_ts = _beijing_now().timestamp()
    logs: list[dict] = []
    roots = _server_project_roots()

    for root_index, root in enumerate(roots):
        runs_dir = root / "server_runs"
        if not runs_dir.exists() or not runs_dir.is_dir():
            continue
        try:
            run_dirs = [item for item in runs_dir.iterdir() if item.is_dir()]
        except Exception:
            continue
        for run_dir in run_dirs:
            try:
                run_stat = run_dir.stat()
            except Exception:
                continue
            if run_stat.st_mtime < cutoff_ts:
                continue
            run_sort_ts = _server_run_sort_timestamp(run_dir, run_stat)
            monitor_path = run_dir / SERVER_RESOURCE_MONITOR_FILE_NAME
            if monitor_path.exists() and monitor_path.is_file():
                try:
                    monitor_stat = monitor_path.stat()
                except Exception:
                    monitor_stat = None
                if monitor_stat is not None and monitor_stat.st_mtime >= cutoff_ts:
                    monitor_summary = _read_resource_monitor_list_summary(monitor_path)
                    logs.append(
                        {
                            "type": "resource",
                            "rootIndex": root_index,
                            "runId": run_dir.name,
                            "fileName": SERVER_RESOURCE_MONITOR_FILE_NAME,
                            "displayName": "资源监控",
                            "path": str(monitor_path),
                            "updatedAt": _iso_from_timestamp(monitor_stat.st_mtime),
                            "runAt": _iso_from_timestamp(run_sort_ts),
                            "sequence": 0,
                            "distanceToNowSeconds": abs(run_sort_ts - now_ts),
                            "size": monitor_stat.st_size,
                            "projectRoot": str(root),
                            "resourceSummary": monitor_summary,
                        }
                    )
            try:
                log_files = [
                    item
                    for item in run_dir.glob("*.log")
                    if item.is_file() and item.name != "server_dispatch.log"
                ]
            except Exception:
                continue
            for log_file in log_files:
                try:
                    log_stat = log_file.stat()
                except Exception:
                    continue
                if log_stat.st_mtime < cutoff_ts:
                    continue
                sequence = _server_run_log_sequence(log_file.name)
                logs.append(
                    {
                        "type": "log",
                        "rootIndex": root_index,
                        "runId": run_dir.name,
                        "fileName": log_file.name,
                        "displayName": log_file.name,
                        "path": str(log_file),
                        "updatedAt": _iso_from_timestamp(log_stat.st_mtime),
                        "runAt": _iso_from_timestamp(run_sort_ts),
                        "sequence": sequence,
                        "distanceToNowSeconds": abs(run_sort_ts - now_ts),
                        "size": log_stat.st_size,
                        "projectRoot": str(root),
                    }
                )

    logs.sort(
        key=lambda item: (
            item["distanceToNowSeconds"],
            item["sequence"],
            str(item["fileName"]).casefold(),
            item["rootIndex"],
        )
    )
    return {
        "ok": True,
        "logs": logs[:limit],
        "retentionDays": SERVER_RUN_RETENTION_DAYS,
        "deletedRuns": cleanup["deletedRuns"],
        "deletedLogs": cleanup["deletedLogs"],
        "updatedAt": _beijing_iso_now(),
    }


def _resolve_server_run_log(root_index: int, run_id: str, file_name: str) -> Path | None:
    roots = _server_project_roots()
    if root_index < 0 or root_index >= len(roots):
        return None
    safe_run_id = _normalize_secret(run_id)
    safe_file_name = _normalize_secret(file_name)
    if (
        not safe_run_id
        or not safe_file_name
        or "/" in safe_run_id
        or "\\" in safe_run_id
        or "/" in safe_file_name
        or "\\" in safe_file_name
        or not safe_file_name.endswith(".log")
    ):
        return None
    path = (roots[root_index] / "server_runs" / safe_run_id / safe_file_name).resolve()
    expected_parent = (roots[root_index] / "server_runs" / safe_run_id).resolve()
    if path.parent != expected_parent:
        return None
    if not path.exists() or not path.is_file():
        return None
    try:
        if path.stat().st_mtime < _server_run_cutoff_ts():
            return None
    except Exception:
        return None
    return path


def _read_json_file(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _read_resource_monitor_list_summary(path: Path) -> dict:
    data = _read_json_file(path) or {}
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    return {
        "status": data.get("status", ""),
        "startedAt": data.get("startedAt", ""),
        "finishedAt": data.get("finishedAt", ""),
        "updatedAt": data.get("updatedAt", ""),
        "userCount": data.get("userCount", 0),
        "maxConcurrency": data.get("maxConcurrency", 0),
        "sampleCount": summary.get("sampleCount", 0),
        "peakActiveMain": summary.get("peakActiveMain", 0),
        "peakMainCpuPercent": summary.get("peakMainCpuPercent", 0),
        "peakMainRssMb": summary.get("peakMainRssMb", 0),
        "peakLoad1": summary.get("peakLoad1", 0),
        "peakLoadRatio": summary.get("peakLoadRatio", 0),
        "minMemAvailablePercent": summary.get("minMemAvailablePercent"),
        "maxRiskLevel": summary.get("maxRiskLevel", "ok"),
        "maxRiskLabel": summary.get("maxRiskLabel", "正常"),
        "riskReasons": summary.get("riskReasons", []),
        "capacity": summary.get("capacity", {}),
    }


def _resolve_server_run_resource(root_index: int, run_id: str) -> Path | None:
    roots = _server_project_roots()
    if root_index < 0 or root_index >= len(roots):
        return None
    safe_run_id = _normalize_secret(run_id)
    if not safe_run_id or "/" in safe_run_id or "\\" in safe_run_id:
        return None
    path = (roots[root_index] / "server_runs" / safe_run_id / SERVER_RESOURCE_MONITOR_FILE_NAME).resolve()
    expected_parent = (roots[root_index] / "server_runs" / safe_run_id).resolve()
    if path.parent != expected_parent:
        return None
    if not path.exists() or not path.is_file():
        return None
    try:
        if path.stat().st_mtime < _server_run_cutoff_ts():
            return None
    except Exception:
        return None
    return path


def _load_server_run_resource(path: Path, max_samples: int = SERVER_RESOURCE_SAMPLE_LIMIT) -> dict | None:
    data = _read_json_file(path)
    if not data:
        return None
    samples = data.get("samples")
    if isinstance(samples, list):
        data["samples"] = samples[-max_samples:]
    else:
        data["samples"] = []
    return data


def _safe_read_proc_cmdline(pid_dir: Path) -> list[str]:
    try:
        raw = (pid_dir / "cmdline").read_bytes()
    except Exception:
        return []
    parts: list[str] = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        parts.append(item.decode("utf-8", errors="replace").strip())
    return [part for part in parts if part]


def _safe_read_main_process_identity(pid_dir: Path) -> dict[str, str]:
    try:
        raw = (pid_dir / "environ").read_bytes()
    except Exception:
        return {}
    prefix = b"DISPATCH_PAYLOAD="
    for item in raw.split(b"\0"):
        if not item.startswith(prefix):
            continue
        try:
            payload = json.loads(item[len(prefix):].decode("utf-8", errors="replace"))
        except Exception:
            return {}
        if not isinstance(payload, dict):
            return {}
        phone = _normalize_secret(payload.get("username") or payload.get("phone"))
        display_name = _normalize_secret(
            payload.get("nickname")
            or payload.get("nickName")
            or payload.get("name")
            or payload.get("remark")
            or payload.get("comments")
        )
        return {
            "phone": phone,
            "maskedPhone": _mask_phone(phone),
            "displayName": display_name,
        }
    return {}


def _safe_proc_cwd(pid_dir: Path) -> Path | None:
    try:
        return Path(os.readlink(pid_dir / "cwd")).resolve()
    except Exception:
        return None


def _safe_proc_status(pid_dir: Path) -> dict[str, str]:
    try:
        text = (pid_dir / "status").read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return {}
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    return fields


def _safe_int(value: str | int | None, default: int = 0) -> int:
    try:
        return int(str(value or "").split()[0])
    except Exception:
        return default


def _cmd_has_script(parts: list[str], script_name: str) -> bool:
    return any(
        part == script_name
        or part.endswith(f"/{script_name}")
        or part.endswith(f"\\{script_name}")
        for part in parts
    )


def _detect_reservation_process_kind(parts: list[str]) -> str:
    if _cmd_has_script(parts, "run_batch.py") and "--payload-file" in parts:
        return "batch"
    if _cmd_has_script(parts, "main.py") and "--action" in parts and "--dispatch" in parts:
        return "main"
    return ""


def _path_is_inside(path: Path | None, root: Path) -> bool:
    if path is None:
        return False
    try:
        path.resolve().relative_to(root)
        return True
    except Exception:
        return False


def _match_process_project_root(parts: list[str], cwd: Path | None, roots: list[Path]) -> Path | None:
    for root in roots:
        if _path_is_inside(cwd, root):
            return root

    for part in parts:
        if not part or part.startswith("-"):
            continue
        try:
            candidate = Path(part)
            if not candidate.is_absolute():
                if cwd is None:
                    continue
                candidate = cwd / candidate
            candidate = candidate.resolve()
        except Exception:
            continue
        for root in roots:
            if _path_is_inside(candidate, root):
                return root
    return None


def _proc_started_at_iso(pid_dir: Path) -> str:
    try:
        uptime_text = Path("/proc/uptime").read_text(encoding="utf-8", errors="ignore").split()[0]
        uptime_seconds = float(uptime_text)
        stat_text = (pid_dir / "stat").read_text(encoding="utf-8", errors="ignore")
        after_comm = stat_text.rsplit(") ", 1)[1].split()
        start_ticks = int(after_comm[19])
        ticks_per_second = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        started_ts = time.time() - uptime_seconds + (start_ticks / ticks_per_second)
        return _iso_from_timestamp(started_ts)
    except Exception:
        return ""


def _read_reservation_process(pid_dir: Path, roots: list[Path], current_pid: int) -> dict | None:
    if not pid_dir.name.isdigit():
        return None
    pid = _safe_int(pid_dir.name)
    if pid <= 0 or pid == current_pid:
        return None

    parts = _safe_read_proc_cmdline(pid_dir)
    if not parts:
        return None
    kind = _detect_reservation_process_kind(parts)
    if not kind:
        return None

    cwd = _safe_proc_cwd(pid_dir)
    project_root = _match_process_project_root(parts, cwd, roots)
    if project_root is None:
        return None

    status = _safe_proc_status(pid_dir)
    process = {
        "pid": pid,
        "ppid": _safe_int(status.get("PPid")),
        "kind": kind,
        "label": "批次父进程 run_batch.py" if kind == "batch" else "抢座执行进程 main.py",
        "state": status.get("State", ""),
        "cwd": str(cwd) if cwd else "",
        "projectRoot": str(project_root),
        "cmdline": " ".join(parts),
        "startedAt": _proc_started_at_iso(pid_dir),
    }
    if kind == "main":
        process.update(_safe_read_main_process_identity(pid_dir))
    return process


def _list_reservation_processes() -> list[dict]:
    proc_root = Path("/proc")
    if not proc_root.exists() or not proc_root.is_dir():
        return []

    roots = _server_project_roots()
    current_pid = os.getpid()
    processes: list[dict] = []
    try:
        pid_dirs = list(proc_root.iterdir())
    except Exception:
        return []

    for pid_dir in pid_dirs:
        item = _read_reservation_process(pid_dir, roots, current_pid)
        if item is not None:
            processes.append(item)

    processes.sort(key=lambda item: (0 if item.get("kind") == "batch" else 1, item.get("pid", 0)))
    return processes


def _get_reservation_process(pid: int) -> dict | None:
    roots = _server_project_roots()
    return _read_reservation_process(Path("/proc") / str(pid), roots, os.getpid())


def _reservation_process_payload(processes: list[dict] | None = None, **extra) -> dict:
    items = processes if processes is not None else _list_reservation_processes()
    payload = {
        "ok": True,
        "processes": items,
        "count": len(items),
        "batchCount": sum(1 for item in items if item.get("kind") == "batch"),
        "mainCount": sum(1 for item in items if item.get("kind") == "main"),
        "projectRoots": [str(root) for root in _server_project_roots()],
        "now": _beijing_iso_now(),
    }
    payload.update(extra)
    return payload


def _send_signal_to_reservation_processes(processes: list[dict], sig: signal.Signals) -> tuple[list[int], list[dict]]:
    sent: list[int] = []
    errors: list[dict] = []
    ordered = sorted(
        processes,
        key=lambda item: (0 if item.get("kind") == "batch" else 1, item.get("pid", 0)),
    )
    for process in ordered:
        pid = _safe_int(process.get("pid"))
        if pid <= 0:
            continue
        current = _get_reservation_process(pid)
        if current is None:
            continue
        try:
            os.kill(pid, sig)
            sent.append(pid)
        except ProcessLookupError:
            continue
        except Exception as exc:
            errors.append(
                {
                    "pid": pid,
                    "kind": process.get("kind", ""),
                    "signal": sig.name,
                    "error": str(exc),
                }
            )
    return sent, errors


def _mark_main_process_manually_cancelled(process: dict) -> None:
    if process.get("kind") != "main":
        return
    pid = _safe_int(process.get("pid"))
    project_root = Path(str(process.get("projectRoot") or "")).resolve()
    if pid <= 0 or not project_root:
        return
    try:
        log_path = Path(os.readlink(f"/proc/{pid}/fd/1")).resolve()
        log_path.relative_to((project_root / "server_runs").resolve())
        marker_path = Path(str(log_path) + ".manual_cancelled")
        marker_path.write_text(
            json.dumps({"cancelledAt": _beijing_iso_now(), "pid": pid}, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        app.logger.exception("failed to mark manually cancelled main.py pid=%s", pid)


def _stop_reservation_processes() -> dict:
    initial = _list_reservation_processes()
    if not initial:
        return _reservation_process_payload(
            processes=[],
            matched=0,
            terminated=0,
            killed=0,
            remaining=0,
            errors=[],
        )

    for process in initial:
        _mark_main_process_manually_cancelled(process)
    terminated_pids, errors = _send_signal_to_reservation_processes(initial, signal.SIGTERM)
    if terminated_pids:
        time.sleep(PROCESS_STOP_GRACE_SECONDS)

    remaining_after_term = _list_reservation_processes()
    killed_pids: list[int] = []
    if remaining_after_term:
        killed_pids, kill_errors = _send_signal_to_reservation_processes(remaining_after_term, signal.SIGKILL)
        errors.extend(kill_errors)
        if killed_pids:
            time.sleep(0.2)

    final_processes = _list_reservation_processes()
    return _reservation_process_payload(
        processes=final_processes,
        matched=len(initial),
        initialProcesses=initial,
        terminated=len(terminated_pids),
        terminatedPids=terminated_pids,
        killed=len(killed_pids),
        killedPids=killed_pids,
        remaining=len(final_processes),
        errors=errors,
        stoppedAt=_beijing_iso_now(),
    )


def _stop_single_main_process(pid: int) -> dict:
    initial = _get_reservation_process(pid)
    if initial is None or initial.get("kind") != "main":
        return {
            "ok": False,
            "error": "该 main.py 已结束或不是可关闭的抢座执行进程",
            "pid": pid,
        }

    _mark_main_process_manually_cancelled(initial)
    terminated_pids, errors = _send_signal_to_reservation_processes([initial], signal.SIGTERM)
    if terminated_pids:
        time.sleep(PROCESS_STOP_GRACE_SECONDS)

    current = _get_reservation_process(pid)
    killed_pids: list[int] = []
    if current is not None and current.get("kind") == "main":
        killed_pids, kill_errors = _send_signal_to_reservation_processes([current], signal.SIGKILL)
        errors.extend(kill_errors)
        if killed_pids:
            time.sleep(0.2)

    remaining = _get_reservation_process(pid)
    return {
        "ok": remaining is None and not errors,
        "pid": pid,
        "process": initial,
        "terminated": bool(terminated_pids),
        "killed": bool(killed_pids),
        "remaining": remaining is not None,
        "errors": errors,
        "stoppedAt": _beijing_iso_now(),
    }


def _mask_phone(phone: str) -> str:
    text = _normalize_secret(phone)
    if len(text) <= 4:
        return text
    if len(text) <= 7:
        return text[:3] + "*" * (len(text) - 3)
    return text[:3] + "****" + text[-4:]


def _redact_admin_identity_payload(value):
    if isinstance(value, list):
        return [_redact_admin_identity_payload(item) for item in value]
    if not isinstance(value, dict):
        return value
    redacted = {}
    for key, item in value.items():
        normalized_key = re.sub(r"[^a-z]", "", str(key).lower())
        if normalized_key in {"phone", "oldphone", "newphone", "account"}:
            redacted[key] = _mask_phone(item)
        elif normalized_key in {"password", "passwordplain", "oldpassword", "newpassword"}:
            redacted[key] = ""
        else:
            redacted[key] = _redact_admin_identity_payload(item)
    return redacted


def _normalize_password_text(value: str | None) -> str:
    text = str(value or "")
    cleaned = "".join(ch for ch in text if ch.isprintable())
    return cleaned.strip()


def _password_matches(input_password: str, stored_password: str) -> bool:
    raw_input = _normalize_password_text(input_password)
    raw_stored = str(stored_password or "")
    if not raw_input or not raw_stored:
        return False

    try:
        decrypted = _normalize_password_text(AES_Decrypt(raw_stored))
        if decrypted == raw_input:
            return True
    except Exception:
        pass

    if _normalize_password_text(raw_stored) == raw_input:
        return True

    return False


def _validate_chaoxing_credentials(phone: str, password: str) -> tuple[bool, str]:
    account = _normalize_secret(phone)
    raw_password = _normalize_password_text(password)
    if not account or not raw_password:
        return False, "手机号和密码不能为空"
    try:
        session_obj = ChaoxingReserve()
        if session_obj.bootstrap_login(account, raw_password, attempts=1):
            return True, ""
        return False, "登录接口暂时未确认成功，请稍后重试"
    except Exception as exc:
        message = str(exc or "").strip()
        if "Login rejected" in message:
            return False, "手机号或密码错误"
        return False, message or "登录接口校验失败"


def _validate_chaoxing_user_config(phone: str, password: str, school: dict, schedule: dict, *, allow_empty_schedule: bool = False) -> tuple[bool, str]:
    account = _normalize_secret(phone)
    raw_password = _normalize_password_text(password)
    try:
        session_obj = ChaoxingReserve()
        mode = _normalize_secret((school or {}).get("seat_api_mode")).lower()
        session_obj._set_api_family("seatengine" if mode == "auto" or mode.startswith("seatengine") else "seat")
        if not session_obj.bootstrap_login(account, raw_password, attempts=1):
            return False, "登录接口暂时未确认成功，请稍后重试"
        slot = next(
            (
                item
                for day in DAY_OPTIONS
                for item in ((schedule.get(day) or {}).get("slots") or [])
                if _normalize_secret(item.get("roomid")) and _normalize_secret(item.get("seatid"))
            ),
            None,
        )
        if not slot:
            if allow_empty_schedule:
                return True, ""
            return False, "没有找到包含 roomid 和座位号的有效计划"
        roomid = _normalize_secret(slot.get("roomid"))
        seat_page_id = _normalize_secret(slot.get("seatPageId")) or roomid
        fid_enc = _normalize_secret(slot.get("fidEnc")) or _normalize_secret((school or {}).get("fidEnc"))
        if not fid_enc:
            return False, "学校和计划均未配置 fidEnc"
        token_url = session_obj.build_token_url(roomid, _beijing_today_key(), seat_page_id, fid_enc)
        token, _ = session_obj._get_page_token(token_url)
        return (True, "") if token else (True, "此账号可能存在未绑定单位的问题")
    except Exception as exc:
        message = str(exc or "").strip()
        if "Login rejected" in message:
            return False, "手机号或密码错误"
        return False, message or "真实选座页验证失败"


def _hash_admin_password(password: str) -> str:
    raw_password = _normalize_password_text(password)
    if not raw_password:
        raise ValueError("admin password cannot be empty")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        raw_password.encode("utf-8"),
        salt.encode("ascii"),
        ADMIN_PASSWORD_HASH_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${ADMIN_PASSWORD_HASH_ITERATIONS}${salt}${digest}"


def _admin_password_matches(input_password: str, stored_password_hash: str) -> bool:
    raw_input = _normalize_password_text(input_password)
    raw_stored = str(stored_password_hash or "").strip()
    if not raw_input or not raw_stored:
        return False

    parts = raw_stored.split("$")
    if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
        _, raw_iterations, salt, expected_digest = parts
        try:
            iterations = int(raw_iterations)
        except Exception:
            return False
        if iterations <= 0 or not salt or not expected_digest:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            raw_input.encode("utf-8"),
            salt.encode("ascii"),
            iterations,
        ).hex()
        return hmac.compare_digest(digest, expected_digest)

    return _password_matches(raw_input, raw_stored)


def _admin_session_fingerprint(account: dict) -> str:
    value = f"{account.get('username', '')}\0{account.get('passwordHash', '')}"
    return hmac.new(app.secret_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def _admin_login_client_ip() -> str:
    remote_ip = _normalize_secret(request.remote_addr) or "unknown"
    try:
        is_local_proxy = ipaddress.ip_address(remote_ip).is_loopback
    except ValueError:
        is_local_proxy = False
    dispatch_key = _normalize_secret(
        load_primary_server_environment().get("SERVER_DISPATCH_API_KEY")
        or os.getenv("SERVER_DISPATCH_API_KEY")
        or os.getenv("PRIMARY_SERVER_API_KEY")
    )
    trusted_node_ips = {urlparse(url).hostname for url in PRIMARY_SERVER_URLS}
    supplied_dispatch_key = _normalize_secret(request.headers.get("X-Server-Dispatch-Key"))
    is_authenticated_node_proxy = bool(
        remote_ip in trusted_node_ips
        and dispatch_key
        and supplied_dispatch_key
        and hmac.compare_digest(supplied_dispatch_key, dispatch_key)
    )
    if is_local_proxy or is_authenticated_node_proxy:
        forwarded_ip = _normalize_secret(request.headers.get("X-Real-IP"))
        try:
            return str(ipaddress.ip_address(forwarded_ip))
        except ValueError:
            pass
    return remote_ip


def _ip_matches_allowed(client_ip: str, allowed_values: set[str]) -> bool:
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for value in allowed_values:
        try:
            if address in ipaddress.ip_network(value, strict=False):
                return True
        except ValueError:
            continue
    return False


def _admin_login_block_remaining(client_ip: str, now: float | None = None) -> int:
    current = time.time() if now is None else now
    conn = open_repo()
    try:
        row = conn.execute(
            "SELECT blocked_until FROM admin_login_attempts WHERE client_ip = ?",
            (client_ip,),
        ).fetchone()
        if not row:
            return 0
        blocked_until = float(row["blocked_until"] or 0)
        if blocked_until <= 0:
            return 0
        remaining = int(blocked_until - current + 0.999)
        if remaining > 0:
            return remaining
        conn.execute("DELETE FROM admin_login_attempts WHERE client_ip = ?", (client_ip,))
        conn.commit()
        return 0
    finally:
        conn.close()


def _record_admin_login_failure(
    client_ip: str,
    now: float | None = None,
    max_failures: int = ADMIN_LOGIN_MAX_FAILURES,
    block_seconds: int = ADMIN_LOGIN_BLOCK_SECONDS,
) -> int:
    current = time.time() if now is None else now
    conn = open_repo()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT failed_count, blocked_until FROM admin_login_attempts WHERE client_ip = ?",
            (client_ip,),
        ).fetchone()
        failed_count = int(row["failed_count"] or 0) if row else 0
        blocked_until = float(row["blocked_until"] or 0) if row else 0
        if blocked_until <= current:
            blocked_until = 0
        failed_count += 1
        if failed_count >= max_failures:
            blocked_until = current + block_seconds
        conn.execute(
            """
            INSERT INTO admin_login_attempts (client_ip, failed_count, blocked_until, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(client_ip) DO UPDATE SET
                failed_count = excluded.failed_count,
                blocked_until = excluded.blocked_until,
                updated_at = excluded.updated_at
            """,
            (client_ip, failed_count, blocked_until, current),
        )
        conn.commit()
        return max(0, int(blocked_until - current + 0.999))
    finally:
        conn.close()


def _clear_admin_login_failures(client_ip: str) -> None:
    conn = open_repo()
    try:
        conn.execute("DELETE FROM admin_login_attempts WHERE client_ip = ?", (client_ip,))
        conn.commit()
    finally:
        conn.close()


def _user_login_attempt_keys(phone: str) -> tuple[str, str]:
    client_ip = _admin_login_client_ip()
    account_digest = hmac.new(
        app.secret_key.encode("utf-8"),
        _normalize_secret(phone).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"user-ip:{client_ip}", f"user-account:{account_digest}"


def _user_login_block_remaining(phone: str) -> int:
    return max(_admin_login_block_remaining(key) for key in _user_login_attempt_keys(phone))


def _record_user_login_failure(phone: str) -> int:
    return max(
        _record_admin_login_failure(
            key,
            max_failures=USER_LOGIN_MAX_FAILURES,
            block_seconds=USER_LOGIN_BLOCK_SECONDS,
        )
        for key in _user_login_attempt_keys(phone)
    )


def _clear_user_login_failures(phone: str) -> None:
    for key in _user_login_attempt_keys(phone):
        _clear_admin_login_failures(key)


def _session_user_agent_fingerprint() -> str:
    return hmac.new(
        app.secret_key.encode("utf-8"),
        _normalize_secret(request.headers.get("User-Agent")).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _ensure_default_admin_account(conn: sqlite3.Connection):
    now = _beijing_iso_now()
    existing = conn.execute(
        "SELECT username, password_hash FROM admin_accounts WHERE username = ? LIMIT 1",
        (DEFAULT_ADMIN_USERNAME,),
    ).fetchone()
    bootstrap_password = _normalize_password_text(os.getenv(ADMIN_BOOTSTRAP_PASSWORD_ENV))
    if bootstrap_password and len(bootstrap_password) < ADMIN_MIN_PASSWORD_LENGTH:
        raise RuntimeError(
            f"{ADMIN_BOOTSTRAP_PASSWORD_ENV} must contain at least {ADMIN_MIN_PASSWORD_LENGTH} characters"
        )

    existing_password_hash = str(existing["password_hash"] or "") if existing else ""
    if existing and not bootstrap_password and not _admin_password_matches(
        LEGACY_DEFAULT_ADMIN_PASSWORD,
        existing_password_hash,
    ):
        return

    if existing and not bootstrap_password:
        conn.execute(
            "UPDATE admin_accounts SET active = 0, updated_at = ? WHERE username = ?",
            (now, DEFAULT_ADMIN_USERNAME),
        )
        return

    if not bootstrap_password:
        return

    if existing and _admin_password_matches(bootstrap_password, existing_password_hash):
        return

    password_hash = _hash_admin_password(bootstrap_password)
    if existing:
        conn.execute(
            """
            UPDATE admin_accounts
            SET password_hash = ?, active = 1, updated_at = ?, last_login_at = ''
            WHERE username = ?
            """,
            (password_hash, now, DEFAULT_ADMIN_USERNAME),
        )
        return

    conn.execute(
        """
        INSERT INTO admin_accounts (
            username, password_hash, display_name, active, created_at, updated_at, last_login_at
        )
        VALUES (?, ?, ?, 1, ?, ?, '')
        """,
        (
            DEFAULT_ADMIN_USERNAME,
            password_hash,
            "管理员",
            now,
            now,
        ),
    )


def _empty_slot() -> dict[str, str]:
    return {
        "roomid": "",
        "seatid": "",
        "times": "",
        "seatPageId": "",
        "fidEnc": "",
        "backupSeats": "",
    }


def _schedule_update_counts(user: dict | None) -> dict[str, int]:
    raw = (user or {}).get("scheduleUpdateCounts")
    if not isinstance(raw, dict) or _normalize_secret(raw.get("dateKey")) != _beijing_today_key():
        return {}
    counts = raw.get("counts")
    if not isinstance(counts, dict):
        return {}
    return {str(key): max(0, _safe_int(value, 0)) for key, value in counts.items()}


def _schedule_update_stats(
    user: dict | None, slot_keys: list[str] | None = None
) -> dict[str, int | str | dict[str, int]]:
    today_key = _beijing_today_key()
    reset_at = _beijing_next_midnight_iso()
    raw_limit = (user or {}).get("scheduleUpdateLimit", MAX_USER_SCHEDULE_UPDATES)
    try:
        limit = max(0, int(raw_limit))
    except Exception:
        limit = MAX_USER_SCHEDULE_UPDATES
    counts = _schedule_update_counts(user)
    relevant = [counts.get(key, 0) for key in (slot_keys or [])]
    used = max(relevant, default=0)
    remaining = max(0, limit - used)
    return {
        "limit": limit,
        "used": used,
        "remaining": remaining,
        "scope": "per_slot_daily",
        "dateKey": today_key,
        "resetAt": reset_at,
        "counts": counts,
    }


def _account_update_stats(user: dict | None) -> dict[str, int | str]:
    week_key = _beijing_week_key()
    try:
        used = max(0, int((user or {}).get("accountUpdateCount", 0)))
    except Exception:
        used = 0
    if _normalize_secret((user or {}).get("accountUpdateWeekKey")) != week_key:
        used = 0
    return {
        "limit": MAX_USER_ACCOUNT_UPDATES_PER_WEEK,
        "used": used,
        "remaining": max(0, MAX_USER_ACCOUNT_UPDATES_PER_WEEK - used),
        "scope": "weekly",
        "weekKey": week_key,
        "resetAt": _beijing_next_week_iso(),
    }


def normalize_user_status(value: str | None, default: str = "active") -> str:
    raw = _normalize_secret(value).lower()
    if raw in {"active", "paused"}:
        return raw
    return default


def build_public_user_payload(user: dict | None, include_schedule: bool = False) -> dict:
    if not isinstance(user, dict):
        return {}

    payload = {
        "id": user.get("id"),
        "keyId": _normalize_secret(user.get("keyId") or user.get("key_id")),
        "identityKey": _normalize_secret(user.get("keyId") or user.get("key_id")) or _normalize_secret(user.get("id")),
        "phone": user.get("phone"),
        "username": user.get("username", ""),
        "remark": user.get("remark", ""),
        "status": normalize_user_status(user.get("status"), "active"),
        "updatedAt": user.get("updatedAt", ""),
        "pauseUntil": user.get("pause_until", ""),
        "pauseDays": user.get("pause_days", ""),
        "lastPausedAt": user.get("last_paused_at", ""),
        "lastResumedAt": user.get("last_resumed_at", ""),
        "ignoreSeatConflicts": user_ignores_seat_conflicts(user),
    }
    if include_schedule:
        payload["schedule"] = user.get("schedule", create_empty_weekly_schedule())
    return payload


def build_user_renewal_payload(user: dict | None) -> dict:
    if not isinstance(user, dict):
        return {}
    normalized_phone = _normalize_secret(user.get("phone"))
    if not normalized_phone:
        return {}
    try:
        conn = open_repo()
        try:
            profile = renewal_get_profile(conn, normalized_phone)
        finally:
            conn.close()
    except Exception:
        return {}
    expires_on = _normalize_secret((profile or {}).get("expiresOn"))
    if not expires_on:
        return {}
    try:
        days_left = (datetime.fromisoformat(expires_on[:10]).date() - _beijing_now().date()).days
    except Exception:
        return {}
    paused_streak_days = _safe_int((profile or {}).get("pausedStreakDays"), 0)
    overdue_days = abs(days_left) if days_left < 0 else 0
    if renewal_expiry_covered_by_pause(user, profile, overdue_days):
        return {}
    return {
        "expiresOn": expires_on,
        "daysLeft": days_left,
        "overdueDays": overdue_days,
        "pausedStreakDays": paused_streak_days,
    }


def effective_paused_streak_days(user: dict | None, profile: dict | None, today=None) -> int:
    current_day = today or _beijing_now().date()
    paused_days = _safe_int((profile or {}).get("pausedStreakDays"), 0)
    try:
        paused_on = datetime.fromisoformat(_normalize_secret((user or {}).get("last_paused_at"))).date()
        paused_days = max(paused_days, (current_day - paused_on).days)
    except (TypeError, ValueError):
        pass
    return max(0, paused_days)


def renewal_expiry_covered_by_pause(user: dict | None, profile: dict | None, overdue_days: int, today=None) -> bool:
    return (
        normalize_user_status((user or {}).get("status"), "active") == "paused"
        and overdue_days > 0
        and effective_paused_streak_days(user, profile, today) > overdue_days + 4
    )


def user_renewal_expired(user: dict | None, today=None) -> bool:
    phone = _normalize_secret((user or {}).get("phone"))
    if not phone:
        return False
    conn = open_repo()
    try:
        profile = renewal_get_profile(conn, phone)
    finally:
        conn.close()
    expires_on = _normalize_secret((profile or {}).get("expiresOn"))
    if not expires_on:
        return False
    try:
        overdue_days = ((today or _beijing_now().date()) - datetime.fromisoformat(expires_on[:10]).date()).days
        return overdue_days > 0 and not renewal_expiry_covered_by_pause(user, profile, overdue_days, today)
    except ValueError:
        return False


def user_auth_fingerprint(user: dict | None) -> str:
    value = "\0".join(
        _normalize_secret((user or {}).get(key))
        for key in ("id", "phone", "password")
    )
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def user_self_start_blocked(profile: dict | None, user: dict | None = None, today=None) -> bool:
    expires_on = _normalize_secret((profile or {}).get("expiresOn"))
    try:
        current_day = today or _beijing_now().date()
        overdue_days = (current_day - datetime.fromisoformat(expires_on[:10]).date()).days
    except (TypeError, ValueError):
        return False
    return overdue_days > 0 and not renewal_expiry_covered_by_pause(user, profile, overdue_days, current_day)


def settle_user_pause_after_resume(user: dict) -> dict | None:
    conn = open_repo()
    try:
        result = renewal_settle_resumed_pause_streak(conn, str(user.get("phone") or ""))
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        app.logger.exception("启动后立即结算暂停记录失败：%s", user.get("phone"))
        return None
    finally:
        conn.close()


def day_name_zh(day: str) -> str:
    mapping = {
        "Monday": "周一",
        "Tuesday": "周二",
        "Wednesday": "周三",
        "Thursday": "周四",
        "Friday": "周五",
        "Saturday": "周六",
        "Sunday": "周日",
    }
    return mapping.get(day, day)


def normalize_conflict_group(value: str | None) -> str:
    return _normalize_secret(value).lower()


def get_school_conflict_group(school: dict | None) -> str:
    if not isinstance(school, dict):
        return ""

    explicit_group = normalize_conflict_group(school.get("conflict_group"))
    if explicit_group:
        return f"group:{explicit_group}"

    fid_enc = normalize_conflict_group(school.get("fidEnc"))
    if fid_enc:
        return f"fid:{fid_enc}"

    return normalize_conflict_group(school.get("name"))


def should_check_seat_conflicts(school: dict | None) -> bool:
    if isinstance(school, dict) and school.get("ignore_seat_conflicts") is True:
        return False
    return bool(normalize_conflict_group((school or {}).get("fidEnc") if isinstance(school, dict) else ""))


def user_ignores_seat_conflicts(user: dict | None) -> bool:
    return isinstance(user, dict) and (
        user.get("ignore_seat_conflicts") is True
        or user.get("ignoreSeatConflicts") is True
    )


def get_admin_seat_scope(school: dict | None) -> tuple[str, str]:
    if not isinstance(school, dict):
        return "", ""

    school_id = str(school.get("id") or school.get("school_id") or "").strip()
    school_name = str(school.get("name") or "").strip()
    fid_enc = normalize_conflict_group(school.get("fidEnc") or school.get("fid_enc"))
    if fid_enc:
        return f"fid:{fid_enc}", school_name or school_id

    explicit_group = normalize_conflict_group(school.get("conflict_group"))
    if explicit_group:
        return f"group:{explicit_group}", f"冲突分组 {school.get('conflict_group')}"

    fallback_name = school_name or school_id
    return f"name:{normalize_conflict_group(fallback_name)}", fallback_name


def parse_seat_ids_raw(value) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def parse_times_range(value) -> dict[str, str]:
    text = str(value or "").strip()
    if not text:
        return {"label": "", "start": "", "end": ""}

    parts = [item.strip() for item in text.replace("至", "-").replace("~", "-").split("-") if item.strip()]
    if len(parts) >= 2:
        return {"label": f"{parts[0]}-{parts[1]}", "start": parts[0], "end": parts[1]}
    return {"label": text, "start": parts[0] if parts else "", "end": ""}


def create_empty_weekly_schedule() -> dict[str, dict]:
    return {
        day: {"enabled": False, "slots": [_empty_slot(), _empty_slot(), _empty_slot(), _empty_slot()]}
        for day in DAY_OPTIONS
    }


def merge_schedule_mapping(items: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for item in items:
        roomid = _normalize_secret(item.get("roomid"))
        if not roomid:
            continue
        raw_times = item.get("times")
        if isinstance(raw_times, list) and len(raw_times) >= 2:
            times = [str(raw_times[0]).strip(), str(raw_times[1]).strip()]
        else:
            parts = [
                p.strip()
                for p in str(raw_times or "").replace("至", "-").replace("~", "-").split("-")
                if p.strip()
            ]
            times = [parts[0] if parts else "", parts[1] if len(parts) > 1 else ""]
        if not times[0] or not times[1]:
            continue

        seatid = item.get("seatid")
        if isinstance(seatid, list):
            seatid_list = [str(v).strip() for v in seatid if str(v).strip()]
        else:
            seatid_list = [s.strip() for s in str(seatid or "").split(",") if s.strip()]

        seat_page_id = _normalize_secret(item.get("seatPageId")) or roomid
        fid_enc = _normalize_secret(item.get("fidEnc"))
        backup_seats = ",".join(
            dict.fromkeys(
                part.strip()
                for part in re.split(r"[,，|]", str(item.get("backupSeats") or ""))
                if part.strip()
            )
        )
        days = [
            str(day).strip()
            for day in (item.get("daysofweek") or [])
            if str(day).strip() in DAY_OPTIONS
        ]
        reserve_start = _normalize_secret(item.get("reserveDateStart"))
        reserve_end = _normalize_secret(item.get("reserveDateEnd"))
        key = json.dumps(
            {
                "roomid": roomid,
                "seatid": ",".join(seatid_list),
                "times": "-".join(times),
                "seatPageId": seat_page_id,
                "fidEnc": fid_enc,
                "backupSeats": backup_seats,
                "reserveDateStart": reserve_start,
                "reserveDateEnd": reserve_end,
                # A day's slot position is meaningful.  Merging identical slots
                # across different weekday sets loses that per-day ordering.
                "daysofweek": days,
            },
            ensure_ascii=False,
            sort_keys=True,
        )

        if key not in merged:
            merged[key] = {
                "times": times,
                "roomid": roomid,
                "seatid": seatid_list,
                "seatPageId": seat_page_id,
                "fidEnc": fid_enc,
                "backupSeats": backup_seats,
                "reserveDateStart": reserve_start,
                "reserveDateEnd": reserve_end,
                "daysofweek": [],
            }

        for day_text in days:
            if day_text not in merged[key]["daysofweek"]:
                merged[key]["daysofweek"].append(day_text)
    return list(merged.values())


def schedule_mapping_to_weekly_schedule(items: list[dict]) -> dict[str, dict]:
    schedule = create_empty_weekly_schedule()
    for item in merge_schedule_mapping(items):
        roomid = _normalize_secret(item.get("roomid"))
        seat_page_id = _normalize_secret(item.get("seatPageId")) or roomid
        fid_enc = _normalize_secret(item.get("fidEnc"))
        backup_seats = _normalize_secret(item.get("backupSeats"))
        seatid = item.get("seatid")
        if isinstance(seatid, list):
            seatid_text = ",".join(str(v).strip() for v in seatid if str(v).strip())
        else:
            seatid_text = _normalize_secret(seatid)
        times = item.get("times") or []
        if len(times) < 2:
            continue
        time_text = f"{str(times[0]).strip()}-{str(times[1]).strip()}"
        if not roomid or not time_text.strip("-"):
            continue
        for day in item.get("daysofweek") or []:
            if day not in schedule:
                continue
            schedule[day]["enabled"] = True
            schedule[day]["slots"].append(
                {
                    "roomid": roomid,
                    "seatid": seatid_text,
                    "times": time_text,
                    "seatPageId": seat_page_id,
                    "fidEnc": fid_enc,
                    "backupSeats": backup_seats,
                    "reserveDateStart": _normalize_secret(item.get("reserveDateStart")),
                    "reserveDateEnd": _normalize_secret(item.get("reserveDateEnd")),
                }
            )

    for day in DAY_OPTIONS:
        slots = [
            slot
            for slot in schedule[day]["slots"]
            if _normalize_secret(slot.get("roomid")) and _normalize_secret(slot.get("times"))
        ]
        if slots:
            schedule[day]["slots"] = slots
        else:
            schedule[day]["enabled"] = False
            schedule[day]["slots"] = [_empty_slot(), _empty_slot(), _empty_slot(), _empty_slot()]
    return schedule


def changed_schedule_slot_keys(current: dict | None, next_schedule: dict | None) -> list[str]:
    changed = []
    for day in DAY_OPTIONS:
        current_slots = [
            slot
            for slot in ((current or {}).get(day, {}).get("slots") or [])
            if _normalize_secret(slot.get("roomid")) and _normalize_secret(slot.get("times"))
        ]
        next_slots = [
            slot
            for slot in ((next_schedule or {}).get(day, {}).get("slots") or [])
            if _normalize_secret(slot.get("roomid")) and _normalize_secret(slot.get("times"))
        ]
        size = max(len(current_slots), len(next_slots))
        for index in range(size):
            before = current_slots[index] if index < len(current_slots) else {}
            after = next_slots[index] if index < len(next_slots) else {}
            if json.dumps(before, ensure_ascii=False, sort_keys=True) != json.dumps(
                after, ensure_ascii=False, sort_keys=True
            ):
                changed.append(f"{day}:{index}")
    return changed


def weekly_schedule_to_mapping(schedule: dict | None) -> list[dict]:
    result: list[dict] = []
    if not isinstance(schedule, dict):
        return result
    for day in DAY_OPTIONS:
        day_cfg = schedule.get(day) or {}
        if not day_cfg.get("enabled"):
            continue
        slots = day_cfg.get("slots")
        if not isinstance(slots, list):
            slots = []
        for slot in slots:
            if not isinstance(slot, dict):
                continue
            roomid = _normalize_secret(slot.get("roomid"))
            times_text = _normalize_secret(slot.get("times"))
            if not roomid or not times_text:
                continue
            parts = [p.strip() for p in times_text.replace("至", "-").replace("~", "-").split("-") if p.strip()]
            result.append(
                {
                    "times": [parts[0] if parts else "", parts[1] if len(parts) > 1 else ""],
                    "roomid": roomid,
                    "seatid": [s.strip() for s in _normalize_secret(slot.get("seatid")).split(",") if s.strip()],
                    "seatPageId": _normalize_secret(slot.get("seatPageId")) or roomid,
                    "fidEnc": _normalize_secret(slot.get("fidEnc")),
                    "backupSeats": _normalize_secret(slot.get("backupSeats")),
                    "reserveDateStart": _normalize_secret(slot.get("reserveDateStart")),
                    "reserveDateEnd": _normalize_secret(slot.get("reserveDateEnd")),
                    "daysofweek": [day],
                }
            )
    return merge_schedule_mapping(result)


def collect_schedule_seat_entries(schedule: dict | None) -> list[dict]:
    entries: list[dict] = []
    if not isinstance(schedule, dict):
        return entries

    for day in DAY_OPTIONS:
        day_cfg = schedule.get(day) or {}
        if not day_cfg.get("enabled"):
            continue

        raw_slots = day_cfg.get("slots")
        if not isinstance(raw_slots, list):
            raw_slots = [
                {
                    "roomid": day_cfg.get("roomid"),
                    "seatid": day_cfg.get("seatid"),
                    "times": day_cfg.get("times"),
                    "seatPageId": day_cfg.get("seatPageId"),
                    "fidEnc": day_cfg.get("fidEnc"),
                }
            ]

        for slot in raw_slots:
            if not isinstance(slot, dict):
                continue
            roomid = _normalize_secret(slot.get("roomid"))
            seat_list = parse_seat_ids_raw(slot.get("seatid"))
            times = parse_times_range(slot.get("times"))
            if not roomid or not times["label"] or not seat_list:
                continue
            for seat in seat_list:
                entries.append(
                    {
                        "day": day,
                        "roomid": roomid,
                        "seat": seat,
                        "times": times,
                    }
                )
    return entries


def build_seat_conflict_key(entry: dict) -> str:
    return f"{entry['day']}|{entry['roomid']}|{entry['seat']}"


def build_seat_conflict_error(conflicts: list[dict]) -> str:
    if not conflicts:
        return ""
    first = conflicts[0]
    prefix = f"{day_name_zh(first['day'])} {first['roomid']}/{first['seatid']}"
    owner = first.get("occupiedBy") or "未填写昵称"
    suffix = f"，另有 {len(conflicts) - 1} 处重复" if len(conflicts) > 1 else ""
    return f"座位冲突：{prefix} 与昵称“{owner}”冲突{suffix}"


def status_name_zh(status: str | None) -> str:
    value = normalize_user_status(status, "active")
    return "已启动" if value == "active" else "已暂停"


class CloudflareKVClient:
    def __init__(self, account_id: str, namespace_id: str, api_token: str):
        self.account_id = account_id
        self.namespace_id = namespace_id
        self.base_url = (
            f"https://api.cloudflare.com/client/v4/accounts/{account_id}/storage/kv/namespaces/{namespace_id}"
        )
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {api_token}",
                "Content-Type": "application/json",
            }
        )

    def get_text(self, key: str) -> str | None:
        response = self.session.get(f"{self.base_url}/values/{key}", timeout=15)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.text

    def get_json(self, key: str):
        raw = self.get_text(key)
        return json.loads(raw) if raw else None

    def put_json(self, key: str, value, *, allow_read_only: bool = False):
        if not allow_read_only and _normalize_secret(os.getenv("KV_WRITE_ENABLED", "1")).lower() not in {"1", "true", "yes", "on"}:
            raise RuntimeError("KV writes are disabled on this read-only server")
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        response = self.session.put(
            f"{self.base_url}/values/{key}",
            data=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
            timeout=15,
        )
        response.raise_for_status()
        return True

    def delete_key(self, key: str, *, allow_read_only: bool = False):
        if not allow_read_only and _normalize_secret(os.getenv("KV_WRITE_ENABLED", "1")).lower() not in {"1", "true", "yes", "on"}:
            raise RuntimeError("KV writes are disabled on this read-only server")
        response = self.session.delete(f"{self.base_url}/values/{key}", timeout=15)
        response.raise_for_status()
        return True


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    app.session_interface = AdminPersistentSessionInterface()
    app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config["JSON_AS_ASCII"] = False
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SECURE"] = _normalize_secret(
        os.getenv("SESSION_COOKIE_SECURE", "1")
    ).lower() not in {"0", "false", "no", "off"}
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)
    app.config["ADMIN_SESSION_LIFETIME"] = timedelta(
        days=max(1, int(os.getenv("ADMIN_SESSION_DAYS", "30")))
    )

    def user_service_relay_active() -> bool:
        environment = load_primary_server_environment()
        service_host = urlparse(normalize_server_url(environment.get("USER_SERVICE_HOME_URL", ""))).hostname
        local_host = _normalize_secret(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP"))
        local_host = urlparse(f"//{local_host}").hostname or local_host
        if not local_host:
            local_host = urlparse(f"//{request.host}").hostname or ""
        return bool(
            service_host
            and local_host == service_host
            and not is_primary_server_request(request.host)
        )

    admin_allowed_ips = {
        value.strip()
        for value in os.getenv("ADMIN_ALLOWED_IPS", "").split(",")
        if value.strip()
    }
    admin_show_full_phone = _env_flag_enabled("ADMIN_SHOW_FULL_PHONE")
    admin_page_paths = {
        "/Renewal.html",
        "/admin-reserve-results.html",
        "/admin.html",
        "/emergency-plans.html",
        "/info-probe.html",
        "/trigger-test.html",
        "/school-mapping.html",
        "/school-detail.html",
        "/seat.html",
        "/service-audits.html",
        "/service-reports.html",
        "/primary-server.html",
        "/sign-collections.html",
        "/sign-feature-control.html",
    }

    @app.before_request
    def restrict_admin_to_allowed_ips():
        is_admin_request = request.path.startswith("/api/admin/") or request.path in admin_page_paths
        if is_admin_request and admin_allowed_ips and not _ip_matches_allowed(_admin_login_client_ip(), admin_allowed_ips):
            if request.path.startswith("/api/"):
                return _json_error("Not found", 404)
            return "Not found\n", 404

    @app.after_request
    def redact_admin_identity(response):
        if request.path.startswith("/api/admin/") and not admin_show_full_phone and response.is_json:
            payload = response.get_json(silent=True)
            if payload is not None:
                response.set_data(json.dumps(_redact_admin_identity_payload(payload), ensure_ascii=False))
        return response

    account_id = _normalize_secret(os.getenv("CF_ACCOUNT_ID"))
    namespace_id = _normalize_secret(os.getenv("CF_KV_NAMESPACE_ID"))
    api_token = _normalize_secret(os.getenv("CF_API_TOKEN"))
    server_dispatch_api_key = _normalize_secret(
        os.getenv("PRIMARY_SERVER_API_KEY") or os.getenv("SERVER_DISPATCH_API_KEY")
    )

    @app.before_request
    def forward_user_service_requests_to_primary():
        if not request.path.startswith("/api/") or not user_service_relay_active():
            return None
        if request.path.startswith("/api/admin/"):
            return None
        if request.path.startswith("/api/internal/") and request.path != "/api/internal/reserve-results/encrypted-batch-report":
            return None
        config = load_primary_server_config()
        primary_url = normalize_server_url(config.get("primaryUrl", ""))
        if config.get("state") != "active" or not primary_url:
            return _json_error("主服务器正在切换或暂不可用，请稍后重试", 503)
        local_host = urlparse(f"//{request.host}").hostname or ""
        if urlparse(primary_url).hostname == local_host:
            return _json_error("用户管理转发目标与本机相同，已阻止自转发", 503)
        excluded_headers = {
            "connection", "content-length", "host", "keep-alive", "proxy-authenticate",
            "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
        }
        headers = {
            name: value for name, value in request.headers.items()
            if name.lower() not in excluded_headers | {"x-real-ip"}
        }
        headers["X-Real-IP"] = request.remote_addr or ""
        external_proto = request.headers.get("X-Forwarded-Proto", request.scheme)
        headers["X-User-Service-Proto"] = external_proto.split(",", 1)[0].strip().lower()
        headers["X-Server-Dispatch-Key"] = (
            _normalize_secret(load_primary_server_environment().get("SERVER_DISPATCH_API_KEY"))
            or _normalize_secret(os.getenv("SERVER_DISPATCH_API_KEY"))
            or _normalize_secret(os.getenv("PRIMARY_SERVER_API_KEY"))
        )
        target_url = f"{primary_url}{request.full_path.rstrip('?')}"
        try:
            upstream = requests.request(
                request.method,
                target_url,
                headers=headers,
                data=request.get_data(),
                timeout=(5, 60),
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            app.logger.warning("user-service relay failed for %s: %s", request.path, exc)
            return _json_error("主服务器暂时无法连接", 502)
        response = Response(upstream.content, status=upstream.status_code)
        for name, value in upstream.headers.items():
            if name.lower() not in excluded_headers | {"content-encoding", "set-cookie"}:
                if name.lower() == "location":
                    value = value.replace(primary_url, normalize_server_url(load_primary_server_environment().get("USER_SERVICE_HOME_URL", "")), 1)
                response.headers[name] = value
        for cookie in upstream.raw.headers.getlist("Set-Cookie"):
            response.headers.add("Set-Cookie", cookie)
        return response

    self_service_enabled = _env_flag_enabled(SELF_SERVICE_ENABLED_ENV)
    kv_write_enabled = _normalize_secret(os.getenv("KV_WRITE_ENABLED", "1")).lower() in {
        "1", "true", "yes", "on"
    }
    def current_report_token():
        return _normalize_secret(load_primary_server_environment().get("RESERVE_RESULT_REPORT_TOKEN", os.getenv("RESERVE_RESULT_REPORT_TOKEN")))

    if not account_id or not namespace_id or not api_token:
        raise RuntimeError("Set CF_ACCOUNT_ID, CF_KV_NAMESPACE_ID and CF_API_TOKEN before starting the server.")

    kv = CloudflareKVClient(account_id, namespace_id, api_token)
    init_db()
    conn = open_repo()
    try:
        _ensure_default_admin_account(conn)
        conn.commit()
    finally:
        conn.close()
    sync_pull_lock = threading.Lock()

    def _record_manual_sync_pull(status: str, payload=None, error_message: str = ""):
        conn = open_repo()
        try:
            repo_add_sync_job(
                conn,
                job_type="pull_full",
                target_key="meta:schools:full",
                status=status,
                payload=payload or {"triggeredAt": _beijing_iso_now(), "source": "admin_manual"},
                error_message=error_message,
            )
            conn.commit()
        finally:
            conn.close()

    def _run_manual_sync_pull_background():
        try:
            _record_manual_sync_pull("running")
            sync_pull_full()
            clear_reserve_result_admin_cache()
        except Exception as exc:
            app.logger.exception("manual sync pull failed")
            try:
                _record_manual_sync_pull("failed", error_message=str(exc))
            except Exception:
                app.logger.exception("failed to record manual sync pull failure")
        finally:
            sync_pull_lock.release()

    sign_source_db = Path(os.getenv("SIGN_SOURCE_DB", str(SIGN_DEFAULT_SOURCE_DB))).expanduser()
    sign_output_db = Path(os.getenv("SIGN_OUTPUT_DB", str(SIGN_DEFAULT_OUTPUT_DB))).expanduser()
    sign_init_output_db(sign_output_db).close()
    sign_source_server = _normalize_secret(os.getenv("SIGN_SOURCE_SERVER")) or (
        urlparse(_normalize_secret(os.getenv("PRIMARY_SERVER_URL"))).hostname or ""
    )
    sign_server_id = sign_configured_server_id(sign_source_server)
    sign_environment = load_primary_server_environment()
    primary_sign_host = urlparse(
        _normalize_secret(sign_environment.get("PRIMARY_SERVER_URL") or os.getenv("PRIMARY_SERVER_URL"))
    ).hostname or ""
    local_sign_host = _normalize_secret(
        sign_environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP")
    )
    if primary_sign_host and local_sign_host == primary_sign_host:
        sign_conn = sqlite3.connect(sign_output_db, timeout=30)
        try:
            for table in (
                "school_collection_settings",
                "user_collection_settings",
                "school_sign_feature_settings",
                "user_sign_feature_settings",
            ):
                sign_conn.execute(
                    f'UPDATE "{table}" SET sign_server_id = ? WHERE sign_server_id != ?',
                    (sign_server_id, sign_server_id),
                )
            sync_authoritative_sign_preferences(
                sign_conn,
                sign_load_source_users(sign_source_db, True),
                sign_server_id,
                _beijing_iso_now(),
            )
            sign_conn.commit()
        finally:
            sign_conn.close()
    sign_executor_url = _normalize_secret(
        load_primary_server_environment().get("SIGN_REMOTE_EXECUTOR_URL")
        or os.getenv("SIGN_REMOTE_EXECUTOR_URL")
    ).rstrip("/")
    sign_executor_host = urlparse(sign_executor_url).hostname or ""
    sign_role_server_id = sign_executor_host or configured_enabled_sign_server_id() or sign_server_id
    def current_sign_control_base_url() -> str:
        environment = load_primary_server_environment()
        configured = _normalize_secret(
            environment.get("SIGN_CONTROL_BASE_URL") or os.getenv("SIGN_CONTROL_BASE_URL")
        ).rstrip("/")
        if not configured:
            return ""
        configured_host = urlparse(configured).hostname or urlparse(f"//{configured}").hostname or ""
        local_host = _normalize_secret(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP"))
        primary_host = urlparse(_normalize_secret(environment.get("PRIMARY_SERVER_URL") or os.getenv("PRIMARY_SERVER_URL"))).hostname or ""
        # 主服务器上的签到功能直接使用本地签到库。避免 SIGN_CONTROL_BASE_URL
        # 配成主服务器自身时，再通过公网回调自己造成 Gunicorn worker 递归占满。
        if configured_host and configured_host in {local_host, primary_host}:
            return ""
        return configured

    def current_sign_source_server() -> str:
        environment = load_primary_server_environment()
        return _normalize_secret(
            environment.get("SIGN_SOURCE_SERVER")
            or environment.get("PRIMARY_SERVER_URL")
            or sign_source_server
        )
    sign_control_token = _normalize_secret(
        os.getenv("SIGN_CONTROL_TOKEN") or os.getenv("SERVER_DISPATCH_API_KEY")
    )

    def _effective_sign_target_server_id() -> str:
        candidates = (
            sign_role_server_id,
            configured_enabled_sign_server_id(),
            urlparse(current_sign_control_base_url()).hostname,
            urlparse(f"//{current_sign_control_base_url()}").hostname,
        )
        return next((_normalize_secret(value) for value in candidates if value), "")

    self_service_base_url = _normalize_secret(os.getenv("SELF_SERVICE_BASE_URL")).rstrip("/")
    self_service_token = _normalize_secret(
        os.getenv("SELF_SERVICE_TOKEN") or os.getenv("SERVER_DISPATCH_API_KEY")
    )
    audit_renewal_cache: dict[str, dict] = {}
    audit_renewal_locks: dict[str, threading.Lock] = {}
    audit_renewal_guard = threading.Lock()
    audit_renewal_slot = threading.BoundedSemaphore(1)
    emergency_dispatch_db = Path(
        os.getenv(
            "SERVER_EMERGENCY_DISPATCH_DB_PATH",
            str(PROJECT_ROOT / "server_store" / "emergency_dispatch.sqlite3"),
        )
    ).expanduser()

    def _db_conn() -> sqlite3.Connection:
        return open_repo()

    def add_service_audit(
        school_id: str, user_id: str, phone: str, category: str, action: str, detail: dict,
        status: str = "completed",
    ) -> None:
        cutoff = (_beijing_now() - timedelta(days=3)).isoformat()
        conn = _db_conn()
        try:
            conn.execute("DELETE FROM service_audits WHERE created_at < ?", (cutoff,))
            if status == "pending":
                conn.execute(
                    """
                    DELETE FROM service_audits
                    WHERE school_id = ? AND user_id = ? AND category = 'manual'
                      AND status = 'pending' AND action = ?
                    """,
                    (
                        _normalize_secret(school_id),
                        _normalize_secret(user_id),
                        normalize_result_text(action, 80),
                    ),
                )
            conn.execute(
                """
                INSERT INTO service_audits
                    (phone, user_id, school_id, category, status, action, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _normalize_secret(phone),
                    _normalize_secret(user_id),
                    _normalize_secret(school_id),
                    category,
                    status,
                    normalize_result_text(action, 80),
                    json.dumps(detail or {}, ensure_ascii=False),
                    _beijing_iso_now(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def append_service_message(detail_json: str, sender: str, text: str) -> str:
        try:
            detail = json.loads(detail_json or "{}")
        except Exception:
            detail = {}
        conversation = detail.get("conversation")
        if not isinstance(conversation, list):
            conversation = []
        conversation.append({"sender": sender, "text": text, "createdAt": _beijing_iso_now()})
        detail["conversation"] = conversation
        return json.dumps(detail, ensure_ascii=False)

    def _sign_db_conn() -> sqlite3.Connection:
        conn = sqlite3.connect(sign_output_db, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _record_sign_control_change(
        conn: sqlite3.Connection, school_id: str, user_id: str, setting: str,
        old_value, new_value, source: str, changed_at: str,
    ) -> None:
        if str(old_value) == str(new_value):
            return
        conn.execute(
            """
            INSERT INTO sign_control_audit_log (
                sign_server_id, school_id, user_id, setting,
                old_value, new_value, source, changed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (sign_server_id, school_id, user_id, setting,
             str(old_value), str(new_value), source or "unknown", changed_at),
        )

    def _save_legacy_sign_handoff(payload: dict) -> int:
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            handoff_id, _ = save_and_bind_legacy_account_handoff(conn, payload)
            conn.commit()
            return handoff_id
        finally:
            conn.close()

    def _delete_sign_user_state(school_id: str, user_id: str) -> None:
        conn = _sign_db_conn()
        try:
            conn.execute("PRAGMA foreign_keys = OFF")
            tables = []
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
                table = str(row[0])
                quoted_table = table.replace('"', '""')
                columns = conn.execute(f'PRAGMA table_info("{quoted_table}")').fetchall()
                if table != "source_users" and any(str(column[1]) == "user_id" for column in columns):
                    tables.append(table)
            for table in tables:
                quoted_table = table.replace('"', '""')
                conn.execute(f'DELETE FROM "{quoted_table}" WHERE user_id = ?', (user_id,))
            conn.execute("DELETE FROM source_users WHERE user_id = ?", (user_id,))
            conn.commit()
            if conn.execute("PRAGMA foreign_key_check").fetchone():
                raise RuntimeError("签到库外键完整性检查失败")
        finally:
            conn.close()

    def _delete_sign_user_everywhere(school_id: str, user_id: str) -> dict | None:
        _delete_sign_user_state(school_id, user_id)
        if not current_sign_control_base_url():
            return None
        return _call_sign_control(
            "POST",
            "/api/internal/user-delete",
            {"schoolId": school_id, "userId": user_id},
        )

    def _delete_remote_user_or_raise(school_id: str, user_id: str) -> dict | None:
        result = _delete_sign_user_everywhere(school_id, user_id)
        if isinstance(result, dict) and not result.get("ok"):
            raise RuntimeError(result.get("error") or "62 删除用户失败")
        return result

    def _sign_runtime_status() -> dict:
        enabled_server_id = sign_role_server_id
        enabled_here = bool(sign_executor_url and primary_sign_host and local_sign_host == primary_sign_host)
        return {
            "enabled": enabled_here,
            "signServerId": enabled_server_id,
            "enabledSignServerId": enabled_server_id,
            "message": (
                "主服务器已启用签到任务生成和远程执行。"
                if enabled_here
                else (
                    "主服务器未配置签到执行节点。"
                    if enabled_server_id
                    else "主服务器未配置签到执行节点。"
                )
            ),
        }

    def _require_sign_control_token():
        if not sign_control_token:
            return _json_error("SIGN_CONTROL_TOKEN 未配置", 503)
        supplied = _normalize_secret(request.headers.get("X-Sign-Control-Token"))
        if not supplied or not hmac.compare_digest(supplied, sign_control_token):
            return _json_error("sign control token 无效", 403)
        return None

    def _require_server_dispatch_api_key():
        if not server_dispatch_api_key:
            return _json_error("SERVER_DISPATCH_API_KEY 未配置", 503)
        supplied = _normalize_secret(
            request.headers.get("X-Tongyi-Key")
            or request.headers.get("X-API-Key")
            or request.args.get("tongyiKey")
        )
        if not supplied or not hmac.compare_digest(supplied, server_dispatch_api_key):
            return _json_error("server dispatch api key 无效", 403)
        return None

    def _call_sign_control(
        method: str, path: str, payload: dict | None = None, timeout: int = 20
    ) -> dict:
        if not current_sign_control_base_url():
            raise RuntimeError("SIGN_CONTROL_BASE_URL 未配置")
        if not sign_control_token:
            raise RuntimeError("SIGN_CONTROL_TOKEN 未配置")
        url = f"{current_sign_control_base_url()}{path}"
        response = requests.request(
            method,
            url,
            json=payload,
            headers={
                "X-Sign-Control-Token": sign_control_token,
                "X-Tongyi-Key": sign_control_token,
            },
            timeout=timeout,
        )
        try:
            data = response.json()
        except ValueError:
            data = {"ok": False, "error": f"62 服务返回 HTTP {response.status_code}"}
        if not response.ok:
            data.setdefault("ok", False)
            data.setdefault("error", f"sign control failed: {response.status_code}")
            data["_status_code"] = response.status_code
        return data

    def _call_self_service(
        method: str, path: str, payload: dict | None = None, timeout: int = 20
    ) -> dict:
        if not self_service_base_url:
            raise RuntimeError("SELF_SERVICE_BASE_URL 未配置")
        if not self_service_token:
            raise RuntimeError("SELF_SERVICE_TOKEN 未配置")
        response = requests.request(
            method,
            f"{self_service_base_url}{path}",
            json=payload,
            headers={"X-Tongyi-Key": self_service_token},
            timeout=timeout,
        )
        try:
            data = response.json()
        except ValueError:
            data = {"ok": False, "error": response.text[:500]}
        if not response.ok:
            data.setdefault("ok", False)
            data.setdefault("error", f"self service failed: {response.status_code}")
            data["_status_code"] = response.status_code
        return data

    def _remote_user_access(school_id: str, user: dict, timeout: int = 8) -> dict:
        return _call_self_service(
            "POST",
            "/api/internal/user-access",
            {
                "schoolId": school_id,
                "userId": user.get("id"),
                "phone": _normalize_secret(user.get("phone")),
            },
            timeout=timeout,
        )

    def _audit_renewal_profiles(school_id: str) -> list[dict]:
        now = time.monotonic()
        with audit_renewal_guard:
            cached = audit_renewal_cache.get(school_id)
            if cached and now - cached["createdAt"] < 30:
                return cached["rows"]
            school_lock = audit_renewal_locks.setdefault(school_id, threading.Lock())
        if not school_lock.acquire(timeout=3.5):
            return cached["rows"] if cached else []
        try:
            with audit_renewal_guard:
                cached = audit_renewal_cache.get(school_id)
                if cached and time.monotonic() - cached["createdAt"] < 30:
                    return cached["rows"]
            if not audit_renewal_slot.acquire(timeout=3.5):
                return cached["rows"] if cached else []
            try:
                remote = _call_self_service(
                    "GET",
                    f"/api/internal/renewal-profile?{urlencode({'schoolId': school_id})}",
                    timeout=3,
                )
            finally:
                audit_renewal_slot.release()
            if not remote.get("ok"):
                raise RuntimeError(remote.get("error") or "101 续费资料读取失败")
            rows = remote.get("rows", []) if isinstance(remote.get("rows"), list) else []
            with audit_renewal_guard:
                audit_renewal_cache[school_id] = {"createdAt": time.monotonic(), "rows": rows}
            return rows
        except Exception:
            app.logger.warning("service audit renewal profile refresh failed: %s", school_id)
            return cached["rows"] if cached else []
        finally:
            school_lock.release()

    def _sign_user_control_status(
        school_id: str, user_id: str, *, sync_references: bool = True
    ) -> dict:
        if sync_references:
            _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            user = conn.execute(
                """
                SELECT u.user_id, u.school_id, u.account, u.user_status,
                       COALESCE(sfeature.visible, 0) AS school_feature_visible,
                       COALESCE(ufeature.visible_override, '') AS user_feature_visible_override,
                       COALESCE(ufeature.updated_at, '') AS user_feature_updated_at,
                       COALESCE(cfg.auto_enabled, 0) AS auto_enabled,
                       COALESCE(cfg.updated_at, '') AS user_auto_updated_at,
                       COALESCE(cfg.auto_time, '04:00') AS auto_time,
                       COALESCE(cfg.last_auto_date, '') AS last_auto_date,
                       (
                           SELECT MIN(t.due_at)
                           FROM scheduled_sign_requests t
                           WHERE t.sign_server_id = ?
                             AND t.school_id = u.school_id
                             AND t.user_id = u.user_id
                             AND t.status = 'pending'
                       ) AS next_sign_at
                FROM source_users u
                LEFT JOIN school_sign_feature_settings sfeature
                  ON sfeature.sign_server_id = ? AND sfeature.school_id = u.school_id
                LEFT JOIN user_sign_feature_settings ufeature
                  ON ufeature.sign_server_id = ? AND ufeature.user_id = u.user_id
                LEFT JOIN user_collection_settings cfg
                  ON cfg.user_id = u.user_id
                WHERE u.sign_server_id = ? AND u.school_id = ? AND u.user_id = ?
                """,
                (
                    sign_server_id,
                    sign_server_id,
                    sign_server_id,
                    sign_server_id,
                    school_id,
                    user_id,
                ),
            ).fetchone()
            if not user:
                return {"ok": False, "error": "用户不存在"}
            latest_job = conn.execute(
                """
                SELECT job_id, status, updated_at, result_json, error_message
                FROM collection_jobs
                WHERE sign_server_id = ? AND school_id = ? AND user_id = ?
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (sign_server_id, school_id, user_id),
            ).fetchone()
        finally:
            conn.close()
        job = None
        if latest_job:
            try:
                result_json = json.loads(latest_job["result_json"] or "{}")
            except Exception:
                result_json = {}
            job = {
                "jobId": latest_job["job_id"],
                "status": latest_job["status"],
                "updatedAt": latest_job["updated_at"],
                "result": result_json,
                "error": latest_job["error_message"],
            }
        feature_override = _normalize_secret(user["user_feature_visible_override"])
        feature_visible = (
            feature_override == "show"
            if feature_override in {"show", "hide"}
            else bool(user["school_feature_visible"])
        )
        return {
            "ok": True,
            "schoolId": school_id,
            "userId": user_id,
            "userStatus": user["user_status"],
            "featureVisible": feature_visible,
            "featureVisibility": {
                "schoolVisible": bool(user["school_feature_visible"]),
                "userOverride": feature_override,
            },
            "autoEnabled": bool(user["auto_enabled"]),
            "signControlVersion": max(
                _normalize_secret(user["user_feature_updated_at"]),
                _normalize_secret(user["user_auto_updated_at"]),
            ),
            "autoTime": user["auto_time"],
            "lastAutoDate": user["last_auto_date"],
            "nextSignAt": user["next_sign_at"] or "",
            "latestJob": job,
        }

    def _set_sign_user_auto(
        school_id: str, user_id: str, enabled: bool, source: str = "unknown"
    ) -> dict:
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            user = conn.execute(
                """
                SELECT u.user_id, COALESCE(cfg.auto_enabled, 0) AS auto_enabled,
                       COALESCE(sfeature.visible, 0) AS school_feature_visible,
                       COALESCE(ufeature.visible_override, '') AS user_feature_visible_override
                FROM source_users u
                LEFT JOIN school_sign_feature_settings sfeature
                  ON sfeature.sign_server_id = ? AND sfeature.school_id = u.school_id
                LEFT JOIN user_sign_feature_settings ufeature
                  ON ufeature.sign_server_id = ? AND ufeature.user_id = u.user_id
                LEFT JOIN user_collection_settings cfg ON cfg.user_id = u.user_id
                WHERE u.sign_server_id = ? AND u.school_id = ? AND u.user_id = ?
                """,
                (sign_server_id, sign_server_id, sign_server_id, school_id, user_id),
            ).fetchone()
            if not user:
                return {"ok": False, "error": "用户不存在"}
            feature_override = _normalize_secret(user["user_feature_visible_override"])
            feature_visible = (
                feature_override == "show"
                if feature_override in {"show", "hide"}
                else bool(user["school_feature_visible"])
            )
            if enabled and not feature_visible:
                return {"ok": False, "error": "自动签到功能未对该用户开放"}
            now_iso = _beijing_iso_now()
            _record_sign_control_change(
                conn, school_id, user_id, "auto_enabled",
                int(user["auto_enabled"] or 0), 1 if enabled else 0, source, now_iso,
            )
            conn.execute(
                """
                INSERT INTO user_collection_settings (
                    user_id, sign_server_id, school_id, auto_enabled, auto_time, updated_at
                ) VALUES (?, ?, ?, ?, '04:00', ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    sign_server_id=excluded.sign_server_id,
                    school_id=excluded.school_id,
                    auto_enabled=excluded.auto_enabled,
                    auto_time='04:00',
                    updated_at=excluded.updated_at
                """,
                (user_id, sign_server_id, school_id, 1 if enabled else 0, now_iso),
            )
            if not enabled:
                conn.execute(
                    """
                    UPDATE scheduled_sign_requests
                    SET status = 'cancelled', updated_at = ?
                    WHERE sign_server_id = ?
                      AND school_id = ?
                      AND user_id = ?
                      AND status = 'pending'
                      AND NOT EXISTS (
                          SELECT 1
                          FROM school_collection_settings scfg
                          WHERE scfg.sign_server_id = scheduled_sign_requests.sign_server_id
                            AND scfg.school_id = scheduled_sign_requests.school_id
                            AND scfg.auto_enabled = 1
                      )
                    """,
                    (now_iso, sign_server_id, school_id, user_id),
                )
                conn.execute(
                    """
                    UPDATE legacy_account_handoffs
                    SET sign_status = 'cancelled', completed_at = ?, old_phone = '', old_password_cipher = ''
                    WHERE sign_server_id = ? AND school_id = ? AND user_id = ?
                      AND sign_status NOT IN ('completed', 'cancelled', 'expired')
                      AND NOT EXISTS (
                          SELECT 1 FROM school_collection_settings scfg
                          WHERE scfg.sign_server_id = legacy_account_handoffs.sign_server_id
                            AND scfg.school_id = legacy_account_handoffs.school_id
                            AND scfg.auto_enabled = 1
                      )
                    """,
                    (now_iso, sign_server_id, school_id, user_id),
                )
            conn.commit()
        finally:
            conn.close()
        return {
            "ok": True,
            "schoolId": school_id,
            "userId": user_id,
            "autoEnabled": enabled,
            "autoTime": "04:00",
            "signControlVersion": now_iso,
            "nextSignTimer": _refresh_sign_timer(),
        }

    def _sign_feature_visibility_dashboard() -> dict:
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            school_rows = conn.execute(
                """
                SELECT
                    s.school_id, s.school_name, s.api_family,
                    COALESCE(feature.visible, 0) AS feature_visible,
                    COALESCE(feature.updated_at, '') AS feature_updated_at,
                    COUNT(DISTINCT u.user_id) AS user_count,
                    COUNT(DISTINCT CASE WHEN ufeature.visible_override = 'show' THEN u.user_id END) AS forced_show_count,
                    COUNT(DISTINCT CASE WHEN ufeature.visible_override = 'hide' THEN u.user_id END) AS forced_hide_count
                FROM source_schools s
                LEFT JOIN school_sign_feature_settings feature
                  ON feature.sign_server_id = ? AND feature.school_id = s.school_id
                LEFT JOIN source_users u
                  ON u.sign_server_id = s.sign_server_id AND u.school_id = s.school_id
                LEFT JOIN user_sign_feature_settings ufeature
                  ON ufeature.sign_server_id = ? AND ufeature.user_id = u.user_id
                WHERE s.sign_server_id = ?
                GROUP BY s.school_id, s.school_name, s.api_family, feature.visible, feature.updated_at
                ORDER BY s.school_name, s.school_id
                """,
                (sign_server_id, sign_server_id, sign_server_id),
            ).fetchall()
            user_rows = conn.execute(
                """
                SELECT
                    u.user_id, u.school_id, u.account, u.username, u.remark, u.source_json, u.user_status,
                    COALESCE(sfeature.visible, 0) AS school_feature_visible,
                    COALESCE(ufeature.visible_override, '') AS user_feature_visible_override,
                    COALESCE(ufeature.updated_at, '') AS feature_updated_at,
                    COALESCE(cfg.auto_enabled, 0) AS auto_enabled
                FROM source_users u
                LEFT JOIN school_sign_feature_settings sfeature
                  ON sfeature.sign_server_id = ? AND sfeature.school_id = u.school_id
                LEFT JOIN user_sign_feature_settings ufeature
                  ON ufeature.sign_server_id = ? AND ufeature.user_id = u.user_id
                LEFT JOIN user_collection_settings cfg
                  ON cfg.user_id = u.user_id
                WHERE u.sign_server_id = ?
                ORDER BY u.school_id, u.remark, u.account, u.user_id
                """,
                (sign_server_id, sign_server_id, sign_server_id),
            ).fetchall()
            audit_rows = conn.execute(
                """
                SELECT school_id, user_id, setting, old_value, new_value, source, changed_at
                FROM sign_control_audit_log
                WHERE sign_server_id = ?
                ORDER BY id DESC
                LIMIT 200
                """,
                (sign_server_id,),
            ).fetchall()
        finally:
            conn.close()
        users_by_school: dict[str, list[dict]] = {}
        for row in user_rows:
            override = _normalize_secret(row["user_feature_visible_override"])
            visible = override == "show" if override in {"show", "hide"} else bool(row["school_feature_visible"])
            users_by_school.setdefault(row["school_id"], []).append(
                {
                    "userId": row["user_id"],
                    "account": row["account"],
                    "displayIdentity": _sign_display_identity(row["source_json"], row["account"]),
                    "username": row["username"],
                    "remark": row["remark"],
                    "nickname": _sign_user_nickname(row["source_json"]),
                    "status": row["user_status"],
                    "featureVisible": visible,
                    "userOverride": override,
                    "featureUpdatedAt": row["feature_updated_at"],
                    "autoEnabled": bool(row["auto_enabled"]),
                }
            )
        return {
            "ok": True,
            "defaultVisible": False,
            "signRuntime": _sign_runtime_status(),
            "recentChanges": [
                {
                    "schoolId": row["school_id"], "userId": row["user_id"],
                    "setting": row["setting"], "oldValue": row["old_value"],
                    "newValue": row["new_value"], "source": row["source"],
                    "changedAt": row["changed_at"],
                }
                for row in audit_rows
            ],
            "schools": [
                {
                    "schoolId": row["school_id"],
                    "schoolName": row["school_name"],
                    "apiFamily": row["api_family"],
                    "schoolVisible": bool(row["feature_visible"]),
                    "featureUpdatedAt": row["feature_updated_at"],
                    "userCount": int(row["user_count"] or 0),
                    "forcedShowCount": int(row["forced_show_count"] or 0),
                    "forcedHideCount": int(row["forced_hide_count"] or 0),
                    "users": users_by_school.get(row["school_id"], []),
                }
                for row in school_rows
            ],
        }

    def _set_sign_school_feature_visible(
        school_id: str, visible: bool, source: str = "unknown"
    ) -> dict:
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            school = conn.execute(
                """
                SELECT s.school_id, COALESCE(f.visible, 0) AS visible
                FROM source_schools s
                LEFT JOIN school_sign_feature_settings f
                  ON f.sign_server_id = ? AND f.school_id = s.school_id
                WHERE s.sign_server_id = ? AND s.school_id = ?
                """,
                (sign_server_id, sign_server_id, school_id),
            ).fetchone()
            if not school:
                return {"ok": False, "error": "学校不存在"}
            now_iso = _beijing_iso_now()
            _record_sign_control_change(
                conn, school_id, "", "school_feature_visible",
                int(school["visible"] or 0), 1 if visible else 0, source, now_iso,
            )
            conn.execute(
                """
                INSERT INTO school_sign_feature_settings (
                    school_id, sign_server_id, visible, updated_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(school_id) DO UPDATE SET
                    sign_server_id=excluded.sign_server_id,
                    visible=excluded.visible,
                    updated_at=excluded.updated_at
                """,
                (school_id, sign_server_id, 1 if visible else 0, now_iso),
            )
            if not visible:
                conn.execute(
                    """
                    UPDATE scheduled_sign_requests
                    SET status = 'cancelled', updated_at = ?
                    WHERE sign_server_id = ?
                      AND school_id = ?
                      AND status = 'pending'
                      AND user_id NOT IN (
                          SELECT user_id
                          FROM user_sign_feature_settings
                          WHERE sign_server_id = ?
                            AND school_id = ?
                            AND visible_override = 'show'
                      )
                    """,
                    (now_iso, sign_server_id, school_id, sign_server_id, school_id),
                )
            conn.commit()
        finally:
            conn.close()
        return {"ok": True, "schoolId": school_id, "schoolVisible": visible}

    def _set_sign_user_feature_visible(
        school_id: str, user_id: str, override: str, source: str = "unknown"
    ) -> dict:
        if override not in {"", "show", "hide"}:
            return {"ok": False, "error": "override 必须为 inherit、show 或 hide"}
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            user = conn.execute(
                """
                SELECT u.user_id, COALESCE(f.visible_override, '') AS visible_override,
                       COALESCE(cfg.auto_enabled, 0) AS auto_enabled
                FROM source_users u
                LEFT JOIN user_sign_feature_settings f
                  ON f.sign_server_id = ? AND f.user_id = u.user_id
                LEFT JOIN user_collection_settings cfg ON cfg.user_id = u.user_id
                WHERE u.sign_server_id = ? AND u.school_id = ? AND u.user_id = ?
                """,
                (sign_server_id, sign_server_id, school_id, user_id),
            ).fetchone()
            if not user:
                return {"ok": False, "error": "用户不存在"}
            now_iso = _beijing_iso_now()
            _record_sign_control_change(
                conn, school_id, user_id, "feature_visible",
                user["visible_override"], override, source, now_iso,
            )
            if override:
                conn.execute(
                    """
                    INSERT INTO user_sign_feature_settings (
                        user_id, sign_server_id, school_id, visible_override, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET
                        sign_server_id=excluded.sign_server_id,
                        school_id=excluded.school_id,
                        visible_override=excluded.visible_override,
                        updated_at=excluded.updated_at
                    """,
                    (user_id, sign_server_id, school_id, override, now_iso),
                )
            else:
                conn.execute(
                    """
                    DELETE FROM user_sign_feature_settings
                    WHERE sign_server_id = ? AND user_id = ?
                    """,
                    (sign_server_id, user_id),
                )
            status_row = conn.execute(
                """
                SELECT
                    COALESCE(sfeature.visible, 0) AS school_feature_visible,
                    COALESCE(ufeature.visible_override, '') AS user_feature_visible_override
                FROM source_users u
                LEFT JOIN school_sign_feature_settings sfeature
                  ON sfeature.sign_server_id = ? AND sfeature.school_id = u.school_id
                LEFT JOIN user_sign_feature_settings ufeature
                  ON ufeature.sign_server_id = ? AND ufeature.user_id = u.user_id
                WHERE u.sign_server_id = ? AND u.school_id = ? AND u.user_id = ?
                """,
                (sign_server_id, sign_server_id, sign_server_id, school_id, user_id),
            ).fetchone()
            effective_override = _normalize_secret(status_row["user_feature_visible_override"] if status_row else "")
            effective_visible = (
                effective_override == "show"
                if effective_override in {"show", "hide"}
                else bool(status_row["school_feature_visible"] if status_row else False)
            )
            if not effective_visible:
                if bool(user["auto_enabled"]):
                    _record_sign_control_change(
                        conn, school_id, user_id, "auto_enabled",
                        1, 0, f"{source}:feature_hidden", now_iso,
                    )
                    conn.execute(
                        """
                        UPDATE user_collection_settings
                        SET auto_enabled = 0, updated_at = ?
                        WHERE user_id = ?
                        """,
                        (now_iso, user_id),
                    )
                conn.execute(
                    """
                    UPDATE legacy_account_handoffs
                    SET sign_status = 'cancelled', completed_at = ?, old_phone = '', old_password_cipher = ''
                    WHERE sign_server_id = ? AND school_id = ? AND user_id = ?
                      AND sign_status NOT IN ('completed', 'cancelled', 'expired')
                    """,
                    (now_iso, sign_server_id, school_id, user_id),
                )
                conn.execute(
                    """
                    UPDATE scheduled_sign_requests
                    SET status = 'cancelled', updated_at = ?
                    WHERE sign_server_id = ?
                      AND school_id = ?
                      AND user_id = ?
                      AND status = 'pending'
                    """,
                    (now_iso, sign_server_id, school_id, user_id),
                )
            conn.commit()
        finally:
            conn.close()
        return {
            "ok": True, "schoolId": school_id, "userId": user_id,
            "userOverride": override, "featureVisible": effective_visible,
            "autoEnabled": False if not effective_visible else bool(user["auto_enabled"]),
            "signControlVersion": now_iso,
        }

    def _start_sign_collect_for_user(school_id: str, user_id: str, api_mode: str = "configured") -> dict:
        if api_mode not in {"configured", "auto", *SIGN_API_FAMILIES}:
            return {"ok": False, "error": "api 参数无效"}
        runtime = _sign_runtime_status()
        if not runtime.get("enabled"):
            return {
                "ok": False,
                "error": runtime.get("message") or "本服务器未启用采集和签到功能",
                "signRuntime": runtime,
            }
        if not primary_sign_host or local_sign_host != primary_sign_host:
            return {
                "ok": False,
                "error": "主服务器负责采集，当前服务不应从远程执行节点启动采集",
                "signRuntime": runtime,
            }
        job_id = uuid.uuid4().hex
        job = {
            "jobId": job_id,
            "status": "queued",
            "schoolId": school_id,
            "userId": user_id,
            "api": api_mode,
            "createdAt": _beijing_iso_now(),
            "result": None,
            "error": "",
        }
        _save_sign_collection_job(job)
        threading.Thread(
            target=_run_sign_collection_job,
            args=(job_id, school_id, user_id, api_mode, True),
            daemon=True,
            name=f"sign-collection-{job_id[:8]}",
        ).start()
        return {"ok": True, "job": job}

    def _sign_api_family(school: dict | None) -> str:
        mode = _normalize_secret(
            (school or {}).get("seat_api_mode")
            or (school or {}).get("seatApiMode")
            or (school or {}).get("apiFamily")
        ).lower()
        return mode if mode in {*SIGN_API_FAMILIES, "auto"} else "auto"

    def _sign_display_identity(source_json: str, account: str) -> str:
        try:
            user = json.loads(source_json or "{}")
        except (TypeError, ValueError):
            user = {}
        if not isinstance(user, dict):
            user = {}
        return (
            _normalize_secret(user.get("keyId") or user.get("key_id"))
            or _normalize_secret(user.get("phone") or account)
        )

    def _sign_user_nickname(source_json: str) -> str:
        try:
            user = json.loads(source_json or "{}")
        except Exception:
            return ""
        if not isinstance(user, dict):
            return ""
        return _normalize_secret(
            user.get("nickname")
            or user.get("nickName")
            or user.get("name")
            or user.get("comments")
        )

    def _sync_sign_source_references():
        items = sign_load_source_users(sign_source_db, True)
        conn = _sign_db_conn()
        try:
            sign_sync_source_references(
                conn, items, _beijing_iso_now(), sign_server_id, prune_missing=True
            )
            conn.commit()
        finally:
            conn.close()

    sign_refresh_lock = threading.Lock()
    sign_refresh_requested = threading.Event()
    sign_refresh_worker_running = False

    def _queue_sign_source_refresh():
        nonlocal sign_refresh_worker_running
        sign_refresh_requested.set()
        with sign_refresh_lock:
            if sign_refresh_worker_running:
                return
            sign_refresh_worker_running = True

        def worker():
            nonlocal sign_refresh_worker_running
            try:
                while True:
                    time.sleep(0.25)
                    sign_refresh_requested.clear()
                    try:
                        _sync_sign_source_references()
                    except Exception:
                        app.logger.exception("后台刷新签到用户来源失败")
                    if not sign_refresh_requested.is_set():
                        break
            finally:
                with sign_refresh_lock:
                    sign_refresh_worker_running = False
                if sign_refresh_requested.is_set():
                    _queue_sign_source_refresh()

        threading.Thread(
            target=worker,
            daemon=True,
            name="sign-source-refresh",
        ).start()

    def _persist_sign_preferences(
        school_id: str, user_id: str, *, feature_visible=None, feature_override=None,
        auto_enabled=None, control_version=None
    ) -> None:
        if not current_sign_control_base_url() and self_service_base_url:
            result = _call_self_service("PUT", "/api/internal/sign-preference-mirror", {
                "schoolId": school_id,
                "userId": user_id,
                "featureVisible": feature_visible,
                "featureOverride": feature_override,
                "autoEnabled": auto_enabled,
                "signControlVersion": control_version,
            })
            if not result.get("ok"):
                raise RuntimeError(result.get("error") or "回写101主库失败")
            return
        conn = open_repo()
        try:
            user = repo_get_user(conn, school_id, user_id)
            if not user:
                raise RuntimeError("101主库用户不存在")
            incoming_version = _normalize_secret(control_version)
            current_version = _normalize_secret(user.get("sign_control_version"))
            if incoming_version and current_version and incoming_version < current_version:
                return
            if isinstance(feature_visible, bool):
                user["sign_feature_visible"] = feature_visible
            if feature_override is not None:
                user["sign_feature_override"] = feature_override
            if isinstance(auto_enabled, bool):
                user["auto_sign_enabled"] = auto_enabled
            user["sign_control_version"] = incoming_version or _beijing_iso_now()
            repo_replace_user(
                conn, school_id, user, mark_synced=True,
                synced_source=repo_strip_user_local_state_for_kv(user),
            )
            conn.commit()
        finally:
            conn.close()

    def _save_sign_collection_job(job: dict):
        conn = _sign_db_conn()
        try:
            now = _beijing_iso_now()
            conn.execute(
                """
                INSERT INTO collection_jobs (
                    job_id, status, school_id, user_id, api_mode, created_at,
                    updated_at, result_json, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    result_json=excluded.result_json,
                    error_message=excluded.error_message
                """,
                (
                    job["jobId"],
                    job.get("status") or "queued",
                    job.get("schoolId") or "",
                    job.get("userId") or "",
                    job.get("api") or "configured",
                    job.get("createdAt") or now,
                    now,
                    json.dumps(job.get("result") or {}, ensure_ascii=False),
                    job.get("error") or "",
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _refresh_sign_timer() -> dict:
        try:
            return sign_configure_next_timer(sign_output_db, sign_server_id=sign_server_id)
        except Exception as exc:
            app.logger.warning("refresh sign timer failed: %s", exc)
            return {"armed": False, "error": str(exc)}

    sign_collection_locks: dict[str, threading.Lock] = {}
    sign_collection_locks_guard = threading.Lock()

    def _sign_collection_scope_key(school_id: str, user_id: str) -> str:
        return f"{school_id or '*'}:{user_id or '*'}"

    def _sign_collection_lock(scope_key: str) -> threading.Lock:
        with sign_collection_locks_guard:
            lock = sign_collection_locks.get(scope_key)
            if lock is None:
                lock = threading.Lock()
                sign_collection_locks[scope_key] = lock
            return lock

    def _run_sign_collection_job(
        job_id: str,
        school_id: str,
        user_id: str,
        api_mode: str,
        include_inactive: bool,
    ):
        job = {
            "jobId": job_id,
            "status": "running",
            "schoolId": school_id,
            "userId": user_id,
            "api": api_mode,
        }
        _save_sign_collection_job(job)
        scope_key = _sign_collection_scope_key(school_id, user_id)
        lock = _sign_collection_lock(scope_key)
        if not lock.acquire(blocking=False):
            job.update(status="failed", error="同一范围已有采集任务正在执行")
            _save_sign_collection_job(job)
            return
        try:
            result = sign_collect_all(
                sign_source_db,
                sign_output_db,
                api_mode,
                include_inactive,
                current_sign_source_server(),
                sign_server_id,
                school_id,
                user_id,
            )
            today = sign_now_beijing().date().isoformat()
            sign_schedule_sign_requests(
                sign_output_db,
                today,
                sign_server_id=sign_server_id,
                school_id_filter=school_id,
                user_id_filter=user_id,
                require_auto_enabled=False,
            )
            next_timer = _refresh_sign_timer()
            result = {**result, "nextSignTimer": next_timer}
            job.update(status="completed", result=result)
            _save_sign_collection_job(job)
        except Exception as exc:
            app.logger.exception("sign collection job failed")
            job.update(status="failed", error=str(exc))
            _save_sign_collection_job(job)
        finally:
            lock.release()

    def _sign_now_for_user(school_id: str, user_id: str) -> dict:
        runtime = _sign_runtime_status()
        if not runtime.get("enabled"):
            return {"ok": False, "error": runtime.get("message") or "主服务器未配置签到执行节点"}
        control = _sign_user_control_status(school_id, user_id, sync_references=False)
        if not control.get("ok") or not control.get("featureVisible"):
            return {"ok": False, "error": "手动签到功能未对该用户开放"}
        if control.get("userStatus") != "active":
            return {"ok": False, "error": "当前用户已暂停，不能手动签到"}

        lock = _sign_collection_lock(_sign_collection_scope_key(school_id, user_id))
        if not lock.acquire(blocking=False):
            return {"ok": False, "error": "该用户已有采集或签到任务正在执行"}
        try:
            items = sign_load_source_users(sign_source_db, True, school_id, user_id)
            item = next((candidate for candidate in items if candidate.get("user", {}).get("id") == user_id), None)
            if not item:
                return {"ok": False, "error": "用户不存在"}
            payload = {
                "user": item["user"],
                "school": item["school"],
                "targets": item.get("targets") or [],
            }
            try:
                envelope = encrypt_dispatch_payload({
                    "api_key": server_dispatch_api_key,
                    "payload": payload,
                })
                response = requests.post(
                    f"{sign_executor_url}/api/internal/sign-dispatch",
                    json={"encrypted_payload": envelope},
                    timeout=120,
                    allow_redirects=False,
                )
                result = response.json() if response.content else {}
            except (requests.RequestException, ValueError, RuntimeError) as exc:
                app.logger.warning("manual sign dispatch failed: %s", exc)
                return {"ok": False, "error": "签到执行节点暂时无法连接，请稍后重试"}
            if not response.ok or not isinstance(result, dict):
                return {"ok": False, "error": str(result.get("error") or "签到执行服务器返回无效响应") if isinstance(result, dict) else "签到执行服务器返回无效响应"}
            return result
        finally:
            lock.release()

    def cache_school(school: dict | None):
        if not isinstance(school, dict) or not school.get("id"):
            return
        conn = _db_conn()
        try:
            repo_replace_school(conn, school)
            conn.commit()
        finally:
            conn.close()

    def cache_user(school_id: str, user: dict | None, mark_synced: bool = True):
        if not school_id or not isinstance(user, dict) or not user.get("id"):
            return
        with db_write_lock():
            conn = _db_conn()
            try:
                repo_replace_user(
                    conn,
                    school_id,
                    user,
                    mark_synced=mark_synced,
                    synced_source=user if mark_synced else None,
                )
                conn.commit()
            finally:
                conn.close()

    def get_school_users_snapshot(school_id: str) -> list[dict]:
        users = kv.get_json(f"school:{school_id}:users:full")
        return users if isinstance(users, list) else []

    def save_school_users_snapshot(school_id: str, users: list[dict], *, allow_read_only: bool = False):
        kv.put_json(f"school:{school_id}:users:full", users, allow_read_only=allow_read_only)

    def update_paused_user_index(school_id: str, user_id: str, resume_at: str = ""):
        rows = kv.get_json("meta:paused_users")
        rows = rows if isinstance(rows, list) else []
        next_rows = [
            row
            for row in rows
            if not (
                isinstance(row, dict)
                and _normalize_secret(row.get("schoolId")) == school_id
                and _normalize_secret(row.get("userId")) == user_id
            )
        ]
        if resume_at:
            next_rows.append({"schoolId": school_id, "userId": user_id, "resumeAt": resume_at})
        kv.put_json("meta:paused_users", next_rows)

    def get_school_user_ids(school_id: str) -> list[str]:
        user_ids = kv.get_json(f"school:{school_id}:users")
        if not isinstance(user_ids, list):
            return []
        return [str(user_id).strip() for user_id in user_ids if str(user_id).strip()]

    def _delete_user_from_kv_unlocked(school_id: str, user_id: str, *, allow_read_only: bool = False) -> dict:
        user_ids = get_school_user_ids(school_id)
        next_user_ids = [item for item in user_ids if item != user_id]
        snapshot = get_school_users_snapshot(school_id)
        next_snapshot = [
            item
            for item in snapshot
            if not (isinstance(item, dict) and _normalize_secret(item.get("id")) == user_id)
        ]
        kv.delete_key(f"school:{school_id}:user:{user_id}", allow_read_only=allow_read_only)
        kv.put_json(f"school:{school_id}:users", next_user_ids, allow_read_only=allow_read_only)
        save_school_users_snapshot(school_id, next_snapshot, allow_read_only=allow_read_only)
        put_school_sync_meta(kv, school_id, next_user_ids, next_snapshot, allow_read_only=allow_read_only)
        return {
            "deletedUserKey": True,
            "userIdsBefore": len(user_ids),
            "userIdsAfter": len(next_user_ids),
            "snapshotBefore": len(snapshot),
            "snapshotAfter": len(next_snapshot),
        }

    def delete_user_from_kv(school_id: str, user_id: str, *, allow_read_only: bool = False) -> dict:
        with kv_write_lock():
            return _delete_user_from_kv_unlocked(school_id, user_id, allow_read_only=allow_read_only)

    def get_schools_snapshot() -> list[dict]:
        schools = kv.get_json("meta:schools:full")
        return schools if isinstance(schools, list) else []

    def get_user(school_id: str, user_id: str) -> dict | None:
        conn = _db_conn()
        try:
            user = repo_get_user(conn, school_id, user_id)
        finally:
            conn.close()
        if isinstance(user, dict):
            return user
        return None

    def save_user(school_id: str, user: dict):
        cache_user(school_id, user, mark_synced=True)

    def _push_user_to_kv_now_unlocked(school_id: str, user_id: str) -> dict:
        conn = _db_conn()
        try:
            user = repo_get_user(conn, school_id, user_id)
            school = repo_get_school_snapshot(conn, school_id)
            if not user or not school:
                raise RuntimeError("本地用户或学校配置不存在")
            change_version = _normalize_secret(user.get("last_local_change_at"))
            kv_user = user_for_kv(school, repo_strip_user_local_state_for_kv(user))
            try:
                kv.put_json(f"school:{school_id}:user:{user_id}", kv_user)
                snapshot = get_school_users_snapshot(school_id)
                merged = [
                    kv_user
                    if isinstance(item, dict) and _normalize_secret(item.get("id")) == user_id
                    else item
                    for item in snapshot
                ]
                if not any(
                    isinstance(item, dict) and _normalize_secret(item.get("id")) == user_id
                    for item in snapshot
                ):
                    merged.append(kv_user)
                save_school_users_snapshot(school_id, merged)
                user_ids = get_school_user_ids(school_id)
                if user_id not in user_ids:
                    user_ids = [*user_ids, user_id]
                    kv.put_json(f"school:{school_id}:users", user_ids)
                expected_meta = put_school_sync_meta(kv, school_id, user_ids, merged)
                verify_error = "KV 写入后未能回读"
                for verify_attempt in range(3):
                    stored_user = kv.get_json(f"school:{school_id}:user:{user_id}")
                    stored_ids = get_school_user_ids(school_id)
                    stored_snapshot = get_school_users_snapshot(school_id)
                    stored_meta = kv.get_json(f"school:{school_id}:sync_meta")
                    required_fields_ok = (
                        isinstance(stored_user, dict)
                        and _normalize_secret(stored_user.get("id")) == user_id
                        and _normalize_secret(stored_user.get("schoolId")) == school_id
                        and bool(_normalize_secret(stored_user.get("phone")))
                        and bool(stored_user.get("password"))
                        and stored_user.get("status") in {"active", "paused"}
                        and isinstance(stored_user.get("schedule"), dict)
                        and all(day in stored_user["schedule"] for day in DAY_OPTIONS)
                    )
                    snapshot_user = next(
                        (
                            item for item in stored_snapshot
                            if isinstance(item, dict) and _normalize_secret(item.get("id")) == user_id
                        ),
                        None,
                    )
                    if (
                        required_fields_ok
                        and stored_user == kv_user
                        and user_id in stored_ids
                        and snapshot_user == kv_user
                        and stored_meta == expected_meta
                    ):
                        verify_error = ""
                        break
                    verify_error = "KV 用户内容、用户 ID 列表、完整快照或版本摘要不一致"
                    if verify_attempt < 2:
                        time.sleep(0.4)
                if verify_error:
                    repo_mark_user_sync_result(
                        conn,
                        user_id,
                        ok=False,
                        error_message=verify_error,
                        expected_change_version=change_version,
                    )
                    repo_add_sync_job(
                        conn,
                        job_type="push_user_immediate",
                        target_key=f"school:{school_id}:user:{user_id}",
                        status="pending",
                        payload={"schoolId": school_id, "userId": user_id},
                        error_message=verify_error,
                    )
                    conn.commit()
                    return {
                        "ok": True,
                        "userId": user_id,
                        "kvVerified": False,
                        "syncPending": True,
                    }
                marked_synced = repo_mark_user_sync_result(
                    conn,
                    user_id,
                    ok=True,
                    expected_change_version=change_version,
                )
                repo_add_sync_job(
                    conn,
                    job_type="push_user_immediate",
                    target_key=f"school:{school_id}:user:{user_id}",
                    status="done",
                    payload={"schoolId": school_id, "userId": user_id, "syncedAt": _beijing_iso_now()},
                )
                conn.commit()
                return {
                    "ok": True,
                    "userId": user_id,
                    "kvVerified": True,
                    "newerChangePending": not marked_synced,
                }
            except Exception as exc:
                repo_mark_user_sync_result(
                    conn,
                    user_id,
                    ok=False,
                    error_message=str(exc),
                    expected_change_version=change_version,
                )
                repo_add_sync_job(
                    conn,
                    job_type="push_user_immediate",
                    target_key=f"school:{school_id}:user:{user_id}",
                    status="failed",
                    payload={"schoolId": school_id, "userId": user_id},
                    error_message=str(exc),
                )
                conn.commit()
                raise
        finally:
            conn.close()

    def push_user_to_kv_now(school_id: str, user_id: str) -> dict:
        with kv_write_lock():
            return _push_user_to_kv_now_unlocked(school_id, user_id)

    immediate_kv_queue: queue.Queue[tuple[str, str]] = queue.Queue()

    def _immediate_kv_worker():
        while True:
            school_id, user_id = immediate_kv_queue.get()
            try:
                push_user_to_kv_now(school_id, user_id)
            except Exception:
                app.logger.exception("immediate KV sync failed; 90-second retry remains pending")
            finally:
                immediate_kv_queue.task_done()

    threading.Thread(
        target=_immediate_kv_worker,
        daemon=True,
        name="immediate-kv-sync",
    ).start()

    def queue_immediate_kv_sync(school_id: str, user_id: str) -> None:
        # Primary-server user records are authoritative. KV is currently backup-only.
        return None

    def get_school(school_id: str) -> dict | None:
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        if isinstance(school, dict):
            return school
        school = kv.get_json(f"school:{school_id}")
        if isinstance(school, dict):
            cache_school(school)
        return school if isinstance(school, dict) else None

    def get_school_local(school_id: str) -> dict | None:
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        return school if isinstance(school, dict) else None

    def current_identity():
        school_id = _normalize_secret(session.get("school_id"))
        user_id = _normalize_secret(session.get("user_id"))
        if not school_id or not user_id:
            return None, None
        return school_id, user_id

    def get_admin_account(username: str) -> dict | None:
        normalized_username = _normalize_secret(username)
        if not normalized_username:
            return None
        conn = _db_conn()
        try:
            row = conn.execute(
                """
                SELECT username, password_hash, display_name, active, last_login_at
                FROM admin_accounts
                WHERE username = ?
                LIMIT 1
                """,
                (normalized_username,),
            ).fetchone()
        finally:
            conn.close()
        if not row or int(row["active"] or 0) != 1:
            return None
        return {
            "username": str(row["username"] or ""),
            "passwordHash": str(row["password_hash"] or ""),
            "displayName": str(row["display_name"] or row["username"] or ""),
            "lastLoginAt": str(row["last_login_at"] or ""),
        }

    def admin_payload(account: dict) -> dict:
        username = str(account.get("username") or "")
        return {
            "username": username,
            "displayName": str(account.get("displayName") or username),
        }

    def require_admin():
        username = _normalize_secret(session.get("admin_username"))
        account = get_admin_account(username)
        supplied_fingerprint = _normalize_secret(session.get("admin_auth_fingerprint"))
        if (
            session.get("admin_authed") is True
            and account
            and supplied_fingerprint
            and hmac.compare_digest(supplied_fingerprint, _admin_session_fingerprint(account))
        ):
            return None
        session.clear()
        return _json_error("管理员未登录", 401)

    def require_result_center_enabled():
        if is_primary_server_request(request.host):
            return None
        return _json_error("本服务器当前不是结果中心主服务器", 404)

    def require_result_report_token():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        reserve_result_report_token = current_report_token()
        if not reserve_result_report_token:
            return _json_error("结果上报 token 未配置", 503)
        auth_header = _normalize_secret(request.headers.get("Authorization"))
        bearer_token = ""
        if auth_header.lower().startswith("bearer "):
            bearer_token = auth_header[7:].strip()
        provided = (
            _normalize_secret(request.headers.get("X-Result-Token"))
            or _normalize_secret(request.headers.get("X-API-Key"))
            or bearer_token
            or _normalize_secret(request.args.get("token"))
        )
        if not provided or not hmac.compare_digest(provided, reserve_result_report_token):
            return _json_error("结果上报 token 错误", 401)
        return None

    def store_reserve_result_batch(body: dict) -> tuple[dict, int]:
        results = body.get("results")
        if not isinstance(results, list) or not results:
            return {"ok": False, "error": "results 必须是非空数组"}, 400
        if len(results) > RESERVE_RESULT_REPORT_LIMIT:
            return {"ok": False, "error": f"单次最多上报 {RESERVE_RESULT_REPORT_LIMIT} 条结果"}, 400

        batch_id = normalize_result_text(body.get("batch_id") or body.get("batchId"), 180)
        server_id = normalize_result_text(body.get("server_id") or body.get("serverId"), 120)
        accepted: list[str] = []
        rejected: list[dict] = []
        normalized_records: list[dict] = []
        for index, item in enumerate(results):
            raw = dict(item or {}) if isinstance(item, dict) else {}
            raw.setdefault("batch_id", batch_id)
            raw.setdefault("server_id", server_id)
            record, error = normalize_result_record(raw, batch_id=batch_id)
            if error:
                rejected.append({"index": index, "taskId": raw.get("task_id") or raw.get("taskId") or "", "error": error})
            else:
                normalized_records.append(record)
        if not normalized_records and rejected:
            return {"ok": False, "accepted": [], "rejected": rejected}, 400

        with _reserve_result_write_lock:
            conn = _db_conn()
            try:
                for record in normalized_records:
                    accepted.append(result_upsert_result(conn, record))
                conn.commit()
                clear_reserve_result_admin_cache()
            except Exception as exc:
                conn.rollback()
                app.logger.exception("reserve result batch report failed")
                return {"ok": False, "error": f"批量结果写入失败: {exc}"}, 500
            finally:
                conn.close()
        return {"ok": True, "accepted": accepted, "rejected": rejected}, 200

    def normalize_result_text(value, max_len: int = 500) -> str:
        text = str(value or "").strip()
        if len(text) > max_len:
            return text[:max_len]
        return text

    def normalize_result_date(value) -> str:
        text = normalize_result_text(value, 32)
        if re.match(r"^\d{4}-\d{2}-\d{2}$", text):
            return text
        if re.match(r"^\d{8}$", text):
            return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
        return _beijing_today_key()

    def resolve_result_user(raw: dict) -> tuple[dict | None, str | None]:
        school_id = normalize_result_text(raw.get("school_id") or raw.get("schoolId"), 80)
        user_id = normalize_result_text(raw.get("user_id") or raw.get("userId"), 120)
        account = normalize_result_text(
            raw.get("account") or raw.get("phone") or raw.get("username"),
            120,
        )

        if school_id and user_id:
            user = get_user(school_id, user_id)
            if not user:
                return None, "未找到上报结果对应的用户"
            return {
                "school_id": school_id,
                "user_id": user_id,
                "account": normalize_result_text(user.get("phone") or account, 120),
                "account_masked": _mask_phone(normalize_result_text(user.get("phone") or account, 120)),
            }, None

        if school_id and account:
            user = get_user_by_phone(school_id, account)
            if not user:
                return None, "未找到上报账户对应的用户"
            return {
                "school_id": school_id,
                "user_id": normalize_result_text(user.get("id"), 120),
                "account": normalize_result_text(user.get("phone") or account, 120),
                "account_masked": _mask_phone(normalize_result_text(user.get("phone") or account, 120)),
            }, None

        if account:
            matches = find_users_by_phone_across_schools(account)
            if len(matches) == 1:
                item = matches[0]
                user = item.get("user") if isinstance(item, dict) else None
                return {
                    "school_id": normalize_result_text(item.get("schoolId"), 80),
                    "user_id": normalize_result_text((user or {}).get("id"), 120),
                    "account": normalize_result_text((user or {}).get("phone") or account, 120),
                    "account_masked": _mask_phone(normalize_result_text((user or {}).get("phone") or account, 120)),
                }, None
            if len(matches) > 1:
                return None, "该账户匹配到多个学校，请在结果文件里带 school_id"

        return None, "结果文件必须包含 school_id + user_id，或包含可匹配的 account/phone"

    def normalize_result_record(raw: dict, batch_id: str = "") -> tuple[dict | None, str | None]:
        if not isinstance(raw, dict):
            return None, "结果必须是 JSON 对象"

        task_id = normalize_result_text(raw.get("task_id") or raw.get("taskId"), 180)
        if not task_id:
            return None, "task_id 必填"

        identity, identity_error = resolve_result_user(raw)
        if identity_error:
            return None, identity_error

        account_masked = normalize_result_text(raw.get("account_masked") or raw.get("accountMasked"), 120)
        raw_details = raw.get("raw") if isinstance(raw.get("raw"), dict) else {}
        stored_raw = {
            **raw_details,
            **raw,
            "admin_timeline": raw.get("admin_timeline")
            or raw.get("adminTimeline")
            or raw_details.get("admin_timeline")
            or [],
        }
        if isinstance(raw_details, dict):
            stored_raw.pop("raw", None)
        record = {
            "task_id": task_id,
            "batch_id": normalize_result_text(raw.get("batch_id") or raw.get("batchId") or batch_id, 180),
            "server_id": normalize_result_text(raw.get("server_id") or raw.get("serverId"), 120),
            "school_id": identity["school_id"],
            "user_id": identity["user_id"],
            "account": identity["account"],
            "account_masked": account_masked or identity["account_masked"],
            "reserve_date": normalize_result_date(raw.get("reserve_date") or raw.get("reserveDate") or raw.get("date")),
            "status": normalize_result_text(raw.get("status"), 80),
            "error_code": normalize_result_text(raw.get("error_code") or raw.get("errorCode"), 120),
            "primary_seat": normalize_result_text(raw.get("primary_seat") or raw.get("primarySeat"), 80),
            "backup_seat": normalize_result_text(raw.get("backup_seat") or raw.get("backupSeat"), 80),
            "primary_result": normalize_result_text(raw.get("primary_result") or raw.get("primaryResult"), 80),
            "backup_result": normalize_result_text(raw.get("backup_result") or raw.get("backupResult"), 80),
            "final_seat": normalize_result_text(raw.get("final_seat") or raw.get("finalSeat"), 80),
            "final_reason": normalize_result_text(raw.get("final_reason") or raw.get("finalReason"), 800),
            "debug_brief": normalize_result_text(raw.get("debug_brief") or raw.get("debugBrief"), 4000),
            "started_at": normalize_result_text(raw.get("started_at") or raw.get("startedAt"), 80),
            "finished_at": normalize_result_text(raw.get("finished_at") or raw.get("finishedAt"), 80),
            "raw": stored_raw,
        }
        if not record["status"]:
            record["status"] = "unknown"
        if not record["final_reason"]:
            record["final_reason"] = "抢座结果已上报，但未提供结果说明"
        return record, None

    def clear_reserve_result_admin_cache() -> None:
        with _reserve_result_admin_cache_lock:
            _reserve_result_admin_cache.clear()

    def get_reserve_result_admin_cache(cache_key: str) -> dict | None:
        now = time.monotonic()
        with _reserve_result_admin_cache_lock:
            cached = _reserve_result_admin_cache.get(cache_key)
            if not cached:
                return None
            if now - float(cached.get("created_at") or 0) > RESERVE_RESULT_ADMIN_CACHE_TTL_SECONDS:
                _reserve_result_admin_cache.pop(cache_key, None)
                return None
            payload = dict(cached.get("payload") or {})
        payload["cached"] = True
        payload["cacheTtlSeconds"] = RESERVE_RESULT_ADMIN_CACHE_TTL_SECONDS
        return payload

    def set_reserve_result_admin_cache(cache_key: str, payload: dict) -> None:
        with _reserve_result_admin_cache_lock:
            if len(_reserve_result_admin_cache) > 80:
                oldest_key = min(
                    _reserve_result_admin_cache,
                    key=lambda key: float(_reserve_result_admin_cache[key].get("created_at") or 0),
                )
                _reserve_result_admin_cache.pop(oldest_key, None)
            _reserve_result_admin_cache[cache_key] = {
                "created_at": time.monotonic(),
                "payload": dict(payload),
            }

    def get_renewal_school_options() -> tuple[list[dict], dict[str, str]]:
        conn = _db_conn()
        try:
            schools = repo_list_schools(conn)
        finally:
            conn.close()

        school_map: dict[str, str] = {}
        options: list[dict] = []
        for item in schools:
            if not isinstance(item, dict):
                continue
            school_id = _normalize_secret(item.get("id"))
            if not school_id:
                continue
            school_name = str(item.get("name") or school_id)
            school_map[school_id] = school_name
            options.append(
                {
                    "id": school_id,
                    "name": school_name,
                    "label": f"{school_name} ({school_id})" if school_name != school_id else school_id,
                }
            )
        options.sort(key=lambda item: (str(item.get("label") or "").casefold(), str(item.get("id") or "").casefold()))
        return options, school_map

    def get_renewal_dashboard(
        query: str = "",
        filter_mode: str = "all",
        school_id: str = "",
        limit: int = 500,
    ) -> dict:
        conn = _db_conn()
        try:
            data = renewal_list_dashboard_rows(
                conn,
                query=query,
                filter_mode=filter_mode,
                school_id=school_id,
                limit=limit,
            )
            conn.commit()
        finally:
            conn.close()
        school_options, school_map = get_renewal_school_options()
        for item in data.get("rows", []):
            item["schoolName"] = school_map.get(item.get("schoolId", ""), item.get("schoolId", ""))
            item["displayIdentity"] = (
                _normalize_secret(item.get("keyId") or item.get("key_id"))
                or _normalize_secret(item.get("phone"))
            )
        data["schoolOptions"] = school_options
        data["selectedSchoolId"] = school_id
        return data

    def get_renewal_row(phone: str) -> dict | None:
        normalized_phone = _normalize_secret(phone)
        if not normalized_phone:
            return None
        data = get_renewal_dashboard(query=normalized_phone, limit=2000)
        for item in data.get("rows", []):
            if _normalize_secret(item.get("phone")) == normalized_phone:
                return item
        return None

    def sync_renewal_activation_to_sign_control(activation: dict | None) -> dict | None:
        if not current_sign_control_base_url() or not isinstance(activation, dict):
            return None
        school_id = _normalize_secret(activation.get("schoolId"))
        user_id = _normalize_secret(activation.get("userId"))
        user = get_user(school_id, user_id)
        if not isinstance(user, dict):
            raise RuntimeError("续费启动后的用户记录不存在")
        result = _call_sign_control(
            "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
        )
        if not result.get("ok"):
            raise RuntimeError(str(result.get("error") or "未知错误"))
        return result

    def get_admin_seat_school_options(conn: sqlite3.Connection) -> list[dict]:
        rows = conn.execute(
            """
            SELECT school_id, name
            FROM schools
            ORDER BY COALESCE(NULLIF(name, ''), school_id) COLLATE NOCASE ASC, school_id ASC
            """
        ).fetchall()
        options = []
        for row in rows:
            school_id = str(row["school_id"] or "")
            school_name = str(row["name"] or school_id)
            options.append(
                {
                    "id": school_id,
                    "name": school_name,
                    "label": f"{school_name} ({school_id})" if school_name != school_id else school_id,
                }
            )
        return options

    def get_admin_seat_occupancy(
        *,
        school_id: str = "",
        status_filter: str = "all",
        day_filter: str = "",
        query: str = "",
        page: int = 1,
        page_size: int = 500,
    ) -> dict:
        normalized_school_id = _normalize_secret(school_id)
        normalized_status = _normalize_secret(status_filter).lower() or "all"
        if normalized_status not in {"active", "paused", "all"}:
            normalized_status = "all"
        normalized_day = _normalize_secret(day_filter)
        if normalized_day and normalized_day not in DAY_OPTIONS:
            normalized_day = ""
        normalized_query = _normalize_secret(query)
        safe_page = max(1, int(page or 1))
        safe_page_size = max(50, min(int(page_size or 500), 500))

        where = [
            "TRIM(COALESCE(us.room_id, '')) != ''",
            "TRIM(COALESCE(us.seat_id, '')) != ''",
            "TRIM(COALESCE(us.times_text, '')) != ''",
        ]
        params: list[str | int] = []

        if normalized_school_id:
            where.append("us.school_id = ?")
            params.append(normalized_school_id)

        if normalized_status in {"active", "paused"}:
            where.append("COALESCE(NULLIF(u.status, ''), 'active') = ?")
            params.append(normalized_status)
        else:
            where.append("COALESCE(NULLIF(u.status, ''), 'active') IN ('active', 'paused')")
        where.append("COALESCE(rp.current_status, '') != 'missing'")
        where.append("TRIM(COALESCE(rp.missing_since, '')) = ''")

        if normalized_day:
            where.append("us.day_of_week = ?")
            params.append(normalized_day)

        if normalized_query:
            like = f"%{normalized_query}%"
            where.append(
                """
                (
                    us.school_id LIKE ?
                    OR COALESCE(sc.name, '') LIKE ?
                    OR u.user_id LIKE ?
                    OR COALESCE(u.phone, '') LIKE ?
                    OR COALESCE(u.username, '') LIKE ?
                    OR COALESCE(u.remark, '') LIKE ?
                    OR COALESCE(NULLIF(json_extract(u.raw_json, '$.keyId'), ''),
                                json_extract(u.raw_json, '$.key_id'), '') LIKE ?
                    OR COALESCE(us.room_id, '') LIKE ?
                    OR COALESCE(us.seat_id, '') LIKE ?
                    OR COALESCE(us.times_text, '') LIKE ?
                    OR COALESCE(rz.zone_name, '') LIKE ?
                    OR COALESCE(rz.floor_name, '') LIKE ?
                )
                """
            )
            params.extend([like] * 12)

        sql = f"""
            SELECT
                us.school_id,
                COALESCE(sc.name, '') AS school_name,
                COALESCE(sc.fid_enc, '') AS school_fid_enc,
                COALESCE(sc.conflict_group, '') AS school_conflict_group,
                u.user_id,
                COALESCE(u.phone, '') AS phone,
                COALESCE(NULLIF(json_extract(u.raw_json, '$.keyId'), ''),
                         json_extract(u.raw_json, '$.key_id'), '') AS identity_key,
                COALESCE(u.username, '') AS username,
                COALESCE(u.remark, '') AS remark,
                COALESCE(NULLIF(u.status, ''), 'active') AS status,
                COALESCE(u.updated_at, '') AS user_updated_at,
                COALESCE(u.sync_status, '') AS sync_status,
                us.day_of_week,
                COALESCE(us.room_id, '') AS room_id,
                COALESCE(us.seat_id, '') AS seat_id,
                COALESCE(us.times_text, '') AS times_text,
                COALESCE(us.seat_page_id, '') AS seat_page_id,
                COALESCE(us.fid_enc, '') AS fid_enc,
                COALESCE(us.slot_index, 0) AS slot_index,
                COALESCE(us.updated_at, '') AS schedule_updated_at,
                COALESCE(rz.floor_name, '') AS floor_name,
                COALESCE(rz.zone_name, '') AS zone_name,
                COALESCE(rz.room_sort_order, 999999) AS room_sort_order
            FROM user_schedules us
            JOIN users u
              ON u.user_id = us.user_id
             AND u.school_id = us.school_id
            LEFT JOIN schools sc
              ON sc.school_id = us.school_id
            LEFT JOIN renewal_profiles rp
              ON rp.phone = u.phone
            LEFT JOIN (
                SELECT
                    school_id,
                    room_id,
                    MIN(floor_name) AS floor_name,
                    MIN(zone_name) AS zone_name,
                    MIN(sort_order) AS room_sort_order
                FROM school_reading_zones
                GROUP BY school_id, room_id
            ) rz
              ON rz.school_id = us.school_id
             AND rz.room_id = us.room_id
            WHERE {" AND ".join(where)}
            ORDER BY
                COALESCE(NULLIF(sc.name, ''), us.school_id) COLLATE NOCASE ASC,
                us.school_id ASC,
                CASE us.day_of_week
                    WHEN 'Monday' THEN 1
                    WHEN 'Tuesday' THEN 2
                    WHEN 'Wednesday' THEN 3
                    WHEN 'Thursday' THEN 4
                    WHEN 'Friday' THEN 5
                    WHEN 'Saturday' THEN 6
                    WHEN 'Sunday' THEN 7
                    ELSE 8
                END ASC,
                CAST(us.room_id AS INTEGER) ASC,
                us.room_id ASC,
                CAST(us.seat_id AS INTEGER) ASC,
                us.seat_id ASC,
                u.username COLLATE NOCASE ASC,
                u.phone ASC
        """

        def seat_conflict_scope(
            row_school_id: str,
            row_school_name: str,
            row_fid_enc: str,
            row_conflict_group: str,
        ) -> tuple[str, str]:
            return get_admin_seat_scope(
                {
                    "id": row_school_id,
                    "name": row_school_name,
                    "fidEnc": row_fid_enc,
                    "conflict_group": row_conflict_group,
                }
            )

        conn = _db_conn()
        try:
            school_options = get_admin_seat_school_options(conn)
            rows = conn.execute(sql, params).fetchall()
            zone_rows = conn.execute(
                """
                SELECT
                    rz.school_id,
                    COALESCE(sc.name, '') AS school_name,
                    COALESCE(sc.fid_enc, '') AS school_fid_enc,
                    COALESCE(sc.conflict_group, '') AS school_conflict_group,
                    COALESCE(rz.floor_name, '') AS floor_name,
                    COALESCE(rz.zone_name, '') AS zone_name,
                    COALESCE(rz.room_id, '') AS room_id,
                    COALESCE(rz.sort_order, 999999) AS sort_order
                FROM school_reading_zones rz
                LEFT JOIN schools sc
                  ON sc.school_id = rz.school_id
                WHERE TRIM(COALESCE(rz.room_id, '')) != ''
                """
            ).fetchall()
        finally:
            conn.close()

        scope_labels: dict[str, str] = {}
        scope_room_meta: dict[str, dict] = {}
        for zone_row in zone_rows:
            scope_key, scope_label = seat_conflict_scope(
                str(zone_row["school_id"] or ""),
                str(zone_row["school_name"] or zone_row["school_id"] or ""),
                str(zone_row["school_fid_enc"] or ""),
                str(zone_row["school_conflict_group"] or ""),
            )
            scope_labels.setdefault(scope_key, scope_label)
            room_id = str(zone_row["room_id"] or "").strip()
            if not room_id:
                continue
            try:
                sort_order = int(zone_row["sort_order"] or 999999)
            except Exception:
                sort_order = 999999
            meta_key = f"{scope_key}|{room_id}"
            current_meta = scope_room_meta.get(meta_key)
            if current_meta and sort_order >= int(current_meta.get("sortOrder", 999999)):
                continue
            floor_name = str(zone_row["floor_name"] or "").strip()
            zone_name = str(zone_row["zone_name"] or "").strip()
            room_label = zone_name or room_id
            if floor_name and zone_name and floor_name not in zone_name:
                room_label = f"{floor_name} · {zone_name}"
            scope_room_meta[meta_key] = {
                "floorName": floor_name,
                "roomName": zone_name or room_id,
                "roomLabel": room_label,
                "sortOrder": sort_order,
                "matched": bool(zone_name),
            }

        items: list[dict] = []
        for row in rows:
            school_name = str(row["school_name"] or row["school_id"] or "")
            conflict_scope_key, conflict_scope_label = seat_conflict_scope(
                str(row["school_id"] or ""),
                school_name,
                str(row["school_fid_enc"] or ""),
                str(row["school_conflict_group"] or ""),
            )
            room_id = str(row["room_id"] or "").strip()
            floor_name = str(row["floor_name"] or "").strip()
            zone_name = str(row["zone_name"] or "").strip()
            room_name = zone_name or room_id
            room_label = room_name
            if floor_name and zone_name and floor_name not in zone_name:
                room_label = f"{floor_name} · {zone_name}"
            unified_room_meta = scope_room_meta.get(f"{conflict_scope_key}|{room_id}") or {}
            if unified_room_meta:
                floor_name = str(unified_room_meta.get("floorName") or floor_name)
                room_name = str(unified_room_meta.get("roomName") or room_name)
                room_label = str(unified_room_meta.get("roomLabel") or room_label)
            try:
                unified_sort_order = int(unified_room_meta.get("sortOrder", row["room_sort_order"] or 999999))
            except Exception:
                unified_sort_order = 999999

            for seat in parse_seat_ids_raw(row["seat_id"]):
                status = normalize_user_status(row["status"], "active")
                items.append(
                    {
                        "schoolId": str(row["school_id"] or ""),
                        "schoolName": school_name,
                        "conflictScopeKey": conflict_scope_key,
                        "conflictScopeLabel": scope_labels.get(conflict_scope_key, conflict_scope_label),
                        "userId": str(row["user_id"] or ""),
                        "phone": str(row["phone"] or ""),
                        "displayIdentity": _normalize_secret(row["identity_key"]) or str(row["phone"] or ""),
                        "username": str(row["username"] or ""),
                        "remark": str(row["remark"] or ""),
                        "status": status,
                        "statusText": status_name_zh(status),
                        "syncStatus": str(row["sync_status"] or ""),
                        "userUpdatedAt": str(row["user_updated_at"] or ""),
                        "day": str(row["day_of_week"] or ""),
                        "dayText": day_name_zh(str(row["day_of_week"] or "")),
                        "times": str(row["times_text"] or ""),
                        "roomid": room_id,
                        "roomName": room_name,
                        "roomLabel": room_label,
                        "roomMatched": bool(unified_room_meta.get("matched", bool(zone_name))),
                        "floorName": floor_name,
                        "floorSortOrder": unified_sort_order,
                        "roomSortOrder": unified_sort_order,
                        "seatid": seat,
                        "seatPageId": str(row["seat_page_id"] or ""),
                        "fidEnc": str(row["fid_enc"] or ""),
                        "slotIndex": int(row["slot_index"] or 0),
                        "scheduleUpdatedAt": str(row["schedule_updated_at"] or ""),
                    }
                )

        def item_conflict_group_key(item: dict) -> str:
            return "|".join(
                [
                    str(item.get("conflictScopeKey") or ""),
                    str(item.get("roomid") or ""),
                    str(item.get("seatid") or ""),
                ]
            )

        def item_owner_key(item: dict) -> str:
            return str(item.get("userId") or item.get("phone") or item.get("username") or "").strip()

        conflict_owners: dict[str, set[str]] = {}
        for item in items:
            key = item_conflict_group_key(item)
            owner_key = item_owner_key(item)
            if not owner_key:
                continue
            conflict_owners.setdefault(key, set()).add(owner_key)

        duplicate_groups = 0
        for owners in conflict_owners.values():
            if len(owners) > 1:
                duplicate_groups += 1

        for item in items:
            key = item_conflict_group_key(item)
            distinct_owner_count = len(conflict_owners.get(key, set()))
            item["sameSeatCount"] = max(1, distinct_owner_count)
            item["hasConflict"] = distinct_owner_count > 1
            item["conflictGroupKey"] = key
            item["conflictGroupTitle"] = (
                f"{item['roomLabel'] or item['roomid']} · 座位 {item['seatid']}"
            )

        display_items_by_key: dict[str, dict] = {}
        for item in items:
            display_key = "|".join(
                [
                    str(item.get("conflictScopeKey") or ""),
                    str(item.get("userId") or item.get("phone") or item.get("username") or ""),
                    str(item.get("roomid") or ""),
                    str(item.get("seatid") or ""),
                ]
            )
            existing = display_items_by_key.get(display_key)
            if not existing:
                display_items_by_key[display_key] = dict(item)
                continue
            existing["hasConflict"] = bool(existing.get("hasConflict") or item.get("hasConflict"))
            existing["sameSeatCount"] = max(int(existing.get("sameSeatCount") or 1), int(item.get("sameSeatCount") or 1))
            if item.get("hasConflict"):
                existing["conflictGroupKey"] = item.get("conflictGroupKey", existing.get("conflictGroupKey", ""))
                existing["conflictGroupTitle"] = item.get(
                    "conflictGroupTitle",
                    existing.get("conflictGroupTitle", ""),
                )

        items = list(display_items_by_key.values())

        def numeric_sort_value(value: str) -> tuple[int, int | str]:
            text = _normalize_secret(value)
            try:
                return 0, int(text)
            except Exception:
                return 1, text

        def first_number_sort_value(value: str) -> tuple[int, int, str]:
            text = _normalize_secret(value)
            digits = ""
            started = False
            for char in text:
                if char.isdigit():
                    digits += char
                    started = True
                elif started:
                    break
            if digits:
                return 0, int(digits), text.casefold()
            return 1, 999999, text.casefold()

        def order_value(value) -> int:
            try:
                return int(value)
            except Exception:
                return 999999

        items.sort(
            key=lambda item: (
                str(item.get("conflictScopeKey") or ""),
                0 if item.get("roomMatched") else 1,
                order_value(item.get("floorSortOrder")),
                first_number_sort_value(str(item.get("floorName") or "")),
                order_value(item.get("roomSortOrder")),
                numeric_sort_value(str(item.get("roomid") or "")),
                numeric_sort_value(str(item.get("seatid") or "")),
                str(item.get("conflictScopeLabel") or "").casefold(),
                str(item.get("schoolName") or "").casefold(),
                str(item.get("username") or "").casefold(),
                str(item.get("phone") or ""),
            )
        )

        total = len(items)
        total_pages = max(1, (total + safe_page_size - 1) // safe_page_size)
        safe_page = min(safe_page, total_pages)
        page_start = (safe_page - 1) * safe_page_size
        page_items = items[page_start:page_start + safe_page_size]

        return {
            "rows": page_items,
            "schoolOptions": school_options,
            "summary": {
                "total": total,
                "users": len({item["userId"] for item in items if item["userId"]}),
                "rooms": len({f"{item['schoolId']}|{item['roomid']}" for item in items if item["roomid"]}),
                "active": sum(1 for item in items if item["status"] == "active"),
                "paused": sum(1 for item in items if item["status"] == "paused"),
                "unmatchedRooms": sum(1 for item in items if not item["roomMatched"]),
                "duplicateGroups": duplicate_groups,
            },
            "filters": {
                "schoolId": normalized_school_id,
                "status": normalized_status,
                "day": normalized_day,
                "query": normalized_query,
                "page": safe_page,
                "pageSize": safe_page_size,
            },
            "pagination": {
                "page": safe_page,
                "pageSize": safe_page_size,
                "total": total,
                "totalPages": total_pages,
            },
        }

    def normalize_admin_seat_number(value) -> str:
        digits = re.findall(r"\d+", str(value or "").strip())
        if not digits:
            return ""
        return f"{int(digits[-1]):03d}"

    def extract_room_info_payload(response) -> dict:
        try:
            obj = response.json()
        except Exception:
            return {}
        if not isinstance(obj, dict):
            return {}
        data = obj.get("data")
        return data if isinstance(data, dict) else obj

    def extract_room_unavailable_seat(item: dict) -> str:
        for key in ("seatNum", "seatNumber", "seatNo", "seatno", "num", "name", "seatName", "code"):
            if key in item:
                seat = normalize_admin_seat_number(item.get(key))
                if seat:
                    return seat
        return ""

    def extract_room_response_seat_numbers(data: dict) -> list[int]:
        numbers: set[int] = set()

        grouped = data.get("groupedReservesMap") if isinstance(data, dict) else None
        if isinstance(grouped, dict):
            for key in grouped.keys():
                seat = normalize_admin_seat_number(key)
                if seat and seat.isdigit():
                    numbers.add(int(seat))

        attrs = data.get("seatAttributes") or data.get("seatAttribute") or []
        if isinstance(attrs, list):
            for attr in attrs:
                if not isinstance(attr, dict):
                    continue
                seat = extract_room_unavailable_seat(attr)
                if seat and seat.isdigit():
                    numbers.add(int(seat))

        return sorted(numbers)

    def fetch_admin_room_info(
        session_obj: ChaoxingReserve,
        room_id: str,
        day: str,
        fid_enc: str,
        occupied_seats: set[str] | None = None,
    ) -> dict:
        response = session_obj._post(
            url="https://office.chaoxing.com/data/apps/seat/room/info",
            data={
                "id": str(room_id),
                "toDay": day,
                "fidEnc": fid_enc,
                "queryReserve": "true",
            },
            verify=False,
            attempts=1,
            request_name="seat room info",
        )
        data = extract_room_info_payload(response)
        seat_room = data.get("seatRoom") if isinstance(data.get("seatRoom"), dict) else data
        attrs = data.get("seatAttributes") or data.get("seatAttribute") or []
        try:
            capacity = int(seat_room.get("capacity") or 0)
        except Exception:
            capacity = 0
        try:
            start_num = int(seat_room.get("startSeatNum") or 1)
        except Exception:
            start_num = 1
        response_seat_nums = extract_room_response_seat_numbers(data)
        occupied_seat_nums = [
            int(seat)
            for seat in (occupied_seats or set())
            if str(seat).isdigit()
        ]
        fallback_end_nums = [start_num]
        if response_seat_nums:
            fallback_end_nums.append(max(response_seat_nums))
        if occupied_seat_nums:
            fallback_end_nums.append(max(occupied_seat_nums))
        end_num = max(fallback_end_nums)
        range_source = "chaoxing_observed_range"
        if end_num < start_num:
            end_num = 0
        unavailable = set()
        if isinstance(attrs, list):
            for attr in attrs:
                if not isinstance(attr, dict):
                    continue
                if str(attr.get("isReserve")) != "0":
                    continue
                seat = extract_room_unavailable_seat(attr)
                if seat:
                    unavailable.add(seat)

        all_seats = [f"{num:03d}" for num in range(start_num, end_num + 1)] if end_num >= start_num else []
        unavailable_in_range = [seat for seat in all_seats if seat in unavailable]
        selectable = all_seats
        return {
            "capacity": len(all_seats),
            "rawCapacity": capacity,
            "startSeatNum": start_num,
            "endSeatNum": end_num,
            "seatRange": f"{start_num}-{end_num}" if end_num >= start_num else "",
            "rawUnavailableCount": len(unavailable),
            "unavailableInRangeCount": len(unavailable_in_range),
            "unavailableSeats": unavailable_in_range,
            "selectableSeats": selectable,
            "error": "",
            "rangeSource": range_source,
            "firstLevelName": str(seat_room.get("firstLevelName") or ""),
            "secondLevelName": str(seat_room.get("secondLevelName") or ""),
            "thirdLevelName": str(seat_room.get("thirdLevelName") or ""),
        }

    def login_admin_room_session(candidates: list[dict], session_cache: dict[str, ChaoxingReserve | None]):
        for candidate in candidates:
            username = _normalize_secret(candidate.get("phone") or candidate.get("username"))
            password_cipher = str(candidate.get("password") or "")
            if not username or not password_cipher:
                continue
            if username in session_cache:
                cached = session_cache[username]
                if cached is not None:
                    return cached
                continue
            try:
                password = AES_Decrypt(password_cipher)
            except Exception:
                password = password_cipher
            session_obj = ChaoxingReserve()
            if session_obj.bootstrap_login(username, password, attempts=1):
                session_cache[username] = session_obj
                return session_obj
            session_cache[username] = None
        return None

    def find_reading_zone_user_seat_hint(user: dict) -> dict[str, str]:
        """Return the first Tongyi-compatible room and school identifier hint."""
        schedule = user.get("schedule") if isinstance(user, dict) else {}
        if not isinstance(schedule, dict):
            return {"fidEnc": "", "roomid": "", "seatPageId": ""}
        for day_schedule in schedule.values():
            if isinstance(day_schedule, dict) and isinstance(day_schedule.get("slots"), list):
                slots = day_schedule["slots"]
            elif isinstance(day_schedule, dict):
                slots = [day_schedule]
            else:
                slots = []
            for slot in slots:
                if not isinstance(slot, dict):
                    continue
                fid_enc = _normalize_secret(slot.get("fidEnc"))
                room_id = _normalize_secret(slot.get("roomid"))
                seat_page_id = _normalize_secret(slot.get("seatPageId")) or room_id
                if fid_enc or room_id or seat_page_id:
                    return {"fidEnc": fid_enc, "roomid": room_id, "seatPageId": seat_page_id}
        return {"fidEnc": "", "roomid": "", "seatPageId": ""}

    def build_reading_zone_groups_from_rooms(room_list: list[dict]) -> list[dict]:
        """Keep the room-to-floor mapping rules in sync with Tongyi."""
        floor_pattern = re.compile(r"\d+\s*[楼层]")

        def build_room_name(item: dict) -> str:
            parts = [
                _normalize_secret(item.get("firstLevelName")),
                _normalize_secret(item.get("secondLevelName")),
                _normalize_secret(item.get("thirdLevelName")),
            ]
            parts = [part for part in parts if part]
            return "-".join(parts) if parts else _normalize_secret(item.get("name")) or "未命名房间"

        def pick_floor_and_zone(item: dict) -> tuple[str, str]:
            first = _normalize_secret(item.get("firstLevelName"))
            second = _normalize_secret(item.get("secondLevelName"))
            third = _normalize_secret(item.get("thirdLevelName"))
            for candidate in (first, second, third):
                if candidate and floor_pattern.search(candidate):
                    rest = [part for part in (first, second, third) if part and part != candidate]
                    return candidate, "-".join(rest) if rest else _normalize_secret(item.get("name")) or candidate
            floor = first or "未分层"
            zone_name = "-".join(part for part in (second, third) if part) or build_room_name(item)
            return floor, zone_name

        groups: dict[str, list[dict]] = {}
        for item in room_list if isinstance(room_list, list) else []:
            if not isinstance(item, dict):
                continue
            room_id = _normalize_secret(item.get("id"))
            if not room_id:
                continue
            floor, zone_name = pick_floor_and_zone(item)
            groups.setdefault(floor, []).append({"id": room_id, "name": zone_name or room_id})

        def floor_sort_key(floor: str) -> tuple[int, int, str]:
            digits = re.sub(r"\D", "", str(floor or ""))
            return (0, int(digits), str(floor)) if digits else (1, 9999, str(floor))

        return [
            {"floor": floor, "zones": zones}
            for floor, zones in sorted(groups.items(), key=lambda item: floor_sort_key(item[0]))
        ]

    def fetch_admin_reading_zone_groups(school: dict, users: list[dict]) -> tuple[list[dict], str, str]:
        """Read room/list directly from Chaoxing using Tongyi's two-endpoint fallback."""
        user = next(
            (
                item
                for item in users
                if isinstance(item, dict)
                and _normalize_secret(item.get("phone") or item.get("username"))
                and _normalize_secret(item.get("password"))
            ),
            None,
        )
        if not user:
            raise RuntimeError("本组没有可用于映射的用户，请先添加至少一个带账号密码的用户")

        account = _normalize_secret(user.get("phone") or user.get("username"))
        password_cipher = _normalize_secret(user.get("password"))
        try:
            password = AES_Decrypt(password_cipher)
        except Exception:
            password = password_cipher
        hint = find_reading_zone_user_seat_hint(user)
        fid_enc = _normalize_secret(school.get("fidEnc")) or hint["fidEnc"]
        if not fid_enc:
            raise RuntimeError("缺少 fidEnc：请先在学校统一 fidEnc 或任一用户时段 fidEnc 中配置")

        session_obj = ChaoxingReserve()
        try:
            logged_in = session_obj.bootstrap_login(account, password, attempts=1)
        except Exception as exc:
            app.logger.warning("reading zone mapping login failed: %s", exc)
            logged_in = False
        if not logged_in:
            raise RuntimeError("超星登录失败，请检查映射用户的账号和密码")

        page_size = 200
        seat_page_id = hint["seatPageId"]
        query_common = {
            "cpage": 1,
            "pageSize": page_size,
            "firstLevelName": "",
            "secondLevelName": "",
            "thirdLevelName": "",
            "deptIdEnc": fid_enc,
        }
        urls = []
        engine_params = {
            "time": "",
            **query_common,
            "day": _beijing_today_key(),
        }
        if seat_page_id:
            engine_params["seatId"] = seat_page_id
        urls.append(
            "https://office.chaoxing.com/data/apps/seatengine/room/list?"
            + urlencode(engine_params)
        )
        urls.append(
            "https://office.chaoxing.com/data/apps/seat/room/list?"
            + urlencode(query_common)
        )

        last_error = ""
        for room_list_url in urls:
            try:
                response = session_obj._get(
                    url=room_list_url,
                    verify=False,
                    attempts=1,
                    request_name="reading zone room list",
                )
                payload = response.json()
                if not isinstance(payload, dict) or not payload.get("success"):
                    last_error = str((payload or {}).get("msg") or "room/list 调用失败")
                    continue
                data = payload.get("data")
                room_list = data.get("seatRoomList") if isinstance(data, dict) else None
                if isinstance(room_list, list) and room_list:
                    return room_list, fid_enc, account
                last_error = "room/list 返回空房间列表"
            except Exception as exc:
                last_error = str(exc or "room/list 请求失败")
        raise RuntimeError(last_error or "未能提取阅览区")

    ADMIN_ROOM_SEAT_RANGES = {
        "13473": (377, 440),
        "13476": (441, 502),
        "13472": (503, 564),
        "13480": (603, 638),
        "13475": (639, 674),
        "13485": (289, 316),
        "13486": (317, 344),
        "13501": (305, 332),
        "13503": (333, 360),
    }

    ADMIN_ROOM_LABELS = {
        "13474": ("2楼", "西阅览区"),
        "13473": ("2楼", "东阅览区"),
        "13476": ("2楼", "西电子阅览区"),
        "13472": ("2楼", "东电子阅览区"),
        "13481": ("3楼", "西阅览区"),
        "13484": ("3楼", "中阅览区"),
        "13478": ("3楼", "东阅览区"),
        "13480": ("3楼", "西电子阅览区"),
        "13475": ("3楼", "东电子阅览区"),
        "13487": ("4楼", "西阅览区"),
        "13490": ("4楼", "中阅览区"),
        "13489": ("4楼", "东阅览区"),
        "13485": ("4楼", "西电子阅览区"),
        "13486": ("4楼", "东电子阅览区"),
        "13492": ("4楼", "南区"),
        "13493": ("5楼", "西阅览区"),
        "13497": ("5楼", "中阅览区"),
        "13494": ("5楼", "东阅览区"),
        "13499": ("6楼", "西阅览区"),
        "13500": ("6楼", "中阅览区"),
        "13502": ("6楼", "东阅览区"),
        "13505": ("6楼", "北阅览区"),
        "13504": ("7楼", "西阅览区"),
        "13506": ("7楼", "中阅览区"),
        "13507": ("7楼", "东阅览区"),
        "13495": ("8楼", "西阅览区"),
        "13496": ("8楼", "中阅览室"),
        "13498": ("8楼", "东阅览区"),
        "13501": ("8楼", "电子西阅览区"),
        "13503": ("8楼", "电子东阅览区"),
        "13491": ("9楼", "西阅览室"),
        "13488": ("9楼", "中阅览区"),
        "13483": ("9楼", "东阅览区"),
    }

    def build_admin_seat_range(start_num: int, end_num: int, *, inferred: bool = False) -> dict:
        selectable = [f"{num:03d}" for num in range(start_num, end_num + 1)]
        return {
            "capacity": len(selectable),
            "startSeatNum": start_num,
            "endSeatNum": end_num,
            "seatRange": f"{start_num}-{end_num}",
            "rawUnavailableCount": 0,
            "unavailableInRangeCount": 0,
            "unavailableSeats": [],
            "selectableSeats": selectable,
            "error": "",
            "rangeSource": "db_inferred" if inferred else "hardcoded",
        }

    def build_admin_cached_seat_range(row: sqlite3.Row | dict) -> dict:
        try:
            start_num = int(row["start_seat_num"] or 0)
        except Exception:
            start_num = 0
        try:
            end_num = int(row["end_seat_num"] or 0)
        except Exception:
            end_num = 0
        seats = []
        try:
            parsed = json.loads(row["seat_numbers_json"] or "[]")
        except Exception:
            parsed = []
        if isinstance(parsed, list):
            seats = [
                seat
                for seat in (normalize_admin_seat_number(item) for item in parsed)
                if seat
            ]
        if not seats and start_num > 0 and end_num >= start_num:
            seats = [f"{num:03d}" for num in range(start_num, end_num + 1)]
        return {
            "capacity": len(seats),
            "rawCapacity": int(row["raw_capacity"] or 0),
            "startSeatNum": start_num,
            "endSeatNum": end_num,
            "seatRange": f"{start_num}-{end_num}" if start_num > 0 and end_num >= start_num else "",
            "rawUnavailableCount": 0,
            "unavailableInRangeCount": 0,
            "unavailableSeats": [],
            "selectableSeats": seats,
            "error": "",
            "rangeSource": row["range_source"] or "cached",
            "firstLevelName": "",
            "secondLevelName": row["floor_name"] or "",
            "thirdLevelName": row["room_name"] or "",
            "rangeUpdatedAt": row["updated_at"] or "",
        }

    def load_cached_room_ranges(conn: sqlite3.Connection, scope_key: str) -> dict[str, sqlite3.Row]:
        rows = conn.execute(
            """
            SELECT *
            FROM room_seat_ranges
            WHERE scope_key = ?
            """,
            (scope_key,),
        ).fetchall()
        return {str(row["room_id"] or ""): row for row in rows}

    def save_cached_room_range(
        conn: sqlite3.Connection,
        *,
        scope_key: str,
        room: dict,
        info: dict,
    ):
        seats = [
            seat
            for seat in (normalize_admin_seat_number(item) for item in (info.get("selectableSeats") or []))
            if seat
        ]
        conn.execute(
            """
            INSERT INTO room_seat_ranges (
                scope_key,
                room_id,
                scope_label,
                school_ids_json,
                floor_name,
                room_name,
                fid_enc,
                start_seat_num,
                end_seat_num,
                seat_numbers_json,
                range_source,
                raw_capacity,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope_key, room_id) DO UPDATE SET
                scope_label = excluded.scope_label,
                school_ids_json = excluded.school_ids_json,
                floor_name = excluded.floor_name,
                room_name = excluded.room_name,
                fid_enc = excluded.fid_enc,
                start_seat_num = excluded.start_seat_num,
                end_seat_num = excluded.end_seat_num,
                seat_numbers_json = excluded.seat_numbers_json,
                range_source = excluded.range_source,
                raw_capacity = excluded.raw_capacity,
                updated_at = excluded.updated_at
            """,
            (
                scope_key,
                str(room.get("roomId") or ""),
                str(room.get("scopeLabel") or scope_key),
                json.dumps(sorted(room.get("schoolIds") or []), ensure_ascii=False),
                str(info.get("secondLevelName") or room.get("floorName") or ""),
                str(info.get("thirdLevelName") or room.get("roomName") or ""),
                str(room.get("fidEnc") or ""),
                int(info.get("startSeatNum") or 0),
                int(info.get("endSeatNum") or 0),
                json.dumps(seats, ensure_ascii=False),
                str(info.get("rangeSource") or ""),
                int(info.get("rawCapacity") or 0),
                _beijing_iso_now(),
            ),
        )

    def get_hardcoded_room_selectable_seats(room_id: str, occupied_seats: set[str] | None = None) -> dict:
        room_id = str(room_id or "").strip()
        seat_range = ADMIN_ROOM_SEAT_RANGES.get(room_id)
        if seat_range:
            return build_admin_seat_range(seat_range[0], seat_range[1])

        numeric_seats = [
            int(seat)
            for seat in (occupied_seats or set())
            if str(seat).isdigit()
        ]
        if numeric_seats:
            return build_admin_seat_range(min(numeric_seats), max(numeric_seats), inferred=True)

        return {
            "capacity": 0,
            "startSeatNum": 0,
            "endSeatNum": 0,
            "seatRange": "",
            "rawUnavailableCount": 0,
            "unavailableInRangeCount": 0,
            "unavailableSeats": [],
            "selectableSeats": [],
            "error": "room_range_not_hardcoded",
            "rangeSource": "",
        }

    def get_room_selectable_seats(
        room_id: str,
        fid_enc: str,
        sources: list[dict],
        session_cache: dict[str, ChaoxingReserve | None],
        occupied_seats: set[str],
    ) -> dict:
        active_sources = [item for item in sources if item.get("active")]
        session_obj = login_admin_room_session(active_sources or sources, session_cache)
        if fid_enc and session_obj is not None:
            try:
                info = fetch_admin_room_info(
                    session_obj,
                    room_id,
                    _beijing_today_key(),
                    fid_enc,
                    occupied_seats,
                )
                if info.get("selectableSeats"):
                    return info
            except Exception as exc:
                fallback = get_hardcoded_room_selectable_seats(room_id, occupied_seats)
                fallback["error"] = f"chaoxing_request_failed: {exc}"
                return fallback

        fallback = get_hardcoded_room_selectable_seats(room_id, occupied_seats)
        if not fid_enc:
            fallback["error"] = fallback.get("error") or "missing_fidEnc"
        elif session_obj is None:
            fallback["error"] = fallback.get("error") or "login_failed"
        return fallback

    def get_admin_room_availability(
        *,
        school_id: str = "",
        day: str = "",
        query: str = "",
        scope_key: str = "",
        refresh_ranges: bool = False,
    ) -> dict:
        normalized_scope_key = _normalize_secret(scope_key)
        normalized_school_id = "" if normalized_scope_key else _normalize_secret(school_id)
        occupied_by_room: dict[tuple[str, str], set[str]] = {}

        conn = _db_conn()
        try:
            source_rows = conn.execute(
                """
                SELECT
                    us.school_id,
                    COALESCE(sc.name, '') AS school_name,
                    COALESCE(sc.fid_enc, '') AS school_fid_enc,
                    COALESCE(sc.conflict_group, '') AS school_conflict_group,
                    COALESCE(us.room_id, '') AS room_id,
                    COALESCE(us.seat_id, '') AS seat_id,
                    COALESCE(us.fid_enc, '') AS slot_fid_enc,
                    COALESCE(rz.floor_name, '') AS floor_name,
                    COALESCE(rz.zone_name, '') AS zone_name,
                    COALESCE(rz.sort_order, 999999) AS sort_order,
                    u.user_id,
                    COALESCE(u.phone, '') AS phone,
                    COALESCE(u.username, '') AS username,
                    COALESCE(u.password_cipher, '') AS password,
                    COALESCE(NULLIF(u.status, ''), 'active') AS status
                FROM user_schedules us
                JOIN users u
                  ON u.user_id = us.user_id
                 AND u.school_id = us.school_id
                LEFT JOIN schools sc
                  ON sc.school_id = us.school_id
                LEFT JOIN renewal_profiles rp
                  ON rp.phone = u.phone
                LEFT JOIN school_reading_zones rz
                  ON rz.school_id = us.school_id
                 AND rz.room_id = us.room_id
                WHERE TRIM(COALESCE(us.room_id, '')) != ''
                  AND COALESCE(NULLIF(u.status, ''), 'active') IN ('active', 'paused')
                  AND COALESCE(rp.current_status, '') != 'missing'
                  AND TRIM(COALESCE(rp.missing_since, '')) = ''
                  AND (? = '' OR us.school_id = ?)
                ORDER BY COALESCE(rz.sort_order, 999999) ASC, CAST(us.room_id AS INTEGER) ASC, us.room_id ASC
                """,
                (normalized_school_id, normalized_school_id),
            ).fetchall()
        finally:
            conn.close()

        room_map: dict[tuple[str, str], dict] = {}
        scope_sources: dict[str, list[dict]] = {}
        scope_labels: dict[str, str] = {}
        scope_school_ids: dict[str, set[str]] = {}
        scope_fid_encs: dict[str, str] = {}

        def merge_scope_room(
            *,
            scope_key: str,
            scope_label: str,
            school_id: str,
            room_id: str,
            fid_enc: str = "",
            floor_name: str = "",
            room_name: str = "",
            sort_order=999999,
            sources: list[dict] | None = None,
        ) -> dict:
            fallback_floor, fallback_room_name = ADMIN_ROOM_LABELS.get(room_id, ("", ""))
            try:
                normalized_sort_order = int(sort_order or 999999)
            except Exception:
                normalized_sort_order = 999999
            key = (scope_key, room_id)
            room = room_map.setdefault(
                key,
                {
                    "scopeKey": scope_key,
                    "scopeLabel": scope_label or scope_labels.get(scope_key) or scope_key,
                    "roomId": room_id,
                    "schoolIds": set(),
                    "fidEnc": str(fid_enc or scope_fid_encs.get(scope_key) or ""),
                    "floorName": str(floor_name or fallback_floor or ""),
                    "roomName": str(room_name or fallback_room_name or room_id),
                    "sortOrder": normalized_sort_order,
                    "sources": [],
                },
            )
            if school_id:
                room["schoolIds"].add(str(school_id))
            if not room.get("fidEnc") and fid_enc:
                room["fidEnc"] = str(fid_enc)
            if floor_name and (not room.get("floorName") or normalized_sort_order < int(room.get("sortOrder") or 999999)):
                room["floorName"] = str(floor_name)
            if room_name and (not room.get("roomName") or room.get("roomName") == room_id or normalized_sort_order < int(room.get("sortOrder") or 999999)):
                room["roomName"] = str(room_name)
            if normalized_sort_order < int(room.get("sortOrder") or 999999):
                room["sortOrder"] = normalized_sort_order
            existing_source_keys = {
                f"{item.get('phone','')}|{item.get('username','')}"
                for item in (room.get("sources") or [])
            }
            for source in sources or []:
                source_key = f"{source.get('phone','')}|{source.get('username','')}"
                if source_key in existing_source_keys:
                    continue
                existing_source_keys.add(source_key)
                room["sources"].append(source)
            return room

        for row in source_rows:
            school_name = str(row["school_name"] or row["school_id"] or "")
            scope_key, scope_label = get_admin_seat_scope(
                {
                    "id": str(row["school_id"] or ""),
                    "name": school_name,
                    "fidEnc": str(row["school_fid_enc"] or ""),
                    "conflict_group": str(row["school_conflict_group"] or ""),
                }
            )
            room_id = str(row["room_id"] or "").strip()
            if not scope_key or not room_id:
                continue
            if normalized_scope_key and scope_key != normalized_scope_key:
                continue
            source = {
                "phone": str(row["phone"] or ""),
                "username": str(row["username"] or ""),
                "password": str(row["password"] or ""),
                "active": normalize_user_status(row["status"], "active") == "active",
            }
            scope_labels.setdefault(scope_key, scope_label or school_name or scope_key)
            scope_school_ids.setdefault(scope_key, set()).add(str(row["school_id"] or ""))
            if not scope_fid_encs.get(scope_key):
                scope_fid_encs[scope_key] = str(row["slot_fid_enc"] or row["school_fid_enc"] or "")
            scope_sources.setdefault(scope_key, []).append(source)
            for seat in parse_seat_ids_raw(row["seat_id"]):
                normalized_seat = normalize_admin_seat_number(seat)
                if normalized_seat:
                    occupied_by_room.setdefault((scope_key, room_id), set()).add(normalized_seat)
            merge_scope_room(
                scope_key=scope_key,
                scope_label=scope_label or school_name or scope_key,
                school_id=str(row["school_id"] or ""),
                room_id=room_id,
                fid_enc=str(row["slot_fid_enc"] or row["school_fid_enc"] or ""),
                floor_name=str(row["floor_name"] or ""),
                room_name=str(row["zone_name"] or ""),
                sort_order=row["sort_order"],
                sources=[source],
            )

        for (scope_key, _), room in room_map.items():
            if not room.get("sources"):
                room["sources"] = list(scope_sources.get(scope_key, []))
            if not room.get("fidEnc"):
                room["fidEnc"] = scope_fid_encs.get(scope_key, "")
            if not room.get("scopeLabel"):
                room["scopeLabel"] = scope_labels.get(scope_key, scope_key)
            room["schoolIds"].update(scope_school_ids.get(scope_key, set()))

        cached_ranges_by_scope: dict[str, dict[str, sqlite3.Row]] = {}
        range_conn = _db_conn()
        for item_scope_key, _ in room_map.keys():
            if item_scope_key not in cached_ranges_by_scope:
                cached_ranges_by_scope[item_scope_key] = load_cached_room_ranges(range_conn, item_scope_key)

        session_cache: dict[str, ChaoxingReserve | None] = {}
        rooms = []
        try:
            for (scope_key, room_id), room in sorted(
                room_map.items(),
                key=lambda item: (
                    str(item[0][0]),
                    int(item[1].get("sortOrder") or 999999),
                    int(item[0][1]) if str(item[0][1]).isdigit() else 999999,
                    str(item[0][1]),
                ),
            ):
                fid_enc = str(room.get("fidEnc") or "").strip()
                occupied = occupied_by_room.get((scope_key, room_id), set())
                sources = list(room.get("sources") or [])
                cached_range = cached_ranges_by_scope.get(scope_key, {}).get(room_id)
                if refresh_ranges:
                    info = get_room_selectable_seats(
                        room_id,
                        fid_enc,
                        sources,
                        session_cache,
                        occupied,
                    )
                    if info.get("selectableSeats"):
                        save_cached_room_range(range_conn, scope_key=scope_key, room=room, info=info)
                        cached_ranges_by_scope.setdefault(scope_key, {})[room_id] = {
                            "start_seat_num": info.get("startSeatNum") or 0,
                            "end_seat_num": info.get("endSeatNum") or 0,
                            "seat_numbers_json": json.dumps(info.get("selectableSeats") or [], ensure_ascii=False),
                            "raw_capacity": info.get("rawCapacity") or 0,
                            "range_source": info.get("rangeSource") or "",
                            "floor_name": info.get("secondLevelName") or room.get("floorName") or "",
                            "room_name": info.get("thirdLevelName") or room.get("roomName") or "",
                            "updated_at": _beijing_iso_now(),
                        }
                elif cached_range is not None:
                    info = build_admin_cached_seat_range(cached_range)
                else:
                    info = {
                        "capacity": 0,
                        "startSeatNum": 0,
                        "endSeatNum": 0,
                        "seatRange": "",
                        "rawUnavailableCount": 0,
                        "unavailableInRangeCount": 0,
                        "unavailableSeats": [],
                        "selectableSeats": [],
                        "error": "请先点击这个学校的“计算编号”",
                        "rangeSource": "missing_cache",
                    }
                error = str(info.get("error") or "")
                selectable = [
                    seat
                    for seat in (
                        normalize_admin_seat_number(item)
                        for item in (info.get("selectableSeats") or [])
                    )
                    if seat
                ]
                occupied_selectable = [seat for seat in selectable if seat in occupied]
                available = [seat for seat in selectable if seat not in occupied]
                occupied_configured = sorted(
                    occupied,
                    key=lambda value: int(value) if str(value).isdigit() else 999999,
                )
                rooms.append(
                    {
                        "scopeKey": scope_key,
                        "scopeLabel": room.get("scopeLabel") or scope_key,
                        "roomId": room_id,
                        "schoolIds": sorted(room.get("schoolIds") or []),
                        "floorName": info.get("secondLevelName") or room.get("floorName") or "",
                        "roomName": info.get("thirdLevelName") or room.get("roomName") or room_id,
                        "sortOrder": room.get("sortOrder") or 999999,
                        "fidEnc": fid_enc,
                        "seatRange": info.get("seatRange") or "",
                        "rangeSource": info.get("rangeSource") or "",
                        "rangeUpdatedAt": info.get("rangeUpdatedAt") or "",
                        "capacity": info.get("capacity") or 0,
                        "startSeatNum": info.get("startSeatNum") or 0,
                        "endSeatNum": info.get("endSeatNum") or 0,
                        "rawUnavailableByRoomInfo": info.get("rawUnavailableCount") or 0,
                        "unavailableInRangeByRoomInfo": info.get("unavailableInRangeCount") or 0,
                        "unavailableSeats": info.get("unavailableSeats") or [],
                        "selectableCount": len(selectable),
                        "occupiedCount": len(occupied_selectable),
                        "configuredOccupiedCount": len(occupied_configured),
                        "configuredOccupiedSeats": occupied_configured,
                        "availableCount": len(available),
                        "availableSeats": available,
                        "error": error,
                    }
                )
            if refresh_ranges:
                range_conn.commit()
        finally:
            range_conn.close()

        return {
            "rooms": rooms,
            "summary": {
                "rooms": len(rooms),
                "selectable": sum(int(item.get("selectableCount") or 0) for item in rooms),
                "occupied": sum(int(item.get("occupiedCount") or 0) for item in rooms),
                "configuredOccupied": sum(int(item.get("configuredOccupiedCount") or 0) for item in rooms),
                "available": sum(int(item.get("availableCount") or 0) for item in rooms),
                "failedRooms": sum(1 for item in rooms if item.get("error")),
            },
            "filters": {
                "schoolId": normalized_school_id,
                "day": _normalize_secret(day),
                "query": _normalize_secret(query),
                "scopeKey": normalized_scope_key,
                "refreshRanges": bool(refresh_ranges),
            },
        }

    def get_user_by_phone(school_id: str, phone: str) -> dict | None:
        conn = _db_conn()
        try:
            user = repo_get_user_by_phone(conn, school_id, phone)
        finally:
            conn.close()
        return user if isinstance(user, dict) else None

    def find_user_by_phone_in_school_snapshot(school_id: str, phone: str) -> dict | None:
        normalized_phone = _normalize_secret(phone)
        if not school_id or not normalized_phone:
            return None
        for item in get_school_users_snapshot(school_id):
            if isinstance(item, dict) and _normalize_secret(item.get("phone")) == normalized_phone:
                cache_user(school_id, item, mark_synced=True)
                return item
        return None

    def get_fast_school_hints_by_phone(phone: str) -> list[str]:
        normalized_phone = _normalize_secret(phone)
        if not normalized_phone:
            return []

        conn = _db_conn()
        try:
            preferred = renewal_get_preferred_user_by_phone(conn, normalized_phone)
            profile = renewal_get_profile(conn, normalized_phone)
        finally:
            conn.close()

        candidate_ids: list[str] = []
        seen: set[str] = set()

        preferred_school_id = _normalize_secret((preferred or {}).get("schoolId"))
        preferred_duplicate_count = int((preferred or {}).get("duplicateCount") or 0)
        if preferred_school_id and preferred_duplicate_count <= 1:
            seen.add(preferred_school_id)
            candidate_ids.append(preferred_school_id)

        profile_school_id = _normalize_secret((profile or {}).get("schoolId"))
        if profile_school_id and profile_school_id not in seen:
            seen.add(profile_school_id)
            candidate_ids.append(profile_school_id)

        return candidate_ids

    def list_known_school_ids() -> list[str]:
        known_ids: list[str] = []
        seen: set[str] = set()

        conn = _db_conn()
        try:
            local_schools = repo_list_schools(conn)
        finally:
            conn.close()

        for item in local_schools or []:
            if not isinstance(item, dict):
                continue
            school_id = _normalize_secret(item.get("id"))
            if not school_id or school_id in seen:
                continue
            seen.add(school_id)
            known_ids.append(school_id)

        return known_ids

    def find_users_by_phone_across_schools(phone: str) -> list[dict]:
        normalized_phone = _normalize_secret(phone)
        if not normalized_phone:
            return []

        matches_by_school: dict[str, dict] = {}

        conn = _db_conn()
        try:
            local_matches = repo_list_users_by_phone(conn, normalized_phone)
        finally:
            conn.close()

        for item in local_matches:
            if not isinstance(item, dict):
                continue
            school_id = _normalize_secret(item.get("school_id"))
            user = item.get("user")
            if school_id and isinstance(user, dict):
                matches_by_school[school_id] = user

        for school_id in get_fast_school_hints_by_phone(normalized_phone):
            if school_id in matches_by_school:
                continue
            matched_user = get_user_by_phone(school_id, normalized_phone)
            if isinstance(matched_user, dict):
                matches_by_school[school_id] = matched_user

        if matches_by_school:
            matches = []
            for school_id in sorted(matches_by_school):
                school = get_school_local(school_id)
                matches.append(
                    {
                        "schoolId": school_id,
                        "schoolName": str((school or {}).get("name") or school_id),
                        "user": matches_by_school[school_id],
                    }
                )
            return matches

        for school_id in list_known_school_ids():
            if school_id in matches_by_school:
                continue
            matched_user = get_user_by_phone(school_id, normalized_phone)
            if isinstance(matched_user, dict):
                matches_by_school[school_id] = matched_user

        matches = []
        for school_id in sorted(matches_by_school):
            school = get_school_local(school_id)
            matches.append(
                {
                    "schoolId": school_id,
                    "schoolName": str((school or {}).get("name") or school_id),
                    "user": matches_by_school[school_id],
                }
            )
        return matches

    def get_school_users_primary(school_id: str) -> list[dict]:
        conn = _db_conn()
        try:
            users = repo_list_users_by_school(conn, school_id)
        finally:
            conn.close()
        if users:
            return users

        users = []
        for user_id in get_school_user_ids(school_id):
            user = get_user(school_id, user_id)
            if isinstance(user, dict):
                users.append(user)
        return users

    def get_school_users_from_kv(school_id: str) -> list[dict]:
        users = []
        for user_id in get_school_user_ids(school_id):
            user = kv.get_json(f"school:{school_id}:user:{user_id}")
            if isinstance(user, dict):
                users.append(user)
        return users

    def refresh_user_from_kv_by_phone(school_id: str, phone: str) -> dict | None:
        for item in get_school_users_from_kv(school_id):
            if isinstance(item, dict) and _normalize_secret(item.get("phone")) == phone:
                cache_user(school_id, item, mark_synced=True)
                return item
        return None

    def get_local_user_record(school_id: str, user_id: str = "", phone: str = "") -> dict | None:
        school_id = _normalize_secret(school_id)
        user_id = _normalize_secret(user_id)
        phone = _normalize_secret(phone)
        if not school_id or (not user_id and not phone):
            return None

        conn = _db_conn()
        try:
            if user_id:
                row = conn.execute(
                    """
                    SELECT user_id, school_id, phone, username, sync_status, updated_at,
                           last_local_change_at, last_kv_sync_at, last_sync_error,
                           schedule_update_count, schedule_update_count_date, schedule_update_limit,
                           raw_json
                    FROM users
                    WHERE school_id = ? AND user_id = ?
                    LIMIT 1
                    """,
                    (school_id, user_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT user_id, school_id, phone, username, sync_status, updated_at,
                           last_local_change_at, last_kv_sync_at, last_sync_error,
                           schedule_update_count, schedule_update_count_date, schedule_update_limit,
                           raw_json
                    FROM users
                    WHERE school_id = ? AND phone = ?
                    LIMIT 1
                    """,
                    (school_id, phone),
                ).fetchone()
        finally:
            conn.close()

        if not row:
            return None

        raw_user = {}
        try:
            raw_user = json.loads(row["raw_json"] or "{}")
        except Exception:
            raw_user = {}

        if isinstance(raw_user, dict):
            raw_user["scheduleUpdateCount"] = int(row["schedule_update_count"] or 0)
            raw_user["scheduleUpdateCountDate"] = str(
                row["schedule_update_count_date"] or raw_user.get("scheduleUpdateCountDate") or ""
            )
            raw_user["scheduleUpdateLimit"] = int(row["schedule_update_limit"] or MAX_USER_SCHEDULE_UPDATES)
            raw_user["sync_status"] = str(row["sync_status"] or "")
            raw_user["last_local_change_at"] = str(row["last_local_change_at"] or "")
            raw_user["last_kv_sync_at"] = str(row["last_kv_sync_at"] or "")
            raw_user["last_sync_error"] = str(row["last_sync_error"] or "")

        return {
            "schoolId": str(row["school_id"] or school_id),
            "userId": str(row["user_id"] or ""),
            "phone": str(row["phone"] or ""),
            "username": str(row["username"] or ""),
            "syncStatus": str(row["sync_status"] or ""),
            "updatedAt": str(row["updated_at"] or ""),
            "lastLocalChangeAt": str(row["last_local_change_at"] or ""),
            "lastKvSyncAt": str(row["last_kv_sync_at"] or ""),
            "lastSyncError": str(row["last_sync_error"] or ""),
            "user": raw_user if isinstance(raw_user, dict) else {},
        }

    def find_user_in_kv_snapshot(school_id: str, user_id: str = "", phone: str = "") -> dict | None:
        school_id = _normalize_secret(school_id)
        user_id = _normalize_secret(user_id)
        phone = _normalize_secret(phone)
        if not school_id or (not user_id and not phone):
            return None

        for item in get_school_users_snapshot(school_id):
            if not isinstance(item, dict):
                continue
            if user_id and _normalize_secret(item.get("id")) == user_id:
                return item
            if phone and _normalize_secret(item.get("phone")) == phone:
                return item
        return None

    def sanitize_debug_user(user: dict | None) -> dict:
        if not isinstance(user, dict):
            return {}
        sanitized = dict(user)
        if "password" in sanitized:
            sanitized["password"] = "<hidden>"
        return sanitized

    def build_schedule_quota_debug_payload(user: dict | None, source: str, extra: dict | None = None) -> dict:
        payload = extra.copy() if isinstance(extra, dict) else {}
        quota = _schedule_update_stats(user)
        normalized_user = user if isinstance(user, dict) else {}
        payload.update(
            {
                "source": source,
                "exists": isinstance(user, dict),
                "scheduleUpdateCount": normalized_user.get("scheduleUpdateCount"),
                "scheduleUpdateCountDate": normalized_user.get("scheduleUpdateCountDate"),
                "scheduleUpdateLimit": normalized_user.get("scheduleUpdateLimit", MAX_USER_SCHEDULE_UPDATES),
                "updatedAt": normalized_user.get("updatedAt", ""),
                "syncStatus": normalized_user.get("sync_status", payload.get("syncStatus", "")),
                "lastLocalChangeAt": normalized_user.get("last_local_change_at", payload.get("lastLocalChangeAt", "")),
                "lastKvSyncAt": normalized_user.get("last_kv_sync_at", payload.get("lastKvSyncAt", "")),
                "lastSyncError": normalized_user.get("last_sync_error", payload.get("lastSyncError", "")),
                "computedEditQuota": quota,
                "user": sanitize_debug_user(normalized_user),
            }
        )
        return payload

    def get_conflict_scope_users(school_id: str, school: dict | None = None) -> list[dict]:
        target_school = school or get_school(school_id)
        if not target_school:
            return []

        conn = _db_conn()
        try:
            schools = repo_list_schools(conn)
        finally:
            conn.close()
        if not schools:
            schools = get_schools_snapshot()
        target_group = get_school_conflict_group(target_school)
        related_schools = [
            item for item in schools
            if isinstance(item, dict) and item.get("id") and get_school_conflict_group(item) == target_group
        ]

        users: list[dict] = []
        for item in related_schools:
            conn = _db_conn()
            try:
                school_users = repo_list_users_by_school(conn, str(item["id"]))
            finally:
                conn.close()
            if not school_users:
                school_users = get_school_users_snapshot(str(item["id"]))
            for user in school_users:
                if not isinstance(user, dict):
                    continue
                merged = dict(user)
                merged["__schoolId"] = item.get("id", school_id)
                merged["__schoolName"] = item.get("name", item.get("id", ""))
                users.append(merged)
        return users

    def find_seat_conflicts(
        school_id: str,
        schedule: dict,
        exclude_identity: dict | None = None,
        school_users: list[dict] | None = None,
    ) -> list[dict]:
        incoming_entries = collect_schedule_seat_entries(schedule)
        if not incoming_entries:
            return []

        source_users = school_users if isinstance(school_users, list) else get_conflict_scope_users(school_id)
        existing_by_key: dict[str, list[dict]] = {}
        conflicts: list[dict] = []
        seen_conflict_keys: set[str] = set()
        exclude_user_id = str((exclude_identity or {}).get("userId") or "").strip()
        exclude_phone = str((exclude_identity or {}).get("phone") or "").strip()

        for existing_user in source_users:
            uid = existing_user.get("id") if isinstance(existing_user, dict) else None
            if not uid:
                continue
            if user_ignores_seat_conflicts(existing_user):
                continue
            if exclude_user_id and str(uid) == exclude_user_id:
                continue
            existing_phone = str(existing_user.get("phone") or "").strip()
            if exclude_phone and existing_phone and existing_phone == exclude_phone:
                continue

            owner = str(existing_user.get("username") or "").strip() or "未填写昵称"
            existing_entries = collect_schedule_seat_entries(existing_user.get("schedule") or {})
            for entry in existing_entries:
                key = build_seat_conflict_key(entry)
                item = {
                    **entry,
                    "userId": uid,
                    "owner": owner,
                    "schoolId": existing_user.get("__schoolId", school_id),
                    "schoolName": existing_user.get("__schoolName", ""),
                }
                existing_by_key.setdefault(key, []).append(item)

        incoming_by_key: dict[str, dict] = {}
        for incoming in incoming_entries:
            key = build_seat_conflict_key(incoming)
            if key in incoming_by_key:
                continue
            incoming_by_key[key] = incoming

            occupied = existing_by_key.get(key) or []
            for existing in occupied:
                dedupe_key = f"{build_seat_conflict_key(incoming)}|{existing.get('userId', '')}"
                if dedupe_key in seen_conflict_keys:
                    continue
                seen_conflict_keys.add(dedupe_key)
                conflicts.append(
                    {
                        "day": incoming["day"],
                        "roomid": incoming["roomid"],
                        "seatid": incoming["seat"],
                        "times": incoming["times"]["label"],
                        "occupiedBy": existing.get("owner", ""),
                        "occupiedUserId": existing.get("userId", ""),
                        "occupiedTimes": existing.get("times", {}).get("label", ""),
                        "occupiedSchoolId": existing.get("schoolId", school_id),
                        "occupiedSchoolName": existing.get("schoolName", ""),
                    }
                )
                break

        return conflicts

    @app.after_request
    def add_no_cache_headers(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    @app.before_request
    def restrict_self_service_to_enabled_server():
        path = request.path
        # Admin authentication and all admin APIs have their own session and IP
        # checks. They must remain reachable even when the user portal is closed.
        if path.startswith("/api/admin/"):
            return None
        relay_key = _normalize_secret(request.headers.get("X-Server-Dispatch-Key"))
        configured_relay_key = _normalize_secret(
            os.getenv("SERVER_DISPATCH_API_KEY") or os.getenv("PRIMARY_SERVER_API_KEY")
        )
        relay_allowed = bool(
            relay_key and configured_relay_key
            and hmac.compare_digest(relay_key, configured_relay_key)
            and _normalize_secret(request.headers.get("X-Real-IP")) == "62.234.222.77"
        )
        if relay_allowed and (path == "/api/login" or path == "/api/logout" or path.startswith("/api/me")):
            return None
        if path in {"/api/reserve-results/status", "/api/internal/dispatch-receipts"}:
            return None
        user_page_paths = {
            "/", "/index.html", "/simple.html", "/legacy.html", "/Userconfigure.html",
            "/reserve-results.html", "/service.html",
        }
        if self_service_enabled or not (
            path in user_page_paths
            or path in {"/api/login", "/api/logout", "/api/school-meta"}
            or path == "/api/announcement"
            or path.startswith("/api/me")
            or path in {
                "/api/admin/login",
                "/api/admin/me",
                "/api/admin/logout",
            }
            or path.startswith("/api/admin/service-audits")
            or path.startswith("/api/admin/announcement")
        ):
            return None
        if path.startswith("/api/"):
            return _json_error("页面不存在", 404)
        return "Not found\n", 404

    @app.before_request
    def protect_read_only_renewal_admin():
        if (
            not kv_write_enabled
            and not is_primary_server_request(request.host)
            and request.method != "GET"
            and request.path.startswith("/api/admin/renewal-")
        ):
            return _json_error("本服务器续费后台仅供查询", 403)
        return None

    @app.before_request
    def reject_expired_user_session():
        if not request.path.startswith("/api/me"):
            return None
        expires_at = session.get("user_session_expires_at")
        if expires_at and time.time() >= float(expires_at):
            session.clear()
            return _json_error("登录鉴权已过期，请重新登录", 401)
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return None
        supplied_school_id = _normalize_secret(request.args.get("schoolId"))
        supplied_user_id = _normalize_secret(request.args.get("userId"))
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            payload = request.get_json(silent=True) or {}
            supplied_school_id = supplied_school_id or _normalize_secret(payload.get("schoolId"))
            supplied_user_id = supplied_user_id or _normalize_secret(payload.get("userId"))
        if supplied_school_id and supplied_school_id != school_id:
            return _json_error("令牌只能访问当前用户所属学校", 403)
        if supplied_user_id and supplied_user_id != user_id:
            return _json_error("令牌只能修改当前用户信息", 403)
        saved_user_agent = _normalize_secret(session.get("user_agent_fingerprint"))
        if not saved_user_agent or not hmac.compare_digest(
            saved_user_agent,
            _session_user_agent_fingerprint(),
        ):
            session.clear()
            return _json_error("登录环境已变化，请重新登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            session.clear()
            return _json_error("账号不存在，请重新登录", 401)
        should_check_identity, should_refresh_renewal = remote_access_refresh_reasons(
            session, request.path, time.time(), _beijing_now().date()
        )
        if self_service_base_url and (should_check_identity or should_refresh_renewal):
            try:
                access = _remote_user_access(school_id, user)
            except Exception:
                app.logger.exception("existing session access check failed")
                return _json_error("暂时无法校验账号有效期，请稍后重试", 503)
            rejection = remote_access_rejection(access)
            if rejection:
                message, status_code = rejection
                if status_code in {401, 403}:
                    session.clear()
                return _json_error(message, status_code)
            checked_at = time.time()
            session["identity_checked_at"] = checked_at
            if should_refresh_renewal:
                session["renewal_expires_on"] = _normalize_secret(access.get("expiresOn"))
                session["renewal_pause_covered"] = bool(access.get("pauseCovered"))
                session["renewal_checked_at"] = checked_at
        session_expires_on = _normalize_secret(session.get("renewal_expires_on"))
        if session_expires_on and not bool(session.get("renewal_pause_covered")):
            try:
                if datetime.fromisoformat(session_expires_on[:10]).date() < _beijing_now().date():
                    session.clear()
                    return _json_error("账号已过期，请联系管理员续费", 403)
            except ValueError:
                session.pop("renewal_expires_on", None)
        if user_renewal_expired(user):
            session.clear()
            return _json_error("账号已过期，请联系管理员续费", 403)
        saved_fingerprint = _normalize_secret(session.get("user_auth_fingerprint"))
        if saved_fingerprint and hmac.compare_digest(saved_fingerprint, user_auth_fingerprint(user)):
            return None
        session.clear()
        return _json_error("账号信息已变更，请重新登录", 401)

    @app.get("/")
    def serve_index():
        return send_from_directory(BASE_DIR, "index.html")

    @app.get("/health")
    def health():
        return jsonify({"ok": True, "now": _beijing_iso_now()})

    def establish_user_session(school_id: str, user: dict, access: dict | None = None) -> None:
        session.clear()
        session.permanent = True
        session["school_id"] = school_id
        session["user_id"] = user["id"]
        session["user_auth_fingerprint"] = user_auth_fingerprint(user)
        session["user_agent_fingerprint"] = _session_user_agent_fingerprint()
        session["user_session_expires_at"] = time.time() + 2 * 60 * 60
        if access:
            session["renewal_expires_on"] = _normalize_secret(access.get("expiresOn"))
            session["renewal_pause_covered"] = bool(access.get("pauseCovered"))
            session["renewal_checked_at"] = time.time()
            session["identity_checked_at"] = session["renewal_checked_at"]

    def current_user_renewal_payload(user: dict) -> dict:
        if not self_service_base_url:
            return build_user_renewal_payload(user)
        expires_on = _normalize_secret(session.get("renewal_expires_on"))
        if not expires_on or bool(session.get("renewal_pause_covered")):
            return {}
        try:
            days_left = (datetime.fromisoformat(expires_on[:10]).date() - _beijing_now().date()).days
        except ValueError:
            return {}
        return {"expiresOn": expires_on, "daysLeft": days_left}

    @app.post("/api/login")
    def login():
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        phone = _normalize_secret(body.get("phone"))
        password = str(body.get("password") or "")
        if not phone or not password:
            return _json_error("phone、password 必填")
        retry_after = _user_login_block_remaining(phone)
        if retry_after > 0:
            response, status = _json_error("登录失败次数过多，请稍后再试", 429)
            response.headers["Retry-After"] = str(retry_after)
            return response, status

        candidates = []
        if school_id:
            user = get_user_by_phone(school_id, phone)
            if user:
                candidates.append({"schoolId": school_id, "user": user})
        else:
            candidates = find_users_by_phone_across_schools(phone)

        authenticated = [
            item for item in candidates
            if isinstance(item, dict)
            and isinstance(item.get("user"), dict)
            and _password_matches(password, str(item["user"].get("password") or ""))
        ]
        if len(authenticated) != 1:
            if not candidates:
                _password_matches(password, "invalid-password-ciphertext")
            retry_after = _record_user_login_failure(phone)
            if retry_after > 0:
                response, status = _json_error("登录失败次数过多，请稍后再试", 429)
                response.headers["Retry-After"] = str(retry_after)
                return response, status
            return _json_error("手机号或密码错误", 401)

        resolved_school_id = _normalize_secret(authenticated[0].get("schoolId"))
        matched = authenticated[0]["user"]
        raw_status = _normalize_secret((matched or {}).get("status")).lower()
        if matched and raw_status and raw_status not in {"active", "paused"}:
            return _json_error("当前用户已禁用", 403)
        access = None
        if self_service_base_url:
            try:
                access = _remote_user_access(resolved_school_id, matched)
            except Exception:
                app.logger.exception("remote user access check failed")
                return _json_error("暂时无法校验账号有效期，请稍后重试", 503)
            if not access.get("ok"):
                status_code = int(access.get("_status_code") or 502)
                return _json_error(
                    str(access.get("error") or "暂时无法校验账号有效期，请稍后重试"),
                    status_code if 400 <= status_code < 600 else 502,
                )
            if not access.get("allowed"):
                return _json_error(str(access.get("message") or "账号已过期，请联系管理员续费"), 403)
        elif user_renewal_expired(matched):
            return _json_error("账号已过期，请联系管理员续费", 403)

        _clear_user_login_failures(phone)
        establish_user_session(resolved_school_id, matched, access)
        edit_quota = _schedule_update_stats(matched)
        school = get_school_local(resolved_school_id)
        schedule = matched.get("schedule", create_empty_weekly_schedule())

        return jsonify(
            {
                "ok": True,
                "user": build_public_user_payload({**matched, "schedule": schedule}, include_schedule=True),
                "renewal": current_user_renewal_payload(matched),
                "editQuota": edit_quota,
                "scheduleMapping": weekly_schedule_to_mapping(schedule),
                "school": {
                    "id": school.get("id", resolved_school_id) if isinstance(school, dict) else resolved_school_id,
                    "name": school.get("name", "") if isinstance(school, dict) else "",
                    "fidEnc": school.get("fidEnc", "") if isinstance(school, dict) else "",
                    "reading_zone_groups": school.get("reading_zone_groups", []) if isinstance(school, dict) else [],
                    "plan_extract_max_hours": school.get("plan_extract_max_hours", "") if isinstance(school, dict) else "",
                },
            }
        )

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify({"ok": True})

    @app.post("/api/admin/login")
    def admin_login():
        client_ip = _admin_login_client_ip()
        retry_after = _admin_login_block_remaining(client_ip)
        if retry_after > 0:
            response, status = _json_error("登录失败次数过多，请稍后再试", 429)
            response.headers["Retry-After"] = str(retry_after)
            return response, status

        body = request.get_json(silent=True) or {}
        username = _normalize_secret(body.get("username"))
        password = str(body.get("password") or "")
        account = get_admin_account(username)
        if not account or not _admin_password_matches(password, str(account.get("passwordHash") or "")):
            retry_after = _record_admin_login_failure(client_ip)
            if retry_after > 0:
                response, status = _json_error("登录失败次数过多，请稍后再试", 429)
                response.headers["Retry-After"] = str(retry_after)
                return response, status
            return _json_error("管理员账号或密码错误", 401)

        _clear_admin_login_failures(client_ip)
        now = _beijing_iso_now()
        conn = _db_conn()
        try:
            conn.execute(
                "UPDATE admin_accounts SET last_login_at = ?, updated_at = ? WHERE username = ?",
                (now, now, account["username"]),
            )
            conn.commit()
        finally:
            conn.close()

        session["admin_authed"] = True
        session["admin_username"] = account["username"]
        session["admin_auth_fingerprint"] = _admin_session_fingerprint(account)
        session.permanent = True
        account["lastLoginAt"] = now
        return jsonify({"ok": True, "admin": admin_payload(account)})

    @app.post("/api/admin/logout")
    def admin_logout():
        session.clear()
        return jsonify({"ok": True})

    @app.get("/api/admin/me")
    def admin_me():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        account = get_admin_account(_normalize_secret(session.get("admin_username")))
        return jsonify({"ok": True, "admin": admin_payload(account)})

    @app.post("/api/admin/password-reveal-access")
    def admin_password_reveal_access():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        account = get_admin_account(_normalize_secret(session.get("admin_username")))
        password = str(body.get("password") or "")
        if not account or not _admin_password_matches(password, str(account.get("passwordHash") or "")):
            return _json_error("管理员密码错误", 401)
        session["admin_password_reveal_until"] = int(time.time()) + ADMIN_PASSWORD_REVEAL_SECONDS
        return jsonify({"ok": True, "expiresIn": ADMIN_PASSWORD_REVEAL_SECONDS})

    @app.get("/api/announcement")
    def get_announcement():
        conn = _db_conn()
        try:
            row = conn.execute(
                "SELECT content, updated_at FROM site_announcements WHERE id = 1"
            ).fetchone()
        finally:
            conn.close()
        return jsonify({
            "ok": True,
            "announcement": {
                "content": row["content"] if row else "",
                "updatedAt": row["updated_at"] if row else "",
            },
        })

    @app.put("/api/admin/announcement")
    def update_announcement():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        content = normalize_result_text((request.get_json(silent=True) or {}).get("content"), 1000)
        updated_at = _beijing_iso_now()
        conn = _db_conn()
        try:
            conn.execute(
                "INSERT INTO site_announcements (id, content, updated_at) VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET content = excluded.content, updated_at = excluded.updated_at",
                (content, updated_at),
            )
            conn.commit()
        finally:
            conn.close()
        return jsonify({"ok": True, "announcement": {"content": content, "updatedAt": updated_at}})

    @app.get("/api/admin/service-audits")
    def admin_service_audits():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        status = _normalize_secret(request.args.get("status")) or "completed"
        if status not in {"pending", "completed"}:
            return _json_error("status 只支持 pending 或 completed")
        cutoff = (_beijing_now() - timedelta(days=3)).isoformat()
        conn = _db_conn()
        try:
            conn.execute("DELETE FROM service_audits WHERE created_at < ?", (cutoff,))
            rows = conn.execute(
                """
                SELECT a.id, a.phone, a.user_id, a.school_id, a.category, a.status,
                       a.action, a.detail_json, a.created_at,
                       COALESCE(s.name, '') AS school_name,
                       COALESCE(s.conflict_group, '') AS conflict_group,
                       COALESCE(u.username, '') AS username,
                       COALESCE(u.raw_json, '{}') AS user_json
                FROM service_audits a
                LEFT JOIN schools s ON s.school_id = a.school_id
                LEFT JOIN users u ON u.school_id = a.school_id AND u.user_id = a.user_id
                WHERE a.status = ?
                ORDER BY COALESCE(NULLIF(s.conflict_group, ''), a.school_id),
                         a.school_id, a.phone, a.id DESC
                LIMIT 1000
                """,
                (status,),
            ).fetchall()
            conn.commit()
        finally:
            conn.close()
        renewal_profiles = {}
        if status == "pending" and self_service_base_url:
            for school_id in sorted({_normalize_secret(row["school_id"]) for row in rows if row["school_id"]}):
                for profile in _audit_renewal_profiles(school_id):
                    renewal_profiles[(
                        _normalize_secret(profile.get("schoolId")),
                        _normalize_secret(profile.get("userId")),
                    )] = profile
        items = []
        for row in rows:
            try:
                detail = json.loads(row["detail_json"] or "{}")
            except Exception:
                detail = {}
            renewal = renewal_profiles.get((
                _normalize_secret(row["school_id"]),
                _normalize_secret(row["user_id"]),
            ), {})
            try:
                user_data = json.loads(row["user_json"] or "{}")
            except (TypeError, ValueError):
                user_data = {}
            key_id = _normalize_secret(user_data.get("keyId") or user_data.get("key_id"))
            phone = _normalize_secret(row["phone"])
            items.append({
                "id": row["id"], "phone": phone, "keyId": key_id,
                "displayIdentity": key_id or phone, "userId": row["user_id"],
                "schoolId": row["school_id"], "category": row["category"],
                "schoolName": row["school_name"], "conflictGroup": row["conflict_group"],
                "username": row["username"],
                "purchaseChannel": renewal.get("purchaseChannel", ""),
                "currentStatus": renewal.get("currentStatus", ""),
                "status": row["status"], "action": row["action"],
                "detail": detail, "createdAt": row["created_at"],
            })
        return jsonify({"ok": True, "items": items, "retentionDays": 3})

    @app.post("/api/admin/service-audits/complete-user")
    def admin_complete_user_service_audits():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        audit_id = _safe_int(body.get("auditId"), 0)
        if not school_id or not user_id:
            return _json_error("学校 ID 和用户 ID 不能为空")
        conn = _db_conn()
        try:
            params = [school_id, user_id]
            audit_clause = ""
            if audit_id:
                audit_clause = " AND id = ?"
                params.append(audit_id)
            changed = conn.execute(
                "UPDATE service_audits SET status = 'completed' WHERE school_id = ? AND user_id = ? "
                "AND category = 'manual' AND status = 'pending'" + audit_clause,
                params,
            ).rowcount
            conn.commit()
        finally:
            conn.close()
        if not changed:
            return _json_error("该用户没有待处理上报", 404)
        return jsonify({"ok": True, "completed": changed})

    @app.post("/api/admin/service-audits/reply-user")
    def admin_reply_service_audit():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        audit_id = _safe_int(body.get("auditId"), 0)
        reply = normalize_result_text(body.get("reply"), 500)
        if not audit_id or not reply:
            return _json_error("回复内容不能为空")
        conn = _db_conn()
        try:
            row = conn.execute(
                "SELECT detail_json FROM service_audits WHERE id = ? AND category = 'manual' AND status = 'pending'",
                (audit_id,),
            ).fetchone()
            if not row:
                return _json_error("该问题已完成或不存在", 404)
            conn.execute(
                "UPDATE service_audits SET detail_json = ? WHERE id = ?",
                (append_service_message(row["detail_json"], "admin", reply), audit_id),
            )
            conn.commit()
        finally:
            conn.close()
        return jsonify({"ok": True})

    @app.get("/api/me")
    def me():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        school = get_school_local(school_id) or get_school(school_id) or {}
        return jsonify(
            {
                "ok": True,
                "user": build_public_user_payload(user),
                "renewal": current_user_renewal_payload(user),
                "editQuota": _schedule_update_stats(user),
                "grabRunStatus": build_grab_run_status(school, user, _beijing_now()),
            }
        )

    @app.get("/api/me/schedule")
    def get_my_schedule():
        school_id = _normalize_secret(request.args.get("schoolId"))
        session_school_id, user_id = current_identity()
        if not session_school_id or not user_id:
            return _json_error("未登录", 401)
        if school_id and school_id != session_school_id:
            return _json_error("schoolId 与当前登录学校不一致", 403)

        user = get_user(session_school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        school = get_school_local(session_school_id) or get_school(session_school_id) or {}

        return jsonify(
            {
                "ok": True,
                "user": build_public_user_payload(user, include_schedule=True),
                "renewal": current_user_renewal_payload(user),
                "editQuota": _schedule_update_stats(user),
                "scheduleMapping": weekly_schedule_to_mapping(user.get("schedule")),
                "statusImpact": build_status_impact(school, user, _beijing_now()),
                "school": {
                    "id": school.get("id", session_school_id),
                    "name": school.get("name", ""),
                    "fidEnc": school.get("fidEnc", ""),
                    "reading_zone_groups": school.get("reading_zone_groups", []),
                    "plan_extract_max_hours": school.get("plan_extract_max_hours", ""),
                },
            }
        )

    @app.get("/api/me/user-config")
    def get_my_user_config():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        school = get_school(school_id)
        if not user or not school:
            return _json_error("用户或学校配置不存在", 404)
        return jsonify(
            {
                "ok": True,
                "school": {
                    "id": school_id,
                    "name": school.get("name", ""),
                },
                "user": build_public_user_payload(user),
                "config": _build_user_config_payload(school, user),
                "accountQuota": _account_update_stats(user),
            }
        )

    def update_user_config(school_id: str, user_id: str, body: dict, sync_now: bool = False):
        user = get_user(school_id, user_id)
        school = get_school(school_id)
        if not user or not school:
            return _json_error("用户或学校配置不存在", 404)
        if "enabled" in body and not isinstance(body.get("enabled"), bool):
            return _json_error("enabled 必须是 true 或 false")

        if set(body) == {"enabled"}:
            enabled = body["enabled"]
            if user.get("user_top_config_enabled") is enabled:
                return jsonify({
                    "ok": True,
                    "saveMode": "noop",
                    "syncStatus": user.get("sync_status", "synced"),
                    "config": _build_user_config_payload(school, user),
                })
            user["user_top_config_enabled"] = enabled
            now_iso = _beijing_iso_now()
            user["sync_status"] = "pending"
            user["last_local_change_at"] = now_iso
            user["last_sync_error"] = ""
            user["updatedAt"] = now_iso
            user["config_version"] = now_iso
            save_user(school_id, user)
            if sync_now and current_sign_control_base_url():
                target_sync = _call_sign_control(
                    "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
                )
                if not target_sync.get("ok"):
                    return _json_error(
                        "配置开关已保存到 101，但签到服务器同步失败："
                        + str(target_sync.get("error") or "未知错误"),
                        502,
                    )
            queue_immediate_kv_sync(school_id, user_id)
            return jsonify({
                "ok": True,
                "saveMode": "updated",
                "syncStatus": user.get("sync_status", "pending"),
                "config": _build_user_config_payload(school, user),
            })

        top_config_enabled = body.get("enabled", True) is True

        endtime_text = _normalize_secret(body.get("endTime"))
        legacy_start_time_text = _normalize_secret(body.get("startTime")) if "endTime" not in body else ""
        if endtime_text and not _normalize_hms(endtime_text):
            return _json_error("用户级正式截止时间格式应为 HH:MM:SS")
        legacy_start_time = _normalize_hms(legacy_start_time_text) if legacy_start_time_text else ""
        if legacy_start_time_text and not legacy_start_time:
            return _json_error("开始时间格式应为 HH:MM:SS")
        stored_endtime = _normalize_hms(endtime_text) if endtime_text else (_shift_hms(legacy_start_time, 40) if legacy_start_time else "")
        start_time = _shift_hms(stored_endtime, -40) if stored_endtime else ""
        previous_config = user.get("user_top_config")
        mode_supplied = "mode" in body
        requested_mode = _normalize_secret(body.get("mode")).upper()
        if requested_mode and requested_mode not in {"A", "B", "C"}:
            return _json_error("策略模式只能选择 A、B 或 C")
        previous_mode = previous_config.get("mode") if isinstance(previous_config, dict) else ""
        mode_override = requested_mode if mode_supplied else _normalize_secret(previous_mode).upper()
        mode = _resolve_user_config_mode(school, stored_endtime, mode_override)
        token_date_supplied = "firstTokenDateMode" in body
        first_token_date_mode = _normalize_secret(body.get("firstTokenDateMode"))
        if first_token_date_mode and first_token_date_mode not in {"today", "submit_date"}:
            return _json_error("首次取 token 日期无效")
        previous_token_date_mode = previous_config.get("first_token_date_mode") if isinstance(previous_config, dict) else ""
        token_date_override = first_token_date_mode if token_date_supplied else _normalize_secret(previous_token_date_mode)
        submit_range, range_error = _normalize_optional_int_range(
            body.get("submitOffsetRangeMs"),
            "提交毫秒偏移数",
        )
        if range_error:
            return _json_error(range_error)
        prefetch_range, prefetch_range_error = _normalize_optional_int_range(
            body.get("preFetchTokenRangeMs"),
            "预取 token 随机范围",
        )
        if prefetch_range_error:
            return _json_error(prefetch_range_error)
        slider_lead_range, slider_lead_range_error = _normalize_optional_int_range(
            body.get("sliderLeadSecondsRangeMs"), "验证码预热毫秒范围"
        )
        if slider_lead_range_error:
            return _json_error(slider_lead_range_error)
        explicit_first_range = None
        explicit_probe_range = None
        has_explicit_mode_ranges = (
            "firstSubmitOffsetRangeMs" in body or "fastProbeStartRangeMs" in body
        )
        if has_explicit_mode_ranges:
            explicit_first_range, range_error = _normalize_optional_int_range(
                body.get("firstSubmitOffsetRangeMs"), "首枪毫秒偏移数"
            )
            if range_error:
                return _json_error(range_error)
            explicit_probe_range, range_error = _normalize_optional_int_range(
                body.get("fastProbeStartRangeMs"), "轻探测毫秒偏移数"
            )
            if range_error:
                return _json_error(range_error)

        next_config = dict(previous_config) if isinstance(previous_config, dict) else {}
        for field in (
            "mode",
            "endtime",
            "pre_fetch_token_range_ms",
            "first_submit_offset_range_ms",
            "fast_probe_start_range_ms",
            "slider_lead_seconds_range",
            "first_token_date_mode",
        ):
            next_config.pop(field, None)
        if mode_override:
            next_config["mode"] = mode_override
        if token_date_override:
            next_config["first_token_date_mode"] = token_date_override
        if stored_endtime:
            next_config["endtime"] = stored_endtime
        if submit_range is not None:
            if not has_explicit_mode_ranges:
                next_config[
                    "first_submit_offset_range_ms" if mode == "A" else "fast_probe_start_range_ms"
                ] = submit_range
        if has_explicit_mode_ranges:
            if explicit_first_range is not None:
                next_config["first_submit_offset_range_ms"] = explicit_first_range
            if explicit_probe_range is not None:
                next_config["fast_probe_start_range_ms"] = explicit_probe_range
        if prefetch_range is not None:
            next_config["pre_fetch_token_range_ms"] = prefetch_range
        elif mode == "A" and start_time:
            start_second_ms = int(start_time.rsplit(":", 1)[1]) * 1000
            next_config["pre_fetch_token_range_ms"] = [
                start_second_ms - 194,
                start_second_ms - 100,
            ]
        if slider_lead_range is not None:
            next_config["slider_lead_seconds_range"] = slider_lead_range

        current_key = json.dumps(
            {
                "enabled": user.get("user_top_config_enabled") is True,
                "config": previous_config if isinstance(previous_config, dict) else {},
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        next_key = json.dumps(
            {"enabled": top_config_enabled, "config": next_config},
            ensure_ascii=False,
            sort_keys=True,
        )
        is_same = current_key == next_key
        user["user_top_config_enabled"] = top_config_enabled
        user["user_top_config"] = next_config
        if not is_same:
            now_iso = _beijing_iso_now()
            user["sync_status"] = "pending"
            user["last_local_change_at"] = now_iso
            user["last_sync_error"] = ""
            user["updatedAt"] = now_iso
            user["config_version"] = now_iso
            save_user(school_id, user)

            if sync_now and current_sign_control_base_url():
                target_sync = _call_sign_control(
                    "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
                )
                if not target_sync.get("ok"):
                    return _json_error("配置已保存到 101，但 62 同步失败：" + str(target_sync.get("error") or "未知错误"), 502)
            queue_immediate_kv_sync(school_id, user_id)

        return jsonify(
            {
                "ok": True,
                "saveMode": "noop" if is_same else "updated",
                "syncStatus": user.get("sync_status", "synced"),
                "config": _build_user_config_payload(school, user),
            }
        )

    @app.put("/api/me/user-config")
    def update_my_user_config():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        body = request.get_json(silent=True) or {}
        if not self_service_base_url:
            return update_user_config(school_id, user_id, body)
        user = get_user(school_id, user_id) or {}
        try:
            remote = _call_self_service("PUT", "/api/internal/user-config", {
                **body, "schoolId": school_id, "userId": user_id,
                "phone": _normalize_secret(user.get("phone")),
            }, timeout=30)
        except Exception:
            app.logger.exception("user config relay failed")
            return _json_error("配置修改失败，请稍后重试", 502)
        status_code = int(remote.pop("_status_code", 200) or 200)
        return jsonify(remote), status_code

    @app.put("/api/internal/user-config")
    def internal_user_config():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id, user_id, user, identity_error = resolve_internal_user(body)
        if identity_error:
            return _json_error(identity_error, 404)
        return update_user_config(school_id, user_id, body, sync_now=True)

    @app.route("/api/admin/user-config", methods=["GET", "PUT"])
    def admin_user_config():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        if not school_id or not user_id:
            return _json_error("缺少学校 ID 或用户 ID")
        if request.method == "PUT":
            return update_user_config(
                school_id,
                user_id,
                request.get_json(silent=True) or {},
                sync_now=True,
            )
        user = get_user(school_id, user_id)
        school = get_school(school_id)
        if not user or not school:
            return _json_error("用户或学校配置不存在", 404)
        return jsonify(
            {
                "ok": True,
                "school": {"id": school_id, "name": school.get("name", "")},
                "user": build_public_user_payload(user, include_schedule=True),
                "config": _build_user_config_payload(school, user),
                "scheduleMapping": weekly_schedule_to_mapping(user.get("schedule")),
            }
        )

    @app.get("/api/admin/school-reading-zones")
    def admin_school_reading_zones():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        school = kv.get_json(f"school:{school_id}") or get_school(school_id)
        if not school:
            return _json_error("学校配置不存在", 404)
        groups = school.get("reading_zone_groups")
        return jsonify({
            "ok": True,
            "schoolId": school_id,
            "groups": groups if isinstance(groups, list) else [],
            "maxHours": _normalize_plan_extract_max_hours(school.get("plan_extract_max_hours")),
            "seatPageId": _normalize_secret(school.get("plan_extract_seat_page_id")),
            "fidEnc": _normalize_secret(school.get("fidEnc")),
        })

    @app.post("/api/admin/school/<school_id>/reading-zones/map")
    def admin_map_school_reading_zones(school_id: str):
        """Map Chaoxing reading zones directly, using Tongyi's room/list flow."""
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(school_id)
        school = get_school(school_id)
        if not isinstance(school, dict):
            return _json_error("学校配置不存在", 404)

        users = get_school_users_primary(school_id)
        try:
            room_list, fid_enc, account = fetch_admin_reading_zone_groups(school, users)
            reading_zone_groups = build_reading_zone_groups_from_rooms(room_list)
            if not reading_zone_groups:
                return _json_error("已登录超星，但没有提取到可保存的阅览区", 502)

            next_school = dict(school)
            next_school["id"] = school_id
            next_school["fidEnc"] = fid_enc or _normalize_secret(school.get("fidEnc"))
            next_school["reading_zone_groups"] = reading_zone_groups
            next_school["reading_zone_mapped_at"] = _beijing_iso_now()
            next_school["config_revision"] = int(next_school.get("config_revision") or 0) + 1
            next_school["updatedAt"] = _beijing_iso_now()
            kv_school = dict(next_school)
            kv_school.pop("server_api_key", None)
            with kv_write_lock():
                kv.put_json(f"school:{school_id}", kv_school)
                schools_snapshot = get_schools_snapshot()
                next_snapshot = [
                    kv_school
                    if isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id
                    else item
                    for item in schools_snapshot
                ]
                if not any(
                    isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id
                    for item in schools_snapshot
                ):
                    next_snapshot.append(kv_school)
                kv.put_json("meta:schools:full", next_snapshot)
                cache_school(next_school)

            zone_count = sum(
                len(group.get("zones") or [])
                for group in reading_zone_groups
                if isinstance(group, dict)
            )
            public_school = dict(next_school)
            public_school.pop("server_api_key", None)
            public_school["server_key_configured"] = bool(_normalize_secret(next_school.get("server_api_key")))
            return jsonify({
                "ok": True,
                "school": public_school,
                "mapped": {
                    "account": account,
                    "groupCount": len(reading_zone_groups),
                    "zoneCount": zone_count,
                    "fidEnc": fid_enc,
                },
            })
        except Exception as exc:
            app.logger.warning("reading zone mapping failed for school %s: %s", school_id, exc)
            return _json_error(str(exc) or "阅览区映射失败", 502)

    @app.post("/api/admin/user")
    def admin_create_user():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        phone = _normalize_secret(body.get("phone"))
        password = _normalize_password_text(body.get("password"))
        username = _normalize_secret(body.get("username"))
        remark = _normalize_secret(body.get("remark"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        if not key_id:
            return _json_error("key_id 必填")
        try:
            initial_renewal_days = max(0, int(body.get("initialRenewalDays") or 0))
        except (TypeError, ValueError):
            return _json_error("初始续费天数必须是整数", 400)
        initial_renewal_expires_on = _normalize_secret(body.get("initialRenewalExpiresOn"))
        purchase_channel = _normalize_secret(body.get("purchaseChannel"))
        top_config_enabled = body.get("userTopConfigEnabled") is True
        raw_top_config = body.get("userTopConfig") if isinstance(body.get("userTopConfig"), dict) else {}
        user_top_config = {
            "mode": _normalize_secret(raw_top_config.get("mode")).upper(),
            "first_submit_offset_range_ms": _normalize_secret(raw_top_config.get("firstSubmitOffsetRangeMs")),
            "pre_fetch_token_range_ms": _normalize_secret(raw_top_config.get("preFetchTokenRangeMs")),
            "fast_probe_start_range_ms": _normalize_secret(raw_top_config.get("fastProbeStartRangeMs")),
        }
        if user_top_config["mode"] and user_top_config["mode"] not in {"A", "B", "C"}:
            return _json_error("个性化策略模式只能是 A、B 或 C", 400)
        sign_feature_visible = body.get("signFeatureVisible") is True
        auto_sign_enabled = sign_feature_visible and body.get("autoSignEnabled") is True
        mapping = body.get("scheduleMapping")
        school = get_school(school_id)
        if not school:
            return _json_error("学校配置不存在", 404)
        if not phone or not password:
            return _json_error("手机号和密码均为必填项")
        if get_user_by_phone(school_id, phone):
            return _json_error("该手机号已存在于当前学校", 409)
        if school_key_id_in_use(school_id, key_id):
            return _json_error("该学校的 key_id 已存在", 409)
        if mapping is None:
            mapping = []
        if not isinstance(mapping, list):
            return _json_error("scheduleMapping 必须是数组")
        normalized = merge_schedule_mapping(mapping)
        seat_page_id = _normalize_secret(school.get("plan_extract_seat_page_id"))
        date_range = body.get("reservationDateRange")
        if date_range is not None:
            if not isinstance(date_range, list) or len(date_range) != 2:
                return _json_error("预约日期范围必须包含开始和结束日期")
            try:
                range_start, range_end = (date.fromisoformat(str(value)) for value in date_range)
            except (TypeError, ValueError):
                return _json_error("预约日期范围格式无效")
            if range_end < range_start:
                return _json_error("预约日期范围结束日期不能早于开始日期")
            date_range = [range_start.isoformat(), range_end.isoformat()]
            for item in normalized:
                item["reserveDateStart"], item["reserveDateEnd"] = date_range
        for item in normalized:
            raw_times = item.get("times") or []
            normalized_times = [
                _normalize_hms(str(value).replace(".", ":"))[:5]
                for value in raw_times[:2]
            ]
            if len(normalized_times) < 2 or not all(normalized_times):
                return _json_error("时间段格式应为 HH:MM-HH:MM")
            item["times"] = normalized_times
            item["seatPageId"] = _normalize_secret(item.get("seatPageId")) or seat_page_id or _normalize_secret(item.get("roomid"))
            item["fidEnc"] = _normalize_secret(item.get("fidEnc")) or _normalize_secret(school.get("fidEnc"))
        max_slot_hours = school.get("plan_extract_max_hours", "")
        for item in normalized:
            times = item.get("times") or []
            if not _normalize_secret(item.get("roomid")) or not item.get("seatid") or len(times) < 2 or not item.get("daysofweek"):
                return _json_error("每条配置都必须包含 roomid、座位号、时间段和星期")
            duration_error = _schedule_duration_error(times[0], times[1], max_slot_hours)
            if duration_error:
                return _json_error(duration_error)
        user_id = ""
        candidates = [hashlib.sha256(f"{school_id}:{key_id}".encode()).hexdigest()[:12]] if key_id else [uuid.uuid4().hex[:12] for _ in range(10)]
        for candidate in candidates:
            conn = _db_conn()
            try:
                local_duplicate = conn.execute(
                    "SELECT 1 FROM users WHERE user_id = ? LIMIT 1",
                    (candidate,),
                ).fetchone()
            finally:
                conn.close()
            if not local_duplicate:
                user_id = candidate
                break
        if not user_id:
            return _json_error("未能生成唯一用户 ID，请重试", 503)
        schedule = schedule_mapping_to_weekly_schedule(normalized) if normalized else create_empty_weekly_schedule()
        config_ok, config_warning = _validate_chaoxing_user_config(phone, password, school, schedule, allow_empty_schedule=not mapping)
        if not config_ok:
            return _json_error(f"本地服务器验证未通过：{config_warning}")
        conflicts = find_seat_conflicts(
            school_id,
            schedule,
            {"userId": user_id, "phone": phone},
            get_conflict_scope_users(school_id, school),
        ) if should_check_seat_conflicts(school) else []
        if conflicts:
            return jsonify({"ok": False, "error": build_seat_conflict_error(conflicts), "conflicts": conflicts}), 409
        now_iso = _beijing_iso_now()
        user = {
            "id": user_id,
            "schoolId": school_id,
            "phone": phone,
            "username": username,
            "password": AES_Encrypt(password),
            "remark": remark,
            "keyId": key_id,
            "status": "active",
            "sign_feature_visible": sign_feature_visible,
            "auto_sign_enabled": auto_sign_enabled,
            "ignore_seat_conflicts": body.get("ignoreSeatConflicts") is True,
            "user_top_config_enabled": top_config_enabled,
            "user_top_config": user_top_config if top_config_enabled else {},
            "schedule": schedule,
            "sync_status": "pending",
            "last_local_change_at": now_iso,
            "last_sync_error": "",
            "updatedAt": now_iso,
            "status_version": now_iso,
            "schedule_version": now_iso,
            "account_version": now_iso,
            "config_version": now_iso,
        }
        save_user(school_id, user)
        if initial_renewal_days or initial_renewal_expires_on or purchase_channel:
            renewal_conn = _db_conn()
            try:
                if initial_renewal_days:
                    renewal_extend_profile(renewal_conn, phone, service_days=initial_renewal_days, note="添加用户时设置初始续费")
                if initial_renewal_expires_on:
                    renewal_set_profile_expiry(renewal_conn, phone, initial_renewal_expires_on, note="添加用户时设置初始续费")
                if purchase_channel:
                    renewal_update_purchase_channel(renewal_conn, phone=phone, purchase_channel=purchase_channel)
                renewal_conn.commit()
            except Exception as exc:
                renewal_conn.rollback()
                return _json_error(f"用户已保存，但初始续费设置失败：{exc}", 500)
            finally:
                renewal_conn.close()
        if current_sign_control_base_url():
            try:
                target_sync = _call_sign_control(
                    "POST",
                    "/api/internal/user-sync",
                    {"schoolId": school_id, "user": user},
                )
            except Exception as exc:
                return _json_error(f"用户已保存到 101，但同步到 62 失败：{exc}", 502)
            if not target_sync.get("ok"):
                return _json_error(
                    "用户已保存到 101，但同步到 62 失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        clear_reserve_result_admin_cache()
        return jsonify({
            "ok": True,
            "user": build_public_user_payload(user, include_schedule=True),
            "warning": config_warning,
            "storage": "primary_server",
        })

    @app.put("/api/admin/user-schedule")
    def admin_user_schedule():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        mapping = body.get("scheduleMapping")
        if not school_id or not user_id:
            return _json_error("缺少学校 ID 或用户 ID")
        if not isinstance(mapping, list):
            return _json_error("scheduleMapping 必须是数组")
        user = get_user(school_id, user_id)
        school = get_school(school_id) or {}
        if not user:
            return _json_error("用户不存在", 404)
        normalized = merge_schedule_mapping(mapping)
        if mapping and not normalized:
            return _json_error("scheduleMapping 中没有有效时段")
        max_slot_hours = school.get("plan_extract_max_hours", "")
        for item in normalized:
            times = item.get("times") or []
            if not _normalize_secret(item.get("roomid")) or len(times) < 2:
                return _json_error("每条配置都必须包含 roomid、开始时间和结束时间")
            duration_error = _schedule_duration_error(times[0], times[1], max_slot_hours)
            if duration_error:
                return _json_error(duration_error)
            if not item.get("daysofweek"):
                return _json_error("每条配置都至少需要一个星期")
        next_schedule = schedule_mapping_to_weekly_schedule(normalized)
        ignore_seat_conflicts = body.get("ignoreSeatConflicts") is True
        if should_check_seat_conflicts(school) and not ignore_seat_conflicts:
            conflicts = find_seat_conflicts(
                school_id,
                next_schedule,
                {"userId": user_id, "phone": user.get("phone", "")},
                get_conflict_scope_users(school_id, school),
            )
            if conflicts:
                return jsonify({"ok": False, "error": build_seat_conflict_error(conflicts), "conflicts": conflicts}), 409
        user["schedule"] = next_schedule
        user["ignore_seat_conflicts"] = ignore_seat_conflicts
        user["sync_status"] = "pending"
        user["last_local_change_at"] = _beijing_iso_now()
        user["updatedAt"] = _beijing_iso_now()
        user["schedule_version"] = user["updatedAt"]
        save_user(school_id, user)
        if current_sign_control_base_url():
            target_sync = _call_sign_control(
                "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
            )
            if not target_sync.get("ok"):
                return _json_error(
                    "预约时间已保存到 101，但同步到 62 失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        queue_immediate_kv_sync(school_id, user_id)
        return jsonify({
            "ok": True,
            "scheduleMapping": normalized,
            "syncStatus": "pending",
            "kvSync": "queued",
        })

    @app.post("/api/admin/user-status")
    def admin_user_status():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        if not school_id or not (key_id or user_id):
            return _json_error("缺少学校 ID 和用户标识")
        if key_id:
            conn = _db_conn()
            try:
                matches = [
                    candidate for candidate in repo_list_users_by_school(conn, school_id)
                    if _normalize_secret(candidate.get("keyId") or candidate.get("key_id")) == key_id
                ]
            finally:
                conn.close()
            if len(matches) > 1:
                return _json_error("该学校的唯一标识重复，无法确认用户", 409)
            user = matches[0] if matches else None
            if user:
                user_id = _normalize_secret(user.get("id") or user.get("userId"))
        else:
            user = get_user(school_id, user_id)
        if not user:
            return _json_error("主服务器找不到该用户", 404)
        next_status = _normalize_secret(body.get("status")).lower() or "paused"
        if next_status not in {"active", "paused"}:
            return _json_error("status 只支持 active 或 paused")
        pause_until = ""
        pause_days = None
        if next_status == "paused" and body.get("days") not in (None, ""):
            try:
                pause_days = int(body.get("days"))
            except (TypeError, ValueError):
                return _json_error("暂停天数必须是 1 到 365 的整数")
            if str(body.get("days")).strip() != str(pause_days) or pause_days < 1 or pause_days > 365:
                return _json_error("暂停天数必须是 1 到 365 的整数")
            pause_until = (_beijing_now() + timedelta(days=pause_days)).isoformat()

        now_iso = _beijing_iso_now()
        user["status"] = next_status
        user["last_paused_at" if next_status == "paused" else "last_resumed_at"] = now_iso
        if next_status == "paused" and pause_until:
            user["pause_until"] = pause_until
            user["pause_days"] = pause_days
        else:
            user.pop("pause_until", None)
            user.pop("pause_days", None)
        for marker_key in (
            RENEWAL_AUTO_PAUSED_FLAG,
            RENEWAL_AUTO_PAUSED_ON_FIELD,
            RENEWAL_AUTO_PAUSED_EXPIRES_FIELD,
        ):
            user.pop(marker_key, None)
        user["sync_status"] = "pending"
        user["last_local_change_at"] = now_iso
        user["last_sync_error"] = ""
        user["updatedAt"] = now_iso
        user["status_version"] = now_iso
        save_user(school_id, user)
        if current_sign_control_base_url():
            try:
                target_sync = _call_sign_control(
                    "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
                )
            except Exception as exc:
                return _json_error(f"状态已保存到 101，但同步到 62 失败：{exc}", 502)
            if not target_sync.get("ok"):
                return _json_error(
                    "状态已保存到 101，但同步到 62 失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        queue_immediate_kv_sync(school_id, user_id)
        renewal_settle_result = settle_user_pause_after_resume(user) if next_status == "active" else None
        clear_reserve_result_admin_cache()
        return jsonify(
            {
                "ok": True,
                "status": next_status,
                "pauseDays": pause_days,
                "pauseUntil": pause_until,
                "syncStatus": "pending",
                "renewalSettle": renewal_settle_result,
            }
        )

    @app.delete("/api/admin/user")
    def admin_delete_user():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)

        phone = _normalize_secret(user.get("phone"))
        conn = _db_conn()
        try:
            renewal_scan_due_profiles(conn, day_key=_beijing_today_key())
            if phone:
                renewal_end_profile_for_deleted_user(conn, phone, _beijing_today_key())
            repo_purge_user_data(conn, school_id, user_id, phone)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            return _json_error(f"删除未完成；101 已回滚保留，请重试：{exc}", 502)
        finally:
            conn.close()

        try:
            sign_deleted = _delete_remote_user_or_raise(school_id, user_id)
        except Exception as exc:
            app.logger.warning("remote sign-user cleanup failed after local deletion: %s %s: %s", school_id, user_id, exc)
            sign_deleted = {"ok": False, "error": str(exc)}

        clear_reserve_result_admin_cache()
        response = jsonify(
            {
                "ok": True,
                "deleted": {"schoolId": school_id, "userId": user_id},
                "sign": sign_deleted,
            }
        )
        return response

    @app.get("/api/me/sign-control")
    def get_my_sign_control():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        try:
            if current_sign_control_base_url():
                data = _call_sign_control(
                    "GET",
                    f"/api/internal/sign-control?schoolId={school_id}&userId={user_id}",
                )
            else:
                data = _sign_user_control_status(school_id, user_id)
        except Exception as exc:
            return _json_error(f"读取定时签到设置失败：{exc}", 502)
        status = 200 if data.get("ok") else 400
        return jsonify(data), status

    @app.put("/api/me/sign-control")
    def update_my_sign_control():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        body = request.get_json(silent=True) or {}
        if not isinstance(body.get("enabled"), bool):
            return _json_error("enabled 必须明确为 true 或 false")
        enabled = body.get("enabled") is True
        payload = {
            "schoolId": school_id, "userId": user_id, "enabled": enabled,
            "changeSource": "user_self_service",
        }
        try:
            data = (
                _call_sign_control("PUT", "/api/internal/sign-control", payload)
                if current_sign_control_base_url()
                else _set_sign_user_auto(school_id, user_id, enabled, "user_self_service")
            )
        except Exception as exc:
            return _json_error(f"更新定时签到设置失败：{exc}", 502)
        if data.get("ok"):
            try:
                _persist_sign_preferences(
                    school_id, user_id, auto_enabled=enabled,
                    control_version=data.get("signControlVersion"),
                )
            except Exception as exc:
                return _json_error(f"签到服务器已更新，但101主库保存失败：{exc}", 502)
        status = 200 if data.get("ok") else 400
        return jsonify(data), status

    @app.post("/api/me/sign-now")
    def sign_now_for_me():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        try:
            data = (
                _call_sign_control(
                    "POST",
                    "/api/internal/sign-control/sign-now",
                    {"schoolId": school_id, "userId": user_id},
                    timeout=120,
                )
                if current_sign_control_base_url()
                else _sign_now_for_user(school_id, user_id)
            )
        except Exception as exc:
            return _json_error(f"手动签到失败：{exc}", 502)
        return jsonify(data), 200 if data.get("ok") else 400

    @app.get("/api/admin/sign-feature-dashboard")
    def admin_sign_feature_dashboard():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        try:
            data = (
                _call_sign_control("GET", "/api/internal/sign-feature-dashboard")
                if current_sign_control_base_url()
                else _sign_feature_visibility_dashboard()
            )
        except Exception as exc:
            return _json_error(f"读取自动签到显示控制失败：{exc}", 502)
        return jsonify(data), 200 if data.get("ok") else 400

    @app.put("/api/admin/sign-feature-school")
    def admin_sign_feature_school():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")
        payload = {
            "schoolId": school_id, "visible": body.get("visible") is True,
            "changeSource": "admin_school_control",
        }
        try:
            data = (
                _call_sign_control("PUT", "/api/internal/sign-feature-school", payload)
                if current_sign_control_base_url()
                else _set_sign_school_feature_visible(
                    school_id, payload["visible"], "admin_school_control"
                )
            )
        except Exception as exc:
            return _json_error(f"更新学校显示控制失败：{exc}", 502)
        return jsonify(data), 200 if data.get("ok") else 404

    @app.put("/api/admin/sign-feature-user")
    def admin_sign_feature_user():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        override = _normalize_secret(body.get("override"))
        if override == "inherit":
            override = ""
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        payload = {
            "schoolId": school_id, "userId": user_id, "override": override,
            "changeSource": "admin_user_control",
        }
        try:
            data = (
                _call_sign_control("PUT", "/api/internal/sign-feature-user", payload)
                if current_sign_control_base_url()
                else _set_sign_user_feature_visible(
                    school_id, user_id, override, "admin_user_control"
                )
            )
        except Exception as exc:
            return _json_error(f"更新用户显示控制失败：{exc}", 502)
        if data.get("ok"):
            try:
                _persist_sign_preferences(
                    school_id, user_id, feature_visible=data.get("featureVisible")
                    if isinstance(data.get("featureVisible"), bool)
                    else override == "show",
                    feature_override=override,
                    auto_enabled=data.get("autoEnabled")
                    if isinstance(data.get("autoEnabled"), bool) else None,
                    control_version=data.get("signControlVersion"),
                )
            except Exception as exc:
                return _json_error(f"签到服务器已更新，但101主库保存失败：{exc}", 502)
        return jsonify(data), 200 if data.get("ok") else 404

    def school_key_id_in_use(school_id: str, key_id: str, exclude_user_id: str = "") -> bool:
        conn = _db_conn()
        try:
            return conn.execute(
                """
                SELECT 1 FROM users
                WHERE school_id = ? AND user_id != ?
                  AND COALESCE(NULLIF(TRIM(json_extract(raw_json, '$.keyId')), ''),
                               TRIM(json_extract(raw_json, '$.key_id'))) = ?
                LIMIT 1
                """,
                (school_id, exclude_user_id, key_id),
            ).fetchone() is not None
        finally:
            conn.close()

    def update_user_account(
        school_id: str,
        user_id: str,
        body: dict,
        *,
        clear_login_session: bool = False,
        allow_existing_phone: bool = False,
    ):
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)

        phone = _normalize_secret(body.get("phone"))
        password = _normalize_password_text(body.get("password"))
        if not phone or not password:
            return _json_error("新手机号和新密码不能为空")

        old_phone = _normalize_secret(user.get("phone"))
        school = get_school(school_id)
        now = _beijing_now()
        blocked_until = account_change_blocked_until(school, now)
        if phone != old_phone and blocked_until:
            return _json_error(
                f"本校截止时间前 25 分钟内不能修改手机号，请在 {blocked_until:%H:%M:%S} 后重试",
                403,
            )

        quota = _account_update_stats(user)
        if quota["remaining"] <= 0:
            return jsonify(
                {
                    "ok": False,
                    "error": "本周账号资料修改次数已用完，请下周再试",
                    "accountQuota": quota,
                }
            ), 403

        if not allow_existing_phone:
            phone_matches = find_users_by_phone_across_schools(phone)
            if any(
                _normalize_secret(item.get("schoolId")) != school_id
                or _normalize_secret((item.get("user") or {}).get("id")) != user_id
                for item in phone_matches
            ):
                return _json_error("该手机号已被系统中的其他用户使用，请更换手机号", 409)

        login_ok, login_error = _validate_chaoxing_credentials(phone, password)
        account_warning = ""
        if not login_ok and login_error == "真实选座页没有返回页面 token":
            account_warning = "此账号可能存在未绑定单位的问题"
        elif not login_ok:
            return _json_error(f"超星登录校验未通过：{login_error}")

        current_key_id = _normalize_secret(user.get("keyId") or user.get("key_id"))
        key_id = (
            _normalize_secret(body.get("keyId") or body.get("key_id"))
            if "keyId" in body or "key_id" in body else current_key_id
        )
        is_same = (
            old_phone == phone and key_id == current_key_id
            and _password_matches(password, str(user.get("password") or ""))
        )
        if is_same:
            retry_old_phone = _normalize_secret(body.get("oldPhone"))
            if retry_old_phone and retry_old_phone != phone and current_sign_control_base_url():
                target_sync = _call_sign_control(
                    "POST",
                    "/api/internal/user-sync",
                    {"schoolId": school_id, "user": user},
                )
                if not target_sync.get("ok"):
                    return _json_error(
                        "101 已是新账号，但补推 62 失败："
                        + str(target_sync.get("error") or "未知错误"),
                        502,
                    )
                queue_immediate_kv_sync(school_id, user_id)
                return jsonify({
                    "ok": True,
                    "saveMode": "recovered",
                    "warning": account_warning,
                    "accountQuota": quota,
                    "targetSync": target_sync,
                    "syncStatus": "pending",
                    "kvSync": "queued",
                })
            return jsonify(
                {
                    "ok": True,
                    "saveMode": "noop",
                    "warning": account_warning,
                    "accountQuota": quota,
                }
            )

        legacy_handoff = None
        if phone != old_phone:
            old_password_cipher = _normalize_secret(user.get("password"))
            reserve_offset = resolve_school_reserve_day_offset(school)
            grab_date = legacy_handoff_cycle_date(school, now)
            if reserve_offset > 0 and old_phone and old_password_cipher:
                sign_target_server_id = _effective_sign_target_server_id()
                if not sign_target_server_id:
                    return _json_error(
                        "签到目标服务器配置不完整，为避免旧账号交接失效，本次未更换账号",
                        503,
                    )
                reserve_date = (
                    grab_date + timedelta(days=reserve_offset)
                    if grab_date
                    else now.date()
                )
                legacy_handoff = {
                    "signServerId": sign_target_server_id,
                    "schoolId": school_id,
                    "userId": user_id,
                    "oldPhone": old_phone,
                    "oldPasswordCipher": old_password_cipher,
                    "collectFromDate": (
                        (grab_date + timedelta(days=1)).isoformat()
                        if grab_date
                        else (reserve_date + timedelta(days=1)).isoformat()
                    ),
                    "reserveDate": reserve_date.isoformat(),
                    "createdAt": now.isoformat(),
                    "expiresAt": datetime.combine(
                        reserve_date, datetime.max.time(), tzinfo=BEIJING_TZ
                    ).isoformat(),
                    "bindPendingOnly": not bool(grab_date),
                }

        now_iso = now.isoformat()
        user["phone"] = phone
        user["password"] = AES_Encrypt(password)
        if key_id != current_key_id:
            user["keyId"] = key_id
        user["accountUpdateCount"] = quota["used"] + 1
        user["accountUpdateWeekKey"] = quota["weekKey"]
        user["preserveRenewalRecordOnAccountChange"] = True
        user["renewalRecordPhone"] = _normalize_secret(
            user.get("renewalRecordPhone")
        ) or old_phone
        user["sync_status"] = "pending"
        user["last_local_change_at"] = now_iso
        user["last_sync_error"] = ""
        user["updatedAt"] = now_iso
        user["account_version"] = now_iso
        save_user(school_id, user)
        clear_reserve_result_admin_cache()
        conn = _db_conn()
        try:
            renewal_migration = renewal_reconcile_profile_phone_changes(conn)
            conn.commit()
        finally:
            conn.close()
        next_quota = _account_update_stats(user)
        target_sync = None
        if legacy_handoff and _sign_runtime_status().get("enabled"):
            _save_legacy_sign_handoff(legacy_handoff)
        if current_sign_control_base_url():
            target_sync = _call_sign_control(
                "POST",
                "/api/internal/user-sync",
                {"schoolId": school_id, "user": user, "legacySignHandoff": legacy_handoff},
            )
            if not target_sync.get("ok"):
                return _json_error(
                    "账号已更新，但目标服务器同步失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        queue_immediate_kv_sync(school_id, user_id)
        if clear_login_session:
            session.clear()
        return jsonify(
            {
                "ok": True,
                "saveMode": "updated",
                "warning": account_warning,
                "loggedOut": True,
                "accountQuota": next_quota,
                "renewalMigration": renewal_migration,
                "targetSync": target_sync,
                "legacySignHandoffCreated": legacy_handoff is not None,
                "syncStatus": "pending",
                "kvSync": "queued",
            }
        )

    @app.put("/api/me/account")
    def update_my_account():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        body = request.get_json(silent=True) or {}
        phone = _normalize_secret(body.get("phone"))
        password = _normalize_password_text(body.get("password"))
        if not phone or not password:
            return _json_error("新手机号和新密码不能为空")
        phone_matches = find_users_by_phone_across_schools(phone)
        if any(
            _normalize_secret(item.get("schoolId")) != school_id
            or _normalize_secret((item.get("user") or {}).get("id")) != user_id
            for item in phone_matches
        ):
            return _json_error("该手机号已被系统中的其他用户使用，请更换手机号", 409)
        if "keyId" in body or "key_id" in body:
            key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
            current_key_id = _normalize_secret(user.get("keyId") or user.get("key_id"))
            if not key_id:
                return _json_error("key_id 必填")
            if current_key_id and key_id != current_key_id:
                return _json_error("修改已有 key_id 请联系管理员", 403)
            if not current_key_id and school_key_id_in_use(school_id, key_id, user_id):
                return _json_error("该学校的 key_id 已存在", 409)
        old_phone = _normalize_secret(user.get("phone"))
        result = update_user_account(school_id, user_id, body)
        response, status_code = result if isinstance(result, tuple) else (result, 200)
        remote = response.get_json(silent=True) or {}
        if not remote.get("ok"):
            return response, status_code
        add_service_audit(
            school_id, user_id, old_phone, "automatic", "更换账号或密码",
            {"oldPhone": old_phone, "newPhone": phone},
        )
        session.clear()
        refreshed_user = get_user(school_id, user_id)
        if (
            not refreshed_user
            or _normalize_secret(refreshed_user.get("phone")) != phone
            or not _password_matches(password, str(refreshed_user.get("password") or ""))
        ):
            return _json_error("账号已更换，但新账号自动登录失败，请使用新账号手动登录", 502)
        access = None
        if self_service_base_url:
            try:
                access = _remote_user_access(school_id, refreshed_user)
            except Exception:
                app.logger.exception("new account automatic login access check failed")
                return _json_error("账号已更换，但新账号自动登录失败，请使用新账号手动登录", 502)
            if not access.get("ok") or not access.get("allowed"):
                return _json_error(
                    str(access.get("message") or access.get("error") or "账号已更换，但新账号暂时无法登录"),
                    403,
                )
        elif user_renewal_expired(refreshed_user):
            return _json_error("账号已过期，请联系管理员续费", 403)
        establish_user_session(school_id, refreshed_user, access)
        return jsonify(
            {
                "ok": True,
                "loggedOut": False,
                "autoLoggedIn": True,
                "phone": phone,
                "user": build_public_user_payload(refreshed_user),
                "saveMode": remote.get("saveMode") or "updated",
            }
        )

    @app.route("/api/admin/user-account", methods=["GET", "PUT"])
    def admin_user_account():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if request.method == "GET":
            school_id = _normalize_secret(request.args.get("schoolId"))
            user_id = _normalize_secret(request.args.get("userId"))
            if not school_id or not user_id:
                return _json_error("缺少学校 ID 或用户 ID")
            user = get_user(school_id, user_id)
            if not user:
                return _json_error("用户不存在", 404)
            reveal_password = _normalize_secret(request.args.get("revealPassword")).lower() in {
                "1", "true", "yes", "on"
            }
            if reveal_password:
                if int(session.get("admin_password_reveal_until") or 0) < int(time.time()):
                    session.pop("admin_password_reveal_until", None)
                    return _json_error("请重新输入管理员密码", 403)
                stored_password = str(user.get("password") or "")
                try:
                    plaintext = AES_Decrypt(stored_password) if stored_password else ""
                except Exception:
                    plaintext = stored_password
                app.logger.warning(
                    "admin password reveal: admin=%s school=%s user=%s ip=%s",
                    _normalize_secret(session.get("admin_username")),
                    school_id,
                    user_id,
                    _admin_login_client_ip(),
                )
                response = jsonify({"ok": True, "plaintext": plaintext})
                response.headers["Cache-Control"] = "no-store, private"
                response.headers["Pragma"] = "no-cache"
                return response
            response = jsonify({
                "ok": True,
                "phone": _normalize_secret(user.get("phone")),
                "displayPhone": _normalize_secret(user.get("phone")),
                "keyId": _normalize_secret(user.get("keyId") or user.get("key_id")),
                "displayIdentity": (
                    _normalize_secret(user.get("keyId") or user.get("key_id"))
                    or _normalize_secret(user.get("phone"))
                ),
                "password": "",
                "hasPassword": bool(user.get("password")),
            })
            response.headers["Cache-Control"] = "no-store"
            return response
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("缺少学校 ID 或用户 ID")
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        phone = _normalize_secret(body.get("phone")) or _normalize_secret(user.get("phone"))
        current_key_id = _normalize_secret(user.get("keyId") or user.get("key_id"))
        key_id_present = "keyId" in body or "key_id" in body
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id")) if key_id_present else current_key_id
        if key_id_present and not key_id:
            return _json_error("key_id 必填")
        if key_id != current_key_id and school_key_id_in_use(school_id, key_id, user_id):
            return _json_error("该学校的 key_id 已存在", 409)
        password = _normalize_password_text(body.get("password"))
        if not password:
            if phone != _normalize_secret(user.get("phone")):
                return _json_error("更换手机号时必须填写新密码")
            if key_id != current_key_id:
                now_iso = _beijing_iso_now()
                user["keyId"] = key_id
                user["updatedAt"] = now_iso
                user["account_version"] = now_iso
                user["sync_status"] = "pending"
                user["last_local_change_at"] = now_iso
                user["last_sync_error"] = ""
                save_user(school_id, user)
                if current_sign_control_base_url():
                    target_sync = _call_sign_control(
                        "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
                    )
                    if not target_sync.get("ok"):
                        return _json_error(
                            "key_id 已保存在主服务器，但同步到执行节点失败："
                            + str(target_sync.get("error") or "未知错误"),
                            502,
                        )
                queue_immediate_kv_sync(school_id, user_id)
                clear_reserve_result_admin_cache()
                return jsonify({"ok": True, "saveMode": "updated", "keyId": key_id})
            return jsonify({"ok": True, "saveMode": "noop", "hasPassword": bool(user.get("password"))})
        return update_user_account(
            school_id,
            user_id,
            {**body, "phone": phone, "password": password},
            allow_existing_phone=True,
        )

    @app.put("/api/admin/user-profile")
    def admin_update_user_profile():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if not isinstance(body.get("ignoreSeatConflicts"), bool):
            return _json_error("ignoreSeatConflicts 必须是 true 或 false")
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        user["username"] = _normalize_secret(body.get("username"))
        user["remark"] = _normalize_secret(body.get("remark"))
        user["ignore_seat_conflicts"] = body["ignoreSeatConflicts"]
        now_iso = _beijing_iso_now()
        user["updatedAt"] = now_iso
        user["config_version"] = now_iso
        user["sync_status"] = "pending"
        user["last_local_change_at"] = now_iso
        user["last_sync_error"] = ""
        save_user(school_id, user)
        if current_sign_control_base_url():
            try:
                target_sync = _call_sign_control(
                    "POST", "/api/internal/user-sync", {"schoolId": school_id, "user": user}
                )
            except Exception as exc:
                return _json_error(f"资料已保存，但签到服务器同步失败：{exc}", 502)
            if not target_sync.get("ok"):
                return _json_error(
                    "资料已保存，但签到服务器同步失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        queue_immediate_kv_sync(school_id, user_id)
        return jsonify({"ok": True, "user": build_public_user_payload(user)})

    @app.post("/api/admin/user-migrate")
    def admin_migrate_user():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        source_school_id = _normalize_secret(body.get("schoolId"))
        target_school_id = _normalize_secret(body.get("targetSchoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not source_school_id or not target_school_id or not user_id:
            return _json_error("schoolId、targetSchoolId、userId 必填")
        target_school = get_school(target_school_id)
        if not target_school:
            return _json_error("目标学校不存在", 404)
        if source_school_id == target_school_id:
            return jsonify({"ok": True, "saveMode": "noop", "schoolId": source_school_id})

        conn = _db_conn()
        try:
            source_user = repo_get_user(conn, source_school_id, user_id)
            target_user = repo_get_user(conn, target_school_id, user_id)
        finally:
            conn.close()

        already_migrated = source_user is None and target_user is not None
        if already_migrated:
            user = target_user
        else:
            user = source_user or kv.get_json(f"school:{source_school_id}:user:{user_id}")
            if not isinstance(user, dict):
                return _json_error("源学校中未找到该用户", 404)

        ignore_conflicts = body.get("ignoreSeatConflicts")
        if ignore_conflicts is not None and not isinstance(ignore_conflicts, bool):
            return _json_error("ignoreSeatConflicts 必须是 true 或 false")
        if isinstance(ignore_conflicts, bool) and not already_migrated:
            user["ignore_seat_conflicts"] = ignore_conflicts
        if not already_migrated:
            duplicate = get_user_by_phone(target_school_id, _normalize_secret(user.get("phone")))
            if duplicate and _normalize_secret(duplicate.get("id")) != user_id:
                return _json_error("目标学校已存在相同手机号的用户", 409)
            key_id = _normalize_secret(user.get("keyId") or user.get("key_id"))
            if key_id and school_key_id_in_use(target_school_id, key_id, user_id):
                return _json_error("目标学校已存在相同 key_id 的用户", 409)
            if not user_ignores_seat_conflicts(user) and should_check_seat_conflicts(target_school):
                conflicts = find_seat_conflicts(
                    target_school_id,
                    user.get("schedule") or create_empty_weekly_schedule(),
                    {"userId": user_id, "phone": user.get("phone", "")},
                    get_conflict_scope_users(target_school_id, target_school),
                )
                if conflicts:
                    return jsonify({"ok": False, "error": build_seat_conflict_error(conflicts), "conflicts": conflicts}), 409

            now_iso = _beijing_iso_now()
            user["schoolId"] = target_school_id
            user["updatedAt"] = now_iso
            user["config_version"] = now_iso
            user["sync_status"] = "pending"
            user["last_local_change_at"] = now_iso
            user["last_sync_error"] = ""
            save_user(target_school_id, user)

        try:
            source_kv_result = delete_user_from_kv(source_school_id, user_id, allow_read_only=True)
        except Exception as exc:
            queue_immediate_kv_sync(target_school_id, user_id)
            app.logger.exception("user migration source KV cleanup failed: %s %s", source_school_id, user_id)
            return _json_error(f"用户已移至目标学校，但旧学校 KV 清理失败。可以重试迁移：{exc}", 502)
        update_paused_user_index(source_school_id, user_id)
        if normalize_user_status(user.get("status"), "active") == "paused":
            update_paused_user_index(target_school_id, user_id, _normalize_secret(user.get("pause_until")))
        queue_immediate_kv_sync(target_school_id, user_id)
        if current_sign_control_base_url():
            try:
                target_sync = _call_sign_control(
                    "POST",
                    "/api/internal/user-sync",
                    {"schoolId": target_school_id, "sourceSchoolId": source_school_id, "user": user},
                )
            except Exception as exc:
                clear_reserve_result_admin_cache()
                return _json_error(f"用户已移校，但签到服务器同步失败。可以重试迁移：{exc}", 502)
            if not target_sync.get("ok"):
                clear_reserve_result_admin_cache()
                return _json_error(
                    "用户已移校，但签到服务器同步失败。可以重试迁移："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
        clear_reserve_result_admin_cache()
        return jsonify({
            "ok": True,
            "sourceSchoolId": source_school_id,
            "schoolId": target_school_id,
            "userId": user_id,
            "sourceKv": source_kv_result,
            "syncStatus": "pending",
            "kvSync": "queued",
        })

    @app.put("/api/internal/user-account-change")
    def internal_user_account_change():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        old_phone = _normalize_secret(body.get("oldPhone"))
        phone = _normalize_secret(body.get("phone"))
        password = _normalize_password_text(body.get("password"))
        if not old_phone or not phone or not password:
            return _json_error("旧手机号、新手机号和新密码不能为空")

        matches = find_users_by_phone_across_schools(old_phone)
        if school_id:
            matches = [item for item in matches if _normalize_secret(item.get("schoolId")) == school_id]
        if user_id:
            matches = [
                item for item in matches
                if _normalize_secret((item.get("user") or {}).get("id")) == user_id
            ]
        if not matches and school_id and user_id:
            retry_user = get_user(school_id, user_id)
            if retry_user and _normalize_secret(retry_user.get("phone")) == phone:
                matches = [{"schoolId": school_id, "user": retry_user}]
        if not matches:
            return _json_error("未查到当前手机号对应的用户", 404)
        if len(matches) > 1:
            return _json_error("查到多个手机号相同的用户，无法确定修改对象", 409)

        matched = matches[0]
        matched_school_id = _normalize_secret(matched.get("schoolId"))
        matched_user_id = _normalize_secret((matched.get("user") or {}).get("id"))
        return update_user_account(
            matched_school_id,
            matched_user_id,
            {"oldPhone": old_phone, "phone": phone, "password": password},
        )

    @app.post("/api/internal/user-access")
    def internal_user_access():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        phone = _normalize_secret(body.get("phone"))
        if not school_id or not user_id or not phone:
            return _json_error("schoolId、userId、phone 必填")
        user = get_user(school_id, user_id)
        if not user or _normalize_secret(user.get("phone")) != phone:
            return _json_error("101 未找到对应用户", 404)
        conn = open_repo()
        try:
            profile = renewal_get_profile(conn, phone)
        finally:
            conn.close()
        expires_on = _normalize_secret((profile or {}).get("expiresOn"))
        pause_covered = False
        try:
            overdue_days = (_beijing_now().date() - datetime.fromisoformat(expires_on[:10]).date()).days
            pause_covered = renewal_expiry_covered_by_pause(user, profile, overdue_days)
        except ValueError:
            pass
        allowed = not user_renewal_expired(user)
        return jsonify(
            {
                "ok": True,
                "allowed": allowed,
                "reason": "valid_or_pause_covered" if allowed else "expired",
                "message": "" if allowed else "账号已过期，请联系管理员续费",
                "expiresOn": expires_on,
                "pauseCovered": pause_covered,
            }
        )

    def update_user_status(session_school_id: str, user_id: str, body: dict):
        def sync_user_to_sign_control(user_record: dict):
            if not current_sign_control_base_url():
                return None
            try:
                target_sync = _call_sign_control(
                    "POST",
                    "/api/internal/user-sync",
                    {"schoolId": session_school_id, "user": user_record},
                )
            except Exception as exc:
                return _json_error(f"状态已保存到 101，但同步到 62 失败：{exc}", 502)
            if not target_sync.get("ok"):
                return _json_error(
                    "状态已保存到 101，但同步到 62 失败："
                    + str(target_sync.get("error") or "未知错误"),
                    502,
                )
            return None

        next_status = normalize_user_status(body.get("status"), "")
        if next_status not in {"active", "paused"}:
            return _json_error("status 只支持 active 或 paused")

        user = get_user(session_school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        impact_school = get_school_local(session_school_id) or get_school(session_school_id) or {}

        pause_days = None
        pause_until = ""
        has_pause_days = next_status == "paused" and body.get("days") not in (None, "")
        if has_pause_days:
            try:
                pause_days = int(body.get("days"))
            except (TypeError, ValueError):
                return _json_error("暂停天数必须是 1 到 365 的整数")
            if str(body.get("days")).strip() != str(pause_days) or pause_days < 1 or pause_days > 365:
                return _json_error("暂停天数必须是 1 到 365 的整数")
            pause_until = (_beijing_now() + timedelta(days=pause_days)).isoformat()

        current_status = normalize_user_status(user.get("status"), "active")
        pause_config_unchanged = (
            next_status != "paused"
            or (not has_pause_days and not _normalize_secret(user.get("pause_until")))
        )
        if next_status == current_status and pause_config_unchanged:
            sync_error = sync_user_to_sign_control(user)
            if sync_error:
                return sync_error
            return jsonify(
                {
                    "ok": True,
                    "updatedAt": user.get("updatedAt", ""),
                    "saveMode": "noop",
                    "syncStatus": user.get("sync_status", "synced"),
                    "user": build_public_user_payload(user, include_schedule=True),
                    "statusImpact": build_status_impact(impact_school, user, _beijing_now()),
                }
            )

        if next_status == "active":
            try:
                conn = open_repo()
                try:
                    renewal_profile = renewal_get_profile(conn, str(user.get("phone") or ""))
                finally:
                    conn.close()
            except Exception:
                renewal_profile = None
            if user_self_start_blocked(renewal_profile, user):
                return _json_error("账号已过期，且连续暂停天数少于已过期天数，请联系管理员启动", 403)

            school = get_school(session_school_id)
            conflicts = []
            if should_check_seat_conflicts(school) and not user_ignores_seat_conflicts(user):
                school_users = get_conflict_scope_users(session_school_id, school)
                conflicts = find_seat_conflicts(
                    session_school_id,
                    user.get("schedule") or create_empty_weekly_schedule(),
                    {"userId": user_id, "phone": user.get("phone", "")},
                    school_users,
                )
            if conflicts:
                return jsonify(
                    {
                        "ok": False,
                        "error": build_seat_conflict_error(conflicts),
                        "conflicts": conflicts,
                    }
                ), 409

        now_iso = _beijing_iso_now()
        user["status"] = next_status
        if next_status != current_status:
            user["last_paused_at" if next_status == "paused" else "last_resumed_at"] = now_iso
        if next_status == "paused" and pause_until:
            user["pause_until"] = pause_until
            user["pause_days"] = pause_days
        else:
            user.pop("pause_until", None)
            user.pop("pause_days", None)
        if next_status == "active" or current_status == "active":
            for marker_key in (
                RENEWAL_AUTO_PAUSED_FLAG,
                RENEWAL_AUTO_PAUSED_ON_FIELD,
                RENEWAL_AUTO_PAUSED_EXPIRES_FIELD,
            ):
                user.pop(marker_key, None)
        user["sync_status"] = "pending"
        user["last_local_change_at"] = now_iso
        user["last_sync_error"] = ""
        user["updatedAt"] = now_iso
        user["status_version"] = now_iso
        save_user(session_school_id, user)
        sync_error = sync_user_to_sign_control(user)
        if sync_error:
            return sync_error
        queue_immediate_kv_sync(session_school_id, user_id)
        renewal_settle_result = None
        if next_status == "active":
            renewal_settle_result = settle_user_pause_after_resume(user)

        return jsonify(
            {
                "ok": True,
                "updatedAt": user["updatedAt"],
                "saveMode": "updated",
                "syncStatus": "pending",
                "user": build_public_user_payload(user, include_schedule=True),
                "statusImpact": build_status_impact(impact_school, user, _beijing_now()),
                "renewalSettle": renewal_settle_result,
            }
        )

    @app.post("/api/me/status")
    def update_my_status():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        body = request.get_json(silent=True) or {}
        requested_school_id = _normalize_secret(body.get("schoolId") or request.args.get("schoolId"))
        if requested_school_id and requested_school_id != school_id:
            return _json_error("schoolId 与当前登录学校不一致", 403)
        if not self_service_base_url:
            return update_user_status(school_id, user_id, body)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        before_status = normalize_user_status(user.get("status"), "active")
        try:
            remote = _call_self_service(
                "POST",
                "/api/internal/user-status",
                {
                    **body,
                    "schoolId": school_id,
                    "userId": user_id,
                    "phone": _normalize_secret(user.get("phone")),
                },
                timeout=30,
            )
        except Exception:
            app.logger.exception("status service relay failed")
            return _json_error("暂停或启动请求失败，请稍后重试", 502)
        status_code = int(remote.pop("_status_code", 200) or 200)
        settle = remote.get("renewalSettle") or {}
        settled_expires_on = _normalize_secret(settle.get("expiresOn"))
        if remote.get("ok") and settled_expires_on:
            session["renewal_expires_on"] = settled_expires_on
            session["renewal_pause_covered"] = False
        if remote.get("ok"):
            remote_user = remote.get("user") or {}
            local_user = {**user, "status": normalize_user_status(remote_user.get("status"), before_status)}
            local_user["updatedAt"] = remote_user.get("updatedAt") or user.get("updatedAt", "")
            for remote_key, local_key in (
                ("pauseUntil", "pause_until"),
                ("pauseDays", "pause_days"),
                ("lastPausedAt", "last_paused_at"),
                ("lastResumedAt", "last_resumed_at"),
            ):
                if remote_user.get(remote_key) not in (None, ""):
                    local_user[local_key] = remote_user[remote_key]
                else:
                    local_user.pop(local_key, None)
            # A writable/source server must remain pending until sync_push has
            # written and verified KV. Read-only replicas cache the source reply.
            cache_user(school_id, local_user, mark_synced=not kv_write_enabled)
        if remote.get("ok") and remote.get("saveMode") != "noop":
            add_service_audit(
                school_id, user_id, user.get("phone", ""), "automatic", "暂停或启动",
                {
                    "before": before_status,
                    "after": normalize_user_status(remote_user.get("status"), before_status),
                    "pauseDays": remote_user.get("pauseDays", ""),
                    "pauseUntil": remote_user.get("pauseUntil", ""),
                },
            )
        return jsonify(remote), status_code if 100 <= status_code < 600 else 502

    @app.post("/api/internal/user-status")
    def internal_user_status():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        phone = _normalize_secret(body.get("phone"))
        user = get_user(school_id, user_id) if school_id and user_id else None
        if not user or _normalize_secret(user.get("phone")) != phone:
            return _json_error("未找到当前用户", 404)
        return update_user_status(school_id, user_id, body)

    @app.get("/api/school-meta")
    def get_school_meta():
        school_id = _normalize_secret(request.args.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")

        school = get_school(school_id)
        if not school:
            return _json_error("学校不存在", 404)

        return jsonify(
            {
                "ok": True,
                "school": {
                    "id": school.get("id", school_id),
                    "name": school.get("name", ""),
                    "fidEnc": school.get("fidEnc", ""),
                    "reading_zone_groups": school.get("reading_zone_groups", []),
                    "plan_extract_max_hours": school.get("plan_extract_max_hours", ""),
                },
            }
        )

    @app.get("/api/admin/operations/today")
    def today_operations():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("仅主服务器可查看运维记录", 403)
        reserve_scheduler.init_state()
        now = reserve_scheduler.now_beijing()
        with sqlite3.connect(reserve_scheduler.STATE_DB) as db:
            db.row_factory = sqlite3.Row
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM executor_batches WHERE sent_at >= ? ORDER BY sent_at DESC",
                (now.date().isoformat(),))]
        conn = _db_conn()
        try:
            for row in rows:
                count, finished = conn.execute(
                    "SELECT count(*), max(finished_at) FROM reserve_results WHERE batch_id=? AND finished_at != ''",
                    (row["run_id"],)).fetchone() if row["run_id"] else (0, "")
                row["completed"] = count
                row["finished"] = finished or ""
                deadline = datetime.fromisoformat(row["sent_at"][:10] + "T" + row["deadline"]).replace(tzinfo=BEIJING_TZ) if row["deadline"] else None
                if count >= row["expected"] and finished:
                    try:
                        stamp = datetime.fromisoformat(finished)
                        if stamp.tzinfo is None:
                            stamp = stamp.replace(tzinfo=BEIJING_TZ)
                        row["state"] = ("按时完成" if stamp <= deadline else "逾期完成") if deadline else "已完成"
                    except ValueError:
                        row["state"] = "已完成，时间待核对"
                elif deadline and now > deadline and row["state"] == "已接收":
                    row["state"] = "已到截止时间，结果未收齐"
        finally:
            conn.close()
        return jsonify({"ok": True, "rows": rows})

    @app.get("/api/admin/node-overview")
    def admin_node_overview():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if is_primary_server_request(request.host):
            return jsonify({"ok": True, "primary": True})
        runtime = _sign_runtime_status()
        conn = _sign_db_conn()
        try:
            latest = conn.execute(
                "SELECT * FROM current_reservation_collections WHERE sign_server_id = ? "
                "AND reserve_index >= 0 ORDER BY collected_at DESC, id DESC LIMIT 1",
                (sign_server_id,),
            ).fetchone()
            tasks = conn.execute(
                "SELECT task_key, school_id, reserve_id, due_at, status FROM scheduled_sign_requests "
                "WHERE sign_server_id = ? AND status IN ('pending','running') ORDER BY due_at, id",
                (sign_server_id,),
            ).fetchall()
        finally:
            conn.close()
        record = dict(latest) if latest else None
        if record:
            try:
                record["reserve_json"] = json.loads(record["reserve_json"])
            except (ValueError, TypeError):
                pass
        root = Path(os.getenv("SERVER_PROJECT_ROOT") or PROJECT_ROOT) / "server_runs"
        receipts, unreadable, error = _read_dispatch_receipts(limit=None)
        receipt_cutoff = _beijing_now().timestamp() - timedelta(days=2).total_seconds()
        receipts = [
            receipt for receipt in receipts
            if (_parse_server_run_iso(receipt.get("acceptedAt")) or 0) >= receipt_cutoff
        ]
        pending = []
        for receipt in receipts:
            run = root / receipt["runId"]
            detail = _read_json_file(run / "summary.json") or _read_json_file(run / "accepted.json") or {}
            if not (run / "summary.json").is_file():
                pending.append({**receipt, "status": "已接收，尚无完成记录", "detail": detail})
            else:
                state = _read_json_file(run / "result_report_state.json") or {}
                if not state.get("reported"):
                    pending.append({**receipt, "status": "已完成，待确认上报", "detail": detail})
        run_logs = [
            item for item in _list_recent_server_run_logs(limit=80).get("logs", [])
            if item.get("type") == "log"
        ]
        for item in run_logs:
            path = _resolve_server_run_log(int(item.get("rootIndex", 0)), item.get("runId", ""), item.get("fileName", ""))
            if path:
                item["content"] = _log_excerpt(path, max_lines=120)
                summary = _read_json_file(path.parent / "summary.json") or {}
                item["status"] = "已完成" if summary else "运行中"
                item["schoolId"] = _normalize_secret(summary.get("school_id") or summary.get("schoolId"))
                item["userName"] = _normalize_secret(summary.get("username") or summary.get("remark") or summary.get("user"))
        return jsonify({"ok": True, "primary": False, "server": request.host,
                        "record": record, "reservations": pending, "sign": runtime,
                        "signTasks": [dict(row) for row in tasks],
                        "logs": run_logs,
                        "receiptWarning": error or (f"{unreadable} 条回执无法读取" if unreadable else "")})

    @app.get("/api/admin/node-sign-records")
    def admin_node_sign_records():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if is_primary_server_request(request.host):
            return _json_error("该页面仅用于执行节点", 404)
        conn = _sign_db_conn()
        try:
            rows = conn.execute(
                "SELECT task_key, school_id, user_id, reserve_id, target_window, due_at, status, "
                "attempt_count, updated_at, executed_at, response_status, error_message "
                "FROM scheduled_sign_requests WHERE sign_server_id = ? "
                "ORDER BY updated_at DESC, id DESC LIMIT 500",
                (sign_server_id,),
            ).fetchall()
        finally:
            conn.close()
        cutoff = _beijing_now().timestamp() - timedelta(days=5).total_seconds()
        records = []
        for row in rows:
            record = dict(row)
            updated = _parse_server_run_iso(record.get("updated_at") or record.get("executed_at") or record.get("due_at"))
            if updated is not None and updated >= cutoff:
                records.append(record)
        return jsonify({"ok": True, "records": records, "retentionDays": 5})

    @app.get("/api/reserve-results/status")
    def reserve_results_status():
        config = load_primary_server_config()
        return jsonify(
            {
                "ok": True,
                "enabled": is_primary_server_request(request.host, config),
                "state": config["state"],
                "primaryUrl": config["primaryUrl"],
                "previousPrimaryUrl": config["previousPrimaryUrl"],
                "server": request.host,
                "retentionDays": RESERVE_RESULT_RETENTION_DAYS,
            }
        )

    def _receipt_query_run_id() -> tuple[str, tuple | None]:
        run_id = request.args.get("runId", "").strip()
        if run_id and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}", run_id):
            return run_id, _json_error("任务编号格式无效")
        return run_id, None

    @app.post("/api/internal/dispatch-receipts")
    def internal_dispatch_receipts():
        body = request.get_json(silent=True) or {}
        try:
            envelope = decrypt_dispatch_payload(body.get("encrypted_payload"))
        except (RuntimeError, ValueError, TypeError):
            return _json_error("回执查询请求无效", 400)
        supplied_key = str(envelope.get("api_key") or "").strip()
        if not server_dispatch_api_key or not supplied_key or not hmac.compare_digest(
            supplied_key, server_dispatch_api_key
        ):
            return _json_error("server dispatch api key 无效", 403)
        run_id = str(envelope.get("run_id") or "").strip()
        if run_id and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}", run_id):
            return _json_error("任务编号格式无效")
        receipts, unreadable, error_message = _read_dispatch_receipts(run_id)
        if error_message:
            return _json_error(error_message, 409 if run_id else 503)
        try:
            encrypted_receipts = encrypt_dispatch_payload(
                {"receipts": receipts, "unreadable": unreadable}
            )
        except RuntimeError as exc:
            return _json_error(str(exc), 503)
        return jsonify({"ok": True, "encrypted_receipts": encrypted_receipts})

    @app.get("/api/admin/dispatch-receipts")
    def admin_dispatch_receipts():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        run_id, error = _receipt_query_run_id()
        if error:
            return error

        try:
            transport_payload = {
                "encrypted_payload": encrypt_dispatch_payload(
                    {"api_key": server_dispatch_api_key, "run_id": run_id}
                )
            }
        except RuntimeError as exc:
            return _json_error(str(exc), 503)

        def inspect_node(server_url: str) -> dict:
            try:
                response = requests.post(
                    f"{server_url}/api/internal/dispatch-receipts",
                    json=transport_payload,
                    timeout=5,
                    allow_redirects=False,
                )
                payload = response.json() if response.content else {}
                if not response.ok or payload.get("ok") is not True:
                    return {"serverUrl": server_url, "ok": False, "error": payload.get("error") or f"HTTP {response.status_code}"}
                decoded = decrypt_dispatch_payload(payload.get("encrypted_receipts"))
                return {
                    "serverUrl": server_url,
                    "ok": True,
                    "receipts": decoded.get("receipts") if isinstance(decoded.get("receipts"), list) else [],
                    "unreadable": int(decoded.get("unreadable") or 0),
                }
            except (requests.RequestException, RuntimeError, ValueError, TypeError) as exc:
                return {"serverUrl": server_url, "ok": False, "error": str(exc)[:180]}

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMARY_SERVER_URLS)) as executor:
            nodes = list(executor.map(inspect_node, PRIMARY_SERVER_URLS))
        receipts = []
        for node in nodes:
            for receipt in node.get("receipts", []):
                receipts.append({**receipt, "serverUrl": node["serverUrl"]})
        receipts.sort(key=lambda item: item.get("acceptedAt", ""), reverse=True)
        return jsonify({
            "ok": True,
            "receipts": receipts[:40],
            "unreadable": sum(int(node.get("unreadable") or 0) for node in nodes),
            "nodes": nodes,
        })

    @app.get("/api/admin/primary-server-config")
    def admin_primary_server_config():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        def inspect_node(server_url: str) -> dict:
            try:
                response = requests.get(
                    f"{server_url}/api/reserve-results/status",
                    timeout=3,
                    allow_redirects=False,
                )
                payload = response.json() if response.ok else {}
                if not isinstance(payload, dict) or payload.get("ok") is not True:
                    raise RuntimeError(f"HTTP {response.status_code}")
                return {
                    "url": server_url,
                    "online": True,
                    "enabled": payload.get("enabled") is True,
                    "state": payload.get("state") or "unknown",
                    "primaryUrl": payload.get("primaryUrl") or "",
                    "error": "",
                }
            except Exception as exc:
                return {
                    "url": server_url,
                    "online": False,
                    "enabled": False,
                    "state": "offline",
                    "primaryUrl": "",
                    "error": str(exc)[:180],
                }

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMARY_SERVER_URLS)) as executor:
            nodes = list(executor.map(inspect_node, PRIMARY_SERVER_URLS))
        return jsonify({"ok": True, "config": load_primary_server_config(), "nodes": nodes})

    @app.post("/api/admin/primary-server-config/switch")
    def admin_switch_primary_server():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not _primary_server_switch_lock.acquire(blocking=False):
            return _json_error("已有主服务器切换操作正在进行", 409)

        try:
            body = request.get_json(silent=True) or {}
            target_url = normalize_server_url(body.get("primaryUrl"))
            if not target_url:
                return _json_error("请选择允许列表中的服务器")

            def inspect_node(server_url: str) -> dict:
                try:
                    response = requests.get(
                        f"{server_url}/api/reserve-results/status",
                        timeout=3,
                        allow_redirects=False,
                    )
                    payload = response.json() if response.ok else {}
                    if not isinstance(payload, dict) or payload.get("ok") is not True:
                        raise RuntimeError(f"HTTP {response.status_code}")
                    return {"url": server_url, "online": True, **payload}
                except Exception as exc:
                    return {"url": server_url, "online": False, "error": str(exc)[:180]}

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMARY_SERVER_URLS)) as executor:
                nodes = list(executor.map(inspect_node, PRIMARY_SERVER_URLS))
            unavailable = [node for node in nodes if not node.get("online")]
            if unavailable:
                return jsonify(
                    {
                        "ok": False,
                        "error": "有服务器暂时无法连接，切换未开始",
                        "nodes": nodes,
                    }
                ), 503

            active_nodes = [node for node in nodes if node.get("enabled") is True]
            if len(active_nodes) > 1:
                return jsonify(
                    {
                        "ok": False,
                        "error": "检测到多个结果中心主节点，请先处理节点状态",
                        "nodes": nodes,
                    }
                ), 409

            local_config = load_primary_server_config()
            if active_nodes and active_nodes[0].get("primaryUrl") == target_url:
                if all(node.get("state") == "active" and node.get("primaryUrl") == target_url for node in nodes):
                    return jsonify({"ok": True, "message": "该服务器已经是主服务器", "primaryUrl": target_url})
            previous_url = (
                active_nodes[0].get("primaryUrl")
                if active_nodes
                else local_config.get("previousPrimaryUrl") or local_config.get("primaryUrl")
            )
            previous_url = normalize_server_url(previous_url)
            if not previous_url:
                return _json_error("无法确认原主服务器，切换未开始", 409)

            def update_node(server_url: str, state: str, primary_url: str) -> dict:
                payload = {
                    "primaryUrl": primary_url,
                    "previousPrimaryUrl": previous_url,
                    "state": state,
                }
                try:
                    transport_payload = {
                        "encrypted_payload": encrypt_dispatch_payload(
                            {"api_key": server_dispatch_api_key, "payload": payload}
                        )
                    }
                    response = requests.post(
                        f"{server_url}/api/internal/primary-server-config",
                        json=transport_payload,
                        timeout=7,
                        allow_redirects=False,
                    )
                    result = response.json() if response.content else {}
                    return {
                        "url": server_url,
                        "ok": response.ok and isinstance(result, dict) and result.get("ok") is True,
                        "error": "" if response.ok else str(result.get("error") or f"HTTP {response.status_code}")[:180],
                    }
                except Exception as exc:
                    return {"url": server_url, "ok": False, "error": str(exc)[:180]}

            def update_nodes(server_urls: list[str], state: str, primary_url: str) -> list[dict]:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(server_urls) or 1) as executor:
                    return list(
                        executor.map(
                            lambda server_url: update_node(server_url, state, primary_url),
                            server_urls,
                        )
                    )

            quiesced = update_nodes(list(PRIMARY_SERVER_URLS), "switching", target_url)
            quiesce_failures = [result for result in quiesced if not result["ok"]]
            if quiesce_failures:
                rollback = update_nodes(list(PRIMARY_SERVER_URLS), "active", previous_url)
                return jsonify(
                    {
                        "ok": False,
                        "error": "部分节点未能进入切换状态，已尝试恢复原主服务器",
                        "nodes": quiesced,
                        "rollback": rollback,
                    }
                ), 502

            def sync_primary_database() -> dict:
                headers = {"X-Tongyi-Key": server_dispatch_api_key}
                response = requests.get(
                    f"{previous_url}/api/internal/primary-database/export",
                    headers=headers,
                    timeout=(10, 180),
                    allow_redirects=False,
                )
                payload = response.json() if response.content else {}
                if not response.ok or not isinstance(payload, dict) or payload.get("ok") is not True:
                    raise RuntimeError(str(payload.get("error") or f"导出主数据失败（HTTP {response.status_code}）"))
                envelope = payload.get("encrypted_payload")
                imported = requests.post(
                    f"{target_url}/api/internal/primary-database/import",
                    json={"encrypted_payload": envelope},
                    headers=headers,
                    timeout=(10, 300),
                    allow_redirects=False,
                )
                imported_payload = imported.json() if imported.content else {}
                if not imported.ok or not isinstance(imported_payload, dict) or imported_payload.get("ok") is not True:
                    raise RuntimeError(str(imported_payload.get("error") or f"导入主数据失败（HTTP {imported.status_code}）"))
                return imported_payload

            try:
                migration = sync_primary_database()
            except Exception as exc:
                rollback = update_nodes(list(PRIMARY_SERVER_URLS), "active", previous_url)
                return jsonify(
                    {
                        "ok": False,
                        "error": f"主数据迁移失败，已尝试恢复原主服务器：{str(exc)[:180]}",
                        "rollback": rollback,
                    }
                ), 502

            remaining_urls = [url for url in PRIMARY_SERVER_URLS if url != target_url]
            synchronized = update_nodes(remaining_urls, "active", target_url)
            failed = [result for result in synchronized if not result["ok"]]
            if failed:
                retry_results = update_nodes([result["url"] for result in failed], "active", target_url)
                synchronized = [result for result in synchronized if result["ok"]] + retry_results
                failed = [result for result in synchronized if not result["ok"]]
            if failed:
                return jsonify(
                    {
                        "ok": False,
                        "error": "其他节点配置同步失败，新主服务器尚未启用，已尝试恢复原主服务器",
                        "nodes": synchronized,
                        "rollback": update_nodes(list(PRIMARY_SERVER_URLS), "active", previous_url),
                    }
                ), 502
            activated = update_node(target_url, "active", target_url)
            if not activated["ok"]:
                rollback = update_nodes(list(PRIMARY_SERVER_URLS), "active", previous_url)
                return jsonify({"ok": False, "error": "目标服务器未能启用，已尝试恢复原主服务器", "target": activated, "rollback": rollback}), 502
            return jsonify(
                {
                    "ok": True,
                    "message": "结果中心主服务器切换完成",
                    "primaryUrl": target_url,
                    "syncedResults": int(migration.get("counts", {}).get("reserve_results", 0)),
                    "migratedCounts": migration.get("counts", {}),
                    "backupPath": migration.get("backupPath", ""),
                    "nodes": synchronized,
                }
            )
        finally:
            _primary_server_switch_lock.release()

    @app.post("/api/internal/primary-server-config")
    def internal_update_primary_server_config():
        if not server_dispatch_api_key:
            return _json_error("SERVER_DISPATCH_API_KEY 未配置", 503)
        envelope = request.get_json(silent=True) or {}
        try:
            decoded = decrypt_dispatch_payload(envelope.get("encrypted_payload"))
        except (RuntimeError, ValueError, TypeError):
            return _json_error("主服务器配置加密请求无效", 400)
        supplied_key = _normalize_secret(decoded.get("api_key"))
        if not supplied_key or not hmac.compare_digest(supplied_key, server_dispatch_api_key):
            return _json_error("server dispatch api key 无效", 403)
        body = decoded.get("payload")
        if not isinstance(body, dict):
            return _json_error("主服务器配置 payload 必须是对象")
        try:
            with _reserve_result_write_lock:
                environment_url = save_primary_server_environment(body.get("primaryUrl"))
                config = save_primary_server_config(
                    environment_url,
                    body.get("state"),
                    body.get("previousPrimaryUrl"),
                    _beijing_iso_now(),
                )
                environment = load_primary_server_environment()
                local_host = urlparse(str(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "")).hostname
                primary_host = urlparse(environment_url).hostname
                scheduler_enabled = "1" if body.get("state") == "active" and local_host == primary_host else "0"
                update_environment_file({"PRIMARY_RESERVE_SCHEDULER_ENABLED": scheduler_enabled})
                os.environ["PRIMARY_RESERVE_SCHEDULER_ENABLED"] = scheduler_enabled
        except ValueError as exc:
            return _json_error(str(exc))
        except OSError:
            return _json_error("节点配置文件写入失败", 500)
        return jsonify({"ok": True, "config": config})

    @app.get("/api/internal/primary-database/export")
    def internal_export_primary_database():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        conn = _db_conn()
        try:
            snapshot = export_primary_database(conn)
        finally:
            conn.close()
        source_environment = load_primary_server_environment()
        packed = pack_primary_migration(
            snapshot,
            {key: str(source_environment.get(key, "")) for key in PRIMARY_ENVIRONMENT_KEYS},
        )
        encrypted = encrypt_dispatch_payload({"packed_snapshot": packed})
        return jsonify({"ok": True, "encrypted_payload": encrypted})

    @app.post("/api/internal/primary-database/import")
    def internal_import_primary_database():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        envelope = request.get_json(silent=True) or {}
        try:
            decoded = decrypt_dispatch_payload(envelope.get("encrypted_payload"))
        except (RuntimeError, ValueError, TypeError):
            return _json_error("主数据库迁移快照解密失败", 400)
        try:
            packed_snapshot = decoded.get("packed_snapshot")
            if not packed_snapshot:
                # Accept one previously issued envelope during rolling deployment.
                compressed_snapshot = base64.b64decode(
                    str(decoded.get("compressed_snapshot") or ""), validate=True
                )
                imported_payload = json.loads(zlib.decompress(compressed_snapshot).decode("utf-8"))
            else:
                imported_payload = unpack_primary_migration(packed_snapshot)
        except (ValueError, TypeError, zlib.error, json.JSONDecodeError):
            return _json_error("主数据库迁移快照压缩内容无效", 400)
        if not isinstance(imported_payload, dict):
            return _json_error("主数据库迁移快照内容无效", 400)
        snapshot = imported_payload.get("payload")
        environment_snapshot = imported_payload.get("environment")
        if not isinstance(snapshot, dict):
            return _json_error("主数据库迁移快照格式无效", 400)
        if not isinstance(environment_snapshot, dict) or set(environment_snapshot) != set(PRIMARY_ENVIRONMENT_KEYS) or any(
            key not in PRIMARY_ENVIRONMENT_KEYS or not isinstance(value, str)
            for key, value in environment_snapshot.items()
        ):
            return _json_error("主服务器环境迁移快照格式无效", 400)
        target_url = load_primary_server_config().get("primaryUrl", "")
        local_host = urlparse(str(load_primary_server_environment().get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "")).hostname
        target_host = urlparse(target_url).hostname
        if not target_host or local_host != target_host or load_primary_server_config().get("state") != "switching":
            return _json_error("仅切换状态下的目标服务器可导入主数据", 409)
        conn = _db_conn()
        try:
            backup_path = get_db_path().with_name(
                f"seat_store.sqlite3.before-primary-switch-{datetime.now(BEIJING_TZ).strftime('%Y%m%d-%H%M%S-%f')}.bak"
            )
            with db_write_lock():
                result = import_primary_database(conn, snapshot, backup_path)
            clear_reserve_result_admin_cache()
        except (ValueError, OSError, sqlite3.Error) as exc:
            conn.rollback()
            app.logger.exception("primary database migration import failed")
            return _json_error(f"主数据导入失败，目标节点保留原数据库：{str(exc)[:180]}", 500)
        finally:
            conn.close()

        updates = dict(environment_snapshot)
        updates["SERVER_DISPATCH_API_KEY"] = server_dispatch_api_key
        environment_path = Path(
            os.getenv("PRIMARY_SERVER_ENV_FILE", "/etc/seat-qianduan.env")
        ).expanduser()
        environment_backup_path = environment_path.with_name(
            environment_path.name
            + ".before-primary-switch-"
            + datetime.now(BEIJING_TZ).strftime("%Y%m%d-%H%M%S-%f")
            + ".bak"
        )
        try:
            if environment_path.exists():
                shutil.copy2(environment_path, environment_backup_path)
            update_environment_file(updates)
            os.environ.update(updates)
            environment_backup = str(environment_backup_path) if environment_backup_path.exists() else ""
        except OSError:
            return _json_error(
                "主数据库已迁移，目标服务器原配置备份和新配置未能全部写入，请检查目标节点",
                500,
            )
        return jsonify({"ok": True, **result, "environmentBackupPath": environment_backup})

    @app.get("/api/internal/reserve-results/export")
    def internal_export_reserve_results():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        try:
            offset = max(0, int(request.args.get("offset", "0")))
            limit = max(1, min(int(request.args.get("limit", "50")), 100))
        except ValueError:
            return _json_error("分页参数无效")

        conn = _db_conn()
        try:
            total = conn.execute(
                "SELECT COUNT(*) FROM reserve_results WHERE task_id != '' AND (expires_at = '' OR expires_at > ?)",
                (_beijing_iso_now(),),
            ).fetchone()[0]
            rows = conn.execute(
                """
                SELECT * FROM reserve_results
                WHERE task_id != '' AND (expires_at = '' OR expires_at > ?)
                ORDER BY id
                LIMIT ? OFFSET ?
                """,
                (_beijing_iso_now(), limit, offset),
            ).fetchall()
            snapshot = [{key: row[key] for key in row.keys()} for row in rows]
        finally:
            conn.close()
        return jsonify({"ok": True, "total": int(total), "rows": snapshot})

    @app.post("/api/internal/reserve-results/import")
    def internal_import_reserve_results():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        rows = body.get("rows")
        if not isinstance(rows, list) or len(rows) > 100:
            return _json_error("rows 必须是最多 100 条的数组")
        columns = (
            "task_id", "batch_id", "server_id", "school_id", "user_id", "account",
            "account_masked", "reserve_date", "status", "error_code", "primary_seat",
            "backup_seat", "primary_result", "backup_result", "final_seat", "final_reason",
            "debug_brief", "raw_json", "started_at", "finished_at", "created_at",
            "updated_at", "expires_at",
        )
        if any(not isinstance(row, dict) or not _normalize_secret(row.get("task_id")) for row in rows):
            return _json_error("结果快照中存在无效记录")
        quoted_columns = ", ".join(f'"{column}"' for column in columns)
        placeholders = ", ".join("?" for _ in columns)
        update_columns = ", ".join(
            f'"{column}" = excluded."{column}"' for column in columns if column != "task_id"
        )
        sql = (
            f"INSERT INTO reserve_results ({quoted_columns}) VALUES ({placeholders}) "
            f"ON CONFLICT(task_id) DO UPDATE SET {update_columns}"
        )
        values = [tuple(row.get(column, "") for column in columns) for row in rows]
        conn = _db_conn()
        try:
            conn.executemany(sql, values)
            conn.commit()
            clear_reserve_result_admin_cache()
        except Exception as exc:
            conn.rollback()
            app.logger.exception("reserve result snapshot import failed")
            return _json_error(f"结果快照写入失败：{exc}", 500)
        finally:
            conn.close()
        return jsonify({"ok": True, "imported": len(values)})

    @app.get("/api/me/reserve-results")
    def get_my_reserve_results():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)

        try:
            limit = max(1, min(int(request.args.get("limit", "30")), 100))
        except Exception:
            limit = 30

        conn = _db_conn()
        try:
            user = get_user(school_id, user_id) or {}
            account = normalize_result_text(user.get("phone"), 120)
            rows = result_list_user_results(conn, school_id, user_id, limit=limit, account=account)
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "results": rows,
                "retentionDays": RESERVE_RESULT_RETENTION_DAYS,
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/reserve-results/report")
    def report_reserve_result():
        token_error = require_result_report_token()
        if token_error:
            return token_error

        body = request.get_json(silent=True) or {}
        record, error = normalize_result_record(body)
        if error:
            return _json_error(error)

        with _reserve_result_write_lock:
            token_error = require_result_report_token()
            if token_error:
                return token_error
            conn = _db_conn()
            try:
                task_id = result_upsert_result(conn, record)
                conn.commit()
                clear_reserve_result_admin_cache()
            except Exception as exc:
                conn.rollback()
                app.logger.exception("reserve result report failed")
                return _json_error(f"结果写入失败: {exc}", 500)
            finally:
                conn.close()

        return jsonify({"ok": True, "taskId": task_id})

    @app.post("/api/reserve-results/batch-report")
    def report_reserve_results_batch():
        token_error = require_result_report_token()
        if token_error:
            return token_error
        payload, status = store_reserve_result_batch(request.get_json(silent=True) or {})
        return jsonify(payload), status

    @app.post("/api/internal/reserve-results/encrypted-batch-report")
    def internal_encrypted_reserve_results_batch_report():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        body = request.get_json(silent=True) or {}
        report_token = current_report_token()
        if not report_token:
            return _json_error("结果上报 token 未配置", 503)
        report_cipher_key = derive_dispatch_payload_key(report_token, "reserve-result-report-v1")
        try:
            envelope = decrypt_dispatch_payload(body.get("encrypted_payload"), report_cipher_key)
        except (RuntimeError, ValueError, TypeError):
            return _json_error("结果上报加密请求无效", 400)
        supplied_token = _normalize_secret(envelope.get("report_token"))
        reserve_result_report_token = current_report_token()
        if not reserve_result_report_token or not supplied_token or not hmac.compare_digest(
            supplied_token, reserve_result_report_token
        ):
            return _json_error("结果上报 token 错误", 401)
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            return _json_error("加密结果 payload 必须是对象", 400)
        result, status = store_reserve_result_batch(payload)
        try:
            return jsonify({
                "ok": True,
                "encrypted_result": encrypt_dispatch_payload(result, report_cipher_key),
            }), status
        except RuntimeError as exc:
            return _json_error(str(exc), 503)

    def result_execution_server(school_id: str, row: dict) -> str:
        school = get_school(school_id) or {}
        candidates = [
            school.get("server_url"),
            school.get("github_server_url"),
            school.get("execution_server_url"),
            school.get("server_ip"),
            school.get("github_server_ip"),
            school.get("execution_server_ip"),
        ]
        for candidate in candidates:
            text = _normalize_secret(candidate)
            if not text:
                continue
            parsed = urlparse(text if "://" in text else f"http://{text}")
            if parsed.hostname:
                return parsed.hostname
        return ""

    @app.get("/api/admin/reserve-results")
    def admin_reserve_results():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            page_size = max(1, min(int(request.args.get("pageSize", request.args.get("limit", "50"))), RESERVE_RESULT_ADMIN_LIMIT))
        except Exception:
            page_size = 50
        try:
            page = max(1, int(request.args.get("page", "1")))
        except Exception:
            page = 1

        filters = {
            "schoolId": normalize_result_text(request.args.get("schoolId"), 80),
            "conflictGroupReuse": normalize_result_text(request.args.get("conflictGroupReuse"), 80),
            "userId": normalize_result_text(request.args.get("userId"), 120),
            "account": normalize_result_text(request.args.get("account"), 120),
            "query": normalize_result_text(request.args.get("query"), 120),
            "status": normalize_result_text(request.args.get("status"), 80),
            "serverId": normalize_result_text(request.args.get("serverId"), 120),
            "executionDate": normalize_result_date(request.args.get("executionDate")) if request.args.get("executionDate") else "",
            "page": page,
            "pageSize": page_size,
        }
        cache_key = json.dumps(filters, ensure_ascii=False, sort_keys=True)
        cached_payload = get_reserve_result_admin_cache(cache_key)
        if cached_payload is not None:
            return jsonify(cached_payload)

        conn = _db_conn()
        try:
            rows, total = result_list_admin_results(
                conn,
                school_id=filters["schoolId"],
                conflict_group_reuse=filters["conflictGroupReuse"],
                user_id=filters["userId"],
                account=filters["account"],
                query=filters["query"],
                status=filters["status"],
                server_id=filters["serverId"],
                execution_date=filters["executionDate"],
                limit=page_size,
                offset=(page - 1) * page_size,
                include_details=False,
            )
            if filters["query"]:
                query_text = filters["query"].casefold()
                virtual_rows = []
                like = f"%{filters['query']}%"
                matching_users = conn.execute(
                    """
                    SELECT u.*
                    FROM users u
                    WHERE
                        u.user_id LIKE ?
                        OR COALESCE(u.phone, '') LIKE ?
                        OR COALESCE(u.username, '') LIKE ?
                        OR COALESCE(u.remark, '') LIKE ?
                        OR COALESCE(NULLIF(json_extract(u.raw_json, '$.keyId'), ''),
                                    json_extract(u.raw_json, '$.key_id'), '') LIKE ?
                    ORDER BY u.school_id, u.user_id
                    """,
                    (like, like, like, like, like),
                ).fetchall()
                for user_row in matching_users:
                    try:
                        user = json.loads(str(user_row["raw_json"] or "{}"))
                    except Exception:
                        user = {}
                    user["school_id"] = user_row["school_id"]
                    user_id = _normalize_secret(user.get("id"))
                    school_id = _normalize_secret(user.get("school_id"))
                    if not user_id or not school_id:
                        continue
                    searchable = " ".join(
                        _normalize_secret(user.get(key))
                        for key in ("phone", "username", "remark", "id", "keyId", "key_id")
                    ).casefold()
                    if query_text and query_text not in searchable:
                        continue
                    matching_result = conn.execute(
                        """
                        SELECT 1
                        FROM reserve_results r
                        WHERE r.school_id = ? AND r.user_id = ?
                          AND (? = '' OR r.status = ?)
                          AND (? = '' OR substr(COALESCE(NULLIF(r.started_at, ''), r.created_at), 1, 10) = ?)
                        LIMIT 1
                        """,
                        (
                            school_id,
                            user_id,
                            filters["status"],
                            filters["status"],
                            filters["executionDate"],
                            filters["executionDate"],
                        ),
                    ).fetchone()
                    if matching_result:
                        continue
                    display_name = (
                        _normalize_secret(user.get("username"))
                        or _normalize_secret(user.get("remark"))
                        or _normalize_secret(user.get("phone"))
                        or user_id
                    )
                    renewal_profile = renewal_get_profile(
                        conn, _normalize_secret(user.get("phone"))
                    ) or {}
                    virtual_rows.append(
                        {
                            "id": "",
                            "virtual": True,
                            "schoolId": school_id,
                            "userId": user_id,
                            "userStatus": normalize_user_status(user.get("status"), "active"),
                            "account": _normalize_secret(user.get("phone")),
                            "accountMasked": _mask_phone(_normalize_secret(user.get("phone"))),
                            "nickname": display_name,
                            "username": display_name,
                            "remark": _normalize_secret(user.get("remark")),
                            "purchaseChannel": _normalize_secret(
                                renewal_profile.get("purchaseChannel")
                            ),
                            "reserveDate": "",
                            "status": "no_result",
                            "finalReason": "数据库中存在该用户，但当前筛选范围没有抢座记录",
                            "primarySeat": "",
                            "backupSeat": "",
                            "finalSeat": "",
                            "startedAt": "",
                            "finishedAt": "",
                        }
                    )
                rows.extend(virtual_rows)
                total += len(virtual_rows)
            for row in rows:
                current_user = repo_get_user(
                    conn,
                    str(row.get("schoolId") or ""),
                    str(row.get("userId") or ""),
                ) or {}
                user_status = normalize_user_status(current_user.get("status"), "active")
                user_paused = user_status == "paused"
                row["userStatus"] = user_status
                row["keyId"] = _normalize_secret(current_user.get("keyId") or current_user.get("key_id"))
                row["displayIdentity"] = (
                    row["keyId"] or _normalize_secret(current_user.get("phone") or row.get("account"))
                )
                row["userStatusLabel"] = "暂停" if user_paused else "启动"
                row["statusAction"] = "activate" if user_paused else "pause"
                row["statusActionLabel"] = "启动" if user_paused else "暂停"
                row["pauseUntil"] = _normalize_secret(current_user.get("pause_until"))
                row["statusChangedAt"] = _normalize_secret(
                    current_user.get("last_paused_at" if user_paused else "last_resumed_at")
                )
        finally:
            conn.close()
        for row in rows:
            school = get_school(str(row.get("schoolId") or "")) or {}
            row["serverIp"] = result_execution_server(str(row.get("schoolId") or ""), row)
            row["dispatchTarget"] = _normalize_secret(school.get("dispatch_target")) or "github"
            row["repo"] = _normalize_secret(school.get("repo"))
        payload = {
            "ok": True,
            "results": rows,
            "page": page,
            "pageSize": page_size,
            "total": total,
            "totalPages": max(1, (total + page_size - 1) // page_size),
            "deletedExpired": 0,
            "retentionDays": RESERVE_RESULT_RETENTION_DAYS,
            "now": _beijing_iso_now(),
            "cached": False,
            "cacheTtlSeconds": RESERVE_RESULT_ADMIN_CACHE_TTL_SECONDS,
        }
        set_reserve_result_admin_cache(cache_key, payload)
        return jsonify(payload)

    @app.get("/api/admin/reserve-results/schools")
    def admin_reserve_result_schools():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        auth_error = require_admin()
        if auth_error:
            return auth_error

        filters = {
            "query": normalize_result_text(request.args.get("query"), 120),
            "status": normalize_result_text(request.args.get("status"), 80),
            "executionDate": normalize_result_date(request.args.get("executionDate")) if request.args.get("executionDate") else "",
        }
        cache_key = "schools:" + json.dumps(filters, ensure_ascii=False, sort_keys=True)
        cached_payload = get_reserve_result_admin_cache(cache_key)
        if cached_payload is not None:
            return jsonify(cached_payload)

        conn = _db_conn()
        matched_user_count = 0
        try:
            groups = result_list_admin_result_school_groups(
                conn,
                query=filters["query"],
                status=filters["status"],
                execution_date=filters["executionDate"],
            )
            if filters["query"]:
                existing_school_ids = {
                    _normalize_secret(group.get("schoolId"))
                    for group in groups
                }
                like = f"%{filters['query']}%"
                matching_schools = conn.execute(
                    """
                    SELECT
                        u.school_id,
                        COUNT(*) AS matched_users,
                        COALESCE(s.name, '') AS school_name,
                        COALESCE(s.conflict_group, '') AS conflict_group,
                        COALESCE(s.raw_json, '{}') AS school_raw_json
                    FROM users u
                    LEFT JOIN schools s ON s.school_id = u.school_id
                    WHERE
                        u.user_id LIKE ?
                        OR COALESCE(u.phone, '') LIKE ?
                        OR COALESCE(u.username, '') LIKE ?
                        OR COALESCE(u.remark, '') LIKE ?
                        OR COALESCE(NULLIF(json_extract(u.raw_json, '$.keyId'), ''),
                                    json_extract(u.raw_json, '$.key_id'), '') LIKE ?
                    GROUP BY u.school_id
                    """,
                    (like, like, like, like, like),
                ).fetchall()
                matched_user_count = sum(int(row["matched_users"] or 0) for row in matching_schools)
                for row in matching_schools:
                    school_id = _normalize_secret(row["school_id"])
                    if not school_id or school_id in existing_school_ids:
                        continue
                    school_raw = json.loads(str(row["school_raw_json"] or "{}"))
                    groups.append(
                        {
                            "schoolId": school_id,
                            "schoolName": _normalize_secret(row["school_name"]) or _normalize_secret(school_raw.get("name")) or school_id,
                            "conflictGroup": _normalize_secret(row["conflict_group"]) or _normalize_secret(school_raw.get("conflict_group")),
                            "repo": _normalize_secret(school_raw.get("repo")),
                            "triggerTime": _normalize_secret(school_raw.get("trigger_time")),
                            "endtime": _normalize_secret(school_raw.get("endtime")),
                            "userCount": int(row["matched_users"] or 0),
                            "activeCount": 0,
                            "resultCount": 0,
                            "partialCount": 0,
                            "backupCount": 0,
                            "failedCount": 0,
                            "reserveDates": [],
                        }
                    )
        finally:
            conn.close()
        payload = {
            "ok": True,
            "schoolGroups": groups,
            "matchedUserCount": matched_user_count if filters["query"] else None,
            "deletedExpired": 0,
            "retentionDays": RESERVE_RESULT_RETENTION_DAYS,
            "now": _beijing_iso_now(),
            "cached": False,
            "cacheTtlSeconds": RESERVE_RESULT_ADMIN_CACHE_TTL_SECONDS,
        }
        set_reserve_result_admin_cache(cache_key, payload)
        return jsonify(payload)

    @app.get("/api/admin/reserve-results/<int:result_id>")
    def admin_reserve_result_detail(result_id: int):
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        auth_error = require_admin()
        if auth_error:
            return auth_error

        conn = _db_conn()
        try:
            result = result_get_admin_result(conn, result_id)
        finally:
            conn.close()
        if result is None:
            return _json_error("结果记录不存在", 404)
        return jsonify({"ok": True, "result": result})

    @app.post("/api/admin/reserve-results/cleanup")
    def admin_reserve_results_cleanup():
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        auth_error = require_admin()
        if auth_error:
            return auth_error

        conn = _db_conn()
        try:
            deleted = result_cleanup_expired_results(conn)
            conn.commit()
        finally:
            conn.close()
        clear_reserve_result_admin_cache()
        return jsonify({"ok": True, "deleted": deleted, "now": _beijing_iso_now()})

    @app.delete("/api/admin/reserve-results/<int:result_id>")
    def admin_delete_reserve_result(result_id: int):
        enabled_error = require_result_center_enabled()
        if enabled_error:
            return enabled_error
        auth_error = require_admin()
        if auth_error:
            return auth_error

        conn = _db_conn()
        try:
            deleted = result_delete_result(conn, result_id)
            conn.commit()
        finally:
            conn.close()
        if not deleted:
            return _json_error("对应结果不存在或已删除", 404)
        clear_reserve_result_admin_cache()
        return jsonify({"ok": True, "deleted": deleted, "id": result_id, "now": _beijing_iso_now()})

    @app.get("/api/admin/sync-dashboard")
    def admin_sync_dashboard():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        conn = _db_conn()
        try:
            users = repo_list_recent_user_sync_states(conn, limit=120)
            jobs = repo_list_recent_sync_jobs(conn, limit=80)
            totals = {
                "schools": int(conn.execute("SELECT COUNT(*) FROM schools").fetchone()[0]),
                "users": int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]),
                "results": int(conn.execute("SELECT COUNT(*) FROM reserve_results").fetchone()[0]),
                "renewals": int(conn.execute("SELECT COUNT(*) FROM renewal_profiles").fetchone()[0]),
            }
        finally:
            conn.close()

        summary = {
            "pending": sum(1 for item in users if item.get("syncStatus") == "pending"),
            "failed": sum(1 for item in users if item.get("syncStatus") == "failed"),
            "synced": sum(1 for item in users if item.get("syncStatus") == "synced"),
        }
        last_full_pull = next(
            (
                item
                for item in jobs
                if item.get("jobType") == "pull_full" and item.get("status") == "done"
            ),
            None,
        )

        return jsonify(
            {
                "ok": True,
                "summary": summary,
                "core": {
                    "phase": "migration",
                    "dispatchEnabled": _env_flag_enabled("CORE_TASK_DISPATCH_ENABLED"),
                    "totals": totals,
                    "lastFullPull": last_full_pull,
                },
                "users": users,
                "jobs": jobs,
                "now": _beijing_iso_now(),
            }
        )

    @app.get("/api/admin/emergency-plans")
    def admin_emergency_plans():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        if not emergency_dispatch_db.is_file():
            return jsonify(
                {
                    "ok": True,
                    "databaseReady": False,
                    "databasePath": str(emergency_dispatch_db),
                    "plans": [],
                    "summary": {"total": 0, "staged": 0, "githubRunning": 0, "fallbackRunning": 0},
                    "now": _beijing_iso_now(),
                }
            )

        state_filter = _normalize_secret(request.args.get("state"))
        date_filter = _normalize_secret(request.args.get("executionDate"))
        query = _normalize_secret(request.args.get("query")).lower()
        conn = sqlite3.connect(emergency_dispatch_db)
        conn.row_factory = sqlite3.Row
        try:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'emergency_tasks'"
            ).fetchone()
            if table_exists is None:
                rows = []
            else:
                rows = conn.execute(
                    """
                    SELECT task_key, snapshot_id, school_id, school_name, execution_date,
                           fallback_at, state, source, run_id, claimed_at,
                           primary_seen, created_at, updated_at, user_payload_json
                    FROM emergency_tasks
                    ORDER BY fallback_at_epoch DESC, school_id, task_key
                    LIMIT 2000
                    """
                ).fetchall()
        finally:
            conn.close()

        plans = []
        for row in rows:
            try:
                user = json.loads(row["user_payload_json"] or "{}")
            except Exception:
                user = {}
            account = _normalize_secret(user.get("username") or user.get("phone"))
            display_name = _normalize_secret(
                user.get("nickname") or user.get("nickName") or user.get("name")
                or user.get("remark") or account
            )
            item = {
                "taskKey": str(row["task_key"] or ""),
                "snapshotId": str(row["snapshot_id"] or ""),
                "schoolId": str(row["school_id"] or ""),
                "schoolName": str(row["school_name"] or row["school_id"] or ""),
                "executionDate": str(row["execution_date"] or ""),
                "fallbackAt": str(row["fallback_at"] or ""),
                "state": str(row["state"] or ""),
                "source": str(row["source"] or ""),
                "runId": str(row["run_id"] or ""),
                "claimedAt": str(row["claimed_at"] or ""),
                "primarySeen": bool(row["primary_seen"]),
                "createdAt": str(row["created_at"] or ""),
                "updatedAt": str(row["updated_at"] or ""),
                "displayName": display_name,
                "accountMasked": _mask_phone(account),
                "displayIdentity": _normalize_secret(user.get("keyId") or user.get("key_id"))
                    or _normalize_secret(user.get("phone")),
            }
            if state_filter and item["state"] != state_filter:
                continue
            if date_filter and item["executionDate"] != date_filter:
                continue
            haystack = " ".join(
                [item["schoolId"], item["schoolName"], item["displayName"], item["displayIdentity"], account, item["runId"]]
            ).lower()
            if query and query not in haystack:
                continue
            plans.append(item)

        state_counts = {}
        for item in plans:
            state_counts[item["state"]] = state_counts.get(item["state"], 0) + 1
        return jsonify(
            {
                "ok": True,
                "databaseReady": True,
                "databasePath": str(emergency_dispatch_db),
                "plans": plans,
                "summary": {
                    "total": len(plans),
                    "staged": state_counts.get("staged", 0),
                    "githubRunning": state_counts.get("github_running", 0),
                    "fallbackRunning": state_counts.get("fallback_running", 0),
                    "mainRunning": state_counts.get("main_running", 0),
                    "finished": state_counts.get("finished", 0),
                    "stateCounts": state_counts,
                    "schools": len({item["schoolId"] for item in plans}),
                },
                "now": _beijing_iso_now(),
            }
        )

    @app.delete("/api/admin/emergency-plans/<path:task_key>")
    def admin_delete_emergency_plan(task_key: str):
        auth_error = require_admin()
        if auth_error:
            return auth_error
        task_key = _normalize_secret(task_key)
        if not task_key:
            return _json_error("缺少备用计划标识", 400)
        if not emergency_dispatch_db.is_file():
            return _json_error("备用计划不存在或已删除", 404)

        conn = sqlite3.connect(emergency_dispatch_db, timeout=30)
        try:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'emergency_tasks'"
            ).fetchone()
            deleted = 0 if table_exists is None else conn.execute(
                "DELETE FROM emergency_tasks WHERE task_key = ?", (task_key,)
            ).rowcount
            conn.commit()
        finally:
            conn.close()
        if not deleted:
            return _json_error("备用计划不存在或已删除", 404)
        return jsonify({"ok": True, "deleted": 1, "taskKey": task_key, "now": _beijing_iso_now()})

    @app.get("/api/admin/schools")
    def admin_schools():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        refresh_from_kv = request.args.get("refresh") == "1"
        conn = _db_conn()
        try:
            schools = repo_list_schools(conn)
            user_counts = {
                str(row["school_id"]): {
                    "total": int(row["total"] or 0),
                    "active": int(row["active"] or 0),
                }
                for row in conn.execute(
                    """
                    SELECT school_id, COUNT(*) AS total,
                           SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active
                    FROM users
                    GROUP BY school_id
                    """
                ).fetchall()
            }
        finally:
            conn.close()
        kv_schools_by_id = {}
        if refresh_from_kv:
            kv_schools_by_id = {
                _normalize_secret(school.get("id")): school
                for school in get_schools_snapshot()
                if isinstance(school, dict) and _normalize_secret(school.get("id"))
            }
        school_items = []
        for local_school in schools:
            if not isinstance(local_school, dict) or not local_school.get("id"):
                continue
            school_id = _normalize_secret(local_school.get("id"))
            kv_school = kv_schools_by_id.get(school_id)
            school = kv_school if isinstance(kv_school, dict) else local_school
            raw_offset = school.get("reserve_day_offset")
            try:
                effective_offset = max(0, int(raw_offset))
            except Exception:
                effective_offset = 0 if school.get("reserve_next_day") is False else 1
            school_items.append(
                {
                    "id": school_id,
                    "name": school.get("name", ""),
                    "fidEnc": school.get("fidEnc", ""),
                    "seatApiMode": school.get("seat_api_mode", "auto"),
                    "triggerTime": school.get("trigger_time", ""),
                    "endtime": school.get("endtime", ""),
                    "dispatchTarget": school.get("dispatch_target", "server_relay"),
                    "serverConcurrency": school.get("server_concurrency", 13),
                    "starttime": school.get("starttime", ""),
                    "repo": school.get("repo", ""),
                    "conflictGroup": school.get("conflict_group", ""),
                    "userCount": user_counts.get(school_id, {}).get("total", 0),
                    "activeUserCount": user_counts.get(school_id, {}).get("active", 0),
                    "schedule_store_by_reserve_date": school.get("schedule_store_by_reserve_date") is True,
                    "effective_reserve_day_offset": effective_offset,
                }
            )
        return jsonify(
            {
                "ok": True,
                "schools": school_items,
                "source": "kv" if refresh_from_kv else "local",
            }
        )

    @app.get("/api/admin/school-locate")
    def admin_school_locate():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        query = _normalize_secret(request.args.get("q"))
        if not query:
            return jsonify({"ok": True, "schoolIds": []})
        pattern = f"%{query}%"
        conn = _db_conn()
        try:
            rows = conn.execute(
                """
                SELECT DISTINCT school_id
                FROM users
                WHERE phone LIKE ? OR username LIKE ? OR remark LIKE ? OR user_id LIKE ?
                ORDER BY school_id
                LIMIT 50
                """,
                (pattern, pattern, pattern, pattern),
            ).fetchall()
        finally:
            conn.close()
        return jsonify({"ok": True, "schoolIds": [str(row["school_id"]) for row in rows]})

    @app.get("/api/admin/school/<school_id>/detail")
    def admin_school_detail(school_id: str):
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(school_id)
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
            users = repo_list_users_by_school(conn, school_id)
        finally:
            conn.close()
        if not school:
            return _json_error("学校不存在", 404)
        fields = (
            "trigger_time", "endtime", "strategy", "repo", "github_token_key",
            "dispatch_target", "server_url", "server_concurrency", "seat_api_mode",
            "reserve_day_offset", "reserve_next_day", "schedule_store_by_reserve_date",
            "conflict_group", "ignore_seat_conflicts", "captcha_type", "fidEnc", "reading_zone_groups", "notes",
            "plan_extract_max_hours", "plan_extract_seat_page_id", "enable_slider",
            "enable_textclick", "enable_iconclick", "iconclick_ocr_provider",
            "enable_rotate", "rotate_ocr_provider",
        )
        config = {key: school.get(key) for key in fields if school.get(key) not in (None, "")}
        config["server_key_configured"] = bool(_normalize_secret(school.get("server_api_key")))
        show_full_phones = _normalize_secret(request.args.get("showPhones")).lower() in {
            "1", "true", "yes", "on"
        }
        today_name = DAY_OPTIONS[_beijing_now().weekday()]
        user_items = []
        for user in users:
            schedule = user.get("schedule")
            day_schedule = schedule.get(today_name) if isinstance(schedule, dict) else {}
            day_schedule = day_schedule if isinstance(day_schedule, dict) else {}
            slots = day_schedule.get("slots") if isinstance(day_schedule.get("slots"), list) else []
            today_times = [
                _normalize_secret(slot.get("times"))
                for slot in slots
                if isinstance(slot, dict) and _normalize_secret(slot.get("times"))
            ] if day_schedule.get("enabled") else []
            user_items.append(
                {
                    "id": _normalize_secret(user.get("id")),
                    "phone": _normalize_secret(user.get("phone")) if show_full_phones else _mask_phone(user.get("phone")),
                    "keyId": _normalize_secret(user.get("keyId") or user.get("key_id")),
                    "displayIdentity": (
                        _normalize_secret(user.get("keyId") or user.get("key_id"))
                        or _normalize_secret(user.get("phone"))
                        or _normalize_secret(user.get("username"))
                    ),
                    "username": _normalize_secret(user.get("username")),
                    "remark": _normalize_secret(user.get("remark")),
                    "hasPassword": bool(user.get("password")),
                    "status": _normalize_secret(user.get("status")) or "active",
                    "todayPlan": " / ".join(today_times),
                }
            )
        return jsonify({"ok": True, "school": {"id": school_id, "name": school.get("name", ""), "config": config}, "summary": {"users": len(user_items), "active": sum(1 for user in user_items if user["status"] == "active"), "paused": sum(1 for user in user_items if user["status"] == "paused")}, "users": user_items, "now": _beijing_iso_now()})

    @app.put("/api/admin/school/<school_id>")
    def admin_update_school(school_id: str):
        """Update editable school settings on the primary server and mirror them to KV."""
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(school_id)
        body = request.get_json(silent=True) or {}
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        if not isinstance(school, dict):
            school = kv.get_json(f"school:{school_id}")
        if not isinstance(school, dict):
            return _json_error("学校不存在", 404)

        next_school = dict(school)
        scalar_fields = (
            "name", "trigger_time", "endtime", "repo", "github_token_key",
            "dispatch_target", "server_url", "server_api_key", "server_concurrency", "seat_api_mode",
            "reserve_day_offset", "schedule_store_by_reserve_date", "conflict_group",
            "ignore_seat_conflicts",
            "captcha_type", "fidEnc", "plan_extract_max_hours", "plan_extract_seat_page_id",
            "reserve_next_day", "enable_slider", "enable_textclick", "enable_iconclick",
            "iconclick_ocr_provider", "enable_rotate", "rotate_ocr_provider",
        )
        for key in scalar_fields:
            if key in body:
                next_school[key] = body[key]
        if "strategy" in body:
            if not isinstance(body["strategy"], dict):
                return _json_error("strategy 必须是对象")
            next_school["strategy"] = body["strategy"]
        if "reading_zone_groups" in body:
            if not isinstance(body["reading_zone_groups"], list):
                return _json_error("reading_zone_groups 必须是数组")
            next_school["reading_zone_groups"] = body["reading_zone_groups"]

        trigger_time = _normalize_secret(next_school.get("trigger_time"))
        endtime = _normalize_secret(next_school.get("endtime"))
        if not trigger_time or reserve_scheduler.parse_seconds(trigger_time) is None:
            return _json_error("开始时间格式应为 HH:MM 或 HH:MM:SS")
        if not endtime or _normalize_hms(endtime) is None:
            return _json_error("截止时间格式应为 HH:MM:SS")
        next_school["trigger_time"] = trigger_time
        next_school["endtime"] = _normalize_hms(endtime)
        target = _normalize_secret(next_school.get("dispatch_target") or "server_relay").lower()
        if target == "server":
            target = "server_relay"
        if target not in {"server_relay", "github", "both"}:
            return _json_error("dispatch_target 只能是 server_relay、github 或 both")
        next_school["dispatch_target"] = target
        try:
            if next_school.get("reserve_day_offset") not in (None, ""):
                next_school["reserve_day_offset"] = max(0, int(next_school["reserve_day_offset"]))
            if next_school.get("server_concurrency") not in (None, ""):
                next_school["server_concurrency"] = max(1, int(next_school["server_concurrency"]))
            if next_school.get("plan_extract_max_hours") not in (None, ""):
                max_hours = float(next_school["plan_extract_max_hours"])
                if max_hours < 0:
                    return _json_error("计划最长时段不能小于 0 小时")
                next_school["plan_extract_max_hours"] = max_hours
        except (TypeError, ValueError):
            return _json_error("数值配置格式无效")

        next_school["id"] = school_id
        next_school["config_revision"] = int(next_school.get("config_revision") or 0) + 1
        next_school["updatedAt"] = _beijing_iso_now()
        kv_school = dict(next_school)
        kv_school.pop("server_api_key", None)
        try:
            with kv_write_lock():
                kv.put_json(f"school:{school_id}", kv_school)
                snapshot = get_schools_snapshot()
                next_snapshot = [
                    kv_school if isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id else item
                    for item in snapshot
                ]
                if not any(isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id for item in snapshot):
                    next_snapshot.append(kv_school)
                kv.put_json("meta:schools:full", next_snapshot)
                cache_school(next_school)
        except Exception as exc:
            return _json_error(f"学校配置保存失败：{exc}", 502)
        clear_reserve_result_admin_cache()
        public_school = dict(next_school)
        public_school.pop("server_api_key", None)
        public_school["server_key_configured"] = bool(_normalize_secret(next_school.get("server_api_key")))
        return jsonify({"ok": True, "school": public_school, "saveMode": "updated"})

    @app.post("/api/admin/trigger-test/analyze")
    def admin_trigger_test_analyze():
        """Analyze a school's scheduled trigger using virtual time only.

        This endpoint deliberately stops before dispatch_school. It calculates the
        same trigger window and active user set used by the scheduler, so an
        administrator can test a time without sending any task to an executor.
        """
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        if not school_id:
            return _json_error("请选择学校", 400)
        school = get_school_local(school_id)
        if not isinstance(school, dict):
            return _json_error("学校不存在或尚未同步", 404)

        raw_simulate_at = _normalize_secret(body.get("simulateAt"))
        try:
            simulated_at = datetime.fromisoformat(raw_simulate_at.replace("Z", "+00:00")) if raw_simulate_at else _beijing_now()
        except ValueError:
            return _json_error("模拟时间格式无效", 400)
        if simulated_at.tzinfo is None:
            simulated_at = simulated_at.replace(tzinfo=BEIJING_TZ)
        simulated_at = simulated_at.astimezone(BEIJING_TZ)

        trigger_seconds = reserve_scheduler.parse_seconds(school.get("trigger_time"))
        if trigger_seconds is None:
            return _json_error("学校缺少有效开始时间", 400)
        current_seconds = simulated_at.hour * 3600 + simulated_at.minute * 60 + simulated_at.second
        delta_seconds = current_seconds - trigger_seconds
        grace_seconds = reserve_scheduler.TRIGGER_GRACE_SECONDS
        within_window = 0 <= delta_seconds <= grace_seconds
        dispatch_key = f"{simulated_at.date().isoformat()}:{school_id}:{trigger_seconds}"
        reserve_scheduler.init_state()
        already = reserve_scheduler.already_dispatched(dispatch_key)
        users = reserve_scheduler.build_users(school, simulated_at.date())
        target = _normalize_secret(school.get("dispatch_target") or "server_relay").lower()
        if target == "server":
            target = "server_relay"
        try:
            max_concurrency = max(1, int(school.get("server_max_concurrency") or school.get("server_concurrency") or 13))
        except (TypeError, ValueError):
            max_concurrency = 13
        batch_size = max_concurrency if target == "server_relay" else 10
        estimated_batches = (len(users) + batch_size - 1) // batch_size if users else 0
        would_dispatch = within_window and not already and bool(users)
        return jsonify({
            "ok": True,
            "virtual": True,
            "school": {"id": school_id, "name": _normalize_secret(school.get("name"))},
            "triggerTime": _normalize_secret(school.get("trigger_time")),
            "endTime": _normalize_secret(school.get("endtime")),
            "simulateAt": simulated_at.isoformat(),
            "deltaSeconds": delta_seconds,
            "graceSeconds": grace_seconds,
            "withinWindow": within_window,
            "alreadyDispatched": already,
            "activeUsers": len(users),
            "activeSlots": sum(len(user.get("slots") or []) for user in users),
            "dispatchTarget": target,
            "batchSize": batch_size,
            "estimatedBatches": estimated_batches,
            "wouldDispatch": would_dispatch,
            "dispatchKey": dispatch_key,
            "message": (
                "当前模拟时间会进入调度窗口，满足条件时将生成任务。"
                if would_dispatch else
                "当前模拟时间不会产生任务，请检查开始时间、触发窗口或用户周计划。"
            ),
        })

    @app.get("/api/admin/environment/nodes")
    def environment_nodes():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("仅主服务器可配置节点", 403)
        env = load_primary_server_environment()
        return jsonify({"ok": True, "nodes": PRIMARY_SERVER_URLS,
                        "service": env.get("USER_SERVICE_HOME_URL", ""),
                        "sign": env.get("SIGN_REMOTE_EXECUTOR_URL", "").removesuffix("/api/internal/sign-dispatch"),
                        "signServerId": env.get("SIGN_ROLE_SERVER_ID", ""),
                        "githubSlots": {slot: bool(_normalize_secret(env.get("GH_TOKEN_" + slot, os.getenv("GH_TOKEN_" + slot))))
                                        for slot in "ABCDE"},
                        "githubDefault": bool(_normalize_secret(env.get("GH_TOKEN", os.getenv("GH_TOKEN"))))})

    @app.get("/api/admin/reserve-scheduler")
    def admin_reserve_scheduler_control():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("只有主服务器可以控制预约调度器", 403)

        unit = "seat-reserve-scheduler.service"

        def scheduler_status():
            active_result = subprocess.run(
                ["systemctl", "is-active", "--quiet", unit],
                check=False,
                timeout=10,
            )
            enabled_result = subprocess.run(
                ["systemctl", "is-enabled", unit],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            environment = load_primary_server_environment()
            return {
                "active": active_result.returncode == 0,
                "enabled": enabled_result.returncode == 0 and enabled_result.stdout.strip() == "enabled",
                "configured": _normalize_secret(
                    environment.get("PRIMARY_RESERVE_SCHEDULER_ENABLED")
                    or os.getenv("PRIMARY_RESERVE_SCHEDULER_ENABLED")
                ).lower() in {"1", "true", "yes", "on"},
            }

        try:
            status = scheduler_status()
        except (OSError, subprocess.SubprocessError) as exc:
            app.logger.exception("reserve scheduler toggle failed")
            return _json_error(f"无法读取主调度器状态：{str(exc)[:160]}", 503)
        return jsonify({"ok": True, **status})

    @app.get("/api/admin/user-service-home")
    def user_service_home():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        url = normalize_server_url(load_primary_server_environment().get("USER_SERVICE_HOME_URL", ""))
        if not url:
            return _json_error("请先在主服务器环境配置中选择用户管理端服务器", 409)
        return "", 302, {"Location": url + "/service.html", "Cache-Control": "no-store"}

    @app.get("/api/admin/ui-route")
    def admin_ui_route():
        environment = load_primary_server_environment()
        service_url = normalize_server_url(
            environment.get("USER_SERVICE_HOME_URL", "")
            or ("http://62.234.222.77" if not is_primary_server_request(request.host) else "")
        )
        service_host = urlparse(service_url).hostname or ""
        local_host = _normalize_secret(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP"))
        local_host = urlparse(f"//{local_host}").hostname or local_host
        is_primary = is_primary_server_request(request.host)
        return jsonify({
            "ok": True,
            "isPrimary": is_primary,
            "isUserService": bool(service_host and local_host == service_host),
            "serviceUrl": service_url,
        })

    @app.post("/api/admin/environment/service")
    @app.post("/api/admin/environment/sign")
    @app.post("/api/admin/environment/report")
    @app.post("/api/admin/environment/github")
    def admin_save_environment():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("请在主服务器配置环境", 403)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _json_error("配置格式无效", 400)
        client_ip = _admin_login_client_ip()
        if _admin_login_block_remaining(client_ip):
            return _json_error("密码验证次数过多，请稍后再试", 429)
        account = get_admin_account(_normalize_secret(session.get("admin_username")))
        if not account or not _admin_password_matches(str(body.get("password") or ""), str(account.get("passwordHash") or "")):
            _record_admin_login_failure(client_ip)
            return _json_error("管理员密码错误", 403)
        _clear_admin_login_failures(client_ip)
        if request.path.endswith(("/sign", "/service")):
            try:
                target = normalize_server_url(str(body.get("executor") or ""))
            except ValueError:
                target = ""
            if not target:
                return _json_error("请选择已登记的执行服务器地址", 400)
            updates = ({"USER_SERVICE_HOME_URL": target} if request.path.endswith("/service")
                       else {"SIGN_REMOTE_EXECUTOR_URL": target + "/api/internal/sign-dispatch"})
        elif request.path.endswith("/report"):
            updates = {}
            center = str(body.get("center") or "").strip()
            if center:
                try:
                    url = normalize_server_url(center)
                except ValueError:
                    url = ""
                if not url:
                    return _json_error("请输入已登记节点的结果中心地址", 400)
                updates["RESERVE_RESULT_CENTER_URL"] = url
            server_id = str(body.get("serverId") or "").strip()
            if server_id:
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", server_id):
                    return _json_error("服务器标识格式无效", 400)
                updates["RESERVE_RESULT_SERVER_ID"] = server_id
            token = str(body.get("token") or "").strip()
            if token:
                if not re.fullmatch(r"[A-Za-z0-9_./+=-]{1,500}", token):
                    return _json_error("上报令牌格式无效", 400)
                updates["RESERVE_RESULT_REPORT_TOKEN"] = token
            if not updates:
                return _json_error("请至少填写一项上报配置", 400)
        else:
            token_fields = {"default": "GH_TOKEN", **{slot: "GH_TOKEN_" + slot for slot in "ABCDE"}}
            supplied_tokens = body.get("tokens")
            if "tokens" not in body:
                slot = str(body.get("slot") or "").strip().upper()
                supplied_tokens = {slot or "default": body.get("token")}
            if not isinstance(supplied_tokens, dict) or supplied_tokens.keys() - token_fields.keys():
                return _json_error("GitHub 密钥请选择默认槽位或 A–E", 400)
            updates = {}
            for slot, value in supplied_tokens.items():
                env_key = token_fields[slot]
                if not isinstance(value, str):
                    return _json_error(f"{env_key} 格式无效", 400)
                token = value.strip()
                if not token:
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,1024}", token):
                    return _json_error(f"{env_key} 格式无效", 400)
                updates[env_key] = token
            if not updates:
                return _json_error("请至少填写一个要新增或更新的密钥", 400)
        try:
            update_environment_file(updates)
        except OSError:
            return _json_error("环境文件写入失败，请检查服务权限", 500)
        if request.path.endswith(("/sign", "/service")):
            environment = load_primary_server_environment()
            service_url = normalize_server_url(environment.get("USER_SERVICE_HOME_URL", ""))
            sign_url = str(environment.get("SIGN_REMOTE_EXECUTOR_URL", "")).strip()
            sign_host = urlparse(sign_url).hostname or ""
            local_host = str(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "").strip()
            if sign_host:
                local_role_values = {
                    "SIGN_EXECUTOR_SERVER_ID": sign_host,
                    "SIGN_ROLE_SERVER_ID": sign_host,
                }
                try:
                    update_environment_file(local_role_values)
                    os.environ.update(local_role_values)
                except OSError:
                    return _json_error("签到负责人配置写入失败，请检查服务权限", 500)
            role_payload = {
                "serviceUrl": service_url,
                "signUrl": sign_url if sign_host else "",
                "signServerId": sign_host,
            }
            failures = []
            for node_url in PRIMARY_SERVER_URLS:
                if urlparse(node_url).hostname == str(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or ""):
                    continue
                try:
                    encrypted = encrypt_dispatch_payload({"api_key": server_dispatch_api_key, "payload": role_payload})
                    response = requests.post(
                        f"{node_url}/api/internal/server-role-config",
                        json={"encrypted_payload": encrypted}, timeout=8, allow_redirects=False,
                    )
                    result = response.json() if response.content else {}
                    if not response.ok or not isinstance(result, dict) or result.get("ok") is not True:
                        failures.append(node_url)
                except (requests.RequestException, ValueError):
                    failures.append(node_url)
            if failures:
                return _json_error("本机已保存角色配置，但部分节点同步失败：" + ", ".join(failures), 502)
        return jsonify({"ok": True})

    @app.post("/api/internal/server-role-config")
    def internal_server_role_config():
        if not server_dispatch_api_key:
            return _json_error("SERVER_DISPATCH_API_KEY 未配置", 503)
        envelope = request.get_json(silent=True) or {}
        try:
            decoded = decrypt_dispatch_payload(envelope.get("encrypted_payload"))
        except (RuntimeError, ValueError, TypeError):
            return _json_error("服务器角色配置加密请求无效", 400)
        supplied_key = _normalize_secret(decoded.get("api_key"))
        if not supplied_key or not hmac.compare_digest(supplied_key, server_dispatch_api_key):
            return _json_error("server dispatch api key 无效", 403)
        payload = decoded.get("payload")
        if not isinstance(payload, dict):
            return _json_error("服务器角色配置格式无效", 400)
        raw_service_url = _normalize_secret(payload.get("serviceUrl"))
        service_url = normalize_server_url(raw_service_url) if raw_service_url else ""
        sign_url = _normalize_secret(payload.get("signUrl"))
        sign_host = _normalize_secret(payload.get("signServerId"))
        parsed_sign = urlparse(sign_url)
        if raw_service_url and not service_url:
            return _json_error("用户管理端地址无效", 400)
        if sign_url and (parsed_sign.scheme not in {"http", "https"} or parsed_sign.hostname not in {urlparse(url).hostname for url in PRIMARY_SERVER_URLS} or parsed_sign.path != "/api/internal/sign-dispatch"):
            return _json_error("服务器角色目标地址无效", 400)
        if sign_url and sign_host != parsed_sign.hostname:
            return _json_error("签到负责人标识与目标地址不一致", 400)
        if not service_url and not sign_url:
            return _json_error("角色配置为空", 400)
        local_host = str(load_primary_server_environment().get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "").strip()
        values = {}
        if service_url:
            values["USER_SERVICE_HOME_URL"] = service_url
        if sign_url:
            values.update({
                "SIGN_REMOTE_EXECUTOR_URL": sign_url,
                "SIGN_EXECUTOR_SERVER_ID": sign_host,
                "SIGN_ROLE_SERVER_ID": sign_host,
                "SIGN_EXECUTOR_ENABLED": "1" if local_host == sign_host else "0",
            })
        try:
            update_environment_file(values)
        except OSError:
            return _json_error("环境文件写入失败，请检查服务权限", 500)
        os.environ.update(values)
        if sign_url:
            _sync_sign_source_references()
        return jsonify({"ok": True})

    @app.post("/api/internal/sign-executor-proxy")
    def internal_sign_executor_proxy():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        payload = request.get_json(silent=True) or {}
        executor_host = urlparse(sign_executor_url).hostname or ""
        if not sign_executor_url or not executor_host or executor_host == sign_server_id:
            return _json_error("签到执行节点地址无效或指向本机", 503)
        try:
            envelope = encrypt_dispatch_payload({
                "api_key": sign_control_token,
                "payload": payload,
            })
            response = requests.post(
                sign_executor_url,
                json={"encrypted_payload": envelope},
                timeout=120,
                allow_redirects=False,
            )
            result = response.json() if response.content else {}
        except (requests.RequestException, ValueError, RuntimeError) as exc:
            app.logger.warning("sign executor dispatch failed: %s", exc)
            return _json_error("签到执行节点暂时无法连接", 502)
        if not isinstance(result, dict):
            return _json_error("签到执行节点返回无效响应", 502)
        return jsonify(result), response.status_code if 100 <= response.status_code < 600 else 502

    @app.route("/api/admin/school/<school_id>/test-override", methods=["GET", "POST"])
    def admin_school_test_override(school_id: str):
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("只有主服务器可以设置学校测试覆盖", 403)
        school_id = _normalize_secret(school_id)
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        if not school:
            return _json_error("学校不存在", 404)
        if request.method == "GET":
            return jsonify({"ok": True, "override": reserve_scheduler.get_test_override(school_id)})

        body = request.get_json(silent=True) or {}
        action = _normalize_secret(body.get("action") or "start").lower()
        if action in {"stop", "disable"}:
            reserve_scheduler.clear_test_override(school_id)
            return jsonify({"ok": True, "override": None})
        trigger_time = _normalize_hms(body.get("testTriggerTime"))
        endtime = _normalize_hms(body.get("testEndTime"))
        if not trigger_time or not endtime:
            return _json_error("测试开始时间应为 HH:MM，测试截止时间应为 HH:MM:SS", 400)
        if trigger_time == _normalize_hms(school.get("trigger_time")) and endtime == _normalize_hms(school.get("endtime")):
            return _json_error("测试时间不能和正式时间完全一致", 400)
        try:
            reserve_day_offset = int(body.get("reserveDayOffset"))
        except (TypeError, ValueError):
            return _json_error("预约日期请选择今天或明天", 400)
        if reserve_day_offset not in {0, 1}:
            return _json_error("预约日期请选择今天或明天", 400)
        override = reserve_scheduler.save_test_override(
            school_id,
            trigger_time,
            endtime,
            reserve_day_offset,
        )
        return jsonify({"ok": True, "override": override})

    @app.post("/api/admin/reserve-trigger/<school_id>")
    def admin_reserve_trigger(school_id: str):
        """Trigger a reservation task from the primary server.

        This endpoint deliberately reads the primary server's local repository and
        calls the primary dispatch endpoints. The Cloudflare Worker is not part of
        this manual or scheduled task path.
        """
        auth_error = require_admin()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("只有主服务器可以触发抢座任务", 403)

        school_id = _normalize_secret(school_id)
        body = request.get_json(silent=True) or {}
        user_id = _normalize_secret(body.get("userId") or body.get("user_id"))
        conn = _db_conn()
        try:
            school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        if not school:
            return _json_error("学校不存在", 404)

        test_override = reserve_scheduler.get_test_override(school_id)
        if test_override:
            school = {
                **school,
                "trigger_time": test_override["triggerTime"],
                "endtime": test_override["endTime"],
                "reserve_day_offset": test_override["reserveDayOffset"],
                "test_time_override_active": True,
            }

        trigger_time = body.get("triggerTime")
        if trigger_time and not test_override:
            if not isinstance(trigger_time, str) or reserve_scheduler.parse_seconds(trigger_time) is None:
                return _json_error("本次开始时间无效", 400)
            school = {**school, "trigger_time": trigger_time}

        result = reserve_scheduler.dispatch_school(
            school,
            reserve_scheduler.now_beijing(),
            server_dispatch_api_key,
            force=True,
            user_id=user_id,
        )
        result["testOverrideApplied"] = bool(test_override)
        status = 202 if result.get("ok") else 502
        return jsonify(result), status

    @app.get("/api/admin/sign-schools")
    def admin_sign_schools():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        conn = _db_conn()
        try:
            schools = repo_list_schools(conn)
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "schools": [
                    {
                        "schoolId": _normalize_secret(school.get("id")),
                        "schoolName": _normalize_secret(school.get("name")),
                        "apiFamily": _sign_api_family(school),
                    }
                    for school in schools
                    if isinstance(school, dict) and _normalize_secret(school.get("id"))
                ],
            }
        )

    @app.get("/api/internal/sign-control")
    def internal_sign_control_status():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if current_sign_control_base_url():
            data = _call_sign_control(
                "GET",
                f"/api/internal/sign-control?schoolId={school_id}&userId={user_id}",
            )
            return jsonify(data), 200 if data.get("ok") else 404
        result = _sign_user_control_status(school_id, user_id)
        return jsonify(result), 200 if result.get("ok") else 404

    @app.put("/api/internal/sign-control")
    def internal_update_sign_control():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if not isinstance(body.get("enabled"), bool):
            return _json_error("enabled 必须明确为 true 或 false")
        if current_sign_control_base_url():
            data = _call_sign_control("PUT", "/api/internal/sign-control", body)
            return jsonify(data), 200 if data.get("ok") else 404
        result = _set_sign_user_auto(
            school_id, user_id, body.get("enabled") is True,
            _normalize_secret(body.get("changeSource")) or "internal_api",
        )
        return jsonify(result), 200 if result.get("ok") else 404

    @app.post("/api/internal/sign-control/collect")
    def internal_collect_sign_control():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        api_mode = _normalize_secret(body.get("api")) or "configured"
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if current_sign_control_base_url():
            data = _call_sign_control("POST", "/api/internal/sign-control/collect", body)
            return jsonify(data), 202 if data.get("ok") else 400
        result = _start_sign_collect_for_user(school_id, user_id, api_mode)
        return jsonify(result), 202 if result.get("ok") else 400

    @app.post("/api/internal/sign-control/sign-now")
    def internal_sign_now():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if current_sign_control_base_url():
            data = _call_sign_control(
                "POST", "/api/internal/sign-control/sign-now", body, timeout=120
            )
        else:
            data = _sign_now_for_user(school_id, user_id)
        return jsonify(data), 200 if data.get("ok") else 400

    @app.post("/api/internal/sign-dispatch/planned")
    @app.post("/api/internal/sign-dispatch")
    def internal_sign_dispatch():
        body = request.get_json(silent=True) or {}
        encrypted_payload = _normalize_secret(body.get("encrypted_payload"))
        if encrypted_payload:
            try:
                envelope = decrypt_dispatch_payload(encrypted_payload)
                supplied_key = _normalize_secret(envelope.get("api_key"))
                if not server_dispatch_api_key or not supplied_key or not hmac.compare_digest(supplied_key, server_dispatch_api_key):
                    return _json_error("server dispatch api key 无效", 403)
                body = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
            except (RuntimeError, ValueError) as exc:
                return _json_error(str(exc), 400)
        else:
            auth_error = _require_server_dispatch_api_key()
            if auth_error:
                return auth_error
        if _normalize_secret(os.getenv("SIGN_EXECUTOR_ENABLED", "0")).lower() not in {"1", "true", "yes", "on"}:
            return _json_error("本服务器未启用签到执行节点", 404)
        user = body.get("user")
        school = body.get("school")
        targets = body.get("targets")
        if not isinstance(user, dict) or not isinstance(school, dict) or not isinstance(targets, list):
            return _json_error("签到任务必须包含 user、school 和 targets")
        try:
            if request.path.endswith("/planned"):
                reserve_id = _normalize_secret(body.get("reserveId"))
                if not reserve_id:
                    return _json_error("签到计划缺少预约编号", 400)
                result = sign_user_payload_now(user, school, targets, planned_reserve_id=reserve_id)
            else:
                result = sign_user_payload_now(user, school, targets)
        except Exception as exc:
            app.logger.exception("remote sign task failed")
            return _json_error(f"签到执行失败：{exc}", 500)
        return jsonify(result), 200 if result.get("ok") else 400

    @app.get("/api/internal/sign-dispatch/ready")
    def internal_sign_dispatch_ready():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        enabled = _normalize_secret(os.getenv("SIGN_EXECUTOR_ENABLED", "0")).lower() in {
            "1", "true", "yes", "on"
        }
        if not enabled:
            return _json_error("本服务器未启用签到执行节点", 503)
        return jsonify({"ok": True, "executorEnabled": True})

    @app.get("/api/internal/sign-feature-dashboard")
    def internal_sign_feature_dashboard():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        if current_sign_control_base_url():
            data = _call_sign_control("GET", "/api/internal/sign-feature-dashboard")
            return jsonify(data), 200 if data.get("ok") else 400
        result = _sign_feature_visibility_dashboard()
        return jsonify(result), 200 if result.get("ok") else 400

    @app.put("/api/internal/sign-feature-school")
    def internal_sign_feature_school():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")
        if current_sign_control_base_url():
            data = _call_sign_control("PUT", "/api/internal/sign-feature-school", body)
            return jsonify(data), 200 if data.get("ok") else 404
        result = _set_sign_school_feature_visible(
            school_id, body.get("visible") is True,
            _normalize_secret(body.get("changeSource")) or "internal_api",
        )
        return jsonify(result), 200 if result.get("ok") else 404

    @app.put("/api/internal/sign-feature-user")
    def internal_sign_feature_user():
        auth_error = _require_sign_control_token()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        override = _normalize_secret(body.get("override"))
        if override == "inherit":
            override = ""
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if current_sign_control_base_url():
            data = _call_sign_control(
                "PUT",
                "/api/internal/sign-feature-user",
                {"schoolId": school_id, "userId": user_id, "override": override},
            )
            return jsonify(data), 200 if data.get("ok") else 404
        result = _set_sign_user_feature_visible(
            school_id, user_id, override,
            _normalize_secret(body.get("changeSource")) or "internal_api",
        )
        return jsonify(result), 200 if result.get("ok") else 404

    @app.put("/api/internal/sign-preference-mirror")
    def internal_sign_preference_mirror():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        try:
            _persist_sign_preferences(
                school_id,
                user_id,
                feature_visible=body.get("featureVisible"),
                feature_override=body.get("featureOverride"),
                auto_enabled=body.get("autoEnabled"),
                control_version=body.get("signControlVersion"),
            )
        except Exception as exc:
            return _json_error(str(exc), 502)
        return jsonify({"ok": True, "schoolId": school_id, "userId": user_id})

    @app.get("/api/admin/sign-dashboard")
    def admin_sign_dashboard():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            school_rows = conn.execute(
                """
                SELECT
                    s.school_id, s.school_name, s.api_family,
                    COALESCE(scfg.auto_enabled, 0) AS school_auto_enabled,
                    COALESCE(scfg.auto_time, '04:00') AS school_auto_time,
                    COUNT(DISTINCT u.user_id) AS user_count,
                    COUNT(DISTINCT CASE WHEN COALESCE(cfg.auto_enabled, 0) = 1 THEN u.user_id END) AS auto_user_count,
                    COUNT(DISTINCT r.id) AS record_count,
                    MAX(COALESCE(a.collected_at, r.collected_at, '')) AS last_collected_at,
                    (
                        SELECT MIN(t.due_at)
                        FROM scheduled_sign_requests t
                        WHERE t.school_id = s.school_id AND t.status = 'pending'
                    ) AS next_followup_at
                FROM source_schools s
                LEFT JOIN school_collection_settings scfg ON scfg.school_id = s.school_id
                LEFT JOIN source_users u ON u.school_id = s.school_id AND u.user_status != 'deleted'
                LEFT JOIN user_collection_settings cfg ON cfg.user_id = u.user_id
                LEFT JOIN current_reservation_collections r ON r.school_id = s.school_id
                LEFT JOIN collection_attempts a ON a.school_id = s.school_id
                GROUP BY s.school_id, s.school_name, s.api_family, scfg.auto_enabled, scfg.auto_time
                ORDER BY s.school_name, s.school_id
                """
            ).fetchall()
            user_rows = conn.execute(
                """
                SELECT
                    u.user_id, u.school_id, u.account, u.username, u.remark, u.source_json, u.user_status,
                    COALESCE(cfg.auto_enabled, 0) AS auto_enabled,
                    COALESCE(cfg.auto_time, '04:00') AS auto_time,
                    COALESCE(cfg.last_auto_date, '') AS last_auto_date,
                    COUNT(DISTINCT r.id) AS record_count,
                    MAX(COALESCE(a.collected_at, r.collected_at, '')) AS last_collected_at,
                    (
                        SELECT aa.collection_status
                        FROM collection_attempts aa
                        WHERE aa.user_id = u.user_id
                        ORDER BY aa.id DESC
                        LIMIT 1
                    ) AS last_status,
                    (
                        SELECT MIN(t.due_at)
                        FROM scheduled_sign_requests t
                        WHERE t.user_id = u.user_id AND t.status = 'pending'
                    ) AS next_followup_at
                FROM source_users u
                LEFT JOIN user_collection_settings cfg ON cfg.user_id = u.user_id
                LEFT JOIN current_reservation_collections r ON r.user_id = u.user_id
                LEFT JOIN collection_attempts a ON a.user_id = u.user_id
                WHERE u.user_status != 'deleted'
                GROUP BY
                    u.user_id, u.school_id, u.account, u.username, u.remark, u.source_json, u.user_status,
                    cfg.auto_enabled, cfg.auto_time, cfg.last_auto_date
                ORDER BY u.school_id, u.remark, u.account, u.user_id
                """
            ).fetchall()
        finally:
            conn.close()
        users_by_school: dict[str, list[dict]] = {}
        for row in user_rows:
            users_by_school.setdefault(row["school_id"], []).append(
                {
                    "userId": row["user_id"],
                    "account": row["account"],
                    "displayIdentity": _sign_display_identity(row["source_json"], row["account"]),
                    "username": row["username"],
                    "remark": row["remark"],
                    "nickname": _sign_user_nickname(row["source_json"]),
                    "status": row["user_status"],
                    "autoEnabled": bool(row["auto_enabled"]),
                    "autoTime": row["auto_time"],
                    "lastAutoDate": row["last_auto_date"],
                    "recordCount": int(row["record_count"] or 0),
                    "lastCollectedAt": row["last_collected_at"],
                    "lastStatus": row["last_status"] or "",
                    "nextSignAt": row["next_followup_at"] or "",
                }
            )
        return jsonify(
            {
                "ok": True,
                "autoTime": "04:00",
                "signRuntime": _sign_runtime_status(),
                "schools": [
                    {
                        "schoolId": row["school_id"],
                        "schoolName": row["school_name"],
                        "apiFamily": row["api_family"],
                        "schoolAutoEnabled": bool(row["school_auto_enabled"]),
                        "schoolAutoTime": row["school_auto_time"],
                        "userCount": int(row["user_count"] or 0),
                        "autoUserCount": int(row["auto_user_count"] or 0),
                        "recordCount": int(row["record_count"] or 0),
                        "lastCollectedAt": row["last_collected_at"],
                        "nextSignAt": row["next_followup_at"] or "",
                        "users": users_by_school.get(row["school_id"], []),
                    }
                    for row in school_rows
                ],
            }
        )

    @app.put("/api/admin/sign-user-auto")
    def admin_sign_user_auto():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        if not isinstance(body.get("enabled"), bool):
            return _json_error("enabled 必须明确为 true 或 false")
        enabled = body.get("enabled") is True
        if current_sign_control_base_url():
            try:
                data = _call_sign_control(
                    "PUT",
                    "/api/internal/sign-control",
                    {
                        "schoolId": school_id, "userId": user_id, "enabled": enabled,
                        "changeSource": "admin_user_control",
                    },
                )
            except Exception as exc:
                return _json_error(f"更新自动签到设置失败：{exc}", 502)
            if data.get("ok"):
                try:
                    _persist_sign_preferences(
                        school_id, user_id, auto_enabled=enabled,
                        control_version=data.get("signControlVersion"),
                    )
                except Exception as exc:
                    return _json_error(f"签到服务器已更新，但101主库保存失败：{exc}", 502)
            return jsonify(data), 200 if data.get("ok") else 400
        runtime = _sign_runtime_status()
        if enabled and not runtime.get("enabled"):
            return _json_error(runtime.get("message") or "本服务器未启用采集和签到功能", 409)
        result = _set_sign_user_auto(school_id, user_id, enabled, "admin_user_control")
        if not result.get("ok"):
            return _json_error(result.get("error") or "更新失败", 404)
        try:
            _persist_sign_preferences(
                school_id, user_id, auto_enabled=enabled,
                control_version=result.get("signControlVersion"),
            )
        except Exception as exc:
            return _json_error(f"签到设置已更新，但101主库保存失败：{exc}", 502)
        return jsonify(
            {
                "ok": True,
                "schoolId": school_id,
                "userId": user_id,
                "autoEnabled": enabled,
                "autoTime": "04:00",
                "nextSignTimer": result.get("nextSignTimer"),
            }
        )

    @app.put("/api/admin/sign-school-auto")
    def admin_sign_school_auto():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")
        if not isinstance(body.get("enabled"), bool):
            return _json_error("enabled 必须明确为 true 或 false")
        enabled = body.get("enabled") is True
        runtime = _sign_runtime_status()
        if enabled and not runtime.get("enabled"):
            return _json_error(runtime.get("message") or "本服务器未启用采集和签到功能", 409)
        _sync_sign_source_references()
        conn = _sign_db_conn()
        try:
            school = conn.execute(
                "SELECT school_id FROM source_schools WHERE school_id = ?",
                (school_id,),
            ).fetchone()
            if not school:
                return _json_error("学校不存在", 404)
            now_iso = _beijing_iso_now()
            conn.execute(
                """
                INSERT INTO school_collection_settings (
                    school_id, auto_enabled, auto_time, updated_at
                ) VALUES (?, ?, '04:00', ?)
                ON CONFLICT(school_id) DO UPDATE SET
                    auto_enabled=excluded.auto_enabled,
                    auto_time='04:00',
                    updated_at=excluded.updated_at
                """,
                (school_id, 1 if enabled else 0, now_iso),
            )
            if not enabled:
                conn.execute(
                    """
                    UPDATE scheduled_sign_requests
                    SET status = 'cancelled', updated_at = ?
                    WHERE school_id = ?
                      AND status = 'pending'
                      AND NOT EXISTS (
                          SELECT 1
                          FROM user_collection_settings cfg
                          WHERE cfg.user_id = scheduled_sign_requests.user_id
                            AND cfg.auto_enabled = 1
                      )
                    """,
                    (now_iso, school_id),
                )
                conn.execute(
                    """
                    UPDATE legacy_account_handoffs
                    SET sign_status = 'cancelled', completed_at = ?, old_phone = '', old_password_cipher = ''
                    WHERE school_id = ? AND sign_status NOT IN ('completed', 'cancelled', 'expired')
                      AND NOT EXISTS (
                          SELECT 1 FROM user_collection_settings cfg
                          WHERE cfg.user_id = legacy_account_handoffs.user_id AND cfg.auto_enabled = 1
                      )
                    """,
                    (now_iso, school_id),
                )
            conn.commit()
        finally:
            conn.close()
        next_timer = _refresh_sign_timer()
        return jsonify(
            {
                "ok": True,
                "schoolId": school_id,
                "schoolAutoEnabled": enabled,
                "schoolAutoTime": "04:00",
                "nextSignTimer": next_timer,
            }
        )

    @app.get("/api/admin/sign-users")
    def admin_sign_users():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")
        conn = _db_conn()
        try:
            users = repo_list_users_by_school(conn, school_id)
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "users": [
                    {
                        "userId": _normalize_secret(user.get("id")),
                        "account": _normalize_secret(user.get("phone") or user.get("username")),
                        "remark": _normalize_secret(user.get("remark")),
                        "status": _normalize_secret(user.get("status")) or "active",
                    }
                    for user in users
                    if isinstance(user, dict) and _normalize_secret(user.get("id"))
                ],
            }
        )

    @app.post("/api/admin/sign-collect")
    def admin_sign_collect():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        api_mode = _normalize_secret(body.get("api")) or "configured"
        if api_mode not in {"configured", "auto", *SIGN_API_FAMILIES}:
            return _json_error("api 参数无效")
        if user_id and not school_id:
            return _json_error("采集单个用户时必须指定学校")
        if school_id and user_id and not get_user(school_id, user_id):
            return _json_error("指定用户不存在", 404)

        result = _start_sign_collect_for_user(school_id, user_id, api_mode)
        if not result.get("ok"):
            return _json_error(result.get("error") or "启动失败")
        return jsonify(result), 202

    @app.delete("/api/admin/sign-user-results")
    def admin_delete_sign_user_results():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId") or request.args.get("schoolId"))
        user_id = _normalize_secret(body.get("userId") or request.args.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")
        _sync_sign_source_references()
        now_iso = _beijing_iso_now()
        conn = _sign_db_conn()
        try:
            user = conn.execute(
                "SELECT user_id FROM source_users WHERE school_id = ? AND user_id = ?",
                (school_id, user_id),
            ).fetchone()
            if not user:
                return _json_error("用户不存在", 404)
            record_deleted = conn.execute(
                "DELETE FROM current_reservation_collections WHERE school_id = ? AND user_id = ?",
                (school_id, user_id),
            ).rowcount
            attempt_deleted = conn.execute(
                "DELETE FROM collection_attempts WHERE school_id = ? AND user_id = ?",
                (school_id, user_id),
            ).rowcount
            sign_cancelled = conn.execute(
                """
                UPDATE scheduled_sign_requests
                SET status = 'cancelled', updated_at = ?
                WHERE school_id = ? AND user_id = ? AND status = 'pending'
                """,
                (now_iso, school_id, user_id),
            ).rowcount
            conn.commit()
        finally:
            conn.close()
        next_timer = _refresh_sign_timer()
        return jsonify(
            {
                "ok": True,
                "schoolId": school_id,
                "userId": user_id,
                "deletedRecords": record_deleted,
                "deletedAttempts": attempt_deleted,
                "cancelledSignRequests": sign_cancelled,
                "nextSignTimer": next_timer,
            }
        )

    @app.get("/api/admin/sign-jobs")
    def admin_sign_jobs():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        conn = _sign_db_conn()
        try:
            rows = conn.execute(
                """
                SELECT job_id, status, school_id, user_id, api_mode, created_at,
                       updated_at, result_json, error_message
                FROM collection_jobs
                ORDER BY updated_at DESC
                LIMIT 50
                """
            ).fetchall()
        finally:
            conn.close()
        jobs = [
            {
                "jobId": row["job_id"],
                "status": row["status"],
                "schoolId": row["school_id"],
                "userId": row["user_id"],
                "api": row["api_mode"],
                "createdAt": row["created_at"],
                "updatedAt": row["updated_at"],
                "result": json.loads(row["result_json"] or "{}"),
                "error": row["error_message"],
            }
            for row in rows
        ]
        return jsonify({"ok": True, "jobs": jobs})

    @app.get("/api/admin/sign-attempts")
    def admin_sign_attempts():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        conn = _sign_db_conn()
        try:
            rows = conn.execute(
                """
                SELECT
                    a.run_id, a.collected_at, a.school_id, a.user_id,
                    a.collection_status, a.error_message, a.matched_record_count,
                    s.school_name, s.api_family, u.account, u.username, u.remark, u.source_json
                FROM collection_attempts a
                JOIN source_schools s ON s.school_id = a.school_id
                JOIN source_users u ON u.user_id = a.user_id
                WHERE (? = '' OR a.school_id = ?)
                  AND (? = '' OR a.user_id = ?)
                ORDER BY a.id DESC
                LIMIT 200
                """,
                (school_id, school_id, user_id, user_id),
            ).fetchall()
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "attempts": [
                    {
                        "runId": row["run_id"],
                        "collectedAt": row["collected_at"],
                        "schoolId": row["school_id"],
                        "schoolName": row["school_name"],
                        "userId": row["user_id"],
                        "account": row["account"],
                        "username": row["username"],
                        "remark": row["remark"],
                        "nickname": _sign_user_nickname(row["source_json"]),
                        "apiFamily": row["api_family"],
                        "collectionStatus": row["collection_status"],
                        "errorMessage": row["error_message"],
                        "matchedRecordCount": row["matched_record_count"],
                    }
                    for row in rows
                ],
            }
        )

    @app.get("/api/admin/sign-tasks")
    def admin_sign_tasks():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        status = _normalize_secret(request.args.get("status"))
        conn = _sign_db_conn()
        try:
            rows = conn.execute(
                """
                SELECT
                    t.id, t.task_key, t.school_id, t.user_id, t.reserve_id,
                    t.api_family, t.reserve_start_at, t.schedule_base_at,
                    t.target_window, t.due_at, t.request_url, t.status,
                    t.attempt_count, t.created_at, t.updated_at, t.executed_at,
                    t.dispatch_jitter_seconds, t.response_status, t.error_message,
                    s.school_name, u.account, u.username, u.remark, u.source_json
                FROM scheduled_sign_requests t
                JOIN source_schools s ON s.school_id = t.school_id
                JOIN source_users u ON u.user_id = t.user_id
                WHERE (? = '' OR t.school_id = ?)
                  AND (? = '' OR t.user_id = ?)
                  AND (? = '' OR t.status = ?)
                ORDER BY
                    CASE t.status
                        WHEN 'pending' THEN 0
                        WHEN 'running' THEN 1
                        WHEN 'failed' THEN 2
                        WHEN 'completed' THEN 3
                        ELSE 4
                    END,
                    t.due_at,
                    t.id
                LIMIT 500
                """,
                (school_id, school_id, user_id, user_id, status, status),
            ).fetchall()
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "tasks": [
                    {
                        "id": row["id"],
                        "taskKey": row["task_key"],
                        "schoolId": row["school_id"],
                        "schoolName": row["school_name"],
                        "userId": row["user_id"],
                        "account": row["account"],
                        "username": row["username"],
                        "remark": row["remark"],
                        "nickname": _sign_user_nickname(row["source_json"]),
                        "reserveId": row["reserve_id"],
                        "apiFamily": row["api_family"],
                        "reserveStartAt": row["reserve_start_at"],
                        "scheduleBaseAt": row["schedule_base_at"],
                        "targetWindow": row["target_window"],
                        "dueAt": row["due_at"],
                        "requestUrl": row["request_url"],
                        "status": row["status"],
                        "attemptCount": row["attempt_count"],
                        "createdAt": row["created_at"],
                        "updatedAt": row["updated_at"],
                        "executedAt": row["executed_at"],
                        "dispatchJitterSeconds": row["dispatch_jitter_seconds"],
                        "responseStatus": row["response_status"],
                        "errorMessage": row["error_message"],
                    }
                    for row in rows
                ],
            }
        )

    @app.get("/api/admin/sign-audit")
    def admin_sign_audit():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId 和 userId 不能为空")
        cutoff = (sign_now_beijing() - timedelta(days=3)).isoformat()
        conn = _sign_db_conn()
        try:
            user_row = conn.execute(
                "SELECT account, source_json FROM source_users WHERE school_id = ? AND user_id = ?",
                (school_id, user_id),
            ).fetchone()
            attempts = conn.execute(
                """
                SELECT run_id, collected_at, collection_status, error_message,
                       matched_record_count, response_json
                FROM collection_attempts
                WHERE school_id = ? AND user_id = ? AND collected_at >= ?
                ORDER BY collected_at DESC, id DESC
                """,
                (school_id, user_id, cutoff),
            ).fetchall()
            tasks = conn.execute(
                """
                SELECT id, reserve_id, reserve_start_at, target_window, due_at, request_url,
                       status, attempt_count, created_at, executed_at,
                       dispatch_jitter_seconds, response_status, response_json,
                       error_message
                FROM scheduled_sign_requests
                WHERE school_id = ? AND user_id = ?
                  AND (created_at >= ? OR due_at >= ? OR executed_at >= ?)
                ORDER BY due_at DESC, id DESC
                """,
                (school_id, user_id, cutoff, cutoff, cutoff),
            ).fetchall()
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "cutoff": cutoff,
                "account": user_row["account"] if user_row else "",
                "displayIdentity": _sign_display_identity(user_row["source_json"], user_row["account"]) if user_row else "",
                "attempts": [
                    {
                        "runId": row["run_id"],
                        "collectedAt": row["collected_at"],
                        "status": row["collection_status"],
                        "matchedRecordCount": row["matched_record_count"],
                        "response": row["response_json"],
                        "error": row["error_message"],
                    }
                    for row in attempts
                ],
                "tasks": [
                    {
                        "id": row["id"],
                        "reserveId": row["reserve_id"],
                        "reserveStartAt": row["reserve_start_at"],
                        "targetWindow": row["target_window"],
                        "dueAt": row["due_at"],
                        "requestUrl": row["request_url"],
                        "status": row["status"],
                        "attemptCount": row["attempt_count"],
                        "createdAt": row["created_at"],
                        "executedAt": row["executed_at"],
                        "dispatchJitterSeconds": row["dispatch_jitter_seconds"],
                        "responseStatus": row["response_status"],
                        "response": row["response_json"],
                        "error": row["error_message"],
                    }
                    for row in tasks
                ],
            }
        )

    @app.get("/api/admin/sign-task-summary")
    def admin_sign_task_summary():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        def _hm(value: str) -> str:
            raw = _normalize_secret(value)
            if "T" in raw:
                return raw.split("T", 1)[1][:5]
            return raw[:5] if len(raw) >= 5 else raw

        conn = _sign_db_conn()
        try:
            summary_rows = conn.execute(
                """
                SELECT
                    target_window,
                    schedule_base_at,
                    MIN(reserve_start_at) AS reserve_start_at,
                    MIN(due_at) AS first_due_at,
                    MAX(due_at) AS last_due_at,
                    COUNT(*) AS task_count,
                    COUNT(DISTINCT school_id) AS school_count,
                    COUNT(DISTINCT user_id) AS user_count
                FROM scheduled_sign_requests
                WHERE status IN ('pending', 'running')
                GROUP BY target_window, schedule_base_at
                ORDER BY first_due_at, target_window
                LIMIT 200
                """
            ).fetchall()
            status_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_count,
                    SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running_count,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_count,
                    SUM(CASE WHEN status IN ('failed', 'rejected') THEN 1 ELSE 0 END) AS failed_count
                FROM scheduled_sign_requests
                """
            ).fetchone()
        finally:
            conn.close()
        tasks = []
        for row in summary_rows:
            window = row["target_window"] or ""
            count = int(row["task_count"] or 0)
            tasks.append(
                {
                    "targetWindow": window,
                    "scheduleBaseAt": row["schedule_base_at"],
                    "reserveStartAt": row["reserve_start_at"],
                    "firstDueAt": row["first_due_at"],
                    "lastDueAt": row["last_due_at"],
                    "taskCount": count,
                    "schoolCount": int(row["school_count"] or 0),
                    "userCount": int(row["user_count"] or 0),
                    "windowLabel": f"{window} 执行",
                    "displayText": f"{window} 要执行 {count} 份签到",
                    "timeRangeText": f"{_hm(row['first_due_at'])}-{_hm(row['last_due_at'])}",
                }
            )
        return jsonify(
            {
                "ok": True,
                "windowCount": len(tasks),
                "pendingCount": int(status_row["pending_count"] or 0) if status_row else 0,
                "runningCount": int(status_row["running_count"] or 0) if status_row else 0,
                "completedCount": int(status_row["completed_count"] or 0) if status_row else 0,
                "failedCount": int(status_row["failed_count"] or 0) if status_row else 0,
                "tasks": tasks,
            }
        )

    @app.get("/api/admin/sign-records")
    def admin_sign_records():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        conn = _sign_db_conn()
        try:
            rows = conn.execute(
                """
                SELECT
                    r.run_id, r.collected_at, r.school_id, r.user_id,
                    r.today_date, r.start_time_beijing, r.room_id, r.seat_id,
                    s.school_name, s.api_family, u.account, u.username, u.remark, u.source_json
                FROM current_reservation_collections r
                JOIN source_schools s ON s.school_id = r.school_id
                JOIN source_users u ON u.user_id = r.user_id
                WHERE (? = '' OR r.school_id = ?)
                  AND (? = '' OR r.user_id = ?)
                ORDER BY r.id DESC
                LIMIT 500
                """,
                (school_id, school_id, user_id, user_id),
            ).fetchall()
        finally:
            conn.close()
        return jsonify(
            {
                "ok": True,
                "records": [
                    {
                        "runId": row["run_id"],
                        "collectedAt": row["collected_at"],
                        "schoolId": row["school_id"],
                        "schoolName": row["school_name"],
                        "userId": row["user_id"],
                        "account": row["account"],
                        "username": row["username"],
                        "remark": row["remark"],
                        "nickname": _sign_user_nickname(row["source_json"]),
                        "apiFamily": row["api_family"],
                        "todayDate": row["today_date"],
                        "startTimeBeijing": row["start_time_beijing"],
                        "roomId": row["room_id"],
                        "seatId": row["seat_id"],
                    }
                    for row in rows
                ],
            }
        )

    @app.put("/api/admin/school/<school_id>/schedule-mapping")
    def admin_update_school_schedule_mapping(school_id: str):
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        enabled = body.get("schedule_store_by_reserve_date") is True

        conn = _db_conn()
        try:
            local_school = repo_get_school_snapshot(conn, school_id)
        finally:
            conn.close()
        kv_school = kv.get_json(f"school:{school_id}")
        school = kv_school if isinstance(kv_school, dict) else local_school
        if not school:
            return _json_error("学校不存在", 404)

        next_school = dict(school)
        next_school["schedule_store_by_reserve_date"] = enabled
        raw_offset = next_school.get("reserve_day_offset")
        try:
            effective_offset = max(0, int(raw_offset))
        except Exception:
            effective_offset = 0 if next_school.get("reserve_next_day") is False else 1
        try:
            kv.put_json(f"school:{school_id}", next_school)
            schools_snapshot = get_schools_snapshot()
            next_snapshot = [
                next_school
                if isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id
                else item
                for item in schools_snapshot
            ]
            if not any(
                isinstance(item, dict) and _normalize_secret(item.get("id")) == school_id
                for item in schools_snapshot
            ):
                next_snapshot.append(next_school)
            kv.put_json("meta:schools:full", next_snapshot)
        except Exception as exc:
            return _json_error(f"学校配置推送 KV 失败：{exc}", 502)

        cache_school(next_school)
        local_refresh = {"ok": True}
        try:
            local_refresh = sync_pull_full(school_ids=[school_id])
            clear_reserve_result_admin_cache()
        except Exception as exc:
            local_refresh = {"ok": False, "error": str(exc)}
        return jsonify(
            {
                "ok": True,
                "school": {
                    "id": school_id,
                    "name": next_school.get("name", ""),
                    "schedule_store_by_reserve_date": enabled,
                    "effective_reserve_day_offset": effective_offset,
                },
                "rewrittenUsers": 0,
                "localRefresh": local_refresh,
            }
        )

    @app.get("/api/admin/seat-occupancy")
    def admin_seat_occupancy():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            page = int(request.args.get("page", "1"))
            page_size = int(request.args.get("pageSize", "500"))
        except Exception:
            page, page_size = 1, 500

        data = get_admin_seat_occupancy(
            school_id=request.args.get("schoolId", ""),
            status_filter=request.args.get("status", "all"),
            day_filter=request.args.get("day", ""),
            query=request.args.get("query", ""),
            page=page,
            page_size=page_size,
        )
        return jsonify(
            {
                "ok": True,
                **data,
                "dayOptions": [{"id": day, "name": day_name_zh(day)} for day in DAY_OPTIONS],
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/room-availability")
    def admin_room_availability():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        payload = request.get_json(silent=True) or {}
        scope_key = payload.get("scopeKey", "")
        if payload.get("sameConflictGroup") is True and payload.get("schoolId"):
            target_school = get_school(_normalize_secret(payload.get("schoolId"))) or {}
            if not target_school:
                return _json_error("学校不存在", 404)
            scope_key, _ = get_admin_seat_scope(target_school)
        data = get_admin_room_availability(
            school_id=payload.get("schoolId", ""),
            day=payload.get("day", ""),
            query=payload.get("query", ""),
            scope_key=scope_key,
            refresh_ranges=bool(payload.get("refreshRanges")),
        )
        return jsonify(
            {
                "ok": True,
                **data,
                "readOnly": not kv_write_enabled,
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/sync-pull")
    def admin_sync_pull():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        if not sync_pull_lock.acquire(blocking=False):
            return _json_error("已有手动 KV 拉取任务在执行，请稍后再试", 409)

        threading.Thread(
            target=_run_manual_sync_pull_background,
            name="manual-sync-pull",
            daemon=True,
        ).start()
        return jsonify(
            {
                "ok": True,
                "accepted": True,
                "message": "手动 KV 全量拉取已开始，请稍后刷新同步状态",
                "triggeredAt": _beijing_iso_now(),
            }
        ), 202

    @app.get("/api/admin/renewal-dashboard")
    def admin_renewal_dashboard():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            limit = max(20, min(int(request.args.get("limit", "500")), 2000))
        except Exception:
            limit = 500

        data = get_renewal_dashboard(
            query=request.args.get("query", ""),
            filter_mode=request.args.get("filter", "all"),
            school_id=request.args.get("schoolId", ""),
            limit=limit,
        )
        response = jsonify(
            {
                "ok": True,
                **data,
                "now": _beijing_iso_now(),
            }
        )
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response

    @app.post("/api/admin/renewal-scan")
    def admin_renewal_scan():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        conn = _db_conn()
        try:
            cleanup = renewal_cleanup_manual_missing_profiles(conn)
            conn.commit()
        finally:
            conn.close()
        dashboard = get_renewal_dashboard(limit=500)
        return jsonify(
            {
                "ok": True,
                "scan": {
                    "manualDisabled": True,
                    "countedDays": 0,
                    "extendedDays": 0,
                    "autoPausedUsers": 0,
                    "missingProfiles": 0,
                    "deletedProfiles": cleanup.get("deletedProfiles", 0),
                    "message": f"手动清理完成：已删除 {cleanup.get('deletedProfiles', 0)} 个本地缺失且超期 2 天的续费记录；手动扫描不会累计天数。",
                },
                "summary": dashboard.get("summary", {}),
                "rows": dashboard.get("rows", []),
                "today": dashboard.get("today", ""),
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/renewal-init-defaults")
    def admin_renewal_init_defaults():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        expires_on = _normalize_secret(body.get("expiresOn"))
        cycle_started_on = _normalize_secret(body.get("cycleStartedOn"))

        conn = _db_conn()
        try:
            result = renewal_initialize_default_profiles(
                conn,
                expires_on=expires_on or None,
                cycle_started_on=cycle_started_on or None,
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        dashboard = get_renewal_dashboard(limit=500)
        return jsonify(
            {
                "ok": True,
                "init": result,
                "summary": dashboard.get("summary", {}),
                "rows": dashboard.get("rows", []),
                "today": dashboard.get("today", ""),
                "now": _beijing_iso_now(),
            }
        )

    def _account_renewal_target(school_id: str, user_id: str = "", key_id: str = ""):
        conn = _db_conn()
        try:
            user = {}
            if key_id:
                rows = conn.execute("SELECT raw_json FROM users WHERE school_id = ?", (school_id,)).fetchall()
                matches = []
                for row in rows:
                    try:
                        candidate = json.loads(row[0] or "{}")
                    except (TypeError, ValueError):
                        candidate = {}
                    if _normalize_secret(candidate.get("keyId") or candidate.get("key_id")) == key_id:
                        matches.append(candidate)
                if len(matches) > 1:
                    return "", None, _json_error("该学校的唯一标识重复，无法确认用户", 409)
                if matches:
                    user = matches[0]
                else:
                    return "", None, _json_error("主服务器找不到该唯一标识，请刷新后重试", 404)
            elif user_id:
                user = repo_get_user(conn, school_id, user_id) or {}
            phone = _normalize_secret(user.get("phone"))
            if not phone:
                return "", None, _json_error("用户不存在或缺少手机号", 404)
            if not key_id:
                key_id = _normalize_secret(user.get("keyId") or user.get("key_id"))
            profile = renewal_get_profile(conn, phone)
            resolved_user_id = _normalize_secret(user.get("id") or user.get("userId"))
            phone_matches = repo_list_users_by_phone(conn, phone)
            if len(phone_matches) != 1 or _normalize_secret(phone_matches[0].get("user", {}).get("id")) != resolved_user_id:
                return "", None, _json_error("该手机号关联多个用户，请先核对唯一标识", 409)
            if profile and resolved_user_id and (profile.get("schoolId"), profile.get("userId")) != (school_id, resolved_user_id):
                return "", None, _json_error("续费记录归属不一致，请在续费管理中核对", 409)
            return phone, profile, None
        finally:
            conn.close()

    @app.get("/api/admin/user-renewal")
    def admin_user_renewal():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        key_id = _normalize_secret(request.args.get("keyId") or request.args.get("key_id"))
        user_id = _normalize_secret(request.args.get("userId"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费查询必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        phone, _, error = _account_renewal_target(
            school_id, user_id, key_id
        )
        if error:
            return error
        dashboard = get_renewal_dashboard(query=phone, school_id=school_id, limit=2000)
        row = next(
            (
                item
                for item in dashboard.get("rows", [])
                if _normalize_secret(item.get("phone")) == phone
                and (
                    (_normalize_secret(item.get("keyId")) == key_id)
                    if key_id
                    else _normalize_secret(item.get("userId")) == user_id
                )
            ),
            None,
        )
        if not row:
            return _json_error("未找到该用户的续费资料", 404)
        return jsonify({"ok": True, "row": row})

    @app.post("/api/admin/renewal-set")
    def admin_renewal_set():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        phone = _normalize_secret(body.get("phone"))
        school_id = _normalize_secret(body.get("schoolId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费操作必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        phone, _, error = _account_renewal_target(school_id, user_id, key_id)
        if error:
            return error
        expires_on = _normalize_secret(body.get("expiresOn"))
        cycle_started_on = _normalize_secret(body.get("cycleStartedOn"))
        note = body.get("note")
        if not phone:
            return _json_error("phone 必填")
        if not expires_on:
            return _json_error("expiresOn 必填")

        conn = _db_conn()
        renewal_activation = None
        try:
            profile = renewal_set_profile_expiry(
                conn,
                phone=phone,
                expires_on=expires_on,
                cycle_started_on=cycle_started_on or None,
                note=note,
                plan_code=body.get("planCode"),
            )
            renewal_activation = profile.get("renewalActivation") if isinstance(profile, dict) else None
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        activation_sync = None
        if isinstance(renewal_activation, dict):
            try:
                sync_renewal_activation_to_sign_control(renewal_activation)
                activation_sync = {"ok": True, "status": "pending"}
            except Exception as exc:
                return _json_error(f"续费已保存到 101，但启动状态同步到 62 失败：{exc}", 502)

        row = get_renewal_row(phone)
        return jsonify(
            {
                "ok": True,
                "row": row,
                "activationSync": activation_sync,
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/renewal-extend")
    def admin_renewal_extend():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        phone = _normalize_secret(body.get("phone"))
        school_id = _normalize_secret(body.get("schoolId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费操作必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        phone, _, error = _account_renewal_target(school_id, user_id, key_id)
        if error:
            return error
        try:
            months = int(body.get("months"))
        except Exception:
            months = 0
        try:
            service_days = int(body.get("days")) if body.get("days") is not None else None
        except Exception:
            service_days = 0
        if not phone:
            return _json_error("phone 必填")
        if months <= 0 and (service_days is None or service_days <= 0):
            return _json_error("续费月数或抢座日必须大于 0")
        cycle_started_on = _normalize_secret(body.get("cycleStartedOn"))

        conn = _db_conn()
        renewal_activation = None
        carried_service_days = 0
        try:
            profile = renewal_extend_profile(
                conn,
                phone=phone,
                months=months,
                note=body.get("note"),
                cycle_started_on=cycle_started_on or None,
                service_days=service_days,
            )
            renewal_activation = profile.get("renewalActivation") if isinstance(profile, dict) else None
            carried_service_days = int(profile.get("carriedServiceDays") or 0) if isinstance(profile, dict) else 0
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        activation_sync = None
        if isinstance(renewal_activation, dict):
            try:
                sync_renewal_activation_to_sign_control(renewal_activation)
                activation_sync = {"ok": True, "status": "pending"}
            except Exception as exc:
                return _json_error(f"续费已保存到 101，但启动状态同步到 62 失败：{exc}", 502)

        row = get_renewal_row(phone)
        return jsonify(
            {
                "ok": True,
                "row": row,
                "carriedServiceDays": carried_service_days,
                "activationSync": activation_sync,
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/renewal-contact")
    def admin_renewal_contact():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费操作必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        phone, _, error = _account_renewal_target(school_id, user_id, key_id)
        if error:
            return error

        conn = _db_conn()
        try:
            renewal_update_contact(
                conn,
                phone=phone,
                contact_status=_normalize_secret(body.get("contactStatus")) or "contacted",
                note=body.get("note"),
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        row = get_renewal_row(phone)
        return jsonify(
            {
                "ok": True,
                "row": row,
                "now": _beijing_iso_now(),
            }
        )

    @app.delete("/api/admin/renewal-user")
    def admin_renewal_delete_user():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        displayed_phone = _normalize_secret(body.get("phone"))
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        if not school_id or not (key_id or user_id):
            return _json_error("请提供学校和用户标识")

        conn = _db_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if key_id:
                matches = [
                    user for user in repo_list_users_by_school(conn, school_id)
                    if _normalize_secret(user.get("keyId") or user.get("key_id")) == key_id
                ]
                if len(matches) > 1:
                    return _json_error("校内用户标识重复，无法确认删除对象", 409)
                user = matches[0] if matches else None
            else:
                user = repo_get_user(conn, school_id, user_id)
            if not user:
                return _json_error("主服务器找不到该用户，请刷新后重试", 404)
            resolved_user_id = _normalize_secret(user.get("id") or user.get("userId"))
            phone = _normalize_secret(user.get("phone"))
            if not resolved_user_id or not phone:
                return _json_error("用户资料缺少删除所需的标识", 409)
            if ((user_id and user_id != resolved_user_id) and not key_id) or (
                displayed_phone and not key_id and displayed_phone not in {phone, _mask_phone(phone)}
            ):
                return _json_error("用户资料已变更，请刷新后重试", 409)
            user_id = resolved_user_id
            if len(repo_list_users_by_phone(conn, phone)) != 1:
                return _json_error("该手机号关联多个用户，请先核对续费记录归属", 409)
            profile = renewal_get_profile(conn, phone)
            if profile and (profile.get("schoolId"), profile.get("userId")) != (school_id, user_id):
                return _json_error("续费记录归属不一致，请先核对", 409)
            renewal_scan_due_profiles(conn, day_key=_beijing_today_key())
            renewal_end_profile_for_deleted_user(conn, phone, _beijing_today_key())
            repo_purge_user_data(conn, school_id, user_id, phone)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            app.logger.exception("Failed to delete renewal user")
            return _json_error("删除未完成，主服务器已回滚，请重试", 502)
        finally:
            conn.close()

        try:
            sign_deleted = _delete_remote_user_or_raise(school_id, user_id)
        except Exception as exc:
            app.logger.warning("remote sign-user cleanup failed after local renewal-user deletion: %s %s: %s", school_id, user_id, exc)
            sign_deleted = {"ok": False, "error": str(exc)}

        dashboard = get_renewal_dashboard(
            query=request.args.get("query", ""),
            filter_mode=request.args.get("filter", "all"),
            school_id=request.args.get("schoolId", ""),
            limit=500,
        )
        return jsonify(
            {
                "ok": True,
                "deleted": {"phone": phone, "schoolId": school_id, "userId": user_id},
                "sign": sign_deleted,
                "message": "已删除",
                **dashboard,
                "now": _beijing_iso_now(),
            }
        )

    @app.post("/api/admin/renewal-channel")
    def admin_renewal_channel():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费操作必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        phone, _, error = _account_renewal_target(school_id, user_id, key_id)
        if error:
            return error

        conn = _db_conn()
        try:
            renewal_update_purchase_channel(
                conn,
                phone=phone,
                purchase_channel=_normalize_secret(body.get("purchaseChannel")),
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        return jsonify({"ok": True, "row": get_renewal_row(phone), "now": _beijing_iso_now()})

    @app.get("/api/internal/renewal-profile")
    def internal_renewal_profiles():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        school_id = _normalize_secret(request.args.get("schoolId"))
        if not school_id:
            return _json_error("schoolId 必填")
        phone = _normalize_secret(request.args.get("phone"))
        if phone:
            conn = _db_conn()
            try:
                profile = renewal_get_profile(conn, phone)
            finally:
                conn.close()
            return jsonify({"ok": True, "rows": [profile] if profile else []})
        dashboard = get_renewal_dashboard(school_id=school_id, limit=2000)
        return jsonify({"ok": True, "rows": dashboard.get("rows", [])})

    @app.post("/api/internal/server-dispatch-proxy")
    def internal_server_dispatch_proxy():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        server_url = _normalize_secret(body.get("serverUrl"))
        parsed = urlparse(server_url)
        allowed_hosts = {
            "82.156.80.161", "62.234.188.36", "101.43.25.136",
            "159.75.99.103", "101.42.141.248", "81.70.174.74", "152.136.125.182",
            "62.234.222.77",
        }
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in allowed_hosts:
            return _json_error("服务器地址不在允许列表", 400)
        if parsed.path not in {"/dispatch", "/stage"}:
            return _json_error("服务器路径只允许 /dispatch 或 /stage", 400)
        target_key = _normalize_secret(body.get("serverApiKey"))
        probe = body.get("probe") is True
        forwarded_payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
        headers = {"Content-Type": "application/json"}
        if not forwarded_payload.get("encrypted_payload") and target_key:
            headers["X-API-Key"] = target_key
        if probe:
            headers["X-Config-Probe"] = "1"
        try:
            response = requests.post(
                server_url,
                headers=headers,
                json=body.get("payload") if isinstance(body.get("payload"), dict) else {},
                timeout=8 if probe else 20,
            )
        except requests.RequestException as exc:
            return _json_error(f"目标服务器连接失败：{exc}", 502)
        try:
            result = response.json()
        except ValueError:
            result = {"ok": False, "error": response.text[:300] or f"HTTP {response.status_code}"}
        return jsonify(result), response.status_code

    @app.post("/api/internal/executor-dispatch")
    def internal_executor_dispatch():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("只有主服务器可以向执行节点分发任务", 404)
        body = request.get_json(silent=True) or {}
        payload = body.get("payload")
        if not isinstance(payload, dict):
            return _json_error("payload 必须是对象")
        server_url = _normalize_secret(
            body.get("serverUrl")
            or payload.get("server_url")
            or f"{load_primary_server_config().get('primaryUrl', '')}/dispatch"
        )
        server_api_key = _normalize_secret(
            body.get("serverApiKey") or payload.get("server_api_key") or server_dispatch_api_key
        )
        clean_payload = dict(payload)
        clean_payload.pop("server_url", None)
        clean_payload.pop("server_api_key", None)
        clean_payload["dispatch_target"] = "server_relay"
        dispatch_id = str(clean_payload.get("dispatch_id") or "")
        users = clean_payload.get("users")
        if not dispatch_id or not isinstance(users, list) or not users:
            result = _dispatch_to_executor_node(server_url, server_api_key, clean_payload)
        else:
            reserve_scheduler.init_state()
            now = reserve_scheduler.now_beijing()
            deadlines = [_normalize_hms(user.get("endtime")) for user in users if isinstance(user, dict)]
            deadline = max(deadlines) if deadlines and all(deadlines) else ""
            with sqlite3.connect(reserve_scheduler.STATE_DB) as db:
                inserted = db.execute(
                    "INSERT OR IGNORE INTO executor_batches VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (dispatch_id, now.isoformat(), clean_payload.get("school_name") or clean_payload.get("school_id"),
                     clean_payload.get("batch_index"), len(users), deadline, server_url, server_url, "分发中", ""),
                ).rowcount
                if not inserted:
                    state, run_id = db.execute("SELECT state,run_id FROM executor_batches WHERE dispatch_id=?",
                                                (dispatch_id,)).fetchone()
                    if state == "已接收":
                        return jsonify({"ok": True, "acknowledged": True, "runId": run_id}), 202
                    return _json_error("该批次已有分发记录：" + state, 409)
            candidates = [server_url] + [url + "/dispatch" for url in PRIMARY_SERVER_URLS
                                         if urlparse(url).hostname != urlparse(server_url).hostname]
            route = []
            for candidate in candidates:
                route.append(candidate)
                with sqlite3.connect(reserve_scheduler.STATE_DB) as db:
                    db.execute("UPDATE executor_batches SET target=?, route=? WHERE dispatch_id=?",
                               (candidate, " → ".join(route), dispatch_id))
                result = _dispatch_to_executor_node(candidate, server_api_key if len(route) == 1 else server_dispatch_api_key, clean_payload)
                retry = result.get("retryElsewhere") or (result.get("status") == 429 and not result.get("acknowledged"))
                if not retry:
                    break
            state = "已接收" if result.get("ok") else "无法接收" if retry else "未确认接收"
            with sqlite3.connect(reserve_scheduler.STATE_DB) as db:
                db.execute("UPDATE executor_batches SET state=?, run_id=? WHERE dispatch_id=?",
                           (state, result.get("runId") or "", dispatch_id))
        status = int(result.get("status") or (202 if result.get("ok") else 502))
        return jsonify(result), 202 if result.get("ok") else status

    @app.post("/api/internal/reserve-dispatch")
    def internal_reserve_dispatch():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        if not is_primary_server_request(request.host):
            return _json_error("只有结果中心主服务器可以分发抢座任务", 404)

        body = request.get_json(silent=True) or {}
        payload = body.get("payload")
        if not isinstance(payload, dict):
            return _json_error("payload 必须是对象")
        emergency_payload = payload.get("emergency")
        emergency_payload = emergency_payload if isinstance(emergency_payload, dict) else {}
        users = payload.get("users") or emergency_payload.get("users")
        if not isinstance(users, list) or not users:
            return _json_error("payload.users 必须是非空数组")

        dispatch_target = _normalize_secret(
            body.get("dispatchTarget") or payload.get("dispatch_target") or "server_relay"
        ).lower()
        if dispatch_target == "server":
            dispatch_target = "server_relay"
        if dispatch_target not in {"server_relay", "github", "both"}:
            return _json_error("dispatchTarget 只能是 server_relay、github 或 both")

        server_url = _normalize_secret(
            body.get("serverUrl")
            or payload.get("server_url")
            or f"{load_primary_server_config().get('primaryUrl', '')}/dispatch"
        )
        server_api_key = _normalize_secret(
            body.get("serverApiKey") or payload.get("server_api_key") or server_dispatch_api_key
        )
        github_token = _normalize_secret(body.get("githubToken"))
        github_repo = _normalize_secret(body.get("repo") or payload.get("repo"))
        github_token_key = _normalize_secret(body.get("githubTokenKey") or payload.get("github_token_key"))

        clean_payload = dict(payload)
        clean_payload.pop("server_api_key", None)
        clean_payload.pop("server_url", None)
        clean_payload["dispatch_target"] = dispatch_target
        if not clean_payload.get("dispatch_id"):
            clean_payload["dispatch_id"] = f"primary-{int(time.time() * 1000)}"

        def dispatch_to_server() -> dict:
            dispatch_path = "/stage" if emergency_payload.get("mode") in {"stage", "delete"} else "/dispatch"
            if dispatch_path == "/dispatch":
                return _dispatch_to_executor_node(server_url, server_api_key, clean_payload)
            target = server_url
            if not target:
                local_host = _normalize_secret(
                    load_primary_server_environment().get("SERVER_PUBLIC_IP")
                )
                target = f"http://{local_host}{dispatch_path}" if local_host else ""
            if not target:
                return {"ok": False, "status": 503, "error": "服务器分发地址未配置"}
            parsed = urlparse(target)
            allowed_dispatch_hosts = {urlparse(item).hostname for item in PRIMARY_SERVER_URLS}
            allowed_dispatch_hosts.add(HTTPS_PRIMARY_ALIAS)
            if parsed.scheme not in {"http", "https"} or parsed.hostname not in allowed_dispatch_hosts:
                return {"ok": False, "status": 400, "error": "执行服务器地址不在允许列表"}
            if parsed.path in {"", "/"}:
                target = target.rstrip("/") + dispatch_path
            elif parsed.path == "/dispatch" and dispatch_path == "/stage":
                target = target[: target.rfind("/dispatch")] + "/stage"
            elif parsed.path != dispatch_path:
                return {"ok": False, "status": 400, "error": f"执行服务器路径必须是 {dispatch_path}"}
            local_host = _normalize_secret(load_primary_server_environment().get("SERVER_PUBLIC_IP"))
            if local_host and parsed.hostname == local_host:
                target = f"http://127.0.0.1:{int(os.getenv('SERVER_DISPATCH_PORT', '8788'))}{dispatch_path}"
            try:
                transport_payload = {
                    "encrypted_payload": encrypt_dispatch_payload(
                        {"api_key": server_api_key, "payload": clean_payload}
                    ),
                    "dispatch_id": clean_payload.get("dispatch_id", ""),
                }
            except RuntimeError as exc:
                return {"ok": False, "status": 503, "error": str(exc)}
            try:
                response = requests.post(
                    target,
                    headers={"Content-Type": "application/json"},
                    json=transport_payload,
                    timeout=20,
                    allow_redirects=False,
                )
                response_payload = _executor_response_payload(response)
            except requests.RequestException as exc:
                return {"ok": False, "status": 502, "error": f"执行服务器连接失败：{exc}"}
            except ValueError:
                return {"ok": False, "status": 502, "error": "执行服务器返回了无效加密回执"}
            if not isinstance(response_payload, dict):
                response_payload = {"detail": str(response_payload)[:300]}
            return {
                "ok": response.ok and response_payload.get("ok") is True and response_payload.get("accepted", True) is not False,
                "status": response.status_code,
                "acknowledged": response_payload.get("accepted") is True,
                "runId": response_payload.get("run_id") or response_payload.get("runId") or "",
                "response": response_payload,
            }

        def dispatch_to_github() -> dict:
            if not github_token or not github_repo:
                return {"ok": False, "status": 400, "error": "GitHub repo 或 token 未配置"}
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", github_repo):
                return {"ok": False, "status": 400, "error": "GitHub repo 格式无效"}
            # repository_dispatch permits only ten properties in client_payload.
            # Keep the batch fields used by existing workflows at the top level.
            context = {
                key: clean_payload[key]
                for key in ("dispatch_id", "school_id", "school_name", "trigger_date", "dispatch_target")
                if key in clean_payload
            }
            context["result_center_url"] = load_primary_server_config()["primaryUrl"]
            github_payload = {
                "event_type": "reserve",
                "client_payload": {
                    **context,
                    "users": [{**user, **context} for user in users if isinstance(user, dict)],
                },
            }
            if len(github_payload["client_payload"]["users"]) != len(users):
                return {"ok": False, "status": 400, "error": "GitHub 批次的用户条目必须是对象"}
            event_body = json.dumps(github_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(event_body) > 65535:
                return {"ok": False, "status": 400, "error": "GitHub 分发请求超过 65535 字节"}
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {github_token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            }
            try:
                response = requests.post(
                    f"https://api.github.com/repos/{github_repo}/dispatches",
                    headers=headers,
                    data=event_body,
                    timeout=20,
                )
            except requests.RequestException as exc:
                return {"ok": False, "status": 502, "error": f"GitHub dispatch 连接失败：{exc}"}
            if not response.ok:
                return {"ok": False, "status": response.status_code, "error": response.text[:300]}
            return {"ok": True, "status": response.status_code or 204, "repo": github_repo, "acknowledged": True}

        results = {}
        if dispatch_target in {"server_relay", "both"}:
            results["server"] = dispatch_to_server()
        if dispatch_target in {"github", "both"}:
            results["github"] = dispatch_to_github()
        failed = [item for item in results.values() if not item.get("ok")]
        if failed:
            return jsonify({"ok": False, "dispatchTarget": dispatch_target, "results": results}), 502
        return jsonify({
            "ok": True,
            "acknowledged": all(item.get("acknowledged", True) for item in results.values()),
            "dispatchTarget": dispatch_target,
            "dispatchId": clean_payload.get("dispatch_id"),
            "userCount": len(users),
            "results": results,
        }), 202

    @app.post("/api/internal/user-sync")
    def internal_user_sync():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        source_school_id = _normalize_secret(body.get("sourceSchoolId"))
        user = body.get("user")
        if not school_id or not isinstance(user, dict) or not _normalize_secret(user.get("id")):
            return _json_error("schoolId、user.id 必填")
        if user.get("user_top_config_enabled") is not True:
            user = {**user, "user_top_config_enabled": False, "user_top_config": {}}
        user_id = _normalize_secret(user.get("id"))

        legacy_handoff = body.get("legacySignHandoff")
        if _sign_runtime_status().get("enabled"):
            lookup_conn = _db_conn()
            try:
                previous_for_handoff = repo_get_user(lookup_conn, school_id, user_id)
                school_for_handoff = repo_get_school_snapshot(lookup_conn, school_id) or {}
            finally:
                lookup_conn.close()
            old_phone = _normalize_secret((previous_for_handoff or {}).get("phone"))
            new_phone = _normalize_secret(user.get("phone"))
            old_password_cipher = _normalize_secret((previous_for_handoff or {}).get("password"))
            if (
                not isinstance(legacy_handoff, dict)
                and old_phone and new_phone and old_phone != new_phone
                and old_password_cipher
            ):
                now = _beijing_now()
                reserve_offset = resolve_school_reserve_day_offset(school_for_handoff)
                grab_date = legacy_handoff_cycle_date(school_for_handoff, now)
                reserve_date = (
                    grab_date + timedelta(days=reserve_offset)
                    if grab_date and reserve_offset > 0
                    else now.date()
                )
                legacy_handoff = {
                    "signServerId": sign_configured_server_id(),
                    "schoolId": school_id,
                    "userId": user_id,
                    "oldPhone": old_phone,
                    "oldPasswordCipher": old_password_cipher,
                    "collectFromDate": (
                        (grab_date + timedelta(days=1)).isoformat()
                        if grab_date else (reserve_date + timedelta(days=1)).isoformat()
                    ),
                    "reserveDate": reserve_date.isoformat(),
                    "createdAt": now.isoformat(),
                    "expiresAt": datetime.combine(
                        reserve_date, datetime.max.time(), tzinfo=BEIJING_TZ
                    ).isoformat(),
                    "bindPendingOnly": not bool(grab_date),
                }
            if isinstance(legacy_handoff, dict):
                _save_legacy_sign_handoff({
                    **legacy_handoff,
                    "signServerId": _normalize_secret(legacy_handoff.get("signServerId"))
                    or sign_configured_server_id(),
                })

        with db_write_lock():
            conn = _db_conn()
            try:
                previous_user = repo_get_user(conn, school_id, user_id)
                repo_replace_user(
                    conn,
                    school_id,
                    user,
                    mark_synced=True,
                    preserve_newer_local=False,
                )
                repo_add_sync_job(
                    conn,
                    job_type="receive_user_immediate",
                    target_key=f"school:{school_id}:user:{user_id}",
                    status="done",
                    payload={
                        "before": {
                            key: (previous_user or {}).get(key)
                            for key in ("id", "phone", "username", "remark", "status")
                        },
                        "after": {
                            key: user.get(key)
                            for key in ("id", "phone", "username", "remark", "status")
                        },
                        "source": "internal_user_sync",
                    },
                )
                if source_school_id and source_school_id != school_id:
                    repo_delete_user(conn, source_school_id, user_id)
                conn.commit()
            except ValueError as exc:
                conn.rollback()
                return _json_error(str(exc))
            finally:
                conn.close()

        clear_reserve_result_admin_cache()
        if _sign_runtime_status().get("enabled"):
            # Sign-control writes must not be overwritten by a stale source snapshot
            # on the immediately following dashboard refresh.
            _sync_sign_source_references()
        forwarded = None
        if current_sign_control_base_url():
            forwarded = _call_sign_control("POST", "/api/internal/user-sync", body)
        return jsonify({
            "ok": True,
            "schoolId": school_id,
            "userId": user.get("id"),
            "forwarded": forwarded,
        })

    @app.post("/api/internal/user-delete")
    def internal_user_delete():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        if not school_id or not user_id:
            return _json_error("schoolId、userId 必填")

        conn = _db_conn()
        try:
            user = repo_get_user(conn, school_id, user_id)
            phone = _normalize_secret((user or {}).get("phone"))
            renewal_scan_due_profiles(conn, day_key=_beijing_today_key())
            if phone:
                renewal_end_profile_for_deleted_user(conn, phone, _beijing_today_key())
            repo_purge_user_data(conn, school_id, user_id, phone)
            conn.commit()
        finally:
            conn.close()

        forwarded = _delete_sign_user_everywhere(school_id, user_id)
        return jsonify({
            "ok": True,
            "schoolId": school_id,
            "userId": user_id,
            "forwarded": forwarded,
        })

    @app.post("/api/internal/renewal-profile")
    def internal_renewal_profile():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error

        body = request.get_json(silent=True) or {}
        phone = _normalize_secret(body.get("phone"))
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        key_id = _normalize_secret(body.get("keyId") or body.get("key_id"))
        expires_on = _normalize_secret(body.get("expiresOn"))
        purchase_channel = _normalize_secret(body.get("purchaseChannel"))
        if not school_id or not (key_id or user_id):
            return _json_error("续费同步必须提供学校 ID 和 key_id，key_id 为空时才可使用 user_id", 400)
        resolved_phone, _, error = _account_renewal_target(school_id, user_id, key_id)
        if error:
            return error
        if phone and phone != resolved_phone:
            return _json_error("提交手机号与主服务器用户记录不一致", 409)
        phone = resolved_phone

        conn = _db_conn()
        try:
            if expires_on:
                renewal_set_profile_expiry(conn, phone=phone, expires_on=expires_on)
            renewal_update_purchase_channel(conn, phone=phone, purchase_channel=purchase_channel)
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            return _json_error(str(exc))
        finally:
            conn.close()

        return jsonify({"ok": True, "row": get_renewal_row(phone), "now": _beijing_iso_now()})

    @app.get("/api/admin/user-quota-debug")
    def admin_user_quota_debug():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        school_id = _normalize_secret(request.args.get("schoolId"))
        user_id = _normalize_secret(request.args.get("userId"))
        phone = _normalize_secret(request.args.get("phone"))
        if not school_id:
            return _json_error("schoolId 必填")
        if not user_id and not phone:
            return _json_error("userId 或 phone 至少提供一个")

        local_record = get_local_user_record(school_id, user_id=user_id, phone=phone)
        local_user = (local_record or {}).get("user") if isinstance(local_record, dict) else None
        resolved_user_id = (
            user_id
            or _normalize_secret((local_record or {}).get("userId"))
            or _normalize_secret((local_user or {}).get("id"))
        )
        resolved_phone = (
            phone
            or _normalize_secret((local_record or {}).get("phone"))
            or _normalize_secret((local_user or {}).get("phone"))
        )

        kv_direct_user = kv.get_json(f"school:{school_id}:user:{resolved_user_id}") if resolved_user_id else None
        if not isinstance(kv_direct_user, dict) and resolved_phone:
            for item in get_school_users_from_kv(school_id):
                if isinstance(item, dict) and _normalize_secret(item.get("phone")) == resolved_phone:
                    kv_direct_user = item
                    resolved_user_id = resolved_user_id or _normalize_secret(item.get("id"))
                    break

        kv_snapshot_user = find_user_in_kv_snapshot(
            school_id,
            user_id=resolved_user_id,
            phone=resolved_phone,
        )
        if not resolved_phone and isinstance(kv_snapshot_user, dict):
            resolved_phone = _normalize_secret(kv_snapshot_user.get("phone"))

        warnings: list[str] = []
        if not local_record:
            warnings.append("本地 SQLite 未找到该用户")
        if not isinstance(kv_direct_user, dict):
            warnings.append("Cloudflare KV 的 school:{schoolId}:user:{userId} 未找到该用户")
        if not isinstance(kv_snapshot_user, dict):
            warnings.append("Cloudflare KV 的 school:{schoolId}:users:full 快照未找到该用户")

        if isinstance(local_record, dict) and local_record.get("syncStatus") in {"pending", "failed"}:
            warnings.append(
                f"本地 sync_status={local_record.get('syncStatus')}，说明本地修改可能还没成功推送到 KV"
            )

        def _quota_signature(user: dict | None) -> tuple[str, str, str]:
            if not isinstance(user, dict):
                return ("", "", "")
            return (
                str(user.get("scheduleUpdateCount", "")),
                str(user.get("scheduleUpdateCountDate", "")),
                str(user.get("scheduleUpdateLimit", "")),
            )

        def _has_quota_fields(user: dict | None) -> bool:
            if not isinstance(user, dict):
                return False
            return any(key in user for key in ("scheduleUpdateCount", "scheduleUpdateCountDate", "scheduleUpdateLimit"))

        if _has_quota_fields(kv_direct_user):
            warnings.append("KV 直读用户数据仍包含本地额度字段，下一次 sync_push 后应被剥离")

        if _has_quota_fields(kv_snapshot_user):
            warnings.append("KV 的 users:full 快照仍包含本地额度字段，下一次 sync_push 后应被剥离")

        if _has_quota_fields(kv_direct_user) and isinstance(kv_direct_user, dict) and isinstance(kv_snapshot_user, dict):
            if _quota_signature(kv_direct_user) != _quota_signature(kv_snapshot_user):
                warnings.append("KV 直读用户数据 与 users:full 快照里的次数字段不一致")

        return jsonify(
            {
                "ok": True,
                "serverNow": _beijing_iso_now(),
                "todayKey": _beijing_today_key(),
                "lookup": {
                    "schoolId": school_id,
                    "userId": resolved_user_id,
                    "phone": resolved_phone,
                },
                "warnings": warnings,
                "local": build_schedule_quota_debug_payload(
                    local_user,
                    "sqlite",
                    extra={k: v for k, v in (local_record or {}).items() if k != "user"},
                ),
                "kvDirect": build_schedule_quota_debug_payload(
                    kv_direct_user,
                    "kv:user",
                    extra={
                        "schoolId": school_id,
                        "userId": resolved_user_id,
                        "phone": resolved_phone,
                        "kvKey": f"school:{school_id}:user:{resolved_user_id}" if resolved_user_id else "",
                    },
                ),
                "kvSnapshot": build_schedule_quota_debug_payload(
                    kv_snapshot_user,
                    "kv:users:full",
                    extra={
                        "schoolId": school_id,
                        "userId": resolved_user_id or _normalize_secret((kv_snapshot_user or {}).get("id")),
                        "phone": resolved_phone or _normalize_secret((kv_snapshot_user or {}).get("phone")),
                        "kvKey": f"school:{school_id}:users:full",
                    },
                ),
            }
        )

    @app.get("/api/admin/reserve-log")
    def admin_reserve_log():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            limit = max(20, min(int(request.args.get("limit", str(SERVER_RUN_LIST_LIMIT))), 500))
        except Exception:
            limit = SERVER_RUN_LIST_LIMIT

        return jsonify(_list_recent_server_run_logs(limit=limit))

    @app.get("/api/admin/main-processes")
    def admin_main_processes():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        return jsonify(_reservation_process_payload())

    @app.post("/api/admin/info-probe/start")
    def admin_start_info_probe():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        test_type = _normalize_secret(body.get("testType") or "info_timing")
        if test_type not in {"info_timing", "risk_config"}:
            return _json_error("暂不支持该测试类型", 400)
        school_id = _normalize_secret(body.get("schoolId"))
        school = get_school_local(school_id) if school_id else None
        if not school:
            return _json_error("学校不存在或尚未同步", 400)
        mapped_room_ids = {
            _normalize_secret(zone.get("id"))
            for group in (school.get("reading_zone_groups") or []) if isinstance(group, dict)
            for zone in (group.get("zones") or []) if isinstance(zone, dict)
            if _normalize_secret(zone.get("id"))
        }
        requested_room_id = _normalize_secret(body.get("roomId"))
        if test_type == "info_timing" and not mapped_room_ids:
            return _json_error("该学校尚未配置阅览区映射", 400)
        if test_type == "info_timing" and requested_room_id not in mapped_room_ids:
            return _json_error("所选房间不属于该学校的阅览区映射", 400)
        seat_page_id = requested_room_id
        conn = _db_conn()
        try:
            school_users = repo_list_users_by_school(conn, school_id)
        finally:
            conn.close()
        for user in school_users:
            for slot in weekly_schedule_to_mapping(user.get("schedule")):
                if _normalize_secret(slot.get("roomid")) == requested_room_id:
                    seat_page_id = _normalize_secret(slot.get("seatPageId")) or requested_room_id
                    break
            if seat_page_id != requested_room_id:
                break
        fid_enc = _normalize_secret(school.get("fidEnc"))
        configured_api = _normalize_secret(school.get("seat_api_mode")).lower()
        api_family = "seatengine" if configured_api == "auto" or configured_api.startswith("seatengine") else "seat"
        body["fidEnc"] = fid_enc
        required = (("username", "password", "roomId", "fidEnc", "seat", "reserveTime")
                    if test_type == "info_timing" else ("username", "password", "appType", "appId"))
        values = {key: _normalize_secret(body.get(key)) for key in required}
        missing = [key for key, value in values.items() if not value]
        if missing:
            return _json_error(f"缺少字段：{', '.join(missing)}", 400)
        if api_family not in {"seat", "seatengine"}:
            return _json_error("apiFamily 只能是 seat 或 seatengine", 400)
        at_values = body.get("at")
        if not isinstance(at_values, list) or not 1 <= len(at_values) <= 30:
            return _json_error("测试时间必须为 1～30 个", 400)
        at_values = [_normalize_secret(value) for value in at_values]
        try:
            for value in at_values:
                if "T" in value or " " in value:
                    datetime.fromisoformat(value.replace(" ", "T"))
                else:
                    datetime.strptime(value, "%H:%M:%S.%f")
        except ValueError:
            return _json_error("测试时间格式应为 HH:MM:SS.mmm 或 ISO 日期时间", 400)

        project_root = next((root for root in _server_project_roots() if (root / "scheduled_info_probe.py").is_file()), None)
        if not project_root:
            return _json_error("服务器尚未部署 scheduled_info_probe.py", 503)
        job_id = f"{datetime.now(BEIJING_TZ):%Y%m%d_%H%M%S}_{secrets.token_hex(3)}"
        result_dir = project_root / "logs" / "info_probe_jobs"
        result_dir.mkdir(parents=True, exist_ok=True)
        output_path = result_dir / f"{job_id}.jsonl"
        log_path = result_dir / f"{job_id}.log"
        status_path = result_dir / f"{job_id}.status.json"
        job_path = result_dir / f"{job_id}.job.json"
        command = [
            sys.executable, str(project_root / "scheduled_info_probe.py"),
            "--test-type", test_type,
            "--username", values["username"],
            "--school-id", school_id,
            "--api-family", api_family,
            "--output", str(output_path),
            "--status-file", str(status_path),
        ]
        if test_type == "info_timing":
            command.extend((
                "--room-id", values["roomId"], "--seat-page-id", seat_page_id,
                "--seat", values["seat"], "--reserve-time", values["reserveTime"],
                "--fid-enc", values["fidEnc"],
            ))
        else:
            command.extend(("--app-type", values["appType"], "--app-id", values["appId"]))
        nice = shutil.which("nice")
        if nice:
            command = [nice, "-n", "10", *command]
        day = _normalize_secret(body.get("day"))
        if day:
            command.extend(("--day", day))
        for value in at_values:
            command.extend(("--at", value))
        submit_enabled = test_type == "info_timing" and body.get("submit") is True
        if submit_enabled:
            if "-" not in values["reserveTime"]:
                return _json_error("真实提交需要 HH:MM-HH:MM 格式的预约时间段", 400)
            command.extend(("--submit-at", "last"))
        try:
            with log_path.open("a", encoding="utf-8") as log_file:
                process = subprocess.Popen(
                    command, cwd=project_root, stdin=subprocess.PIPE,
                    stdout=log_file, stderr=subprocess.STDOUT, text=True,
                    start_new_session=True,
                )
            assert process.stdin is not None
            process.stdin.write(values["password"] + "\n")
            process.stdin.close()
        except Exception as exc:
            return _json_error(f"启动失败：{type(exc).__name__}: {exc}", 500)
        job = {
            "id": job_id, "pid": process.pid,
            "createdAt": _beijing_iso_now(), "roomId": values.get("roomId", ""),
            "schoolId": school_id, "schoolName": _normalize_secret((school or {}).get("name")),
            "seat": values.get("seat", ""), "reserveTime": values.get("reserveTime", ""),
            "fidEnc": values.get("fidEnc", ""), "apiFamily": api_family, "at": at_values,
            "testType": test_type,
            "appType": values.get("appType", ""), "appId": values.get("appId", ""),
            "submit": submit_enabled, "submitAt": at_values[-1] if submit_enabled else "",
            "source": "test_center",
            "outputPath": str(output_path), "logPath": str(log_path),
            "statusPath": str(status_path), "jobPath": str(job_path),
        }
        job_path.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
        with _info_probe_jobs_lock:
            _info_probe_jobs[job_id] = {**job, "process": process}
        return jsonify({"ok": True, "jobId": job_id, "pid": process.pid})

    @app.get("/api/admin/info-probe/jobs")
    def admin_info_probe_jobs():
        auth_error = require_admin()
        if auth_error:
            return auth_error
        jobs = []
        for root in _server_project_roots():
            for path in (root / "logs" / "info_probe_jobs").glob("*.job.json"):
                try:
                    jobs.append(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError):
                    pass
        jobs.sort(key=lambda item: item.get("createdAt", ""), reverse=True)
        items = []
        for job in jobs[:100]:
            rows = []
            for line in _tail_text_file(Path(job["outputPath"]), max_lines=100).splitlines():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
            try:
                state = json.loads(Path(job["statusPath"]).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                state = {"status": "waiting"}
            public = {key: value for key, value in job.items() if key not in {"outputPath", "logPath", "statusPath", "jobPath"}}
            public.update(
                status=state.get("status", "waiting"),
                error=state.get("error", ""), results=rows,
                log=_tail_text_file(Path(job["logPath"]), max_lines=30),
            )
            items.append(public)
        return jsonify({"ok": True, "jobs": items})

    @app.post("/api/admin/main-processes/stop")
    def admin_stop_main_processes():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        return jsonify(_stop_reservation_processes())

    @app.post("/api/admin/main-processes/<int:pid>/stop")
    def admin_stop_single_main_process(pid: int):
        auth_error = require_admin()
        if auth_error:
            return auth_error

        result = _stop_single_main_process(pid)
        return jsonify(result), (200 if result.get("ok") else 409)

    @app.get("/api/admin/reserve-log-content")
    def admin_reserve_log_content():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            root_index = int(request.args.get("rootIndex", "-1"))
        except Exception:
            return _json_error("rootIndex 无效", 400)

        try:
            max_lines = max(50, min(int(request.args.get("lines", "3000")), 3000))
        except Exception:
            max_lines = 3000

        log_path = _resolve_server_run_log(
            root_index=root_index,
            run_id=request.args.get("runId", ""),
            file_name=request.args.get("fileName", ""),
        )
        if not log_path:
            return _json_error("日志不存在或已过期", 404)

        return jsonify(
            {
                "ok": True,
                "path": str(log_path),
                "runId": log_path.parent.name,
                "fileName": log_path.name,
                "content": _log_excerpt(log_path, max_lines=max_lines),
                "lines": max_lines,
                "updatedAt": _beijing_iso_now(),
            }
        )

    @app.get("/api/admin/reserve-resource")
    def admin_reserve_resource():
        auth_error = require_admin()
        if auth_error:
            return auth_error

        try:
            root_index = int(request.args.get("rootIndex", "-1"))
        except Exception:
            return _json_error("rootIndex 无效", 400)

        try:
            max_samples = max(20, min(int(request.args.get("samples", str(SERVER_RESOURCE_SAMPLE_LIMIT))), 600))
        except Exception:
            max_samples = SERVER_RESOURCE_SAMPLE_LIMIT

        monitor_path = _resolve_server_run_resource(
            root_index=root_index,
            run_id=request.args.get("runId", ""),
        )
        if not monitor_path:
            return _json_error("资源监控记录不存在或已过期", 404)

        monitor = _load_server_run_resource(monitor_path, max_samples=max_samples)
        if not monitor:
            return _json_error("资源监控记录读取失败", 500)

        return jsonify(
            {
                "ok": True,
                "path": str(monitor_path),
                "runId": monitor_path.parent.name,
                "fileName": monitor_path.name,
                "monitor": monitor,
                "updatedAt": _beijing_iso_now(),
            }
        )

    def update_user_schedule(
        session_school_id: str,
        user_id: str,
        body: dict,
        *,
        sync_now: bool = False,
    ):
        schedule_mapping = body.get("scheduleMapping")
        if not isinstance(schedule_mapping, list) or not schedule_mapping:
            return _json_error("scheduleMapping 必须是非空数组")

        normalized_mapping = merge_schedule_mapping(schedule_mapping)
        school = get_school(session_school_id) or {}
        max_slot_hours = school.get("plan_extract_max_hours", "")
        for item in normalized_mapping:
            if not _normalize_secret(item.get("roomid")):
                return _json_error("roomid 不能为空")
            times = item.get("times") or []
            if len(times) < 2 or not str(times[0]).strip() or not str(times[1]).strip():
                return _json_error("每条配置都必须包含开始时间和结束时间")
            duration_error = _schedule_duration_error(times[0], times[1], max_slot_hours)
            if duration_error:
                return _json_error(duration_error)
            if not item.get("daysofweek"):
                return _json_error("每条配置都至少需要一个星期")
            backup_seats = _normalize_secret(item.get("backupSeats"))
            if backup_seats and any(not re.fullmatch(r"\d+-\d+", part) for part in backup_seats.split(",")):
                return _json_error("备用座位格式必须是 13500-305,1344-403；也可以留空")

        user = get_user(session_school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)

        current_mapping = merge_schedule_mapping(weekly_schedule_to_mapping(user.get("schedule")))
        current_mapping_key = json.dumps(current_mapping, ensure_ascii=False, sort_keys=True)
        next_mapping_key = json.dumps(normalized_mapping, ensure_ascii=False, sort_keys=True)
        is_same_schedule = current_mapping_key == next_mapping_key
        next_schedule = schedule_mapping_to_weekly_schedule(normalized_mapping)
        changed_slot_keys = changed_schedule_slot_keys(user.get("schedule"), next_schedule)
        edit_quota = _schedule_update_stats(user, changed_slot_keys)

        exhausted_slot_keys = [
            key
            for key in changed_slot_keys
            if edit_quota["counts"].get(key, 0) >= edit_quota["limit"]
        ]
        if not is_same_schedule and exhausted_slot_keys:
            return jsonify(
                {
                    "ok": False,
                    "error": (
                        f"每个单独时段每天最多只允许修改 {edit_quota['limit']} 次，"
                        f"当前时段今天的修改次数已用完。请在北京时间次日 00:00 后再试。"
                    ),
                    "editQuota": edit_quota,
                }
            ), 403

        conflicts = []
        if should_check_seat_conflicts(school) and not user_ignores_seat_conflicts(user):
            school_users = get_conflict_scope_users(session_school_id, school)
            conflicts = find_seat_conflicts(
                session_school_id,
                next_schedule,
                {"userId": user_id, "phone": user.get("phone", "")},
                school_users,
            )
        if conflicts:
            return jsonify(
                {
                    "ok": False,
                    "error": build_seat_conflict_error(conflicts),
                    "conflicts": conflicts,
                }
            ), 409

        user["schedule"] = next_schedule
        if not is_same_schedule:
            counts = dict(edit_quota["counts"])
            for key in changed_slot_keys:
                counts[key] = counts.get(key, 0) + 1
            user["scheduleUpdateCounts"] = {
                "dateKey": str(edit_quota["dateKey"]),
                "counts": counts,
            }
            user["scheduleUpdateCount"] = max(counts.values(), default=0)
            user["scheduleUpdateLimit"] = edit_quota["limit"]
            user["scheduleUpdateCountDate"] = str(edit_quota["dateKey"])
            user["sync_status"] = "pending"
            user["last_local_change_at"] = _beijing_iso_now()
            user["schedule_version"] = user["last_local_change_at"]
        else:
            user["sync_status"] = str(user.get("sync_status") or "synced")
        user["updatedAt"] = _beijing_iso_now()
        save_user(session_school_id, user)
        target_sync = None
        if sync_now:
            if current_sign_control_base_url():
                target_sync = _call_sign_control(
                    "POST",
                    "/api/internal/user-sync",
                    {"schoolId": session_school_id, "user": user},
                )
                if not target_sync.get("ok"):
                    return _json_error(
                        "预约时间已保存，但签到服务器同步失败："
                        + str(target_sync.get("error") or "未知原因"),
                        502,
                    )
        if not is_same_schedule:
            queue_immediate_kv_sync(session_school_id, user_id)
        next_quota = _schedule_update_stats(user, changed_slot_keys)

        return jsonify(
            {
                "ok": True,
                "updatedAt": user["updatedAt"],
                "editQuota": next_quota,
                "saveMode": "noop" if is_same_schedule else "updated",
                "syncStatus": user.get("sync_status", "synced"),
                "user": build_public_user_payload(user, include_schedule=True),
                "scheduleMapping": normalized_mapping,
                "targetSync": target_sync,
            }
        )

    @app.put("/api/me/schedule")
    def update_my_schedule():
        session_school_id, user_id = current_identity()
        if not session_school_id or not user_id:
            return _json_error("未登录", 401)
        body = request.get_json(silent=True) or {}
        school_id = _normalize_secret(body.get("schoolId") or request.args.get("schoolId"))
        if school_id and school_id != session_school_id:
            return _json_error("schoolId 与当前登录学校不一致", 403)
        if not self_service_base_url:
            return update_user_schedule(session_school_id, user_id, body)
        user = get_user(session_school_id, user_id)
        try:
            remote = _call_self_service("PUT", "/api/internal/user-schedule", {
                **body, "schoolId": session_school_id, "userId": user_id,
                "phone": _normalize_secret((user or {}).get("phone")),
            }, timeout=30)
        except Exception:
            app.logger.exception("user schedule relay failed")
            return _json_error("预约计划修改失败，请稍后重试", 502)
        status_code = int(remote.pop("_status_code", 200) or 200)
        return jsonify(remote), status_code

    def resolve_internal_user(body: dict) -> tuple[str, str, dict | None, str]:
        school_id = _normalize_secret(body.get("schoolId"))
        user_id = _normalize_secret(body.get("userId"))
        phone = _normalize_secret(body.get("phone"))
        if not school_id or not user_id or not phone:
            return school_id, user_id, None, "用户身份信息不完整"
        user = get_user(school_id, user_id)
        if not user or _normalize_secret(user.get("phone")) != phone:
            return school_id, user_id, None, "未找到当前用户的预约配置"
        return school_id, user_id, user, ""

    @app.route("/api/internal/user-schedule", methods=["GET", "PUT"])
    def internal_user_schedule():
        auth_error = _require_server_dispatch_api_key()
        if auth_error:
            return auth_error
        body = request.get_json(silent=True) or {}
        school_id, user_id, user, identity_error = resolve_internal_user(body)
        if identity_error:
            return _json_error(identity_error, 404)
        if request.method == "PUT":
            return update_user_schedule(school_id, user_id, body, sync_now=True)
        school = get_school(school_id) or {}
        return jsonify(
            {
                "ok": True,
                "school": {
                    "id": school_id,
                    "name": school.get("name", ""),
                    "maxSlotHours": _normalize_plan_extract_max_hours(
                        school.get("plan_extract_max_hours")
                    ),
                },
                "editQuota": _schedule_update_stats(user),
                "scheduleMapping": weekly_schedule_to_mapping(user.get("schedule")),
            }
        )

    @app.route("/api/me/service-schedule", methods=["GET", "PUT"])
    def service_schedule():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        body = request.get_json(silent=True) or {}
        requested_school_id = _normalize_secret(body.get("schoolId") or request.args.get("schoolId"))
        if requested_school_id and requested_school_id != school_id:
            return _json_error("schoolId 与当前登录学校不一致", 403)
        before_mapping = weekly_schedule_to_mapping(user.get("schedule"))
        if request.method == "PUT":
            result = update_user_schedule(school_id, user_id, body)
            response, status_code = result if isinstance(result, tuple) else (result, 200)
            remote = response.get_json(silent=True) or {}
            if status_code >= 400 or not remote.get("ok"):
                return response, status_code
            add_service_audit(
                school_id, user_id, user.get("phone", ""), "automatic", "修改预约时间",
                {
                    "before": before_mapping,
                    "after": remote.get("scheduleMapping") or body.get("scheduleMapping") or [],
                },
            )
            return jsonify(remote), status_code
        school = get_school_local(school_id) or get_school(school_id) or {}
        return jsonify({
            "ok": True,
            "school": {
                "id": school_id,
                "name": school.get("name", ""),
                "maxSlotHours": _normalize_plan_extract_max_hours(
                    school.get("plan_extract_max_hours")
                ),
            },
            "editQuota": _schedule_update_stats(user),
            "scheduleMapping": before_mapping,
        })

    @app.post("/api/me/service-report")
    def service_report():
        if not is_primary_server_request(request.host):
            return _json_error("用户上报服务暂不可用，请稍后重试", 503)
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        body = request.get_json(silent=True) or {}
        action = normalize_result_text(body.get("action"), 80)
        detail = body.get("detail")
        if not action or not isinstance(detail, dict):
            return _json_error("上报类型或内容无效")
        if action not in {"续费", "退款", "修改座位", "调整抢座速度", "其他问题"}:
            return _json_error("不支持的上报类型")
        if action == "退款":
            platform = normalize_result_text(detail.get("platform"), 80)
            if not platform:
                return _json_error("请填写购买平台")
            detail = {"platform": platform}
        elif action == "修改座位":
            room_id = normalize_result_text(detail.get("roomId"), 80)
            seat_number = normalize_result_text(detail.get("seatNumber"), 40)
            original_room_id = ""
            original_seat_number = ""
            for item in weekly_schedule_to_mapping(user.get("schedule")):
                original_seats = item.get("seatid")
                original_seat = _normalize_secret(original_seats[0] if isinstance(original_seats, list) and original_seats else original_seats)
                if _normalize_secret(item.get("roomid")) and original_seat:
                    original_room_id = _normalize_secret(item.get("roomid"))
                    original_seat_number = original_seat
                    break
            if room_id == original_room_id and normalize_admin_seat_number(seat_number) == normalize_admin_seat_number(original_seat_number):
                return _json_error("提交的就是当前座位，无需修改")
            conn = _db_conn()
            try:
                room = conn.execute(
                    "SELECT zone_name FROM school_reading_zones WHERE school_id = ? AND room_id = ? LIMIT 1",
                    (school_id, room_id),
                ).fetchone()
                original_room = conn.execute(
                    "SELECT zone_name FROM school_reading_zones WHERE school_id = ? AND room_id = ? LIMIT 1",
                    (school_id, original_room_id),
                ).fetchone()
            finally:
                conn.close()
            if not room or not seat_number:
                return _json_error("请选择当前学校的自习室并填写座位号")
            detail = {
                "schoolId": school_id,
                "roomId": room_id,
                "roomName": room["zone_name"],
                "seatNumber": seat_number,
                "isOriginalRoom": "是" if room_id == original_room_id else "否",
                "originalRoomId": original_room_id or "未识别",
                "originalRoomName": original_room["zone_name"] if original_room else "未识别",
                "originalSeatNumber": original_seat_number or "未识别",
            }
        add_service_audit(
            school_id, user_id, user.get("phone", ""), "manual", action, detail, "pending"
        )
        return jsonify({"ok": True})

    @app.post("/api/me/service-report/reply")
    def reply_my_service_report():
        if not is_primary_server_request(request.host):
            return _json_error("用户上报服务暂不可用，请稍后重试", 503)
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        body = request.get_json(silent=True) or {}
        audit_id = _safe_int(body.get("auditId"), 0)
        reply = normalize_result_text(body.get("reply"), 500)
        if not audit_id or not reply:
            return _json_error("回复内容不能为空")
        conn = _db_conn()
        try:
            row = conn.execute(
                "SELECT detail_json FROM service_audits WHERE id = ? AND school_id = ? AND user_id = ? "
                "AND category = 'manual' AND status = 'pending'",
                (audit_id, school_id, user_id),
            ).fetchone()
            if not row:
                return _json_error("该问题已处理完成，请重新提交新问题", 409)
            conn.execute(
                "UPDATE service_audits SET detail_json = ? WHERE id = ?",
                (append_service_message(row["detail_json"], "user", reply), audit_id),
            )
            conn.commit()
        finally:
            conn.close()
        return jsonify({"ok": True})

    @app.get("/api/me/service-reports")
    def my_service_reports():
        if not is_primary_server_request(request.host):
            return _json_error("用户上报服务暂不可用，请稍后重试", 503)
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        cutoff = (_beijing_now() - timedelta(days=3)).isoformat()
        conn = _db_conn()
        try:
            conn.execute("DELETE FROM service_audits WHERE created_at < ?", (cutoff,))
            rows = conn.execute(
                """
                SELECT id, action, status, detail_json, created_at
                FROM service_audits
                WHERE school_id = ? AND user_id = ? AND category = 'manual'
                ORDER BY id DESC
                """,
                (school_id, user_id),
            ).fetchall()
            conn.commit()
        finally:
            conn.close()
        return jsonify({
            "ok": True,
            "items": [
                {"id": row["id"], "action": row["action"], "status": row["status"],
                 "detail": json.loads(row["detail_json"] or "{}"), "createdAt": row["created_at"]}
                for row in rows
            ],
        })

    @app.get("/api/me/service-policy")
    def service_policy():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        school = get_school_local(school_id) or get_school(school_id)
        if not school:
            return _json_error("没有找到当前学校配置", 404)
        end_second = _hms_second(school.get("endtime"))
        if end_second is None:
            return _json_error("当前学校未设置结束时间", 404)
        return jsonify({"ok": True, "school": {"endSecond": end_second}})

    @app.get("/api/me/service-rooms")
    def service_rooms():
        school_id, user_id = current_identity()
        if not school_id or not user_id:
            return _json_error("未登录", 401)
        user = get_user(school_id, user_id)
        if not user:
            return _json_error("用户不存在", 404)
        current_room_id = ""
        current_seat_number = ""
        for item in weekly_schedule_to_mapping(user.get("schedule")):
            room_id = _normalize_secret(item.get("roomid"))
            seats = item.get("seatid")
            seat_number = _normalize_secret(seats[0] if isinstance(seats, list) and seats else seats)
            if room_id and seat_number:
                current_room_id = room_id
                current_seat_number = seat_number
                break
        conn = _db_conn()
        try:
            rows = conn.execute(
                """
                SELECT room_id, zone_name, floor_name
                FROM school_reading_zones
                WHERE school_id = ?
                ORDER BY sort_order, id
                """,
                (school_id,),
            ).fetchall()
        finally:
            conn.close()
        return jsonify({
            "ok": True,
            "schoolId": school_id,
            "currentRoomId": current_room_id,
            "currentSeatNumber": current_seat_number,
            "rooms": [
                {"id": row["room_id"], "name": row["zone_name"], "floor": row["floor_name"]}
                for row in rows
            ],
        })

    @app.get("/<path:asset_path>")
    def serve_static(asset_path: str):
        allowed_suffixes = {
            ".css", ".docx", ".gif", ".html", ".ico", ".jpeg", ".jpg",
            ".js", ".pdf", ".png", ".svg", ".ttf", ".webp", ".woff", ".woff2",
        }
        path = Path(asset_path)
        if any(part.startswith(".") for part in path.parts) or path.suffix.lower() not in allowed_suffixes:
            return "Not found\n", 404
        return send_from_directory(BASE_DIR, asset_path)

    return app


app = create_app()


if __name__ == "__main__":
    host = os.getenv("QIANDUAN_HOST", "0.0.0.0")
    port = int(os.getenv("QIANDUAN_PORT", "8080"))
    debug = _normalize_secret(os.getenv("QIANDUAN_DEBUG")).lower() in {"1", "true", "yes"}
    app.run(host=host, port=port, debug=debug)
