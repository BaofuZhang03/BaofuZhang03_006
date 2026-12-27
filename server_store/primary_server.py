from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import tempfile
import threading
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


SERVER_URLS = (
    "http://82.156.80.161",
    "http://62.234.188.36",
    "http://101.43.25.136",
    "http://159.75.99.103",
    "http://101.42.141.248",
    "http://81.70.174.74",
    "http://152.136.125.182",
    "http://62.234.222.77",
)
HTTPS_PRIMARY_ALIAS = "renewal-api.baofuzhang.me"
ALLOWED_HOSTS = frozenset(urlparse(url).hostname for url in SERVER_URLS) | {HTTPS_PRIMARY_ALIAS}
DEFAULT_PRIMARY_URL = ""
CONFIG_PATH = pathlib.Path(
    os.getenv(
        "RESERVE_PRIMARY_CONFIG_PATH",
        pathlib.Path(__file__).resolve().parent / "primary_server_config.json",
    )
).expanduser()
_config_lock = threading.RLock()


def normalize_server_url(value: Any) -> str:
    text = str(value or "").strip().rstrip("/")
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in ALLOWED_HOSTS:
        return ""
    if parsed.hostname == HTTPS_PRIMARY_ALIAS and parsed.scheme != "https":
        return ""
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port and port != (443 if parsed.scheme == "https" else 80):
        return ""
    return f"{parsed.scheme}://{parsed.hostname}"


def _default_config() -> dict[str, str]:
    environment = load_primary_server_environment()
    primary_url = normalize_server_url(
        environment.get("PRIMARY_SERVER_URL")
        or os.getenv("PRIMARY_SERVER_URL")
        or environment.get("RESERVE_RESULT_CENTER_URL")
        or os.getenv("RESERVE_RESULT_CENTER_URL")
        or DEFAULT_PRIMARY_URL
    )
    return {
        "primaryUrl": primary_url,
        "state": "active",
        "previousPrimaryUrl": "",
        "updatedAt": "",
    }


def load_primary_server_environment() -> dict[str, str]:
    env_path = pathlib.Path(
        os.getenv("PRIMARY_SERVER_ENV_FILE", "/etc/seat-qianduan.env")
    ).expanduser()
    values: dict[str, str] = {}
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, value = text.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key.strip()] = value
    return values


def load_primary_server_config() -> dict[str, str]:
    with _config_lock:
        environment = load_primary_server_environment()
        environment_url = normalize_server_url(
            environment.get("PRIMARY_SERVER_URL")
            or os.getenv("PRIMARY_SERVER_URL")
            or environment.get("RESERVE_RESULT_CENTER_URL")
            or os.getenv("RESERVE_RESULT_CENTER_URL")
        )
        try:
            payload = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return _default_config()

        if not isinstance(payload, dict):
            return _default_config()
        primary_url = normalize_server_url(payload.get("primaryUrl"))
        if environment_url:
            primary_url = environment_url
        state = str(payload.get("state") or "active").strip().lower()
        if not primary_url or state not in {"active", "switching"}:
            return _default_config()
        previous_url = normalize_server_url(payload.get("previousPrimaryUrl"))
        return {
            "primaryUrl": primary_url,
            "state": state,
            "previousPrimaryUrl": previous_url,
            "updatedAt": str(payload.get("updatedAt") or "")[:80],
        }


def save_primary_server_config(
    primary_url: Any,
    state: Any,
    previous_primary_url: Any = "",
    updated_at: str = "",
) -> dict[str, str]:
    normalized_url = normalize_server_url(primary_url)
    normalized_previous = normalize_server_url(previous_primary_url)
    normalized_state = str(state or "").strip().lower()
    if not normalized_url:
        raise ValueError("主服务器地址不在允许列表")
    if normalized_state not in {"active", "switching"}:
        raise ValueError("主服务器状态无效")

    config = {
        "primaryUrl": normalized_url,
        "state": normalized_state,
        "previousPrimaryUrl": normalized_previous,
        "updatedAt": str(updated_at or "")[:80],
    }
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _config_lock:
        descriptor, temporary_path = tempfile.mkstemp(
            prefix=".primary-server-", suffix=".json", dir=str(CONFIG_PATH.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(config, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            os.replace(temporary_path, CONFIG_PATH)
        finally:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
    return config


def update_environment_file(values_to_update: dict[str, str]) -> None:
    import fcntl

    env_path = pathlib.Path(
        os.getenv("PRIMARY_SERVER_ENV_FILE", "/etc/seat-qianduan.env")
    ).expanduser()
    env_path.parent.mkdir(parents=True, exist_ok=True)
    with env_path.with_name(env_path.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _replace_environment_values(env_path, values_to_update)


def _replace_environment_values(env_path, values_to_update):
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    remaining = dict(values_to_update)
    managed_keys = set(values_to_update)
    next_lines = []
    for line in lines:
        key = line.partition("=")[0].strip()
        if key in managed_keys:
            if key in remaining:
                next_lines.append(f"{key}={remaining.pop(key)}")
        else:
            next_lines.append(line)
    next_lines.extend(f"{key}={value}" for key, value in remaining.items())
    env_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=f".{env_path.name}.", suffix=".tmp", dir=str(env_path.parent)
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write("\n".join(next_lines) + "\n")
        os.replace(temporary_path, env_path)
        os.chmod(env_path, 0o600)
    finally:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass


def save_primary_server_environment(primary_url: Any) -> str:
    normalized_url = normalize_server_url(primary_url)
    if not normalized_url:
        raise ValueError("主服务器地址不在允许列表")
    primary_host = urlparse(normalized_url).hostname or ""
    environment = load_primary_server_environment()
    local_host = str(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "").strip()
    values_to_update = {
        "PRIMARY_SERVER_URL": normalized_url,
        "RESERVE_RESULT_CENTER_URL": normalized_url,
        "SIGN_SOURCE_SERVER": primary_host,
        "ENABLE_RESERVE_RESULT_CENTER": "1" if local_host == primary_host else "0",
        "RESERVE_RESULT_LOCAL_WRITE": "1" if local_host == primary_host else "0",
    }
    if "SIGN_CONTROL_BASE_URL" in environment:
        values_to_update["SIGN_CONTROL_BASE_URL"] = normalized_url
    update_environment_file(values_to_update)
    os.environ["PRIMARY_SERVER_URL"] = normalized_url
    os.environ["RESERVE_RESULT_CENTER_URL"] = normalized_url
    os.environ["SIGN_SOURCE_SERVER"] = primary_host
    os.environ["ENABLE_RESERVE_RESULT_CENTER"] = values_to_update["ENABLE_RESERVE_RESULT_CENTER"]
    os.environ["RESERVE_RESULT_LOCAL_WRITE"] = values_to_update["RESERVE_RESULT_LOCAL_WRITE"]
    if "SIGN_CONTROL_BASE_URL" in values_to_update:
        os.environ["SIGN_CONTROL_BASE_URL"] = normalized_url
    return normalized_url


def is_primary_server_request(host: str, config: dict[str, str] | None = None) -> bool:
    settings = config or load_primary_server_config()
    if settings.get("state") != "active":
        return False
    primary_host = urlparse(settings.get("primaryUrl", "")).hostname
    environment = load_primary_server_environment()
    local_host = str(environment.get("SERVER_PUBLIC_IP") or os.getenv("SERVER_PUBLIC_IP") or "").strip()
    if local_host and primary_host:
        return local_host == primary_host
    request_host = urlparse(f"//{str(host or '').strip()}").hostname
    return bool(request_host and primary_host and request_host == primary_host)


def _get_status(server_url: str, timeout: float) -> dict[str, Any] | None:
    request = urllib.request.Request(
        f"{server_url}/api/reserve-results/status",
        headers={"Accept": "application/json"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                return None
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError):
        return None
    return payload if isinstance(payload, dict) and payload.get("ok") is True else None


def discover_active_primary_url(preferred_url: str = "", timeout: float = 1.5) -> str:
    candidates = []
    preferred = normalize_server_url(preferred_url)
    if preferred:
        candidates.append(preferred)
    candidates.extend(url for url in SERVER_URLS if url not in candidates)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(candidates)) as executor:
        futures = {
            executor.submit(_get_status, server_url, timeout): server_url
            for server_url in candidates
        }
        for future in concurrent.futures.as_completed(futures):
            server_url = futures[future]
            try:
                status = future.result()
            except Exception:
                status = None
            if status and status.get("enabled") is True and status.get("state") == "active":
                return server_url
    return ""

