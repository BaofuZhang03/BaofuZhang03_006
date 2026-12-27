#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

SSH_KEY="${SSH_KEY:-$HOME/.ssh/termius_server_ed25519}"
DEFAULT_DEPLOY_HOSTS="ubuntu@82.156.80.161 ubuntu@62.234.188.36 root@101.43.25.136 ubuntu@159.75.99.103 ubuntu@101.42.141.248 ubuntu@81.70.174.74 ubuntu@152.136.125.182 ubuntu@62.234.222.77"
DEPLOY_HOSTS_TEXT="${DEPLOY_HOSTS:-${DEPLOY_HOST:-$DEFAULT_DEPLOY_HOSTS}}"
REMOTE_PROJECT_DIR="${REMOTE_PROJECT_DIR:-/opt/Main_ChaoXingReserveSeat}"
REMOTE_STATIC_DIR="${REMOTE_STATIC_DIR:-/usr/share/nginx/seat_qianduan}"
SEAT_SERVICE="${SEAT_SERVICE:-seat-qianduan.service}"
DEPLOY_DRY_RUN="${DEPLOY_DRY_RUN:-0}"
OPERATION_GUIDE_HOST="${OPERATION_GUIDE_HOST:-root@101.43.25.136}"
SERVICE_HOME_HOST="${SERVICE_HOME_HOST:-ubuntu@62.234.222.77}"
PRIMARY_SERVER_URL="${PRIMARY_SERVER_URL:-}"

LOCAL_QIANDUAN_DIR="$ROOT_DIR/qianduan"
LOCAL_SERVER_STORE_DIR="$ROOT_DIR/server_store"
LOCAL_SIGN_DIR="$ROOT_DIR/sign"

if [[ ! -d "$LOCAL_QIANDUAN_DIR" ]]; then
  echo "Missing local qianduan directory: $LOCAL_QIANDUAN_DIR" >&2
  exit 1
fi

if [[ ! -f "$SSH_KEY" ]]; then
  echo "Missing SSH key: $SSH_KEY" >&2
  exit 1
fi

RSYNC_FLAGS=(-avz --delete)
RSYNC_UPDATE_FLAGS=(-avz)
if [[ "$DEPLOY_DRY_RUN" == "1" ]]; then
  RSYNC_FLAGS+=(--dry-run)
  RSYNC_UPDATE_FLAGS+=(--dry-run)
fi

SSH_RSH="ssh -o IdentitiesOnly=yes -i $SSH_KEY"
read -r -a DEPLOY_HOST_LIST <<< "$DEPLOY_HOSTS_TEXT"

if [[ -z "$PRIMARY_SERVER_URL" ]]; then
  echo "Set PRIMARY_SERVER_URL to the current primary server before deploying." >&2
  exit 1
fi
PRIMARY_SERVER_HOST="$(python3 - "$PRIMARY_SERVER_URL" <<'PY'
from urllib.parse import urlparse
import sys

value = sys.argv[1].strip().rstrip("/")
parsed = urlparse(value)
if parsed.scheme not in {"http", "https"} or not parsed.hostname:
    raise SystemExit("PRIMARY_SERVER_URL must be an http(s) server URL")
if parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
    raise SystemExit("PRIMARY_SERVER_URL must contain only the scheme and server host")
print(parsed.hostname)
PY
)"
primary_is_deployed=0
for candidate in "${DEPLOY_HOST_LIST[@]}"; do
  [[ "${candidate##*@}" == "$PRIMARY_SERVER_HOST" ]] && primary_is_deployed=1
done
if [[ "$primary_is_deployed" != "1" ]]; then
  echo "PRIMARY_SERVER_URL host is not in DEPLOY_HOSTS." >&2
  exit 1
fi

PRIMARY_DEPLOY_HOST=""
for candidate in "${DEPLOY_HOST_LIST[@]}"; do
  if [[ "${candidate##*@}" == "$PRIMARY_SERVER_HOST" ]]; then
    PRIMARY_DEPLOY_HOST="$candidate"
    break
  fi
done

restore_primary_scheduler() {
  local deploy_status="$?"
  if [[ "$DEPLOY_DRY_RUN" == "1" || -z "$PRIMARY_DEPLOY_HOST" ]]; then
    return "$deploy_status"
  fi
  echo "[deploy_qianduan] restoring primary scheduler on $PRIMARY_DEPLOY_HOST"
  ssh -o IdentitiesOnly=yes -i "$SSH_KEY" "$PRIMARY_DEPLOY_HOST" '
if [ "$(id -u)" -eq 0 ]; then
  sudo_cmd=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  sudo_cmd="sudo -n"
else
  exit 1
fi
$sudo_cmd python3 - <<'PY'
from pathlib import Path

path = Path("/etc/seat-qianduan.env")
key = "PRIMARY_RESERVE_SCHEDULER_ENABLED"
lines = path.read_text(encoding="utf-8").splitlines()
next_lines = []
written = False
for line in lines:
    if line.partition("=")[0].strip() == key:
        if not written:
            next_lines.append(f"{key}=1")
            written = True
    else:
        next_lines.append(line)
if not written:
    next_lines.append(f"{key}=1")
path.write_text("\n".join(next_lines) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
$sudo_cmd systemctl daemon-reload
$sudo_cmd systemctl enable --now seat-reserve-scheduler.service
'
  local restore_status="$?"
  if (( restore_status != 0 )); then
    echo "[deploy_qianduan] failed to restore primary scheduler on $PRIMARY_DEPLOY_HOST" >&2
  fi
  if (( deploy_status == 0 && restore_status != 0 )); then
    return "$restore_status"
  fi
  return "$deploy_status"
}

if [[ "$DEPLOY_DRY_RUN" != "1" ]]; then
  trap 'restore_primary_scheduler; exit $?' EXIT
fi

if [[ "$DEPLOY_DRY_RUN" != "1" ]]; then
for deploy_host in "${DEPLOY_HOST_LIST[@]}"; do
  echo "[deploy_qianduan] pausing schedulers on $deploy_host"
  if ! ssh -o IdentitiesOnly=yes -i "$SSH_KEY" "$deploy_host" '
if [ "$(id -u)" -eq 0 ]; then
  sudo_cmd=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  sudo_cmd="sudo -n"
else
  echo "Remote user must be root or have passwordless sudo." >&2
  exit 1
fi
$sudo_cmd systemctl disable --now seat-reserve-scheduler.service seat-current-reservations.timer seat-sign-requests.timer >/dev/null 2>&1 || true
if [ -f /etc/seat-qianduan.env ]; then
  if $sudo_cmd grep -q "^PRIMARY_RESERVE_SCHEDULER_ENABLED=" /etc/seat-qianduan.env; then
    $sudo_cmd sed -i "s/^PRIMARY_RESERVE_SCHEDULER_ENABLED=.*/PRIMARY_RESERVE_SCHEDULER_ENABLED=0/" /etc/seat-qianduan.env
  fi
fi
'; then
    echo "[deploy_qianduan] could not pause schedulers on $deploy_host" >&2
    exit 1
  fi
done
fi

deploy_one_host() {
  local deploy_host="$1"
  local deploy_ip="${deploy_host##*@}"
  local guide_enabled=0
  local service_home=0
  local result_center_enabled=0
  [[ "${deploy_host##*@}" == "${OPERATION_GUIDE_HOST##*@}" ]] && guide_enabled=1
  [[ "${deploy_host##*@}" == "${SERVICE_HOME_HOST##*@}" ]] && service_home=1
  [[ "${deploy_host##*@}" == "$PRIMARY_SERVER_HOST" ]] && result_center_enabled=1

  echo "[deploy_qianduan] sync local qianduan -> $deploy_host:$REMOTE_PROJECT_DIR/qianduan/"
  if ! rsync "${RSYNC_FLAGS[@]}" -e "$SSH_RSH" \
    --exclude '__pycache__' \
    --exclude '*.orig' \
    "$LOCAL_QIANDUAN_DIR/" \
    "$deploy_host:$REMOTE_PROJECT_DIR/qianduan/"; then
    echo "[deploy_qianduan] rsync failed on $deploy_host" >&2
    return 1
  fi

  echo "[deploy_qianduan] sync info probe runner -> $deploy_host:$REMOTE_PROJECT_DIR/"
  if ! rsync "${RSYNC_FLAGS[@]}" -e "$SSH_RSH" \
    "$ROOT_DIR/scheduled_info_probe.py" \
    "$ROOT_DIR/server_dispatch.py" \
    "$deploy_host:$REMOTE_PROJECT_DIR/"; then
    echo "[deploy_qianduan] info probe runner sync failed on $deploy_host" >&2
    return 1
  fi

  echo "[deploy_qianduan] sync result query backend -> $deploy_host:$REMOTE_PROJECT_DIR/server_store/"
  if ! rsync "${RSYNC_FLAGS[@]}" -e "$SSH_RSH" \
    "$LOCAL_SERVER_STORE_DIR/result_repository.py" \
    "$LOCAL_SERVER_STORE_DIR/primary_server.py" \
    "$LOCAL_SERVER_STORE_DIR/primary_migration.py" \
    "$LOCAL_SERVER_STORE_DIR/dispatch_payload_crypto.py" \
    "$LOCAL_SERVER_STORE_DIR/reserve_scheduler.py" \
    "$LOCAL_SERVER_STORE_DIR/report_reserve_results.py" \
    "$LOCAL_SERVER_STORE_DIR/renewal_repository.py" \
    "$LOCAL_SERVER_STORE_DIR/repository.py" \
    "$LOCAL_SERVER_STORE_DIR/schedule_mapping.py" \
    "$LOCAL_SERVER_STORE_DIR/schedule_rules.py" \
    "$LOCAL_SERVER_STORE_DIR/schema.sql" \
    "$deploy_host:$REMOTE_PROJECT_DIR/server_store/"; then
    echo "[deploy_qianduan] result query backend sync failed on $deploy_host" >&2
    return 1
  fi

  echo "[deploy_qianduan] sync sign collection module -> $deploy_host:$REMOTE_PROJECT_DIR/sign/"
  if ! rsync "${RSYNC_UPDATE_FLAGS[@]}" \
    --exclude '__pycache__' \
    --exclude '*.sqlite3' \
    --exclude '*.sqlite3-*' \
    -e "$SSH_RSH" \
    "$LOCAL_SIGN_DIR/" \
    "$deploy_host:$REMOTE_PROJECT_DIR/sign/"; then
    echo "[deploy_qianduan] sign module sync failed on $deploy_host" >&2
    return 1
  fi

  if ! rsync "${RSYNC_FLAGS[@]}" -e "$SSH_RSH" \
    "$ROOT_DIR/deploy/systemd/seat-reserve-scheduler.service" \
    "$deploy_host:$REMOTE_PROJECT_DIR/deploy/systemd/"; then
    echo "[deploy_qianduan] scheduler unit sync failed on $deploy_host" >&2
    return 1
  fi

  if [[ "$DEPLOY_DRY_RUN" == "1" ]]; then
    echo "[deploy_qianduan] dry-run enabled for $deploy_host, skip remote restart."
    return 0
  fi

  echo "[deploy_qianduan] compile backend, sync static files, restart services on $deploy_host"
  if ! ssh -o IdentitiesOnly=yes -i "$SSH_KEY" "$deploy_host" "
set -euo pipefail
cd '$REMOTE_PROJECT_DIR'
if [[ \"\$(id -u)\" -eq 0 ]]; then
  SUDO=\"\"
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO=\"sudo\"
else
  echo \"Remote user must be root or have passwordless sudo to restart services.\" >&2
  exit 1
fi
run_root() {
  if [[ -n \"\$SUDO\" ]]; then
    sudo \"\$@\"
  else
    \"\$@\"
  fi
}
python3 -c \"import ast, pathlib; [ast.parse(pathlib.Path(path).read_text()) for path in ['scheduled_info_probe.py', 'server_dispatch.py', 'qianduan/server_api_example.py', 'server_store/primary_server.py', 'server_store/dispatch_payload_crypto.py', 'server_store/reserve_scheduler.py', 'server_store/report_reserve_results.py', 'sign/current_reservations.py', 'sign/scheduled_collect.py', 'sign/execute_sign_requests.py', 'sign/sign_timer_schedule.py']]\"
if [[ -f /etc/seat-qianduan.env ]]; then
  run_root python3 - \"$PRIMARY_SERVER_URL\" \"$deploy_ip\" \"$PRIMARY_SERVER_HOST\" \"$result_center_enabled\" <<'PY'
from pathlib import Path
import sys

path = Path('/etc/seat-qianduan.env')
primary_url, local_ip, primary_ip, result_center_enabled = sys.argv[1:]
updates = {
    'PRIMARY_SERVER_URL': primary_url,
    'SERVER_PUBLIC_IP': local_ip,
    'SIGN_SOURCE_SERVER': primary_ip,
    'SIGN_ENABLED_SERVER_ID': primary_ip,
    'SIGN_SERVER_ID': local_ip,
    'PRIMARY_RESERVE_SCHEDULER_ENABLED': '0',
    'SIGN_CONTROL_BASE_URL': primary_url,
    'RESERVE_RESULT_CENTER_URL': primary_url,
    'ENABLE_RESERVE_RESULT_CENTER': result_center_enabled,
    'RESERVE_RESULT_LOCAL_WRITE': result_center_enabled,
}
remaining = dict(updates)
next_lines = []
for line in path.read_text(encoding="utf-8").splitlines():
    key = line.partition('=')[0].strip()
    if key in updates:
        if key in remaining:
            next_lines.append(f'{key}={remaining.pop(key)}')
    else:
        next_lines.append(line)
next_lines.extend(f'{key}={value}' for key, value in remaining.items())
path.write_text('\n'.join(next_lines) + '\n', encoding='utf-8')
path.chmod(0o600)
PY
fi
run_root rsync -av --delete \
  --include 'index.html' \
  --include 'legacy.html' \
  --include 'simple.html' \
  --include 'simple.css' \
  --include 'simple.js' \
  --include 'simple-login.js' \
  --include 'Renewal.html' \
  --include 'Userconfigure.html' \
  --include 'Userconfigure.js' \
  --include 'app.js' \
  --include 'admin.html' \
  --include 'admin-auth.js' \
  --include 'admin-theme.js' \
  --include 'admin.js' \
  --include 'admin-vue.js' \
  --include 'info-probe.html' \
  --include 'info-probe.js' \
  --include 'trigger-test.html' \
  --include 'trigger-test.js' \
  --include 'emergency-plans.html' \
  --include 'emergency-plans.js' \
  --include 'admin-reserve-results.html' \
  --include 'admin-reserve-results.js' \
  --include 'school-detail.html' \
  --include 'school-detail.js' \
  --include 'school-detail.css' \
  --include '/vendor/' \
  --include '/vendor/vue.global.prod.js' \
  --include 'console-workspace.css' \
  --include 'console-workspace.js' \
  --include 'primary-server.html' \
  --include 'primary-server.js' \
  --include 'school-mapping.html' \
  --include 'school-mapping.js' \
  --include 'sign-collections.html' \
  --include 'sign-collections.js' \
  --include 'sign-feature-control.html' \
  --include 'sign-feature-control.js' \
  --include 'reserve-results.html' \
  --include 'reserve-results.js' \
  --include 'seat.html' \
  --include 'seat.js' \
  --include 'renewal.js' \
  --include 'time-config-guide.docx' \
  --include 'operation-guide.pdf' \
  --include 'styles.css' \
  --include 'service.html' \
  --include 'service.css' \
  --include 'service.js' \
  --include 'service-reports.html' \
  --include 'service-audits.html' \
  --include 'service-audits.js' \
  --include 'service-audits.css' \
  --exclude '*' \
  '$REMOTE_PROJECT_DIR/qianduan/' '$REMOTE_STATIC_DIR/'
for asset in school-detail.html school-detail.js school-detail.css vendor/vue.global.prod.js simple.html simple.js service.html service.js Userconfigure.html Userconfigure.js admin-reserve-results.html admin-reserve-results.js service-reports.html service-audits.html service-audits.js; do
  if ! cmp -s '$REMOTE_PROJECT_DIR/qianduan/'\$asset '$REMOTE_STATIC_DIR/'\$asset; then
    echo "Static deployment mismatch: \$asset" >&2
    exit 1
  fi
done
if [[ '$service_home' == '1' ]]; then
  run_root cp '$REMOTE_STATIC_DIR/service.html' '$REMOTE_STATIC_DIR/index.html'
  run_root rm -f '$REMOTE_STATIC_DIR/legacy.html'
  grep -q 'id=\"serviceApp\"' '$REMOTE_STATIC_DIR/index.html'
  test -f '$REMOTE_STATIC_DIR/service.js'
else
  grep -q 'id=\"simpleLoginForm\"' '$REMOTE_STATIC_DIR/index.html'
  grep -q 'id=\"simpleApp\"' '$REMOTE_STATIC_DIR/simple.html'
fi
if [[ '$guide_enabled' != '1' ]]; then
  run_root sed -i '/<section id=\"tutorialDownload\"/,/<\/section>/d' \
    '$REMOTE_PROJECT_DIR/qianduan/index.html' '$REMOTE_STATIC_DIR/index.html'
  run_root rm -f \
    '$REMOTE_PROJECT_DIR/qianduan/operation-guide.pdf' '$REMOTE_STATIC_DIR/operation-guide.pdf'
fi
run_root systemctl daemon-reload
run_root systemctl restart '$SEAT_SERVICE'
run_root install -m 0644 '$REMOTE_PROJECT_DIR/deploy/systemd/seat-reserve-scheduler.service' /etc/systemd/system/seat-reserve-scheduler.service
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-current-reservations.service' /etc/systemd/system/seat-current-reservations.service
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-current-reservations.timer' /etc/systemd/system/seat-current-reservations.timer
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-sign-requests.service' /etc/systemd/system/seat-sign-requests.service
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-sign-requests.timer' /etc/systemd/system/seat-sign-requests.timer
run_root systemctl daemon-reload
run_root systemctl restart server-dispatch.service || true
if [[ -f /etc/nginx/conf.d/seat.conf ]]; then
  run_root sed -i \
    's|location = /api/reserve-results/status { return 503; }|location = /api/reserve-results/status { proxy_pass http://127.0.0.1:8090; proxy_set_header Host \$host; }|' \
    /etc/nginx/conf.d/seat.conf
  run_root sed -i \
    's|location = /api/reserve-results/status { return 404; }|location = /api/reserve-results/status { proxy_pass http://127.0.0.1:8090; proxy_set_header Host \$host; }|' \
    /etc/nginx/conf.d/seat.conf
  run_root sed -i \
    's|location = /api/reserve-results/status { proxy_pass http://127.0.0.1:8090; }|location = /api/reserve-results/status { proxy_pass http://127.0.0.1:8090; proxy_set_header Host \$host; }|' \
    /etc/nginx/conf.d/seat.conf
fi
run_root nginx -t
run_root systemctl reload nginx
"; then
    echo "[deploy_qianduan] remote restart failed on $deploy_host" >&2
    return 1
  fi

  echo "[deploy_qianduan] done on $deploy_host"
}

failed_hosts=()
for deploy_host in "${DEPLOY_HOST_LIST[@]}"; do
  if ! deploy_one_host "$deploy_host"; then
    failed_hosts+=("$deploy_host")
  fi
done

if (( ${#failed_hosts[@]} > 0 )); then
  echo "[deploy_qianduan] failed hosts: ${failed_hosts[*]}" >&2
  exit 1
fi

if [[ "$DEPLOY_DRY_RUN" != "1" ]]; then
for deploy_host in "${DEPLOY_HOST_LIST[@]}"; do
  echo "[deploy_qianduan] enabling primary-gated scheduler services on $deploy_host"
  if ! ssh -o IdentitiesOnly=yes -i "$SSH_KEY" "$deploy_host" '
if [ "$(id -u)" -eq 0 ]; then
  sudo_cmd=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  sudo_cmd="sudo -n"
else
  echo "Remote user must be root or have passwordless sudo." >&2
  exit 1
fi
if [ -f /etc/seat-qianduan.env ]; then
  $sudo_cmd python3 - <<'PY'
from pathlib import Path

path = Path("/etc/seat-qianduan.env")
key = "PRIMARY_RESERVE_SCHEDULER_ENABLED"
lines = path.read_text(encoding="utf-8").splitlines()
next_lines = []
written = False
for line in lines:
    if line.partition("=")[0].strip() == key:
        if not written:
            next_lines.append(f"{key}=1")
            written = True
    else:
        next_lines.append(line)
if not written:
    next_lines.append(f"{key}=1")
path.write_text("\n".join(next_lines) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
fi
$sudo_cmd systemctl daemon-reload
$sudo_cmd systemctl enable --now seat-reserve-scheduler.service seat-current-reservations.timer seat-sign-requests.timer
'; then
    echo "[deploy_qianduan] failed to enable scheduler services on $deploy_host" >&2
    exit 1
  fi
done
fi

echo "[deploy_qianduan] done on all hosts: ${DEPLOY_HOST_LIST[*]}"
