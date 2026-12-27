#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

SSH_KEY="${SSH_KEY:-$HOME/.ssh/termius_server_ed25519}"
DEFAULT_DEPLOY_HOSTS="ubuntu@82.156.80.161 ubuntu@62.234.188.36 root@101.43.25.136 ubuntu@159.75.99.103 ubuntu@101.42.141.248 ubuntu@81.70.174.74 ubuntu@152.136.125.182 ubuntu@62.234.222.77"
DEFAULT_STORE_SYNC_HOSTS=""
DEFAULT_USER_DATA_HOSTS="101.43.25.136 62.234.222.77 81.70.174.74"
DEPLOY_HOSTS_TEXT="${DEPLOY_HOSTS:-${DEPLOY_HOST:-$DEFAULT_DEPLOY_HOSTS}}"
STORE_SYNC_HOSTS_TEXT="${STORE_SYNC_HOSTS:-$DEFAULT_STORE_SYNC_HOSTS}"
USER_DATA_HOSTS_TEXT="${USER_DATA_HOSTS:-$DEFAULT_USER_DATA_HOSTS}"
REMOTE_PROJECT_DIR="${REMOTE_PROJECT_DIR:-/opt/Main_ChaoXingReserveSeat}"
REMOTE_STATIC_DIR="${REMOTE_STATIC_DIR:-/usr/share/nginx/seat_qianduan}"
SEAT_SERVICE="${SEAT_SERVICE:-seat-qianduan.service}"
DISPATCH_SERVICE="${DISPATCH_SERVICE:-server-dispatch.service}"
DEPLOY_DRY_RUN="${DEPLOY_DRY_RUN:-0}"
SERVICE_HOME_HOST="${SERVICE_HOME_HOST:-ubuntu@62.234.222.77}"
PRIMARY_SERVER_URL="${PRIMARY_SERVER_URL:-}"

if [[ ! -f "$SSH_KEY" ]]; then
  echo "Missing SSH key: $SSH_KEY" >&2
  exit 1
fi

RSYNC_FLAGS=(-avz --delete)
if [[ "$DEPLOY_DRY_RUN" == "1" ]]; then
  RSYNC_FLAGS+=(--dry-run)
fi

SSH_RSH="ssh -o IdentitiesOnly=yes -i $SSH_KEY"
read -r -a DEPLOY_HOST_LIST <<< "$DEPLOY_HOSTS_TEXT"
read -r -a STORE_SYNC_HOST_LIST <<< "$STORE_SYNC_HOSTS_TEXT"
read -r -a USER_DATA_HOST_LIST <<< "$USER_DATA_HOSTS_TEXT"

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

host_uses_store_sync() {
  local deploy_host="$1"
  local deploy_ip="${deploy_host##*@}"
  local store_sync_host
  for store_sync_host in "${STORE_SYNC_HOST_LIST[@]}"; do
    if [[ "$deploy_ip" == "${store_sync_host##*@}" ]]; then
      return 0
    fi
  done
  return 1
}

host_stores_user_data() {
  local deploy_ip="${1##*@}"
  local allowed
  for allowed in "${USER_DATA_HOST_LIST[@]}"; do
    [[ "$deploy_ip" == "${allowed##*@}" ]] && return 0
  done
  return 1
}

deploy_one_host() {
  local deploy_host="$1"
  local deploy_ip="${deploy_host##*@}"
  local enable_store_sync_timers=0
  local service_home=0
  local store_user_data=0
  local sign_executor_enabled=0
  local sign_server_id=""
  local sign_enabled_server_id=""
  local sign_source_server=""
  local ephemeral_dispatch_mode=1
  local primary_scheduler_enabled=0
  if host_uses_store_sync "$deploy_host"; then
    enable_store_sync_timers=1
  fi
  [[ "${deploy_host##*@}" == "${SERVICE_HOME_HOST##*@}" ]] && service_home=1
  host_stores_user_data "$deploy_host" && store_user_data=1
  ephemeral_dispatch_mode=$((1 - store_user_data))
  sign_server_id="$deploy_ip"
  sign_enabled_server_id="$PRIMARY_SERVER_HOST"
  sign_source_server="$PRIMARY_SERVER_HOST"
  if [[ "$deploy_ip" == "$PRIMARY_SERVER_HOST" ]]; then
    primary_scheduler_enabled=1
  fi
  if [[ "$deploy_ip" == "62.234.222.77" ]]; then
    sign_executor_enabled=1
  fi

  echo "[deploy_server] sync project -> $deploy_host:$REMOTE_PROJECT_DIR/"
  if ! rsync "${RSYNC_FLAGS[@]}" \
    --exclude '.git' \
    --exclude '.idea' \
    --exclude '.venv' \
    --exclude '.DS_Store' \
    --exclude '.sync_shared_files_cache' \
    --exclude '__MACOSX' \
    --exclude '__pycache__' \
    --exclude '*.pyc' \
    --exclude 'config.json' \
    --exclude 'utils/config.json' \
    --exclude 'seat-qianduan.env.local' \
    --exclude 'tongyi-kv-export.json*' \
    --exclude 'html_debug' \
    --exclude 'logs' \
    --exclude 'pageexe' \
    --exclude 'pageexe.zip' \
    --exclude 'server_runs' \
    --exclude 'backups' \
    --exclude '*.bak' \
    --exclude '*.bak-*' \
    --exclude '*.before*' \
    --exclude '.service-audit-backup-*' \
    --exclude 'server_worker2_watchdog' \
    --exclude 'server_store/*.sqlite3' \
    --exclude 'server_store/*.sqlite3-*' \
    --exclude 'server_store/primary_server_config.json' \
    --exclude 'sign/*.sqlite3' \
    --exclude 'sign/*.sqlite3-*' \
    --exclude 'worker2/.wrangler' \
    --exclude 'workers/tongyi/.wrangler' \
    --exclude 'workers/tongyi/dist' \
    --exclude 'workers/tongyi/node_modules' \
    --exclude 'worker2/node_modules' \
    -e "$SSH_RSH" \
    "$ROOT_DIR/" \
    "$deploy_host:$REMOTE_PROJECT_DIR/"; then
    echo "[deploy_server] rsync failed on $deploy_host" >&2
    return 1
  fi

  if [[ "$DEPLOY_DRY_RUN" == "1" ]]; then
    echo "[deploy_server] dry-run enabled for $deploy_host, skip remote restart."
    return 0
  fi

  echo "[deploy_server] compile backend, sync static files, restart services on $deploy_host"
  if ! ssh -o IdentitiesOnly=yes -i "$SSH_KEY" "$deploy_host" "
set -euo pipefail
cd '$REMOTE_PROJECT_DIR'
if [[ \"\$(id -u)\" -eq 0 ]]; then
  SUDO=\"\"
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO=\"sudo\"
else
  echo \"Remote user must be root or have passwordless sudo to update services.\" >&2
  exit 1
fi
run_root() {
  if [[ -n \"\$SUDO\" ]]; then
    sudo \"\$@\"
  else
    \"\$@\"
  fi
}
if run_root grep -q '^KV_WRITE_ENABLED=' /etc/seat-qianduan.env; then
  run_root sed -i 's/^KV_WRITE_ENABLED=.*/KV_WRITE_ENABLED=$enable_store_sync_timers/' /etc/seat-qianduan.env
else
  echo 'KV_WRITE_ENABLED=$enable_store_sync_timers' | run_root tee -a /etc/seat-qianduan.env >/dev/null
fi
for setting in \
  "LOCAL_USER_STORE_ENABLED=$store_user_data" \
  "DISPATCH_EPHEMERAL_MODE=$ephemeral_dispatch_mode" \
  "SIGN_EXECUTOR_ENABLED=$sign_executor_enabled" \
  "SIGN_SERVER_ID=$sign_server_id" \
  "SIGN_ENABLED_SERVER_ID=$sign_enabled_server_id" \
  "SIGN_SOURCE_SERVER=$sign_source_server" \
  "SIGN_REMOTE_EXECUTOR_URL=http://62.234.222.77/api/internal/sign-dispatch" \
  "PRIMARY_SERVER_URL=$PRIMARY_SERVER_URL" \
  "SERVER_PUBLIC_IP=$deploy_ip" \
  "RESERVE_RESULT_CENTER_URL=$PRIMARY_SERVER_URL" \
  "ENABLE_RESERVE_RESULT_CENTER=$([[ "$deploy_ip" == "$PRIMARY_SERVER_HOST" ]] && echo 1 || echo 0)" \
  "RESERVE_RESULT_LOCAL_WRITE=$([[ "$deploy_ip" == "$PRIMARY_SERVER_HOST" ]] && echo 1 || echo 0)" \
  "PRIMARY_RESERVE_SCHEDULER_ENABLED=$primary_scheduler_enabled"; do
  key="${setting%%=*}"
  if run_root grep -q "^${key}=" /etc/seat-qianduan.env; then
    run_root sed -i "s|^${key}=.*|${setting}|" /etc/seat-qianduan.env
  else
    echo "${setting}" | run_root tee -a /etc/seat-qianduan.env >/dev/null
  fi
done
if run_root grep -q '^SIGN_CONTROL_BASE_URL=' /etc/seat-qianduan.env; then
  run_root sed -i "s|^SIGN_CONTROL_BASE_URL=.*|SIGN_CONTROL_BASE_URL=$PRIMARY_SERVER_URL|" /etc/seat-qianduan.env
fi
if command -v apt-get >/dev/null 2>&1; then
  run_root env DEBIAN_FRONTEND=noninteractive apt-get update
  run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y libgl1 libglib2.0-0
fi
if [[ -x '$REMOTE_PROJECT_DIR/.venv/bin/python' ]]; then
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/pip' uninstall -y opencv-python opencv-contrib-python opencv-contrib-python-headless cv2 >/dev/null 2>&1 || true
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/pip' install -r requirements.txt
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' -m py_compile main.py server_time_sampler.py server_dispatch.py qianduan/server_api_example.py server_store/repository.py server_store/schedule_mapping.py server_store/sync_pull.py server_store/sync_push.py server_store/result_repository.py server_store/report_reserve_results.py server_store/allocate_backup_seats.py server_store/primary_server.py server_store/reserve_scheduler.py server_store/dispatch_payload_crypto.py
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' -m py_compile sign/current_reservations.py
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' -m py_compile sign/scheduled_collect.py
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' -m py_compile sign/execute_sign_requests.py
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' -m py_compile sign/sign_timer_schedule.py
  run_root '$REMOTE_PROJECT_DIR/.venv/bin/python' - <<'PY'
import cv2
if not hasattr(cv2, 'imdecode'):
    raise SystemExit('cv2.imdecode missing after dependency install')
print('cv2 ok', getattr(cv2, '__version__', 'unknown'))
PY
else
  python3 -m py_compile main.py server_time_sampler.py server_dispatch.py qianduan/server_api_example.py server_store/repository.py server_store/schedule_mapping.py server_store/sync_pull.py server_store/sync_push.py server_store/result_repository.py server_store/report_reserve_results.py server_store/allocate_backup_seats.py server_store/primary_server.py server_store/reserve_scheduler.py server_store/dispatch_payload_crypto.py
  python3 -m py_compile sign/current_reservations.py
  python3 -m py_compile sign/scheduled_collect.py
  python3 -m py_compile sign/execute_sign_requests.py
  python3 -m py_compile sign/sign_timer_schedule.py
fi
run_root rsync -av --delete \
  --include 'index.html' \
  --include 'legacy.html' \
  --include 'simple.html' \
  --include 'simple.css' \
  --include 'simple.js' \
  --include 'simple-login.js' \
  --include 'Userconfigure.html' \
  --include 'Userconfigure.js' \
  --include 'Renewal.html' \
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
  --include 'school-mapping.html' \
  --include 'school-mapping.js' \
  --include 'admin-reserve-results.html' \
  --include 'admin-reserve-results.js' \
  --include 'sign-collections.html' \
  --include 'sign-collections.js' \
  --include 'sign-feature-control.html' \
  --include 'sign-feature-control.js' \
  --include 'school-detail.html' \
  --include 'school-detail.js' \
  --include 'school-detail.css' \
  --include '/vendor/' \
  --include '/vendor/vue.global.prod.js' \
  --include 'console-workspace.css' \
  --include 'console-workspace.js' \
  --include 'primary-server.html' \
  --include 'primary-server.js' \
  --include 'reserve-results.html' \
  --include 'reserve-results.js' \
  --include 'seat.html' \
  --include 'seat.js' \
  --include 'renewal.js' \
  --include 'time-config-guide.docx' \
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
  grep -q 'id="serviceApp"' '$REMOTE_STATIC_DIR/index.html'
  test -f '$REMOTE_STATIC_DIR/service.js'
else
  grep -q 'id="simpleLoginForm"' '$REMOTE_STATIC_DIR/index.html'
  grep -q 'id="simpleApp"' '$REMOTE_STATIC_DIR/simple.html'
fi
run_root tee /etc/systemd/system/seat-reserve-result-report@.service >/dev/null <<'EOF'
[Unit]
Description=Report local reserve results for %i window
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory=$REMOTE_PROJECT_DIR
EnvironmentFile=/etc/seat-qianduan.env
ExecStart=$REMOTE_PROJECT_DIR/.venv/bin/python $REMOTE_PROJECT_DIR/server_store/report_reserve_results.py --window %i
Nice=10
IOSchedulingClass=idle
EOF
run_root sed -i 's#WorkingDirectory=.*#WorkingDirectory=$REMOTE_PROJECT_DIR#' /etc/systemd/system/seat-reserve-result-report@.service
run_root sed -i 's#ExecStart=.*#ExecStart=$REMOTE_PROJECT_DIR/.venv/bin/python $REMOTE_PROJECT_DIR/server_store/report_reserve_results.py --window %i#' /etc/systemd/system/seat-reserve-result-report@.service
run_root tee /etc/systemd/system/seat-reserve-result-report-noon.timer >/dev/null <<'EOF'
[Unit]
Description=Report 04:00-12:00 reserve results between 12:03 and 12:05

[Timer]
OnCalendar=*-*-* 12:03:00
RandomizedDelaySec=120
AccuracySec=1s
Persistent=true
Unit=seat-reserve-result-report@noon.service

[Install]
WantedBy=timers.target
EOF
run_root tee /etc/systemd/system/seat-reserve-result-report-evening.timer >/dev/null <<'EOF'
[Unit]
Description=Report 12:03-20:00 reserve results between 20:03 and 20:05

[Timer]
OnCalendar=*-*-* 20:03:00
RandomizedDelaySec=120
AccuracySec=1s
Persistent=true
Unit=seat-reserve-result-report@evening.service

[Install]
WantedBy=timers.target
EOF
run_root tee /etc/systemd/system/seat-reserve-result-report-night.timer >/dev/null <<'EOF'
[Unit]
Description=Report 20:03-22:00 reserve results between 22:03 and 22:05

[Timer]
OnCalendar=*-*-* 22:03:00
RandomizedDelaySec=120
AccuracySec=1s
Persistent=true
Unit=seat-reserve-result-report@night.service

[Install]
WantedBy=timers.target
EOF
run_root systemctl daemon-reload
run_root systemctl disable --now seat-reserve-result-report.timer >/dev/null 2>&1 || true
if run_root systemctl cat seat-sync-pull.timer >/dev/null 2>&1; then
  if [[ '$enable_store_sync_timers' == '1' && '$store_user_data' == '1' ]]; then
    run_root systemctl enable --now seat-sync-pull.timer
  else
    run_root systemctl disable --now seat-sync-pull.timer >/dev/null 2>&1 || true
  fi
fi
run_root systemctl disable --now seat-backup-seat-allocate.timer >/dev/null 2>&1 || true
for timer in seat-sync-push.timer; do
  if run_root systemctl cat "\$timer" >/dev/null 2>&1; then
    if [[ '$enable_store_sync_timers' == '1' ]]; then
      run_root systemctl enable --now "\$timer"
    else
      run_root systemctl disable --now "\$timer" >/dev/null 2>&1 || true
    fi
  fi
done
if [[ -f /etc/seat-qianduan.env ]] && run_root grep -q '^ENABLE_RESERVE_RESULT_REPORT_TIMER=1' /etc/seat-qianduan.env; then
  run_root systemctl enable --now seat-reserve-result-report-noon.timer seat-reserve-result-report-evening.timer seat-reserve-result-report-night.timer
else
  run_root systemctl disable --now seat-reserve-result-report-noon.timer seat-reserve-result-report-evening.timer seat-reserve-result-report-night.timer >/dev/null 2>&1 || true
fi
run_root tee /etc/systemd/system/$SEAT_SERVICE >/dev/null <<'EOF'
[Unit]
Description=Seat Qianduan Gunicorn Service
After=network.target

[Service]
Type=simple
WorkingDirectory=$REMOTE_PROJECT_DIR
EnvironmentFile=/etc/seat-qianduan.env
ExecStart=$REMOTE_PROJECT_DIR/.venv/bin/python -m gunicorn --workers 2 --threads 4 --bind 127.0.0.1:8090 --timeout 120 qianduan.server_api_example:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
run_root sed -i 's#WorkingDirectory=.*#WorkingDirectory=$REMOTE_PROJECT_DIR#' /etc/systemd/system/$SEAT_SERVICE
run_root sed -i 's#ExecStart=.*#ExecStart=$REMOTE_PROJECT_DIR/.venv/bin/python -m gunicorn --workers 2 --threads 4 --bind 127.0.0.1:8090 --timeout 120 qianduan.server_api_example:app#' /etc/systemd/system/$SEAT_SERVICE
run_root systemctl daemon-reload
run_root systemctl restart '$SEAT_SERVICE'
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-current-reservations.service' /etc/systemd/system/seat-current-reservations.service
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-current-reservations.timer' /etc/systemd/system/seat-current-reservations.timer
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-sign-requests.service' /etc/systemd/system/seat-sign-requests.service
run_root install -m 0644 '$REMOTE_PROJECT_DIR/sign/seat-sign-requests.timer' /etc/systemd/system/seat-sign-requests.timer
run_root install -m 0644 '$REMOTE_PROJECT_DIR/deploy/systemd/seat-reserve-scheduler.service' /etc/systemd/system/seat-reserve-scheduler.service
run_root systemctl daemon-reload
run_root systemctl enable --now seat-current-reservations.timer seat-sign-requests.timer
run_root systemctl enable --now seat-reserve-scheduler.service
run_root systemctl restart '$DISPATCH_SERVICE' || true
run_root nginx -t
run_root systemctl reload nginx
"; then
    echo "[deploy_server] remote restart failed on $deploy_host" >&2
    return 1
  fi

  echo "[deploy_server] done on $deploy_host"
}

failed_hosts=()
for deploy_host in "${DEPLOY_HOST_LIST[@]}"; do
  if ! deploy_one_host "$deploy_host"; then
    failed_hosts+=("$deploy_host")
  fi
done

if (( ${#failed_hosts[@]} > 0 )); then
  echo "[deploy_server] failed hosts: ${failed_hosts[*]}" >&2
  exit 1
fi

echo "[deploy_server] done on all hosts: ${DEPLOY_HOST_LIST[*]}"
