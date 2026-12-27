import datetime as dt
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server_store import reserve_scheduler as scheduler


BEIJING = dt.timezone(dt.timedelta(hours=8))
VIRTUAL_USERS = [
    {
        "id": "virtual-user-001",
        "username": "virtual-account",
        "password": "virtual-password",
        "slots": [{"roomid": "virtual-room", "seatid": "17", "times": "08:00-12:00"}],
    }
]


class FakeResponse:
    ok = True
    content = b'{"ok":true,"acknowledged":true,"dispatchId":"virtual-dispatch"}'

    def json(self):
        return {"ok": True, "acknowledged": True, "dispatchId": "virtual-dispatch"}


class ReserveSchedulerDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_db = Path(self.temp_dir.name) / "reserve-scheduler.sqlite3"
        self.state_patch = patch.object(scheduler, "STATE_DB", self.state_db)
        self.state_patch.start()
        scheduler.init_state()

    def tearDown(self):
        self.state_patch.stop()
        self.temp_dir.cleanup()

    def school(self, dispatch_target="server_relay"):
        return {
            "id": "virtual-school-001",
            "name": "虚拟学校",
            "trigger_time": "09:30",
            "dispatch_target": dispatch_target,
            "server_url": "http://62.234.188.36/dispatch",
            "server_max_concurrency": 7,
            "repo": "virtual-org/virtual-reserve",
            "github_token_key": "a",
        }

    def now(self, minute, second=0):
        return dt.datetime(2026, 12, 22, 9, minute, second, tzinfo=BEIJING)

    def test_builds_virtual_task_from_active_users_and_today_schedule(self):
        virtual_records = [
            {
                "id": "virtual-user-001",
                "phone": "virtual-account",
                "password": "virtual-password",
                "username": "虚拟用户",
                "status": "active",
                "schedule": {
                    "Tuesday": {
                        "enabled": True,
                        "slots": [
                            {
                                "roomid": "virtual-room",
                                "seatid": "17",
                                "times": "08:00-12:00",
                            }
                        ],
                    }
                },
            },
            {
                "id": "paused-user",
                "phone": "paused-account",
                "password": "virtual-password",
                "status": "paused",
                "schedule": {
                    "Tuesday": {
                        "enabled": True,
                        "slots": [{"roomid": "inactive-room", "times": "08:00-12:00"}],
                    }
                },
            },
        ]
        with patch.object(scheduler, "list_users_by_school", return_value=virtual_records), patch.object(
            scheduler, "open_repo"
        ):
            users = scheduler.build_users(self.school(), self.now(30).date())

        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["id"], "virtual-user-001")
        self.assertEqual(users[0]["username"], "virtual-account")
        self.assertEqual(users[0]["slots"][0]["roomid"], "virtual-room")
        self.assertEqual(users[0]["slots"][0]["seatPageId"], "virtual-room")

    def test_temporary_test_override_controls_single_user_task_times_and_reserve_day(self):
        virtual_records = [{
            "id": "virtual-user-001",
            "phone": "virtual-account",
            "password": "virtual-password",
            "username": "虚拟用户",
            "status": "active",
            "user_top_config": {"endtime": "12:00:44"},
            "schedule": {
                "Tuesday": {"enabled": True, "slots": [{"roomid": "today-room", "seatid": "17", "times": "08:00-12:00"}]},
                "Wednesday": {"enabled": True, "slots": [{"roomid": "tomorrow-room", "seatid": "18", "times": "08:00-12:00"}]},
            },
        }]
        school = {
            **self.school(),
            "trigger_time": "04:33",
            "endtime": "04:40:00",
            "reserve_day_offset": 1,
            "schedule_store_by_reserve_date": True,
            "test_time_override_active": True,
        }
        with patch.object(scheduler, "list_users_by_school", return_value=virtual_records), patch.object(
            scheduler, "open_repo"
        ):
            users = scheduler.build_users(school, self.now(30).date())

        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["trigger_time"], "04:33")
        self.assertEqual(users[0]["endtime"], "04:40:00")
        self.assertEqual(users[0]["reserve_day_offset"], 1)
        self.assertEqual(users[0]["slots"][0]["roomid"], "tomorrow-room")

    def test_temporary_test_override_expires_automatically(self):
        fixed_now = self.now(30)
        with patch.object(scheduler, "now_beijing", return_value=fixed_now):
            saved = scheduler.save_test_override("virtual-school-001", "04:33", "04:40:00", 0)
            self.assertTrue(saved["active"])
            self.assertEqual(scheduler.get_test_override("virtual-school-001")["triggerTime"], "04:33")

        with patch.object(scheduler, "now_beijing", return_value=fixed_now + dt.timedelta(seconds=181)):
            self.assertIsNone(scheduler.get_test_override("virtual-school-001"))

    def test_scheduler_script_imports_project_modules_from_systemd_entrypoint(self):
        environment = {
            **os.environ,
            "PRIMARY_RESERVE_SCHEDULER_ENABLED": "0",
            "PYTHONPATH": "",
        }
        result = subprocess.run(
            [sys.executable, str(scheduler.PROJECT_ROOT / "server_store" / "reserve_scheduler.py")],
            cwd=scheduler.PROJECT_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_does_not_dispatch_before_school_start_time(self):
        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS) as build_users, patch.object(
            scheduler.requests, "post"
        ) as post:
            scheduler.dispatch_school(self.school(), self.now(29, 59), "virtual-api-key")

        build_users.assert_not_called()
        post.assert_not_called()

    def test_dispatches_at_school_start_and_persists_executor_acknowledgement(self):
        requests = []

        def accept_dispatch(url, **kwargs):
            requests.append((url, kwargs))
            return FakeResponse()

        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS), patch.object(
            scheduler.requests, "post", side_effect=accept_dispatch
        ):
            school = self.school()
            scheduler.dispatch_school(school, self.now(30), "virtual-api-key")
            scheduler.dispatch_school(school, self.now(31, 30), "virtual-api-key")

        self.assertEqual(len(requests), 1)
        url, request = requests[0]
        self.assertEqual(url, "http://127.0.0.1:8090/api/internal/executor-dispatch")
        self.assertEqual(request["headers"]["X-API-Key"], "virtual-api-key")
        body = request["json"]
        self.assertEqual(body["serverUrl"], "http://62.234.188.36/dispatch")
        self.assertEqual(body["dispatchTarget"], "server_relay")
        self.assertEqual(body["payload"]["school_id"], "virtual-school-001")
        self.assertEqual(body["payload"]["users"], VIRTUAL_USERS)
        self.assertTrue(
            scheduler.already_dispatched("2026-12-22:virtual-school-001:34200")
        )

    def test_does_not_dispatch_after_start_grace_window(self):
        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS), patch.object(
            scheduler.requests, "post"
        ) as post:
            scheduler.dispatch_school(self.school(), self.now(32, 1), "virtual-api-key")

        post.assert_not_called()

    def test_github_school_uses_primary_server_dispatch_endpoint(self):
        requests = []

        def accept_dispatch(url, **kwargs):
            requests.append((url, kwargs))
            return FakeResponse()

        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS), patch.object(
            scheduler, "github_token", return_value="virtual-github-token"
        ), patch.object(scheduler.requests, "post", side_effect=accept_dispatch):
            scheduler.dispatch_school(
                self.school(dispatch_target="github"), self.now(30), "virtual-api-key"
            )

        self.assertEqual(len(requests), 1)
        self.assertTrue(requests[0][0].endswith("/api/internal/reserve-dispatch"))
        body = requests[0][1]["json"]
        self.assertEqual(body["repo"], "virtual-org/virtual-reserve")
        self.assertEqual(body["githubToken"], "virtual-github-token")
        self.assertEqual(body["payload"]["school_id"], "virtual-school-001")

    def test_both_target_is_sent_to_primary_for_server_and_github_dispatch(self):
        requests = []

        def accept_dispatch(url, **kwargs):
            requests.append((url, kwargs["json"]))
            return FakeResponse()

        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS), patch.object(
            scheduler, "github_token", return_value="virtual-github-token"
        ), patch.object(scheduler.requests, "post", side_effect=accept_dispatch):
            scheduler.dispatch_school(self.school("both"), self.now(30), "virtual-api-key")

        self.assertEqual(len(requests), 1)
        url, body = requests[0]
        self.assertTrue(url.endswith("/api/internal/reserve-dispatch"))
        self.assertEqual(body["dispatchTarget"], "both")
        self.assertEqual(body["serverUrl"], "http://62.234.188.36/dispatch")
        self.assertEqual(body["githubToken"], "virtual-github-token")

    def test_each_school_is_dispatched_only_when_its_own_start_time_is_due(self):
        schools = [
            self.school("server_relay"),
            {
                **self.school("github"),
                "id": "virtual-school-002",
                "name": "第二所虚拟学校",
                "trigger_time": "09:31",
            },
            {
                **self.school("server_relay"),
                "id": "virtual-school-003",
                "name": "尚未开始的虚拟学校",
                "trigger_time": "09:32",
            },
        ]
        requests = []

        def accept_dispatch(url, **kwargs):
            requests.append((url, kwargs["json"]))
            return FakeResponse()

        with patch.object(scheduler, "build_users", return_value=VIRTUAL_USERS), patch.object(
            scheduler, "github_token", return_value="virtual-github-token"
        ), patch.object(scheduler.requests, "post", side_effect=accept_dispatch):
            for school in schools:
                scheduler.dispatch_school(school, self.now(31), "virtual-api-key")

        self.assertEqual(len(requests), 2)
        self.assertEqual(
            {body["payload"]["school_id"] for _, body in requests},
            {"virtual-school-001", "virtual-school-002"},
        )
        targets = {body["payload"]["school_id"]: body["dispatchTarget"] for _, body in requests}
        self.assertEqual(targets["virtual-school-001"], "server_relay")
        self.assertEqual(targets["virtual-school-002"], "github")
        self.assertIn("/api/internal/executor-dispatch", requests[0][0])
        self.assertIn("/api/internal/reserve-dispatch", requests[1][0])

    def test_primary_builds_tongyi_strategy_and_schedule_fields(self):
        records = [{
            "id": "virtual-user-002",
            "phone": "virtual-account-002",
            "password": "virtual-password",
            "username": "虚拟用户 2",
            "status": "active",
            "user_top_config_enabled": True,
            "user_top_config": {"mode": "C", "first_submit_offset_range_ms": [1, 2], "fast_probe_start_range_ms": [8, 9]},
            "schedule": {"Wednesday": {"enabled": True, "slots": [{"roomid": "room-2", "seatid": "11,12", "times": "2026-12-23,2026-12-24"}]}},
        }]
        school = self.school()
        school.update({"endtime": "09:30:40", "reserve_day_offset": 1, "schedule_store_by_reserve_date": True, "seat_api_mode": "seatengine", "strategy": {"mode": "A", "pre_fetch_token_range_ms": [100, 101]}})
        with patch.object(scheduler, "list_users_by_school", return_value=records), patch.object(scheduler, "open_repo"):
            users = scheduler.build_users(school, self.now(30).date())
        self.assertEqual(len(users), 1)
        user = users[0]
        self.assertEqual(user["strategy"]["mode"], "C")
        self.assertIn(user["strategy"]["first_submit_offset_ms"], {1, 2})
        self.assertEqual(user["seat_api_mode"], "seatengine")
        self.assertEqual(user["reserve_day_offset"], 1)
        self.assertTrue(user["slots"][0]["use_custom_day"])
        self.assertEqual(user["slots"][0]["seatid"], ["11", "12"])

    def test_primary_splits_github_batches_like_tongyi(self):
        users = [{"id": f"u-{index}", "username": f"account-{index}", "password": "pw", "slots": [{"roomid": "r", "seatid": [str(index)], "times": "08:00-12:00"}]} for index in range(11)]
        requests = []

        def accept_dispatch(url, **kwargs):
            requests.append(kwargs["json"])
            return FakeResponse()

        with patch.object(scheduler, "build_users", return_value=users), patch.object(scheduler.requests, "post", side_effect=accept_dispatch):
            result = scheduler.dispatch_school(self.school(dispatch_target="github"), self.now(30), "virtual-api-key")

        self.assertTrue(result["ok"])
        self.assertEqual(result["totalBatches"], 2)
        self.assertEqual([len(item["payload"]["users"]) for item in requests], [10, 1])
        self.assertEqual(requests[0]["payload"]["batch_total"], 2)
        self.assertEqual(requests[1]["payload"]["batch_index"], 2)


if __name__ == "__main__":
    unittest.main()
