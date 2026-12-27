from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server_store import primary_server


class PrimaryServerConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.env_path = self.directory / "seat-qianduan.env"
        self.config_path = self.directory / "primary_server_config.json"
        self.environment = patch.dict(
            os.environ,
            {
                "PRIMARY_SERVER_ENV_FILE": str(self.env_path),
                "PRIMARY_SERVER_URL": "http://101.43.25.136",
                "SERVER_PUBLIC_IP": "81.70.174.74",
            },
            clear=False,
        )
        self.environment.start()
        self.config_path_override = patch.object(primary_server, "CONFIG_PATH", self.config_path)
        self.config_path_override.start()

    def tearDown(self):
        self.config_path_override.stop()
        self.environment.stop()
        self.temp_dir.cleanup()

    def test_environment_file_is_authoritative_over_stale_process_environment(self):
        self.env_path.write_text(
            "PRIMARY_SERVER_URL=http://81.70.174.74\nSERVER_PUBLIC_IP=81.70.174.74\n",
            encoding="utf-8",
        )
        self.config_path.write_text(
            json.dumps({"primaryUrl": "http://101.43.25.136", "state": "active"}),
            encoding="utf-8",
        )

        config = primary_server.load_primary_server_config()

        self.assertEqual(config["primaryUrl"], "http://81.70.174.74")
        self.assertTrue(primary_server.is_primary_server_request("127.0.0.1:8090", config))

    def test_switching_state_disables_primary_dispatch(self):
        self.env_path.write_text(
            "PRIMARY_SERVER_URL=http://81.70.174.74\nSERVER_PUBLIC_IP=81.70.174.74\n",
            encoding="utf-8",
        )
        self.config_path.write_text(
            json.dumps({"primaryUrl": "http://81.70.174.74", "state": "switching"}),
            encoding="utf-8",
        )

        self.assertFalse(primary_server.is_primary_server_request("81.70.174.74"))

    def test_switch_updates_managed_environment_values_without_duplicate_keys(self):
        self.env_path.write_text(
            "PRIMARY_SERVER_URL=http://101.43.25.136\n"
            "PRIMARY_SERVER_URL=http://101.43.25.136\n"
            "SERVER_PUBLIC_IP=81.70.174.74\n"
            "RESERVE_RESULT_CENTER_URL=http://101.43.25.136\n"
            "ENABLE_RESERVE_RESULT_CENTER=0\n"
            "RESERVE_RESULT_LOCAL_WRITE=0\n"
            "SIGN_SOURCE_SERVER=101.43.25.136\n"
            "SIGN_ENABLED_SERVER_ID=101.43.25.136\n"
            "CUSTOM_VALUE=keep\n",
            encoding="utf-8",
        )

        primary_server.save_primary_server_environment("http://81.70.174.74")

        lines = self.env_path.read_text(encoding="utf-8").splitlines()
        values = dict(line.split("=", 1) for line in lines if "=" in line)
        self.assertEqual(values["PRIMARY_SERVER_URL"], "http://81.70.174.74")
        self.assertEqual(values["RESERVE_RESULT_CENTER_URL"], "http://81.70.174.74")
        self.assertEqual(values["ENABLE_RESERVE_RESULT_CENTER"], "1")
        self.assertEqual(values["RESERVE_RESULT_LOCAL_WRITE"], "1")
        self.assertEqual(values["SIGN_SOURCE_SERVER"], "81.70.174.74")
        self.assertEqual(values["SIGN_ENABLED_SERVER_ID"], "101.43.25.136")
        self.assertEqual(values["CUSTOM_VALUE"], "keep")
        self.assertEqual(sum(line.startswith("PRIMARY_SERVER_URL=") for line in lines), 1)

    def test_primary_switch_preserves_independent_sign_executor_assignment(self):
        self.env_path.write_text(
            "PRIMARY_SERVER_URL=http://101.43.25.136\n"
            "SERVER_PUBLIC_IP=81.70.174.74\n"
            "SIGN_ROLE_SERVER_ID=62.234.222.77\n"
            "SIGN_REMOTE_EXECUTOR_URL=http://62.234.222.77/api/internal/sign-dispatch\n",
            encoding="utf-8",
        )

        primary_server.save_primary_server_environment("http://81.70.174.74")

        environment = primary_server.load_primary_server_environment()
        self.assertEqual(environment["SIGN_ROLE_SERVER_ID"], "62.234.222.77")
        self.assertEqual(
            environment["SIGN_REMOTE_EXECUTOR_URL"],
            "http://62.234.222.77/api/internal/sign-dispatch",
        )


if __name__ == "__main__":
    unittest.main()
