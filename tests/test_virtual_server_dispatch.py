import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import server_dispatch
from server_store.dispatch_payload_crypto import (
    decrypt_dispatch_payload,
    generate_dispatch_payload_key,
)


class VirtualExecutorDispatchTests(unittest.TestCase):
    def test_executor_accepts_encrypted_virtual_school_task_without_launching_main(self):
        virtual_api_key = "virtual-executor-key"
        virtual_payload = {
            "dispatch_id": "virtual-dispatch-001",
            "school_id": "virtual-school-001",
            "school_name": "虚拟学校",
            "dispatch_target": "server_relay",
            "users": [
                {
                    "id": "virtual-user-001",
                    "username": "virtual-account",
                    "password": "virtual-password",
                    "slots": [
                        {
                            "roomid": "virtual-room",
                            "seatid": "17",
                            "times": "08:00-12:00",
                        }
                    ],
                }
            ],
        }
        key = generate_dispatch_payload_key()
        transport = {
            "encrypted_payload": server_dispatch.encrypt_dispatch_payload(
                {"api_key": virtual_api_key, "payload": virtual_payload}, key=key
            ),
            "dispatch_id": virtual_payload["dispatch_id"],
        }

        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"DISPATCH_PAYLOAD_ENCRYPTION_KEY": key}
        ), patch.object(server_dispatch, "API_KEY", virtual_api_key), patch.object(
            server_dispatch, "RUNS_DIR", Path(directory) / "runs"
        ), patch.object(
            server_dispatch,
            "_filter_running_dispatch_users",
            side_effect=lambda payload: (payload["users"], []),
        ), patch.object(
            server_dispatch,
            "_launch_payload",
            return_value={"pid": 12345, "run_id": "virtual-dispatch-001"},
        ) as launch:
            handler = object.__new__(server_dispatch.Handler)
            handler.path = "/dispatch"
            handler.headers = {}
            replies = []
            handler._read_json = lambda: transport
            handler._reply = lambda status, body: replies.append((status, body))
            handler.do_POST()

        self.assertEqual(len(replies), 1)
        status, body = replies[0]
        self.assertEqual(status, 202)
        receipt = decrypt_dispatch_payload(body["encrypted_receipt"], key=key)

        self.assertTrue(receipt["ok"])
        self.assertTrue(receipt["accepted"])
        self.assertEqual(receipt["run_id"], "virtual-dispatch-001")
        self.assertEqual(receipt["user_count"], 1)
        launched_payload = launch.call_args.args[0]
        self.assertEqual(launched_payload["school_id"], "virtual-school-001")
        self.assertEqual(launched_payload["users"], virtual_payload["users"])


if __name__ == "__main__":
    unittest.main()
