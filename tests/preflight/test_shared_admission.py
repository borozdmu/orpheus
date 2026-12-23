import importlib.util
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[2] / "tools" / "shared-admission.py"
spec = importlib.util.spec_from_file_location("admission", MODULE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class AdmissionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.marker = self.root / ".admission-hold"
        self.instance = uuid.uuid4()
        self.token = uuid.uuid4()

    def snapshot(self, state, active=0):
        result = {
            "state": state,
            "instance": str(self.instance),
            "active_writes": active,
        }
        if state != "open":
            result["hold_id"] = str(self.token)
        return result

    def operation(self, action, *results):
        with patch.object(gate, "observe", side_effect=results):
            return gate.change(
                action, self.root, "127.0.0.1", self.instance, self.token
            )

    def test_wait_for_old_request_and_restart(self):
        with self.assertRaises(ValueError):
            self.operation(
                "hold", self.snapshot("open", 1), self.snapshot("draining", 1)
            )
        self.assertEqual(self.marker.read_text(), str(self.token))
        old = self.operation("check", self.snapshot("drained"))
        self.instance = uuid.uuid4()
        with self.assertRaises(ValueError):
            self.operation("release", old)
        self.operation("release", self.snapshot("drained"), self.snapshot("open", 1))
        self.assertFalse(self.marker.exists())

    def test_never_replace_an_existing_hold(self):
        self.marker.write_text("someone else")
        with self.assertRaises(FileExistsError):
            self.operation("hold", self.snapshot("open"))
        with self.assertRaises(ValueError):
            self.operation("release", self.snapshot("drained"))
        self.assertEqual(self.marker.read_text(), "someone else")

    def test_lost_reply_keeps_marker_and_rejects_stale_receipts(self):
        with self.assertRaises(TimeoutError):
            self.operation("hold", self.snapshot("open"), TimeoutError())
        for result in (
            self.snapshot("drained", 1),
            self.snapshot("draining"),
            self.snapshot("open"),
            dict(self.snapshot("drained"), hold_id=str(uuid.uuid4())),
            dict(self.snapshot("drained"), active_writes=False),
            {},
        ):
            with self.assertRaises(ValueError):
                self.operation("release", result)
            self.assertTrue(self.marker.exists())
