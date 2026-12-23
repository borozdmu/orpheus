import fcntl
import importlib.util
import json
import os
import signal
import subprocess
import sys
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


def simulate_cli():
    """Run the actual parser and operator in a disposable process without HTTP."""
    marker = Path("tenants/.admission-hold")
    scenario = json.loads(Path("scenario").read_text())

    def observe(address):
        live = json.loads(Path("live").read_text())
        if address != live["address"]:
            raise ValueError("wrong endpoint")
        result = {"instance": live["instance"], "active_writes": 0, "state": "open"}
        if marker.exists():
            result.update(state="drained", hold_id=marker.read_text())
            if not Path("held").exists():
                assert json.loads(Path("receipt").read_text())["phase"] == "prepared"
                Path("held").write_text(result["hold_id"])
                if scenario.get("interrupt") == "hold":
                    signal.raise_signal(scenario["signal"])
                if scenario.get("lost_hold"):
                    raise TimeoutError
            if scenario.get("active"):
                result.update(state="draining", active_writes=1)
        elif Path("held").exists() and scenario.get("lost_release"):
            raise TimeoutError
        return result

    os.environ["TEST_OPERATOR_PID"] = str(os.getpid())
    gate.observe = observe
    gate.OPERATION_LOCK = "operation.lock"
    gate.main()


def release_step():
    """Stand in for the release's read-only checks and its one switch command."""
    phase = sys.argv[1]
    scenario = json.loads(Path("scenario").read_text())
    with Path("operation.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("missing operation lock")
    with Path("calls").open("a") as calls:
        print(phase, file=calls)
    live = Path("live")
    if phase == "switch":
        assert json.loads(Path("receipt").read_text())["phase"] == "switching"
        assert Path("tenants/.admission-hold").read_text() == Path("held").read_text()
        if not scenario.get("no_restart"):
            live.write_text(Path("candidate").read_text())
    if phase == "ready":
        if scenario.get("edit"):
            Path(scenario["edit"]).write_text("different")
        if scenario.get("foreign"):
            Path("tenants/.admission-hold").write_text(str(uuid.uuid4()))
        if scenario.get("restart"):
            live.write_text(Path("candidate").read_text())
    if phase == scenario.get("interrupt"):
        operator = int(os.environ["TEST_OPERATOR_PID"])
        if operator == os.getppid():
            os.kill(operator, scenario["signal"])
    if phase == scenario.get("fail"):
        raise SystemExit(1)
    if phase != "switch":
        _, _, root, token = sys.argv
        assert Path(root).samefile("tenants")
        proof = json.loads(live.read_text())
        if phase == scenario.get("stale"):
            token = str(uuid.uuid4())
        print(json.dumps({**proof, "phase": phase, "hold_id": token}))


class OperationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.root = self.base / "tenants"
        self.marker = self.root / ".admission-hold"
        for tenant in ("one", "two"):
            (self.root / tenant).mkdir(parents=True)
            for name in ("orpheus.toml", "settings.json"):
                (self.root / tenant / name).write_text("original")
        self.before = {
            "instance": str(uuid.uuid4()),
            "address": "127.0.0.1",
            "snapshot": "a" * 64,
        }
        candidate = {
            "instance": str(uuid.uuid4()),
            "address": "127.0.0.2",
            "snapshot": "b" * 64,
        }
        (self.base / "live").write_text(json.dumps(self.before))
        (self.base / "candidate").write_text(json.dumps(candidate))
        self.receipt = self.base / "receipt"
        step = self.base / "step"
        step.write_text(
            f"#!{sys.executable} -B\nimport runpy\nrunpy.run_path({str(Path(__file__).resolve())!r})['release_step']()\n"
        )
        step.chmod(0o700)
        self.options = ["--receipt", self.receipt, "--verify", step]
        self.command = [
            "run",
            *self.options,
            "--target",
            candidate["snapshot"],
            "--root",
            self.root,
            "--address",
            self.before["address"],
            "--instance",
            self.before["instance"],
            "--",
            step,
            "switch",
        ]

    def invoke(self, *args, ok=False, **scenario):
        (self.base / "scenario").write_text(json.dumps(scenario))
        response = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                f"import runpy; runpy.run_path({str(Path(__file__).resolve())!r})['simulate_cli']()",
                *(args or self.command),
            ],
            check=False,
            cwd=self.base,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(response.returncode == 0, ok, response.stderr)
        if ok:
            self.assertEqual(json.loads(response.stdout)["state"], "open")
            self.assertFalse(self.marker.exists())
            self.assertEqual(self.record()["phase"], "open")
        return response

    def record(self):
        return json.loads(self.receipt.read_text())

    def calls(self):
        return (self.base / "calls").read_text().splitlines()

    def recover(self, outcome, **kwargs):
        self.invoke("recover", *self.options, "--result", outcome, **kwargs)

    def test_run_and_no_standalone_mutation(self):
        for action in ("hold", "release"):
            response = self.invoke(
                action,
                "--root",
                self.root,
                "--instance",
                self.before["instance"],
                "--address",
                self.before["address"],
                "--hold-id",
                str(uuid.uuid4()),
            )
            self.assertEqual(response.returncode, 2)
            self.assertIn("invalid choice", response.stderr)
        self.assertFalse(self.receipt.exists())
        self.invoke(ok=True)
        self.assertEqual(self.calls(), ["before", "ready", "switch", "applied"])
        self.assertEqual(self.record()["outcome"], "applied")
        self.recover("applied")
        self.assertEqual(self.calls().count("switch"), 1)

    def test_busy_lock_or_failed_baseline_never_holds(self):
        with (self.base / "operation.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.invoke()
            self.assertFalse((self.base / "calls").exists())
        self.invoke(fail="before")
        self.invoke(stale="before")
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.marker.exists())

    def test_lost_hold_response_reconciles_original_without_switch(self):
        self.invoke(lost_hold=True)
        self.assertEqual(self.calls(), ["before", "unchanged"])
        self.assertEqual(self.record()["outcome"], "unchanged")
        self.assertEqual(self.record()["phase"], "open")
        self.assertFalse(self.marker.exists())

    def test_ready_failure_rechecks_before_opening(self):
        self.invoke(fail="ready")
        self.assertEqual(self.calls(), ["before", "ready", "unchanged"])
        self.assertFalse(self.marker.exists())

    def test_incomplete_hold_never_released(self):
        self.invoke(active=True)
        self.assertEqual(self.marker.read_text(), self.record()["hold_id"])
        self.recover("applied")
        self.recover("unchanged", active=True)
        self.assertTrue(self.marker.exists())
        self.recover("unchanged", ok=True)

    def test_foreign_hold_never_released(self):
        self.invoke(foreign=True)
        self.assertNotEqual(self.marker.read_text(), self.record()["hold_id"])
        self.assertNotIn("switch", self.calls())

    def test_original_catalog_change_blocks_cleanup_and_recovery(self):
        self.invoke(edit="tenants/two/settings.json")
        self.assertEqual(self.record()["phase"], "prepared")
        self.recover("unchanged")
        self.assertTrue(self.marker.exists())
        (self.root / "two/settings.json").write_text("original")
        self.recover("unchanged", ok=True)

    def test_early_process_change_blocks_cleanup(self):
        self.invoke(restart=True)
        self.assertTrue(self.marker.exists())
        self.assertNotIn("switch", self.calls())

    def test_interrupt_before_switch(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                self.invoke(interrupt="ready", signal=sig)
                self.assertEqual(self.record()["phase"], "open")
                self.assertEqual(self.record()["outcome"], "unchanged")
                self.assertFalse(self.marker.exists())
                self.assertNotIn("switch", self.calls())
                self.receipt.unlink()
                (self.base / "held").unlink()

    def test_killed_before_switch_requires_checked_recovery(self):
        result = self.invoke(interrupt="ready", signal=signal.SIGKILL)
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertTrue(self.marker.exists())
        self.recover("unchanged", ok=True)
        self.assertNotIn("switch", self.calls())

    def test_switch_interrupted_after_effect_requires_verified_return(self):
        self.invoke(interrupt="switch", signal=signal.SIGTERM)
        self.assertEqual(self.record()["phase"], "switching")
        self.recover("unchanged")
        self.recover("restored")
        self.assertTrue(self.marker.exists())
        original = {**self.before, "instance": str(uuid.uuid4())}
        (self.base / "live").write_text(json.dumps(original))
        catalog = self.root / "one/orpheus.toml"
        catalog.write_text("partial")
        self.recover("restored")
        self.assertTrue(self.marker.exists())
        catalog.write_text("original")
        self.recover("restored", ok=True)
        self.assertEqual(self.record()["verified"]["instance"], original["instance"])
        self.assertEqual(self.calls().count("switch"), 1)

    def test_after_failure_or_stale_proof_keeps_pause(self):
        self.invoke(fail="applied")
        self.recover("applied", stale="applied")
        self.assertEqual(self.marker.read_text(), self.record()["hold_id"])
        self.recover("applied", ok=True)
        self.assertEqual(self.calls().count("switch"), 1)

    def test_successful_command_without_new_instance_is_insufficient(self):
        self.invoke(no_restart=True)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.record()["phase"], "switching")

    def test_lost_release_response_checks_open_without_second_switch(self):
        self.invoke(lost_release=True)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.record()["phase"], "releasing")
        self.recover("restored")
        self.recover("applied", ok=True)
        self.assertEqual(self.calls().count("switch"), 1)

    def test_unavailable_interpreter_never_started_switch(self):
        broken = self.base / "broken"
        broken.write_text(f"#!{self.base}/unavailable\n")
        broken.chmod(0o700)
        self.invoke(*self.command[:-2], broken)
        self.assertEqual(self.calls(), ["before", "ready", "unchanged"])
        self.assertFalse(self.marker.exists())

    def test_wrong_version_on_new_instance_cannot_open(self):
        candidate = self.base / "candidate"
        changed = json.loads(candidate.read_text())
        changed["snapshot"] = "c" * 64
        candidate.write_text(json.dumps(changed))
        self.invoke()
        self.assertEqual(self.record()["phase"], "switching")
        self.recover("applied")
        self.assertTrue(self.marker.exists())

    def test_nonzero_exit_after_effect_keeps_hold(self):
        self.invoke(fail="switch")
        self.assertEqual(self.record()["phase"], "switching")
        self.assertTrue(self.marker.exists())
        self.recover("applied", ok=True)

    def test_changed_verifier_cannot_release(self):
        self.invoke(fail="switch")
        token = self.marker.read_text()
        with (self.base / "step").open("a") as check:
            check.write("# changed verifier")
        self.recover("applied")
        self.assertEqual(self.marker.read_text(), token)

    def test_signal_after_publication_before_first_reply(self):
        self.invoke(interrupt="hold", signal=signal.SIGHUP)
        self.assertEqual(self.calls(), ["before", "unchanged"])
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.record()["phase"], "open")

    def test_existing_receipt_never_overwritten(self):
        self.receipt.write_text("pending operation")
        self.invoke()
        self.assertEqual(self.receipt.read_text(), "pending operation")
        self.assertFalse(self.marker.exists())
        self.assertFalse((self.base / "held").exists())

    def test_no_hold_without_mandatory_checks_and_switch(self):
        for flag in ("--verify", "--target", "--"):
            index = self.command.index(flag)
            self.assertEqual(
                self.invoke(
                    *self.command[:index], *self.command[index + 2 :]
                ).returncode,
                2,
            )
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.marker.exists())
