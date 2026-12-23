"""Hold writes on one shared API through its operator-owned tenant mount."""

import argparse
import errno
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


def observe(address):
    # Connect directly to the system listener. No proxies, redirects or API keys.
    connection = http.client.HTTPConnection(
        str(ipaddress.ip_address(address)), 9100, timeout=5
    )
    try:
        connection.request("GET", "/admission")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("admission status unavailable")
        return json.loads(response.read(4096))
    finally:
        connection.close()


def check(status, instance, state, hold_id):
    if (
        status.get("instance") != str(instance)
        or status.get("hold_id") != hold_id
        or status.get("state") != state
        or type(status.get("active_writes")) is not int
        or status["active_writes"] < 0
        or (state == "drained" and status["active_writes"] != 0)
    ):
        raise ValueError("unexpected process, hold or active requests")


def change(action, root, address, instance, token):
    if not root.is_absolute() or root.resolve(strict=True) != root or token.int == 0:
        raise ValueError("expected an absolute tenant directory and a nonzero hold ID")
    marker = root / ".admission-hold"
    directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        hold_id = str(token)
        if action == "hold":
            check(observe(address), instance, "open", None)
            # Publish a complete marker without overwriting another operator's hold.
            with tempfile.NamedTemporaryFile(dir=root) as staged:
                staged.write(hold_id.encode("ascii"))
                staged.flush()
                os.fchmod(staged.fileno(), 0o644)
                os.fsync(staged.fileno())
                os.link(staged.name, marker)
            os.fsync(directory)
        if (
            marker.is_symlink()
            or not marker.is_file()
            or marker.read_bytes() != hold_id.encode("ascii")
        ):
            raise ValueError("hold mismatch")
        result = observe(address)
        check(result, instance, "drained", hold_id)
        if action == "release":
            marker.unlink()
            os.fsync(directory)
            result = observe(address)
            check(result, instance, "open", None)
        return result
    finally:
        os.close(directory)


# The same host lock is held by core-rollout, including its two-API operation.
OPERATION_LOCK = "/run/lock/orpheus-shared-core-handoff.lock"


def catalog_files(root):
    """Fingerprint the same tenant files that serve-shared loads at startup."""
    files = {}
    for tenant in root.iterdir():
        if tenant.is_symlink():
            raise ValueError("unexpected tenant link")
        if not tenant.is_dir():
            continue
        for name in ("settings.json", "orpheus.toml"):
            path = tenant / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing or unsafe tenant file")
            st = path.stat()
            files[str(path.relative_to(root))] = [
                st.st_uid,
                st.st_gid,
                st.st_mode,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            ]
    if not files:
        raise ValueError("empty tenant root")
    return files


def save(path, record, phase):
    """Publish a private receipt before the hold and before each side effect."""
    record["phase"] = phase
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as out:
        tmp = Path(out.name)
        try:
            json.dump(record, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
            if phase == "prepared":
                os.link(tmp, path)  # Never overwrite an earlier operation.
            else:
                os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def verify(args, record, phase):
    # The release's read-only check knows the approved image, live catalogs,
    # queues and mounts. Bind its proof to this operation and direct endpoint.
    root = Path(record["root"])
    token = record["hold_id"]
    if hashlib.sha256(args.verify.read_bytes()).hexdigest() != record["verifier"]:
        raise ValueError("release check changed")
    result = subprocess.run(
        [args.verify, phase, root, token],
        check=True,
        stdout=subprocess.PIPE,
        pass_fds=(args.lock,),
    )
    proof = json.loads(result.stdout)
    if (
        proof["phase"] != phase
        or proof["hold_id"] != token
        or not uuid.UUID(proof["instance"]).int
        or str(uuid.UUID(proof["instance"])) != proof["instance"]
        or str(ipaddress.ip_address(proof["address"])) != proof["address"]
        or not re.fullmatch("[0-9a-f]{64}", proof["snapshot"])
    ):
        raise ValueError("invalid release check")
    return {
        "address": proof["address"],
        "instance": proof["instance"],
        "snapshot": proof["snapshot"],
        "files": catalog_files(root),
    }


def finish(args, record, outcome):
    before = record["before"]
    current = verify(args, record, outcome)
    if outcome == "unchanged" and current != before:
        raise ValueError("original API or catalogs changed")
    if outcome == "applied" and (
        current["instance"] == before["instance"]
        or current["snapshot"] != record["target"]
    ):
        raise ValueError("expected the approved version on a new instance")
    if outcome == "restored" and (
        current["snapshot"] != before["snapshot"] or current["files"] != before["files"]
    ):
        raise ValueError("return to original version and catalogs unconfirmed")

    root = Path(record["root"])
    endpoint = (
        root,
        current["address"],
        uuid.UUID(current["instance"]),
        uuid.UUID(record["hold_id"]),
    )
    if record["phase"] == "releasing" and current != record["verified"]:
        raise ValueError("release proof changed")
    try:
        (root / ".admission-hold").lstat()
    except FileNotFoundError:
        # A failed hold may not have published, or release may have lost its reply.
        if record["phase"] not in ("prepared", "releasing"):
            raise ValueError("hold disappeared during switch") from None
        status = observe(current["address"])
        check(status, current["instance"], "open", None)
    else:
        change("check", *endpoint)
        record.update(verified=current, outcome=outcome)
        save(args.receipt, record, "releasing")
        status = change("release", *endpoint)
    record["outcome"] = outcome
    save(args.receipt, record, "open")
    return status


def run(args):
    if (
        not args.root.is_absolute()
        or args.root.resolve(strict=True) != args.root
        or args.root in args.receipt.parents
    ):
        raise ValueError("use a canonical root and a separate receipt directory")
    if not re.fullmatch("[0-9a-f]{64}", args.target):
        raise ValueError("expected a SHA-256 target snapshot")
    record = {
        "root": str(args.root),
        "target": args.target,
        "hold_id": str(uuid.uuid4()),
        "verifier": hashlib.sha256(args.verify.read_bytes()).hexdigest(),
    }
    before = record["before"] = verify(args, record, "before")
    if before["instance"] != str(args.instance) or before["address"] != args.address:
        raise ValueError("unexpected original endpoint")
    check(observe(args.address), args.instance, "open", None)
    endpoint = (args.root, args.address, args.instance, uuid.UUID(record["hold_id"]))
    save(args.receipt, record, "prepared")
    try:
        change("hold", *endpoint)
        if verify(args, record, "ready") != before:
            raise ValueError("original API or catalogs changed")
        change("check", *endpoint)
        save(args.receipt, record, "switching")
    except BaseException:
        # Link publication can precede a lost reply. Never issue hold twice.
        finish(args, record, "unchanged")
        print("Switch cancelled. Original API confirmed open.", file=sys.stderr)
        raise

    # From here a failed command may already have changed files or the process.
    try:
        subprocess.run(args.command, check=True, pass_fds=(args.lock,))
    except OSError as exc:
        # Only a confirmed exec failure proves the switch could not have run.
        if exc.filename == args.command[0] and exc.errno in (
            errno.ENOENT,
            errno.EACCES,
            errno.ENOEXEC,
        ):
            finish(args, record, "unchanged")
        raise
    return finish(args, record, "applied")


def recover(args):
    record = json.loads(args.receipt.read_bytes())
    allowed = {
        "prepared": ("unchanged",),
        "switching": ("applied", "restored"),
        "releasing": (record.get("outcome"),),
    }
    if args.result not in allowed.get(record["phase"], ()):
        raise ValueError("recovery does not match the recorded phase")
    return finish(args, record, args.result)


def interrupt(signum, frame):
    raise InterruptedError(signal.Signals(signum).name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("status", "check", "run", "recover"):
        action = actions.add_parser(name)
        if name != "recover":
            action.add_argument(
                "--address", required=True, help="direct API container IP"
            )
        if name in ("check", "run"):
            action.add_argument("--root", type=Path, required=True)
            action.add_argument("--instance", type=uuid.UUID, required=True)
        if name == "check":
            action.add_argument("--hold-id", type=uuid.UUID, required=True)
        if name in ("run", "recover"):
            action.add_argument("--receipt", type=Path, required=True)
            action.add_argument("--verify", type=Path, required=True)
        if name == "run":
            action.add_argument(
                "--target", required=True, help="approved snapshot SHA-256"
            )
            action.add_argument("command", nargs=argparse.REMAINDER)
        if name == "recover":
            action.add_argument(
                "--result", choices=("unchanged", "applied", "restored"), required=True
            )
    args = parser.parse_args()
    if args.action == "status":
        result = observe(args.address)
    elif args.action == "check":
        result = change("check", args.root, args.address, args.instance, args.hold_id)
    else:
        if not args.verify.is_absolute() or args.receipt.resolve() != args.receipt:
            parser.error("use an absolute verifier and canonical receipt path")
        if args.action == "run" and (
            len(args.command) < 2
            or args.command.pop(0) != "--"
            or not Path(args.command[0]).is_file()
            or not os.access(args.command[0], os.X_OK)
            or not Path(args.command[0]).is_absolute()
        ):
            parser.error("expected -- /absolute/switch-command [args...]")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, interrupt)
        with open(OPERATION_LOCK, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            args.lock = lock.fileno()
            result = run(args) if args.action == "run" else recover(args)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        http.client.HTTPException,
        AttributeError,
        KeyError,
        TypeError,
        subprocess.CalledProcessError,
    ):
        raise SystemExit(
            "Operation failed. Inspect receipt, status and marker before recovery."
        ) from None
