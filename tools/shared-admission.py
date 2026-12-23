"""Hold writes on one shared API through its operator-owned tenant mount."""

import argparse
import fcntl
import http.client
import ipaddress
import json
import os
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["status", "hold", "check", "release"])
    parser.add_argument("--address", required=True, help="direct API container IP")
    parser.add_argument("--root", type=Path)
    parser.add_argument("--instance", type=uuid.UUID)
    parser.add_argument("--hold-id", type=uuid.UUID)
    args = parser.parse_args()
    if args.action == "status":
        result = observe(args.address)
    else:
        if not (args.root and args.instance and args.hold_id):
            parser.error("--root, --instance and --hold-id are required")
        result = change(
            args.action, args.root, args.address, args.instance, args.hold_id
        )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, http.client.HTTPException, AttributeError):
        raise SystemExit(
            "Admission not confirmed. Inspect status and marker before retrying."
        ) from None
