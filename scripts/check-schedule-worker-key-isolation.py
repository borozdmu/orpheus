#!/usr/bin/env python3
"""Root Linux preflight for an enrolled worker; prints no paths or secrets."""

import errno
import json
import os
import re
import stat
import subprocess
import sys


class Invalid(Exception):
    pass


def require(value):
    if not value:
        raise Invalid()


def id_number(value):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,9}", value))
    number = int(value)
    require(number < 2**31)
    return number


def open_root_file(path, mode):
    require(isinstance(path, str) and path.startswith("/") and not path.startswith("//")
            and os.path.normpath(path) == path and path != "/")
    root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        *parents, name = path[1:].split("/")
        for component in parents + [None]:
            parent = os.fstat(root)
            require(parent.st_uid == 0 and not parent.st_mode & 0o022)
            if component is not None:
                next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                os.close(root)
                root = next_fd
        fd = os.open(name, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=root)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == mode)
        try:
            os.getxattr(fd, "system.posix_acl_access")
        except OSError as exc:
            require(exc.errno == errno.ENODATA)
        else:
            raise Invalid()
        result, fd = fd, None
        return result, info.st_gid
    finally:
        if fd is not None:
            os.close(fd)
        os.close(root)


def exact_object(fields):
    result = {}
    for key, value in fields:
        require(key not in result)
        result[key] = value
    return result


def read_root_json(path):
    fd, group = open_root_file(path, 0o640)
    with os.fdopen(fd, "rb") as file:
        raw = file.read(65537)
    require(0 < len(raw) <= 65536)
    return json.loads(raw, object_pairs_hook=exact_object), group


def check_worker_probe(worker_config, api_config, tls_key):
    require(os.geteuid() != 0)
    for path in (worker_config, api_config, tls_key):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            require(path != worker_config and exc.errno in (errno.EACCES, errno.EPERM))
        else:
            os.close(fd)  # Check the kernel result without reading any bytes.
            require(path == worker_config)


def main(argv):
    if len(argv) == 4 and argv[0] == "--probe":
        check_worker_probe(*argv[1:])
        return
    require(sys.platform.startswith("linux") and os.geteuid() == 0 and len(argv) == 5)
    api_config, worker_config, uid, gid, supplementary = argv
    primary = id_number(gid)
    id_number(uid)
    groups = [] if supplementary == "-" else [id_number(item) for item in supplementary.split(",")]
    require(len(groups) == len(set(groups)))
    api, api_gid = read_root_json(api_config)
    worker, worker_gid = read_root_json(worker_config)
    require(api_config != worker_config and api_gid != 0 and api_gid != worker_gid
            and api_gid not in [primary, *groups] and api_gid == id_number(worker["api_credential_gid"]) and "run_authority" not in worker)
    authority = api["run_authority"]
    keys = [authority["request_key_hex"], authority["response_key_hex"]]
    require(all(isinstance(key, str) and re.fullmatch(r"[a-f0-9]{64}", key) and int(key, 16) != 0 for key in keys)
            and keys[0] != keys[1])
    tls_key = authority["tls"]["key_path"]
    fd, tls_gid = open_root_file(tls_key, 0o440)
    os.close(fd)
    require(tls_gid == api_gid)
    # exec clears root memory and cannot inherit the open config/key handles.
    result = subprocess.run(
        ["/usr/bin/setpriv", "--reuid=" + uid, "--regid=" + gid,
         "--clear-groups" if not groups else "--groups=" + supplementary,
         "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs",
         sys.executable, "-I", os.path.abspath(__file__), "--probe", worker_config, api_config, tls_key],
        env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=5, check=False,
    )
    require(result.returncode == 0)
    print("Worker API credential isolation verified.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (Invalid, OSError, ValueError, UnicodeError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print("Worker API credential isolation cannot be confirmed.", file=sys.stderr)
        sys.exit(1)
