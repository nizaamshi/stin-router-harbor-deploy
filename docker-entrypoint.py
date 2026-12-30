#!/usr/bin/env python3
"""Container entrypoint for llm-router.

Railway attaches volumes at runtime owned by root, which overrides the image's
/data ownership and makes SQLite fail with "unable to open database file".
When the container starts as root, hand the data directory to the unprivileged
app user before dropping privileges and exec'ing the server. If the container
already runs unprivileged, exec the command as-is.
"""
import os
import sys

APP_UID = 10001
APP_GID = 10001
DEFAULT_DATA_DIR = "/data"


def chown_tree(path, uid, gid):
    for root, dirs, files in os.walk(path):
        os.chown(root, uid, gid)
        for name in dirs:
            os.chown(os.path.join(root, name), uid, gid)
        for name in files:
            os.chown(os.path.join(root, name), uid, gid)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("entrypoint: missing command", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        data_dir = os.environ.get("DATA_DIR", DEFAULT_DATA_DIR)
        try:
            os.makedirs(data_dir, exist_ok=True)
            chown_tree(data_dir, APP_UID, APP_GID)
        except OSError as exc:
            print(f"entrypoint: cannot prepare {data_dir}: {exc}", file=sys.stderr)
            return 1
        os.setgroups([])
        os.setgid(APP_GID)
        os.setuid(APP_UID)
    os.execvp(argv[0], argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
