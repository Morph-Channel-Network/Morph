#!/usr/bin/env python3
"""Clone a stopped common-chain CKB directory with fresh peer stores."""
import pathlib
import os
import secrets
import shutil

base = pathlib.Path(os.environ["WO05_RUN_DIR"])
source = base / "node-fork-seed"
if not (source / "data/db" / "CURRENT").exists():
    raise SystemExit("common seed database is missing")


def ignore(directory, names):
    path = pathlib.Path(directory)
    ignored = set()
    if path.name == "network":
        ignored.add("peer_store")
    if path.name == "logs":
        ignored.update(names)
    return ignored


for name in ("node-fork-a8", "node-fork-b8"):
    target = base / name
    if target.exists():
        raise SystemExit(f"refusing to overwrite existing clone: {target}")
    shutil.copytree(source, target, ignore=ignore)
    secret_key = target / "data/network/secret_key"
    if not secret_key.exists():
        raise SystemExit(f"missing peer identity key: {secret_key}")
    secret_key.chmod(0o600)
    secret_key.write_bytes(secrets.token_bytes(32))
    secret_key.chmod(0o400)
    print(f"cloned={target} peer_store_fresh=true")
