#!/usr/bin/env python3
"""Create a fresh node directory with the canonical run's exact chain spec."""
import pathlib
import secrets
import shutil
import sys
import tomllib

source = pathlib.Path(sys.argv[1]).resolve()
target = pathlib.Path(sys.argv[2]).resolve()
if not (source / "ckb.toml").is_file():
    raise SystemExit(f"CKB config missing: {source / 'ckb.toml'}")
if target.exists():
    raise SystemExit(f"refusing to overwrite existing fork template: {target}")
config = tomllib.loads((source / "ckb.toml").read_text(encoding="utf-8"))
spec_rel = pathlib.PurePosixPath(config["chain"]["spec"]["file"])
if spec_rel.is_absolute() or ".." in spec_rel.parts:
    raise SystemExit("chain spec must be a relative path inside the CKB data directory")
spec_source = source.joinpath(*spec_rel.parts)
if not spec_source.is_file():
    raise SystemExit(f"chain spec missing: {spec_source}")
def ignore(directory, names):
    path = pathlib.Path(directory)
    excluded = set()
    if path == source / "data":
        excluded.add("db")
    if path.name == "network":
        excluded.update(("peer_store", "secret_key"))
    if path.name == "logs":
        excluded.update(names)
    return excluded


shutil.copytree(source, target, ignore=ignore)
network = target / "data" / "network"
network.mkdir(parents=True, exist_ok=True)
key = network / "secret_key"
key.write_bytes(secrets.token_bytes(32))
key.chmod(0o400)
if (target / "data" / "db" / "CURRENT").exists():
    raise SystemExit("refusing a fork template that copied a canonical database")
print(f"fresh_chain_template={target} genesis_spec={spec_rel} database_copied=false peer_identity=fresh")
