#!/usr/bin/env python3
"""Harden only freshly initialized WO-MORPH-04B CKB data directories."""
import argparse
import pathlib
import re
import tomllib


PROTOCOLS = '["Ping", "Identify", "DisconnectMessage", "Sync", "Relay"]'


def set_key(lines, section, key, value):
    active = ""
    for index, line in enumerate(lines):
        match = re.match(r"\s*\[([^]]+)\]", line)
        if match:
            active = match.group(1)
        if active == section and re.match(rf"\s*{re.escape(key)}\s*=", line):
            lines[index] = f"{key} = {value}\n"
            # CKB's generated bootnodes setting is a multi-line array. Replacing
            # only its first line would leave endpoint string literals below it.
            if key == "bootnodes":
                end = index + 1
                while end < len(lines):
                    candidate = lines[end]
                    if re.match(r"\s*(?:\[[^]]+\]|[A-Za-z_][A-Za-z0-9_]*\s*=)", candidate):
                        break
                    end += 1
                del lines[index + 1:end]
            return
    raise ValueError(f"missing [{section}].{key}")


def configure(directory, rpc_port, p2p_port, outbound):
    path = pathlib.Path(directory) / "ckb.toml"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    if not any(re.match(r"\s*\[block_assembler\]", line) for line in lines):
        # Match the disposable nodes already used for WO04's dev-chain fixture.
        lines.extend([
            "\n[block_assembler]\n",
            'code_hash = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"\n',
            'args = "0xc3884ddf5c0e66af9bd067147e948641917a9fd9"\n',
            'hash_type = "type"\n',
            'message = "0x"\n',
        ])
    if not re.search(r"(?ms)^\[block_assembler\]\s*\n(?:(?!^\[).)*?^hash_type\s*=", "".join(lines)):
        active = ""
        for index, line in enumerate(lines):
            match = re.match(r"\s*\[([^]]+)\]", line)
            if match:
                active = match.group(1)
            if active == "block_assembler" and re.match(r"\s*message\s*=", line):
                lines.insert(index, 'hash_type = "type"\n')
                break
    for section, key, value in [
        ("network", "listen_addresses", f'["/ip4/127.0.0.1/tcp/{p2p_port}"]'),
        ("network", "bootnodes", "[]"),
        ("network", "max_peers", "8"),
        ("network", "max_outbound_peers", str(outbound)),
        ("network", "upnp", "false"),
        ("network", "discovery_local_address", "false"),
        ("network", "support_protocols", PROTOCOLS),
        ("rpc", "listen_address", f'"127.0.0.1:{rpc_port}"'),
        ("rpc", "modules", '["Net", "Pool", "Miner", "Chain", "Stats", "Subscription", "Experiment", "Terminal", "IntegrationTest"]'),
        ("sentry", "dsn", '""'),
    ]:
        set_key(lines, section, key, value)
    path.write_text("".join(lines), encoding="utf-8")

    config = tomllib.loads(path.read_text(encoding="utf-8"))
    network = config["network"]
    rpc = config["rpc"]
    if network["listen_addresses"] != [f"/ip4/127.0.0.1/tcp/{p2p_port}"]:
        raise SystemExit(f"{path}: P2P listener is not loopback-only")
    if network["bootnodes"] or network["upnp"] or network["discovery_local_address"]:
        raise SystemExit(f"{path}: external bootstrap/discovery remains enabled")
    if "Discovery" in network["support_protocols"]:
        raise SystemExit(f"{path}: Discovery protocol remains enabled")
    if network["max_outbound_peers"] != outbound:
        raise SystemExit(f"{path}: wrong outbound-peer limit")
    if rpc["listen_address"] != f"127.0.0.1:{rpc_port}":
        raise SystemExit(f"{path}: RPC listener is not loopback-only")
    if config["sentry"]["dsn"]:
        raise SystemExit(f"{path}: Sentry telemetry is enabled")
    if "IntegrationTest" not in rpc["modules"] or "Experiment" not in rpc["modules"]:
        raise SystemExit(f"{path}: required local RPC modules are missing")
    if not config.get("block_assembler", {}).get("code_hash") or not config["block_assembler"].get("args"):
        raise SystemExit(f"{path}: local dev block assembler is disabled")

    spec_path = config["chain"]["spec"]["file"]
    spec = tomllib.loads((path.parent / spec_path).read_text(encoding="utf-8"))
    if spec.get("bootnodes", []):
        raise SystemExit(f"{path.parent / spec_path}: chain-spec bootnodes must be empty")
    print(
        f"config={path} rpc=127.0.0.1:{rpc_port} p2p=127.0.0.1:{p2p_port} "
        f"bootnodes=[] discovery=false upnp=false sentry_dsn=empty max_outbound={outbound} "
        f"protocols={network['support_protocols']} chain_bootnodes={spec.get('bootnodes', [])}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("--rpc", type=int, required=True)
    parser.add_argument("--p2p", type=int, required=True)
    parser.add_argument("--outbound", type=int, choices=[0, 1], required=True)
    args = parser.parse_args()
    configure(args.directory, args.rpc, args.p2p, args.outbound)


if __name__ == "__main__":
    main()
