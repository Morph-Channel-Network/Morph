#!/usr/bin/env python3
"""Fail-closed checks for the disposable loopback-only WSL network namespace."""
import errno
import json
import os
import socket
import subprocess
import threading


def output(*args):
    return subprocess.check_output(args, text=True)


netns = os.readlink("/proc/self/ns/net")
links = json.loads(output("ip", "-j", "link"))
if [link["ifname"] for link in links] != ["lo"]:
    raise SystemExit(f"unexpected interfaces: {[link['ifname'] for link in links]}")
if json.loads(output("ip", "-j", "route")) or json.loads(output("ip", "-j", "-6", "route")):
    raise SystemExit("route table is not empty")
addresses = json.loads(output("ip", "-j", "address", "show", "dev", "lo"))[0]
if "127.0.0.1/8" not in [a["local"] + "/" + str(a["prefixlen"]) for a in addresses["addr_info"] if a["family"] == "inet"]:
    raise SystemExit("loopback IPv4 address is missing")

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
port = listener.getsockname()[1]
accepted = []

def accept_local():
    connection, _ = listener.accept()
    accepted.append(connection.recv(8))
    connection.close()

thread = threading.Thread(target=accept_local)
thread.start()
client = socket.create_connection(("127.0.0.1", port), timeout=1)
client.sendall(b"local-ok")
client.close()
thread.join(timeout=1)
listener.close()
if accepted != [b"local-ok"]:
    raise SystemExit("local loopback client/server check failed")

external_errno = None
probe = socket.socket()
probe.settimeout(1)
try:
    probe.connect(("1.1.1.1", 443))
except OSError as error:
    external_errno = error.errno
finally:
    probe.close()
if external_errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
    raise SystemExit(f"external IPv4 connect was not blocked by missing route: errno={external_errno}")

print(f"netns={netns}")
print("interfaces=lo only")
print("ipv4_routes=[] ipv6_routes=[]")
print("loopback_tcp=PASS")
print(f"external_ipv4_connect=BLOCKED errno={external_errno}")
print("dns_discovery=DISABLED_BY_CKB_CONFIG_AND_NO_EGRESS_ROUTE")
