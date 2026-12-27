import contextlib
import errno
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile


PORT = 47381
V4 = "192.0.2.8"
V6 = "2001:db8:2::8"
SOURCE6 = "2001:db8:1::7"
SCRIPT = Path(__file__).resolve()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def namespace(kind):
    return os.readlink(f"/proc/self/ns/{kind}")


def verify_isolation(parent_user, parent_net):
    require(namespace("user") != parent_user and namespace("net") != parent_net
            and os.geteuid() == 0 and socket.if_nameindex() == [(1, "lo")],
            "expected fresh user and network namespaces with only loopback")


def ip(*args):
    return subprocess.check_output(["ip", *args], timeout=5)


def receive_line(process):
    require(select.select([process.stdout], [], [], 5)[0], "test child timed out")
    line = process.stdout.readline()
    require(bool(line), "test child stopped unexpectedly")
    return line.rstrip("\n")


@contextlib.contextmanager
def child(args):
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


def configure_peer(parent_user, host_net):
    require(namespace("user") == parent_user and namespace("net") != host_net
            and socket.if_nameindex() == [(1, "lo")], "expected fresh receiver network namespace")
    print("ready", flush=True)
    require(sys.stdin.readline() == "start\n", "invalid receiver command")
    ip("link", "set", "lo", "up")
    ip("link", "set", "guard-b", "up")
    ip("addr", "add", f"{V4}/24", "dev", "guard-b")
    ip("-6", "addr", "add", "2001:db8:1::8/64", "dev", "guard-b", "nodad")
    ip("-6", "addr", "add", f"{V6}/128", "dev", "guard-b", "nodad")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6:
        v4.bind((V4, PORT))
        v6.bind((V6, PORT))
        print("listening", flush=True)
        received_v6 = 0
        while True:
            ready = select.select([v4, v6, sys.stdin], [], [])[0]
            for receiver in (v4, v6):
                if receiver in ready:
                    payload, sender = receiver.recvfrom(128)
                    receiver.sendto(payload, sender)
                    received_v6 += receiver is v6
            if sys.stdin in ready:
                require(sys.stdin.readline() == "count\n", "invalid receiver command")
                print(received_v6, flush=True)


def send_command(process, command, expected):
    process.stdin.write(command + "\n")
    process.stdin.flush()
    require(receive_line(process) == expected, f"unexpected guard result for {command}")


def probe(address, *, blocked=False, loopback=False):
    family = socket.AF_INET if address == V4 else socket.AF_INET6
    marker = secrets.token_bytes(24)
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(0.5 if blocked else 2)
        if family == socket.AF_INET6:
            udp.bind(("::1" if loopback else SOURCE6, 0))
        port = udp.getsockname()[1] if loopback else PORT
        try:
            udp.sendto(marker, (address, port))
            data, sender = udp.recvfrom(128)
        except TimeoutError:
            require(blocked, "UDP echo timed out")
            return
        except OSError as error:
            if blocked and error.errno in (errno.EPERM, errno.EACCES):
                return
            raise
        require(not blocked and data == marker and sender[:2] == (address, port), "unexpected UDP echo")


def network_state():
    addresses = json.loads(ip("-j", "-6", "addr", "show", "dev", "guard-a", "scope", "global"))[0]["addr_info"]
    routes = json.loads(ip("-j", "-6", "route", "show", "dev", "guard-a"))
    flags = [Path(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6").read_text().strip()
             for name in ("all", "default", "lo", "guard-a")]
    require(any(addr["local"] == SOURCE6 and addr["prefixlen"] == 64 for addr in addresses)
            and any(route["dst"] == V6 and route.get("gateway") == "2001:db8:1::8" for route in routes),
            "static IPv6 configuration missing")
    return addresses, routes, flags


def run_guard(binary, parent_user, parent_net):
    verify_isolation(parent_user, parent_net)
    ip("link", "set", "lo", "up")
    with child(["unshare", "--net", sys.executable, "-B", str(SCRIPT), "--peer",
                namespace("user"), namespace("net")]) as peer:
        require(receive_line(peer) == "ready" and os.readlink(f"/proc/{peer.pid}/ns/net") not in
                (namespace("net"), parent_net), "receiver is not isolated")
        ip("link", "add", "guard-a", "type", "veth", "peer", "name", "guard-b")
        ip("link", "set", "guard-b", "netns", str(peer.pid))
        ip("link", "set", "guard-a", "up")
        ip("addr", "add", "192.0.2.7/24", "dev", "guard-a")
        ip("-6", "addr", "add", f"{SOURCE6}/64", "dev", "guard-a", "nodad")
        ip("-6", "route", "add", f"{V6}/128", "via", "2001:db8:1::8", "dev", "guard-a", "src", SOURCE6)
        peer.stdin.write("start\n")
        peer.stdin.flush()
        require(receive_line(peer) == "listening", "UDP receiver failed to start")
        initial = network_state()
        probe(V6)
        send_command(peer, "count", "1")
        probe(V4)
        probe("::1", loopback=True)
        with child([binary, parent_user, parent_net]) as guard:
            send_command(guard, "enable", "1 1")
            send_command(guard, "enable", "1 1")
            with child([binary, parent_user, parent_net]) as other:
                send_command(other, "enable", "0 0")
                send_command(other, "disable", "1 0")
            require(network_state() == initial, "guard changed IPv6 configuration")
            probe(V6, blocked=True)
            send_command(peer, "count", "1")
            probe(V4)
            probe("::1", loopback=True)
            send_command(guard, "disable", "1 0")
            send_command(guard, "disable", "1 0")
            require(network_state() == initial, "disabling guard changed IPv6 configuration")
            probe(V6)
            send_command(peer, "count", "2")
            send_command(guard, "enable", "1 1")
            probe(V6, blocked=True)
            send_command(peer, "count", "2")
            guard.kill()
            guard.wait(timeout=5)
            require(network_state() == initial, "guard exit changed IPv6 configuration")
            probe(V6)
            send_command(peer, "count", "3")
    print("PASS: IPv6 UDP blocked while guarded and restored after disable and owner exit")


def main():
    if len(sys.argv) > 1:
        if sys.argv[1] == "--peer":
            configure_peer(*sys.argv[2:])
        elif sys.argv[1] == "--isolated":
            run_guard(*sys.argv[2:])
        else:
            raise SystemExit(2)
        return
    source = SCRIPT.parents[3] / "service/server"
    with tempfile.TemporaryDirectory(prefix="xray-ipv6-guard-") as directory:
        binary = str(Path(directory) / "guard")
        subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-I", str(source),
                        str(SCRIPT.with_suffix(".cpp")), str(source / "xrayipv6guard_linux.cpp"),
                        "-o", binary], check=True, timeout=60)
        subprocess.run(["unshare", "-Urn", sys.executable, "-B", str(SCRIPT), "--isolated",
                        binary, namespace("user"), namespace("net")], check=True, timeout=40)


if __name__ == "__main__":
    main()
