#!/usr/bin/env python3
"""End-to-end test: a Tor client reaches Tor only through I2P and a volunteer.

    Tor client --SOCKS--> I2P transport tunnel (i2ptunnel.socks.torPT) on router C
      --1 hop--1 hop--> volunteer router V's server tunnel --> private Tor bridge B
      (ORPort on 127.0.0.1 only, descriptor never published) --> Tor network

The bridge line lists a destination nobody hosts first, then two volunteer
destinations on V that both lead to B, so failover and balancing are exercised.
Passes if the Tor client bootstraps to 100% and, optionally, fetches a page,
while never opening a non-loopback socket itself.

Needs tor(1), built core/router/streaming/ministreaming/i2ptunnel jars and a
JDK. Everything runs in a fresh scratch directory and is stopped at the end.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SocketWatch:
    """Records non-loopback TCP peers of one process, sampled with ss(8)."""

    def __init__(self, pid):
        self.pid, self.direct, self.samples = pid, set(), 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        marker = "pid=%d," % self.pid
        while not self._stop.is_set():
            out = subprocess.run(["ss", "-H", "-tnp"], capture_output=True, text=True).stdout
            self.samples += 1
            for line in out.splitlines():
                if marker not in line:
                    continue
                f = line.split()
                if len(f) < 5 or f[0] == "LISTEN":
                    continue
                host = f[4].rpartition(":")[0].strip("[]")
                if not (host.startswith("127.") or host in ("::1", "::ffff:127.0.0.1")):
                    self.direct.add(f[4])
            self._stop.wait(0.25)

    def stop(self):
        self._stop.set()
        self._t.join(5)


def wait_for(path, pattern, timeout, proc=None):
    end = time.time() + timeout
    rx = re.compile(pattern)
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return None
        if path.exists():
            m = rx.search(path.read_text(errors="replace"))
            if m:
                return m
        time.sleep(2)
    return None


def router_dir(base, name, repo, udp_port, tunnels, log_info):
    d = base / name
    (d / "tmp").mkdir(parents=True)
    shutil.copytree(repo / "installer/resources/certificates", d / "certificates")
    (d / "router.config").write_text("\n".join([
        "i2cp.disableInterface=true", "i2np.upnp.enable=false", "i2np.upnp.ipv6.enable=false",
        "i2np.udp.port=%d" % udp_port, "i2np.udp.internalPort=%d" % udp_port,
        "router.updateDisabled=true", "router.sharePercentage=30",
        "i2np.bandwidth.inboundKBytesPerSecond=256", "i2np.bandwidth.outboundKBytesPerSecond=256",
        "i2np.bandwidth.inboundBurstKBytesPerSecond=256", "i2np.bandwidth.outboundBurstKBytesPerSecond=256",
    ]) + "\n")
    (d / "clients.config").write_text("\n".join([
        "clientApp.0.main=net.i2p.i2ptunnel.TunnelControllerGroup",
        "clientApp.0.name=Application tunnels", "clientApp.0.args=i2ptunnel.config",
        "clientApp.0.delay=-1", "clientApp.0.startOnLoad=true"]) + "\n")
    lines = []
    for i, t in enumerate(tunnels):
        for k, v in t.items():
            lines.append("tunnel.%d.%s=%s" % (i, k, v))
    (d / "i2ptunnel.config").write_text("\n".join(lines) + "\n")
    (d / "logger.config").write_text("\n".join([
        "logger.defaultLevel=WARN", "logger.displayOnScreen=false",
        "logger.logFileName=" + str(d / "router-@.log"), "logger.logFileSize=8m",
        "logger.logRotationLimit=2"] + ["logger.record.%s=INFO" % c for c in log_info]) + "\n")
    hosts = d / "hosts.txt"
    hosts.write_text("")
    return d


def short_tunnel(extra):
    # No i2cpHost/i2cpPort: inside the router JVM, tunnels use the in-process I2CP queue,
    # never a TCP port that another router on this machine might own.
    t = {"startOnLoad": "true",
         "option.inbound.length": "1", "option.outbound.length": "1",
         "option.inbound.lengthVariance": "0", "option.outbound.lengthVariance": "0",
         "option.inbound.quantity": "2", "option.outbound.quantity": "2",
         "option.i2cp.leaseSetEncType": "4,0"}
    t.update(extra)
    return t


def start_router(d, classpath, java):
    props = ["-Di2p.dir.%s=%s" % (k, d) for k in ("base", "config", "router", "app", "log", "pid")]
    log = open(d / "console.log", "w")
    return subprocess.Popen([java, "-Xmx384m", "-cp", classpath, "-DI2P_DISABLE_OUTPUT_OVERRIDE=true",
                             "-Di2p.dir.temp=%s" % (d / "tmp")] + props + ["net.i2p.router.RouterLaunch"],
                            cwd=d, stdout=log, stderr=subprocess.STDOUT)


def start_tor(d, torrc_lines):
    d.mkdir(parents=True)
    data = d / "data"
    data.mkdir(mode=0o700)
    torrc = d / "torrc"
    torrc.write_text("\n".join(["DataDirectory " + str(data), "Log notice file " + str(d / "tor.log"),
                                "ControlPort 0"] + torrc_lines) + "\n")
    return subprocess.Popen(["tor", "-f", str(torrc)], stdout=open(d / "stdout.log", "w"), stderr=subprocess.STDOUT)


def stop(procs):
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
    end = time.time() + 60
    for p in procs:
        try:
            p.wait(max(1, end - time.time()))
        except subprocess.TimeoutExpired:
            p.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", type=Path, required=True, help="new, empty scratch directory")
    ap.add_argument("--java-home", type=Path, default=os.environ.get("JAVA_HOME"))
    ap.add_argument("--router-warmup", type=int, default=180, help="seconds before starting the Tor client")
    ap.add_argument("--bootstrap-timeout", type=int, default=900)
    ap.add_argument("--fetch", default="https://check.torproject.org/api/ip",
                    help="URL to fetch through the Tor client after bootstrap; empty to skip")
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[2]
    base = args.workdir.resolve()
    base.mkdir(parents=True, exist_ok=False)
    java = str(args.java_home / "bin/java") if args.java_home else "java"
    gradle = Path.home() / ".gradle/caches/modules-2/files-2.1"
    jars = [repo / p for p in ("core/build/libs/i2p.jar", "router/build/libs/router.jar",
                                "apps/ministreaming/build/libs/mstreaming.jar",
                                "apps/streaming/build/libs/streaming.jar",
                                "apps/i2ptunnel/build/libs/i2ptunnel.jar")]
    for group, name in (("gnu.getopt", "java-getopt"), ("org.gnu.gettext", "libintl")):
        jars += sorted((gradle / group / name).glob("*/*/*.jar"))[-1:]
    lib = base / "lib"
    lib.mkdir()
    for j in jars:
        shutil.copy2(j, lib / j.name)
    classpath = str(lib / "*")

    # volunteer destinations: two hosted, one that nobody hosts
    keys = {}
    for name in ("volunteerA", "volunteerB", "nobody"):
        f = str(base / (name + ".dat"))
        # -t changes the certificate, and with it the destination, after printing the
        # original; read the file back for the destination actually written.
        subprocess.run([java, "-cp", classpath, "net.i2p.data.PrivateKeyFile", "-t", "7", f],
                       capture_output=True, text=True, check=True)
        out = subprocess.run([java, "-cp", classpath, "net.i2p.data.PrivateKeyFile", f],
                             capture_output=True, text=True).stdout
        keys[name] = re.search(r"^B32\s*:\s*(\S+\.b32\.i2p)", out, re.M).group(1)

    result = {"event": "tor-over-i2p", "passed": False, "volunteerDestinations": 2, "deadDestinations": 1}
    procs = []
    try:
        or_port = free_port()
        bridge = start_tor(base / "tor-bridge", [
            "BridgeRelay 1", "ORPort 127.0.0.1:%d" % or_port, "AssumeReachable 1",
            "PublishServerDescriptor 0", "ExitRelay 0", "SocksPort 0", "Nickname I2PVolunteerTest"])
        procs.append(bridge)
        if not wait_for(base / "tor-bridge/data/fingerprint", r"\S+ ([0-9A-F]{40})", 120, bridge):
            raise RuntimeError("volunteer Tor bridge did not start")
        fp = (base / "tor-bridge/data/fingerprint").read_text().split()[1]

        pt_port = free_port()
        vol = router_dir(base, "router-volunteer", repo, free_port(), [
            short_tunnel({"name": "Tor entry A", "type": "server", "targetHost": "127.0.0.1",
                          "targetPort": str(or_port), "privKeyFile": str(base / "volunteerA.dat")}),
            short_tunnel({"name": "Tor entry B", "type": "server", "targetHost": "127.0.0.1",
                          "targetPort": str(or_port), "privKeyFile": str(base / "volunteerB.dat")}),
        ], [])
        cli = router_dir(base, "router-client", repo, free_port(), [
            short_tunnel({"name": "Tor transport", "type": "sockstunnel", "interface": "127.0.0.1",
                          "listenPort": str(pt_port), "sharedClient": "false",
                          "option.i2ptunnel.socks.torPT": "true"}),
        ], ["net.i2p.i2ptunnel.socks"])
        procs += [start_router(vol, classpath, java), start_router(cli, classpath, java)]
        print(json.dumps({"event": "started", "workdir": str(base), "ptPort": pt_port}), flush=True)
        time.sleep(args.router_warmup)

        socks = free_port()
        dests = ",".join([keys["nobody"], keys["volunteerA"], keys["volunteerB"]])
        client = start_tor(base / "tor-client", [
            "SocksPort 127.0.0.1:%d" % socks, "UseBridges 1",
            "ClientTransportPlugin i2p socks5 127.0.0.1:%d" % pt_port,
            "Bridge i2p 192.0.2.1:1 %s dests=%s" % (fp, dests)])
        procs.append(client)
        watch = SocketWatch(client.pid)
        t0 = time.time()
        m = wait_for(base / "tor-client/tor.log", r"Bootstrapped 100%", args.bootstrap_timeout, client)
        result["torBootstrapSeconds"] = round(time.time() - t0) if m else None
        log = (base / "tor-client/tor.log").read_text(errors="replace") if (base / "tor-client/tor.log").exists() else ""
        result["torLastBootstrap"] = (re.findall(r"Bootstrapped \d+%[^\n]*", log) or [None])[-1]
        if m and args.fetch:
            r = subprocess.run(["curl", "-s", "-m", "120", "--socks5-hostname", "127.0.0.1:%d" % socks, args.fetch],
                               capture_output=True, text=True)
            result["fetchIsTor"] = '"IsTor":true' in r.stdout.replace(" ", "")
        watch.stop()
        result["torClientSocketSamples"] = watch.samples
        result["torClientDirectPeers"] = len(watch.direct)
        rlog = "".join(p.read_text(errors="replace") for p in cli.glob("router-*.log"))
        used = re.findall(r"connected through volunteer (\S+)", rlog)
        result["volunteerConnections"] = {"A": used.count(keys["volunteerA"]), "B": used.count(keys["volunteerB"]),
                                          "nobody": used.count(keys["nobody"])}
        result["volunteerFailures"] = len(re.findall(r"Tor transport: (?:cannot find volunteer|volunteer \S+ failed)", rlog))
        result["passed"] = bool(m) and result["torClientDirectPeers"] == 0 and result["volunteerConnections"]["nobody"] == 0 \
            and (not args.fetch or result.get("fetchIsTor", False))
    except Exception as e:
        result["error"] = str(e)
    finally:
        stop(procs)
    (base / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
