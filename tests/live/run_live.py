#!/usr/bin/env python3
"""Build immutable test artifacts and run a finite, isolated live I2P router."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time

from verify_live import verify_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=720)
    parser.add_argument("--port", type=int, default=24741)
    parser.add_argument("--mode", choices=("normal", "firewalled", "ssu2-only", "ntcp2-only", "ntcp2-proxy",
                                           "bridge-server", "bridge-client"),
                        default="ssu2-only")
    parser.add_argument("--bridges", type=Path,
                        help="bridge-client mode: file with i2pbridge: lines, e.g. a bridge's i2pbridge.txt")
    parser.add_argument("--proxy", help="ntcp2-proxy mode: i2np.ntcp.proxy value, e.g. socks5://127.0.0.1:9050")
    parser.add_argument("--java-home", type=Path, default=os.environ.get("JAVA_HOME"))
    parser.add_argument("--skip-build", action="store_true", help="Use jars from an already validated build")
    parser.add_argument("--core-jar", type=Path, help="Use a staged core jar with installation-specific bundled resources")
    parser.add_argument("--router-jar", type=Path, help="Use this router jar, e.g. a variant for an A/B comparison")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", dest="settings",
                        help="Extra router.config setting, applied last; repeatable, "
                             "e.g. i2p.tor.pt.snowflake=/usr/bin/snowflake-client")
    parser.add_argument("--verification", choices=("connectivity", "observe"), default="connectivity",
                        help="Require working tunnels by default; observe preserves completion-only operation")
    parser.add_argument("--min-roundtrips", type=int, default=1)
    parser.add_argument("--min-two-hop-samples", type=int, default=1)
    args = parser.parse_args()
    if not 30 <= args.duration <= 3600 or not 1024 <= args.port <= 65535:
        parser.error("duration must be 30..3600 seconds and port 1024..65535")
    if args.min_roundtrips < 1 or args.min_two_hop_samples < 1:
        parser.error("verification thresholds must be at least one")
    if (args.mode == "ntcp2-proxy") != (args.proxy is not None):
        parser.error("--proxy is required with, and only valid with, --mode ntcp2-proxy")
    for setting in args.settings:
        key, sep, value = setting.partition("=")
        if not sep or not key.strip() or any(c in setting for c in "\r\n"):
            parser.error("--set takes KEY=VALUE on one line")
    if (args.mode == "bridge-client") != (args.bridges is not None):
        parser.error("--bridges is required with, and only valid with, --mode bridge-client")
    repo = Path(__file__).resolve().parents[2]
    runtime = args.runtime.resolve()
    runtime.parent.mkdir(parents=True, exist_ok=True)
    java = str(args.java_home / "bin/java") if args.java_home else shutil.which("java")
    javac = str(args.java_home / "bin/javac") if args.java_home else shutil.which("javac")
    if not java or not javac:
        parser.error("A compatible JDK is required")
    if not args.skip_build:
        env = os.environ.copy()
        if args.java_home:
            env["JAVA_HOME"] = str(args.java_home)
        # every jar copied below, so a fresh checkout works too
        subprocess.run([str(repo / "gradlew"), "--no-daemon", ":router:jar", ":apps:ministreaming:jar",
                        ":apps:streaming:jar"],
                       cwd=repo, env=env, check=True)
    artifacts = Path(tempfile.mkdtemp(prefix="i2p-live-artifacts-", dir=runtime.parent))
    lib = artifacts / "lib"
    classes = artifacts / "classes"
    lib.mkdir()
    classes.mkdir()
    jars = [repo / path for path in (
        "core/build/libs/i2p.jar", "router/build/libs/router.jar",
        "apps/ministreaming/build/libs/mstreaming.jar", "apps/streaming/build/libs/streaming.jar",
    )]
    if args.core_jar:
        jars[0] = args.core_jar.resolve()
    if args.router_jar:
        jars[1] = args.router_jar.resolve()
    # The core/router jars contain the transport and crypto implementations.
    # These two external runtime dependencies are resolved by the normal Gradle build.
    gradle_cache = Path(os.environ.get("GRADLE_USER_HOME", str(Path.home() / ".gradle"))) / "caches/modules-2/files-2.1"
    for group, name in (("gnu.getopt", "java-getopt"), ("org.gnu.gettext", "libintl")):
        candidates = sorted((gradle_cache / group / name).glob("*/*/*.jar"))
        if candidates:
            jars.append(candidates[-1])
    manifest = {}
    for jar in jars:
        if not jar.is_file():
            raise FileNotFoundError("Build artifact missing: " + str(jar))
        target = lib / jar.name
        shutil.copy2(jar, target)
        manifest[jar.name] = hashlib.sha256(target.read_bytes()).hexdigest()
    classpath = str(lib / "*")
    subprocess.run([javac, "-cp", classpath, "-d", str(classes),
                    str(repo / "tests/live/LiveRouterSmoke.java")], cwd=repo, check=True)
    command = [java, "-Xms64m", "-Xmx384m"]
    if args.settings:
        extra = artifacts / "extra-router.config"
        extra.write_text("".join(s.strip() + "\n" for s in args.settings))
        command.append("-Dlive.routerConfig=" + str(extra))
    command += ["-cp", str(classes) + os.pathsep + classpath,
                "net.i2p.router.transport.udp.LiveRouterSmoke", str(repo), str(runtime),
                str(args.duration), str(args.port), args.mode]
    if args.proxy:
        command.append(args.proxy)
    if args.bridges:
        command.append(str(args.bridges.resolve()))
    metadata = {"runtime": str(runtime), "artifacts": str(artifacts), "mode": args.mode,
                "extraRouterConfig": args.settings,
                "durationSeconds": args.duration, "jarSha256": manifest, "command": command,
                "verification": args.verification, "minRoundtrips": args.min_roundtrips,
                "minTwoHopSamples": args.min_two_hop_samples}
    (artifacts / "launch.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps(metadata), flush=True)
    launcher_failure = None
    with (artifacts / "console.log").open("w") as output:
        child = subprocess.Popen(command, cwd=artifacts, stdout=output, stderr=subprocess.STDOUT)
        watcher = (SocketWatcher(child.pid, args.port)
                   if args.mode in ("ntcp2-proxy", "bridge-client") else None)
        try:
            status = child.wait(timeout=args.duration + 240)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            launcher_failure = "interrupted" if isinstance(error, KeyboardInterrupt) else "timeout"
            if runtime.exists():
                (runtime / "STOP").touch()
            try:
                status = child.wait(timeout=45)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    status = child.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    child.kill()
                    status = child.wait()
    if watcher:
        watcher.stop()
    print(json.dumps({"event": "process-exit", "returnCode": status,
                      "runtime": str(runtime), "artifacts": str(artifacts)}), flush=True)
    verdict, exit_status = finish_run(runtime, metadata, status, launcher_failure=launcher_failure)
    if watcher:
        observed = watcher.summary()
        verdict.setdefault("evidence", {})["externalSocketWatch"] = observed
        if metadata["verification"] == "connectivity":
            ok = observed["samples"] > 0 and not observed["directTcpPeers"] and not observed["i2pPortUdpBound"]
            verdict["checks"]["externalWatchNoDirectSockets"] = ok
            if not ok:
                verdict["passed"] = False
                verdict["failures"].append("externalWatchNoDirectSockets")
                exit_status = 1
    (artifacts / "verification.json").write_text(json.dumps(verdict, indent=2) + "\n")
    print(json.dumps(verdict), flush=True)
    raise SystemExit(exit_status)


class SocketWatcher:
    """Sample the router process's sockets with ss(8), independently of the router.

    Records non-loopback TCP peers (connected or connecting) and whether a UDP
    socket is bound to the I2P port. Sampling every 250 ms can miss a connection
    that opens and closes in between; the in-process per-connection check
    covers every NTCP connection at each 15 second sample.
    """

    def __init__(self, pid, i2p_port):
        self.pid = pid
        self.i2p_port = i2p_port
        self.samples = 0
        self.loopback_tcp = set()
        self.direct_tcp = set()
        self.udp_bound = False
        self.errors = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    @staticmethod
    def _split(endpoint):
        host, _, port = endpoint.rpartition(":")
        return host.strip("[]").split("%")[0], port

    def _run(self):
        marker = "pid=" + str(self.pid) + ","
        while not self._stop.is_set():
            try:
                out = subprocess.run(["ss", "-H", "-tunap"], capture_output=True, text=True, timeout=10).stdout
                self.samples += 1
            except (OSError, subprocess.SubprocessError):
                self.errors += 1
                out = ""
            for line in out.splitlines():
                if marker not in line:
                    continue
                fields = line.split()
                if len(fields) < 6:
                    continue
                proto, state, local, peer = fields[0], fields[1], fields[4], fields[5]
                if proto == "udp":
                    if self._split(local)[1] == str(self.i2p_port):
                        self.udp_bound = True
                    continue
                if state == "LISTEN":
                    continue
                host, port = self._split(peer)
                if host in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or host.startswith("127."):
                    self.loopback_tcp.add(port)
                else:
                    self.direct_tcp.add(host + ":" + port)
            self._stop.wait(0.25)

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=15)

    def summary(self):
        return {"samples": self.samples, "errors": self.errors,
                "loopbackTcpPeerPorts": sorted(self.loopback_tcp),
                "directTcpPeers": len(self.direct_tcp),
                "i2pPortUdpBound": self.udp_bound}


def finish_run(runtime, metadata, status, *, launcher_failure=None):
    """Keep observation completion separate from the connectivity verdict."""
    if metadata["verification"] == "observe":
        # Observation records completion, without asserting that traffic worked.
        verdict = {"event": "verification", "verification": "observe",
                   "passed": None, "connectivityVerified": False,
                   "processCompleted": status == 0 and launcher_failure is None,
                   "processExitCode": status}
        return verdict, 0 if verdict["processCompleted"] else 1
    verdict = verify_file(Path(runtime) / "metrics.jsonl", process_exit_code=status,
                          min_roundtrips=metadata["minRoundtrips"],
                          min_two_hop_samples=metadata["minTwoHopSamples"],
                          expected_duration=metadata["durationSeconds"],
                          expected_hashes=metadata["jarSha256"])
    verdict["verification"] = "connectivity"
    if launcher_failure:
        verdict["passed"] = False
        verdict["failures"].append("launcher-" + launcher_failure)
    return verdict, 0 if verdict["passed"] else 1


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"event": "verification", "passed": False,
                          "failures": [str(error)]}), flush=True)
        raise SystemExit(1)
