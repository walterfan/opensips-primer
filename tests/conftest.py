"""Run trusted OpenSIPS configs and SIPp scenarios on IPv4 loopback."""

import errno
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

import pytest

HOST = "127.0.0.1"
HERE = Path(__file__).resolve().parent
TIMEOUT = 10


def pytest_addoption(parser):
    group = parser.getgroup("sip")
    group.addoption("--opensips-bin", default="opensips", help="OpenSIPS executable")
    group.addoption("--opensips-modules", help="Installed or in-tree OpenSIPS module directory")
    group.addoption("--opensips-config", help="Trusted loopback config")
    group.addoption("--sipp-bin", default="sipp", help="SIPp executable")
    group.addoption("--pcap-interface", choices=("lo", "lo0"), help="Capture loopback traffic")


def executable(value: str, option: str) -> str:
    path = shutil.which(value)
    if path is None:
        raise pytest.UsageError(f"{option}: executable {value!r} not found")
    return str(Path(path).resolve(strict=True))


@pytest.fixture(scope="session")
def tools(pytestconfig):
    opensips = executable(pytestconfig.getoption("--opensips-bin"), "--opensips-bin")
    sipp = executable(pytestconfig.getoption("--sipp-bin"), "--sipp-bin")
    interface = pytestconfig.getoption("--pcap-interface")
    tcpdump = executable("tcpdump", "--pcap-interface") if interface else None
    return opensips, sipp, tcpdump, interface


def failure(log: Path, message: str) -> None:
    tail = log.read_text(encoding="utf-8", errors="replace")[-4000:]
    pytest.fail(f"{message}\nArtifacts: {log.parent}\n{tail}", pytrace=False)


def stop(process: subprocess.Popen, interrupt: signal.Signals) -> None:
    # OpenSIPS forks workers even with -F. Signal the entire test process group.
    try:
        os.killpg(process.pid, interrupt)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


def udp_bound(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((HOST, port))
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            return True
    return False


class SipLab:
    def __init__(self, stack: ExitStack, artifacts: Path, sipp: str):
        self.stack = stack
        self.artifacts = artifacts
        self.sipp = sipp
        self.reservations = {}
        self.ports = {}
        for role in ("proxy", "uac", "uas", "uac-control", "uas-control"):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((HOST, 0))
            self.reservations[role] = sock
            self.ports[role] = sock.getsockname()[1]

    def start(
        self, name: str, command: list[str], interrupt: signal.Signals = signal.SIGTERM,
        stdout_path: Path | None = None,
    ):
        log = self.artifacts / f"{name}.log"
        with ExitStack() as files:
            output = files.enter_context(log.open("wb"))
            stdout = files.enter_context(stdout_path.open("wb")) if stdout_path else output
            # Popen lets the server run while pytest drives the client.
            process = subprocess.Popen(
                command, cwd=self.artifacts, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=output, start_new_session=True,
            )
        self.stack.callback(stop, process, interrupt)
        return process, log

    def wait_ready(self, process, log: Path, ready) -> None:
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            if process.poll() is not None:
                failure(log, f"Process exited during startup ({process.returncode})")
            if ready():
                return
            time.sleep(0.025)
        failure(log, "Process did not become ready before the startup deadline")

    def capture(self, tcpdump: str, interface: str) -> None:
        ports = " or ".join(f"port {self.ports[role]}" for role in ("proxy", "uac", "uas"))
        capture_filter = f"ip and udp and src host {HOST} and dst host {HOST} and ({ports})"
        process, log = self.start(
            "tcpdump", [
                tcpdump, "-i", interface, "-n", "--immediate-mode", "-U", "-s", "0", "-c", "1000",
                "-w", "-", capture_filter,
            ], signal.SIGINT, stdout_path=self.artifacts / "sip.pcap",
        )
        self.wait_ready(process, log, lambda: b"listening on" in log.read_bytes())

    def sipp_command(self, role: str, scenario: Path, keys: dict[str, str]) -> list[str]:
        command = [
            self.sipp, f"{HOST}:{self.ports['proxy']}",
            "-sf", str(scenario.resolve(strict=True)),
            "-i", HOST, "-p", str(self.ports[role]), "-bind_local",
            "-ci", HOST, "-cp", str(self.ports[f"{role}-control"]),
            "-t", "u1", "-m", "1", "-nostdin",
            "-timeout", f"{TIMEOUT}s", "-timeout_error",
            "-trace_msg", "-message_file", f"{role}-messages.log",
            "-trace_err", "-error_file", f"{role}-errors.log",
        ]
        for key, value in keys.items():
            command.extend(("-key", key, value))
        self.reservations[role].close()
        self.reservations[f"{role}-control"].close()
        return command

    def start_uas(self, scenario: Path, **keys: str):
        process, log = self.start("uas", self.sipp_command("uas", scenario, keys))
        self.wait_ready(process, log, lambda: udp_bound(self.ports["uas"]))
        return process

    def run_uac(self, scenario: Path, **keys: str) -> None:
        command = self.sipp_command("uac", scenario, keys)
        log = self.artifacts / "uac.log"
        try:
            with log.open("wb") as output:
                subprocess.run(
                    command, cwd=self.artifacts, stdin=subprocess.DEVNULL,
                    stdout=output, stderr=subprocess.STDOUT, check=True, timeout=TIMEOUT + 2,
                )
        except (subprocess.SubprocessError, OSError) as error:
            failure(log, f"SIPp UAC failed ({error})")

    def finish_uas(self, process: subprocess.Popen) -> None:
        log = self.artifacts / "uas.log"
        try:
            status = process.wait(timeout=TIMEOUT + 2)
        except subprocess.TimeoutExpired:
            failure(log, "SIPp UAS did not complete its scenario")
        if status != 0:
            failure(log, f"SIPp UAS failed (exit {status})")

    def received(self, role: str) -> list[str]:
        trace = (self.artifacts / f"{role}-messages.log").read_text(encoding="utf-8")
        records = re.split(r"(?m)^.* message (received|sent) [^\n]*\n\n", trace)
        return [
            message.split("\n--------------------------------", 1)[0]
            for direction, message in zip(records[1::2], records[2::2])
            if direction == "received"
        ]


@pytest.fixture
def sip_lab(tmp_path, pytestconfig, tools, record_property):
    opensips, sipp, tcpdump, interface = tools
    record_property("sip_artifacts", str(tmp_path))
    custom_config = pytestconfig.getoption("--opensips-config")
    template = Path(custom_config).resolve() if custom_config else HERE / "opensips.cfg"
    if not template.is_file() or template.stat().st_size > 1024 * 1024:
        raise pytest.UsageError("--opensips-config must point to a config file of at most 1 MiB")
    config = template.read_text(encoding="utf-8")
    if "@PROXY_PORT@" not in config:
        config, replacements = re.subn(
            r"(?m)^socket = udp:127\.0\.0\.1:5060$",
            "socket = udp:127.0.0.1:@PROXY_PORT@",
            config,
            count=1,
        )
        if replacements == 0:
            raise pytest.UsageError(
                "OpenSIPS config must bind UDP loopback using port 5060 or @PROXY_PORT@"
            )
        config = re.sub(r"127\.0\.0\.1:5064\b", "127.0.0.1:@UAS_PORT@", config)

    module_path = ""
    if modules := pytestconfig.getoption("--opensips-modules"):
        directory = Path(modules).resolve()
        if not directory.is_dir() or not re.fullmatch(r"/[A-Za-z0-9_./ +@-]+", str(directory)):
            raise pytest.UsageError("--opensips-modules must be a directory with a config-safe path")
        module_path = f'mpath = "{directory}/"'

    with ExitStack() as stack:
        lab = SipLab(stack, tmp_path, sipp)
        if tcpdump:
            lab.capture(tcpdump, interface)
        config_path = tmp_path / "opensips.cfg"
        rendered = config.replace("@PROXY_PORT@", str(lab.ports["proxy"])).replace(
            "@UAS_PORT@", str(lab.ports["uas"])
        )
        rendered = re.sub(r"(?m)^(?:# )?@MODULE_PATH@$", lambda _: module_path, rendered)
        config_path.write_text(rendered, encoding="utf-8")
        args = [opensips, "-E", "-f", str(config_path)]
        log = tmp_path / "opensips-check.log"
        try:
            with log.open("wb") as output:
                subprocess.run(
                    args + ["-C"], cwd=tmp_path, stdout=output, stderr=subprocess.STDOUT,
                    check=True, timeout=TIMEOUT,
                )
        except (subprocess.SubprocessError, OSError) as error:
            failure(log, f"OpenSIPS config check failed ({error})")
        lab.reservations["proxy"].close()
        process, log = lab.start("opensips", args + ["-F", "-w", str(tmp_path)])
        lab.wait_ready(process, log, lambda: udp_bound(lab.ports["proxy"]))
        yield lab
        if process.poll() is not None:
            failure(log, f"OpenSIPS exited during the scenario ({process.returncode})")
