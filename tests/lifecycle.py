#!/usr/bin/env python3
"""Black-box proof of pkg/lifecycle: sends real signals to pkg/lifecyclecheck, a process that runs
the threads of the Go evaluator and RocksDB.

    LD_LIBRARY_PATH=pkg/plutus/lib python3 tests/lifecycle.py PATH/TO/lifecyclecheck

Run it from the repository root: the cost model comes from fixtures/plutus/vectors.json. Every wait
is on an event: a line of the program, its exit, or its CPU time. Timeouts only end a hung run.
Linux only: it reads /proc. Python stdlib only.
"""

import json
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

TIMEOUT = 20.0
# Bit of signal n in the masks of /proc/PID/status.
BLOCKED = sum(1 << (n - 1) for n in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
PIPE = 1 << (signal.SIGPIPE - 1)
# A PID namespace in which the program is PID 1, without privileges.
NAMESPACE = ("unshare", "--user", "--map-root-user", "--pid", "--fork", "--mount-proc")


class Check:
    """One run of lifecyclecheck in a fresh directory."""

    def __init__(self, binary, grace, costs=None, prefix=()):
        self.dir = tempfile.mkdtemp(prefix="marrow-lifecycle-")
        argv = [*prefix, binary, self.dir, str(grace)] + ([costs] if costs else [])
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.nested = bool(prefix)
        self.pid = None
        self.buffer = b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.proc.poll() is None:
            if self.pid is not None:
                os.kill(self.pid, signal.SIGKILL)
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)

    def line(self):
        deadline = time.monotonic() + TIMEOUT
        while b"\n" not in self.buffer:
            ready, _, _ = select.select([self.proc.stdout], [], [], deadline - time.monotonic())
            assert ready, "no line in time"
            chunk = os.read(self.proc.stdout.fileno(), 4096)
            assert chunk, f"the program ended: {self.proc.stderr.read().decode()!r}"
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode()

    def expect(self, prefix):
        line = self.line()
        assert line.startswith(prefix), f"want {prefix!r}, got {line!r}"
        return line[len(prefix):].strip()

    def ready(self):
        """Waits for the service loop; answers the socket mode and the child's signal masks."""
        mode = int(self.expect("socket "))
        fields = self.expect("child ").split()
        masks = {fields[i].rstrip(":"): int(fields[i + 1], 16) for i in range(0, len(fields), 2)}
        self.expect("ready")
        if self.nested:
            with open(f"/proc/{self.proc.pid}/task/{self.proc.pid}/children") as children:
                self.pid = int(children.read().split()[0])
        else:
            self.pid = self.proc.pid
        return mode, masks

    def kill(self, sig):
        os.kill(self.pid, sig)

    def busy(self, seconds=0.2):
        """Waits until the process used that much more CPU time: it runs the endless script."""
        start = cpu_seconds(self.pid)
        deadline = time.monotonic() + TIMEOUT
        while cpu_seconds(self.pid) - start < seconds:
            assert self.proc.poll() is None and time.monotonic() < deadline, "not busy"
            select.select([], [], [], 0.01)

    def finish(self):
        code = self.proc.wait(timeout=TIMEOUT)
        return code, self.proc.stderr.read().decode()


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as file:
        fields = file.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def threads(pid):
    found = []
    for tid in os.listdir(f"/proc/{pid}/task"):
        with open(f"/proc/{pid}/task/{tid}/status") as file:
            status = dict(line.split(":", 1) for line in file.read().splitlines())
        found.append((status["Name"].strip(), int(status["SigBlk"], 16)))
    return found


def umask():
    mask = os.umask(0)
    os.umask(mask)
    return mask


def graceful(binary, prefix=()):
    with Check(binary, 30, prefix=prefix) as run:
        mode, child = run.ready()
        found = threads(run.pid)
        with open(f"/proc/{run.pid}/maps") as maps:
            assert "libmarrow_plutus_go.so" in maps.read(), "the Go evaluator is not loaded"
        assert any(name.startswith("rocksdb") for name, _ in found), found
        assert len(found) > 3 and all(mask & BLOCKED == BLOCKED for _, mask in found), found
        assert child["SigBlk"] == 0 and not child["SigIgn"] & PIPE, child
        ipc = os.stat(os.path.join(run.dir, "ipc"))
        assert stat.S_ISDIR(ipc.st_mode) and mode == 0o777 & ~umask() == ipc.st_mode & 0o777, (mode, ipc)
        run.kill(signal.SIGHUP)
        run.expect("reload")
        run.kill(signal.SIGTERM)
        run.expect("stop")
        run.expect("closed")
        code, err = run.finish()
        assert code == 0 and not err, (code, err)
    return len(found)


def second_signal(binary, costs, first, second, prefix=()):
    with Check(binary, 30, costs, prefix) as run:
        run.ready()
        run.kill(first)
        run.expect("stop")
        run.expect("stuck")
        run.busy()
        sent = time.monotonic()
        run.kill(second)
        code, err = run.finish()
        assert code == 128 + second and "second stop signal" in err, (code, err)
        return time.monotonic() - sent


def deadline(binary, costs, prefix=()):
    with Check(binary, 1, costs, prefix) as run:
        run.ready()
        sent = time.monotonic()
        run.kill(signal.SIGTERM)
        run.expect("stop")
        run.expect("stuck")
        code, err = run.finish()
        seconds = time.monotonic() - sent
        assert code == 128 + signal.SIGALRM and "deadline passed" in err, (code, err)
        assert 0.9 <= seconds < 10, seconds
        return seconds


def main():
    binary = os.path.abspath(sys.argv[1])
    with open("fixtures/plutus/vectors.json") as file:
        model = json.load(file)["cost_models"]["PlutusV3-mainnet"]
    with tempfile.NamedTemporaryFile("w", suffix=".costs") as costs:
        costs.write("".join(f"{n}\n" for n in model))
        costs.flush()

        count = graceful(binary)
        print(f"ok graceful: reload, stop, drain, exit 0; {count} threads keep the signals blocked")
        took = second_signal(binary, costs.name, signal.SIGINT, signal.SIGTERM)
        print(f"ok second signal while stuck in Go: exit 143 after {took:.3f} s")
        took = deadline(binary, costs.name)
        print(f"ok deadline while stuck in Go: exit 142 after {took:.3f} s")
        if subprocess.run([*NAMESPACE, "true"], capture_output=True).returncode != 0:
            print("skip pid 1: no unprivileged user namespace")
            return
        graceful(binary, NAMESPACE)
        took = second_signal(binary, costs.name, signal.SIGINT, signal.SIGINT, NAMESPACE)
        print(f"ok pid 1: graceful stop, and a second SIGINT while stuck exits 130 after {took:.3f} s")
        took = deadline(binary, costs.name, NAMESPACE)
        print(f"ok pid 1: deadline while stuck exits 142 after {took:.3f} s")


if __name__ == "__main__":
    main()
