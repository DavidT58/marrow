#!/usr/bin/env python3
"""Check the OCI images, then run them unprivileged in their own namespaces, loopback only.

    python3 tools/image/smoke.py [LAYOUT]     # default .build/image/oci

Each image is unpacked from its layers and checked. Then it runs as its configuration says: user,
entry, environment, working directory and volumes, the entry as PID 1, a read-only root, and a
network with loopback only. Health checks run inside the running container, as `docker exec` does.

Needs unprivileged user namespaces (no root, daemon or Docker) and readelf. Linux x86-64 only.
Python 3.12 stdlib only.
"""
from contextlib import contextmanager
from datetime import datetime
import ctypes
import fcntl
import gzip
import hashlib
import io
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/state"))
import n2c

LIBDIR = "usr/lib/x86_64-linux-gnu"
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REMOUNT = 1, 2, 4, 8, 32
MS_NOATIME, MS_NODIRATIME, MS_BIND, MS_REC, MS_PRIVATE, MS_RELATIME = 0x400, 0x800, 0x1000, 0x4000, 0x40000, 0x200000
MNT_DETACH, PR_SET_PDEATHSIG, SYS_PIVOT_ROOT = 2, 1, 155  # SYS_pivot_root of x86-64
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 1
NAMESPACES = {"user": os.CLONE_NEWUSER, "ipc": os.CLONE_NEWIPC, "uts": os.CLONE_NEWUTS,
              "net": os.CLONE_NEWNET, "pid": os.CLONE_NEWPID, "mnt": os.CLONE_NEWNS}
libc = ctypes.CDLL(None, use_errno=True)
serial = itertools.count()


def passed(text):
    print(f"ok  {text}", flush=True)


def run(*argv):
    return subprocess.run([str(arg) for arg in argv], check=True, capture_output=True, text=True).stdout


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# The layout and the unpacked images.

def load(layout):
    """mode -> (ref, runtime config, uncompressed layers), with every digest and size checked."""
    used = set()

    def blob(descriptor):
        algorithm, digest = descriptor["digest"].split(":")
        data = (layout / "blobs" / algorithm / digest).read_bytes()
        assert (algorithm, len(data), sha256(data)) == ("sha256", descriptor["size"], digest), descriptor
        used.add(digest)
        return data

    assert json.loads((layout / "oci-layout").read_bytes()) == {"imageLayoutVersion": "1.0.0"}
    images = {}
    for descriptor in json.loads((layout / "index.json").read_bytes())["manifests"]:
        manifest = json.loads(blob(descriptor))
        config = json.loads(blob(manifest["config"]))
        layers = [gzip.decompress(blob(layer)) for layer in manifest["layers"]]
        assert descriptor["platform"] == {"architecture": "amd64", "os": "linux"}, descriptor
        assert (config["architecture"], config["os"]) == ("amd64", "linux"), config
        assert config["rootfs"]["diff_ids"] == [f"sha256:{sha256(layer)}" for layer in layers], "diff_ids"
        ref = descriptor["annotations"]["org.opencontainers.image.ref.name"]
        images[ref.rsplit("-", 1)[1]] = (ref, config["config"], layers)
    assert images.keys() == {"cardano", "dingo"}, images.keys()
    stray = {path.name for path in (layout / "blobs/sha256").iterdir()} - used
    assert not stray, f"blobs that no manifest names: {stray}"
    return images


def unpack(layers, root):
    """Apply the layers to `root` as a runtime does; path -> tar header of the final tree."""
    tree = {}
    for data in layers:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for member in tar:
                path = PurePosixPath(member.name)
                assert path.parts and not path.is_absolute() and ".." not in path.parts, member.name
                assert not path.name.startswith(".wh."), f"{member.name}: whiteout"
                for parent in list(path.parents)[:-1]:
                    assert str(parent) in tree and tree[str(parent)].isdir(), f"{member.name}: {parent}"
                target = root / path
                if member.isdir():
                    if target.is_symlink() or target.is_file():
                        target.unlink()
                    target.mkdir(exist_ok=True)
                elif member.issym():
                    target.unlink(missing_ok=True)
                    target.symlink_to(member.linkname)
                else:
                    assert member.isreg(), f"{member.name}: not a file, directory or symlink"
                    target.unlink(missing_ok=True)
                    target.write_bytes(tar.extractfile(member).read())
                tree[str(path)] = member
    for path, member in sorted(tree.items(), reverse=True):
        if not member.issym():
            os.chmod(root / path, member.mode)
    return tree


def resolve_in(root, path):
    """`path`, absolute in the image, with its symlinks resolved as in a chroot."""
    done, parts, hops = [], list(PurePosixPath(path).parts[1:]), 0
    while parts:
        part = parts.pop(0)
        if part == "..":
            done = done[:-1]
        elif (candidate := root.joinpath(*done, part)).is_symlink():
            hops += 1
            assert hops < 40, f"{path}: symlink loop"
            target = PurePosixPath(os.readlink(candidate))
            if target.is_absolute():
                done, target = [], target.relative_to("/")
            parts = [*target.parts, *parts]
        else:
            done.append(part)
    return root.joinpath(*done)


def identity(root, user):
    """(uid, gid) of the image's User, from its /etc/passwd."""
    if not user:
        return 0, 0
    for line in resolve_in(root, "/etc/passwd").read_text().splitlines():
        name, _, uid, gid = line.split(":")[:4]
        if name == user:
            return int(uid), int(gid)
    raise AssertionError(f"/etc/passwd has no user {user}")


def between(text, start, end=None):
    """The part of `text` after `start`, up to `end`."""
    after = text.partition(start)[2]
    return after.partition(end)[0] if end else after


def check_elves(root, tree):
    """Each ELF finds its interpreter, libraries and symbol versions in the image."""
    definitions, checked = {}, 0
    for path, header in tree.items():
        file = root / path
        if not header.isreg() or file.read_bytes()[:4] != b"\x7fELF":
            continue
        if interpreter := re.search(r"program interpreter: (.*)\]", run("readelf", "-lW", file)):
            assert resolve_in(root, interpreter[1]).is_file(), f"{path}: no interpreter {interpreter[1]}"
        search = ["/opt/marrow/lib", f"/{LIBDIR}"] if path.startswith("opt/marrow/") else [f"/{LIBDIR}"]
        found = {}
        for name in re.findall(r"\(NEEDED\).*\[(.*)\]", run("readelf", "-dW", file)):
            candidates = (resolve_in(root, f"{directory}/{name}") for directory in search)
            found[name] = next((candidate for candidate in candidates if candidate.is_file()), None)
            assert found[name], f"{path} needs {name}, which the image lacks"
        library = None
        for line in between(run("readelf", "-VW", file), "Version needs section").splitlines():
            if match := re.search(r"File: (\S+)", line):
                library = found[match[1]]
            elif (match := re.search(r"Name: (\S+)\s+Flags: (\S+)", line)) and match[2] != "WEAK":
                if library not in definitions:
                    text = between(run("readelf", "-VW", library), "Version definition section",
                                   "Version needs section")
                    definitions[library] = set(re.findall(r"Name: (\S+)", text))
                assert match[1] in definitions[library], f"{path}: {library.name} has no {match[1]}"
        checked += 1
    return checked


def check_image(mode, root, tree, config):
    """Owners and modes, links, users, the ELF closure and the files that come from the bundle."""
    owners = {"data/db": 1000, "ipc": 1000} if mode == "dingo" else {}
    for path, header in tree.items():
        assert (header.uid, header.gid) == (owners.get(path, 0),) * 2, f"{path}: owner {header.uid}:{header.gid}"
        if header.issym():
            assert resolve_in(root, f"/{path}").exists(), f"{path} -> {header.linkname} leads nowhere"
        else:
            assert not header.mode & 0o6000, f"{path}: setuid or setgid"
            assert not header.mode & 0o002 or path == "tmp", f"{path}: world-writable"

    assert identity(root, config.get("User", "")) == ((1000, 1000) if mode == "dingo" else (0, 0))
    assert config.get("WorkingDir", "") in ("", "/"), config
    if mode == "cardano":
        # As the cardano-node image: no user, command, ports, volumes or health check of its own.
        extra = {"User", "Cmd", "ExposedPorts", "Volumes", "Healthcheck", "WorkingDir"} & config.keys()
        assert not extra, f"the cardano image sets {extra}"
    else:
        assert (config["User"], config["Cmd"], sorted(config["Volumes"])) == ("dingo", ["serve"], ["/data/db", "/ipc"])

    bundle = root / "opt/marrow"
    listed = dict(reversed(line.split("  ", 1)) for line in (bundle / "SHA256SUMS").read_text().splitlines())
    held = {path.relative_to(bundle).as_posix(): sha256(path.read_bytes())
            for path in bundle.rglob("*") if path.is_file() and path != bundle / "SHA256SUMS"}
    assert held == listed, "SHA256SUMS does not describe /opt/marrow"
    for network in ("mainnet", "preprod"):
        profile = bundle / f"share/marrow/profiles/cardano-{network}"
        for file in filter(Path.is_file, profile.rglob("*")):
            relative = file.relative_to(profile).as_posix()
            copy = resolve_in(root, f"/opt/cardano/config/{network}/{relative}")
            assert copy.read_bytes() == file.read_bytes(), f"{copy} differs from the pinned {relative}"
    elves = check_elves(root, tree)
    passed(f"{mode} image: {len(tree)} entries, {elves} ELF files with their libraries and symbol versions")


# A container of an image.

def mount(source, target, fstype=None, flags=0, options=None):
    if libc.mount(source and str(source).encode(), str(target).encode(), fstype and fstype.encode(),
                  ctypes.c_ulong(flags), options and options.encode()):
        errno = ctypes.get_errno()
        raise OSError(errno, f"mount {target}: {os.strerror(errno)}")


def exit_status(status):
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code


def join(pid, kinds=tuple(NAMESPACES)):
    """Enter the namespaces of process `pid`. A new pid namespace takes effect in a child."""
    descriptors = [(os.open(f"/proc/{pid}/ns/{kind}", os.O_RDONLY), NAMESPACES[kind]) for kind in kinds]
    for descriptor, kind in descriptors:
        os.setns(descriptor, kind)
        os.close(descriptor)


class Container:
    """One run of an image, as a runtime starts it, rootless. `volumes` maps a path to a host
    directory, or to None for a new empty one."""

    def __init__(self, work, root, config, *, entrypoint=None, args=None, env=(), volumes=()):
        self.root, self.workdir = root, config.get("WorkingDir") or "/"
        self.uid, self.gid = identity(root, config.get("User", ""))
        # As `docker run`: arguments replace Cmd, and a new entrypoint drops it.
        command = config.get("Cmd", []) if args is None and entrypoint is None else args or []
        self.argv = [*(entrypoint or config["Entrypoint"]), *command]
        home = "/root" if self.uid == 0 else "/nonexistent"
        pairs = [*config.get("Env", []), f"HOME={home}", "HOSTNAME=marrow-smoke", *env]
        self.env = dict(pair.split("=", 1) for pair in pairs)
        self.work = work / f"container-{next(serial)}"
        self.work.mkdir()
        self.volumes = {}
        for inside, host in dict(volumes).items():
            if host is None:
                host = self.work / inside.strip("/").replace("/", "-")
                host.mkdir()
            self.volumes[inside] = host
        self.status = None

    def output(self):
        return (self.work / "output").read_text(errors="replace")

    def __enter__(self):
        for inside in self.volumes:
            resolve_in(self.root, inside).mkdir(parents=True, exist_ok=True)
        (self.work / "hosts").write_text("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n127.0.1.1\tmarrow-smoke\n")
        (self.work / "hostname").write_text("marrow-smoke\n")
        (self.work / "resolv.conf").write_text("nameserver 127.0.0.1\n")  # nothing answers
        for name in ("hosts", "hostname", "resolv.conf"):
            (self.root / "etc" / name).touch()
        ready, report = os.pipe()
        self.outer = os.fork()
        if self.outer == 0:
            os.close(ready)
            self._supervise(report)
        os.close(report)
        with os.fdopen(ready) as lines:
            first, second = lines.readline().strip(), lines.readline().strip()
        numbers = [line for line in (first, second) if line.isdigit()]
        if not numbers or "ready" not in (first, second):
            os.waitpid(self.outer, 0)
            raise AssertionError(f"the container of {self.argv} did not start:\n{self.output()}")
        self.pid = int(numbers[0])
        return self

    def __exit__(self, *_):
        if self.status is None:
            os.kill(self.pid, signal.SIGKILL)
            _, status = os.waitpid(self.outer, 0)
            self.status = exit_status(status)

    def _supervise(self, report):
        """In the child: new namespaces, then PID 1 in them. Never returns."""
        code = 125
        try:
            log = os.open(self.work / "output", os.O_WRONLY | os.O_CREAT, 0o644)
            os.dup2(log, 1)
            os.dup2(log, 2)
            uid, gid = os.geteuid(), os.getegid()
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWPID |
                       os.CLONE_NEWIPC | os.CLONE_NEWUTS)
            for name, text in (("setgroups", "deny"), ("uid_map", f"{self.uid} {uid} 1"),
                               ("gid_map", f"{self.gid} {gid} 1")):
                Path("/proc/self", name).write_text(text)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                flags = struct.unpack_from("16xH", fcntl.ioctl(sock, SIOCGIFFLAGS, struct.pack("16s24x", b"lo")))[0]
                fcntl.ioctl(sock, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
            socket.sethostname("marrow-smoke")
            init = os.fork()
            if init == 0:
                self._init(report)
            os.write(report, f"{init}\n".encode())
            os.close(report)
            code = exit_status(os.waitpid(init, 0)[1])
        except BaseException:
            traceback.print_exc()
        os._exit(code)

    def _init(self, report):
        """PID 1: the image as the only filesystem, read-only but for volumes and /tmp. Never returns."""
        try:
            libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
            root = self.root
            mount(None, "/", flags=MS_REC | MS_PRIVATE)
            mount(root, root, flags=MS_BIND | MS_REC)
            for inside, host in self.volumes.items():
                mount(host, resolve_in(root, inside), flags=MS_BIND | MS_REC)
            mount("tmpfs", root / "dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "mode=755")
            for name in ("null", "zero", "full", "random", "urandom", "tty"):
                (root / "dev" / name).touch()
                mount(f"/dev/{name}", root / "dev" / name, flags=MS_BIND)
            (root / "dev/fd").symlink_to("/proc/self/fd")
            mount("proc", root / "proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
            mount("tmpfs", root / "tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")
            for name in ("hosts", "hostname", "resolv.conf"):
                mount(self.work / name, root / "etc" / name, flags=MS_BIND)
            # A read-only remount must keep the flags that the source filesystem locks.
            present = os.statvfs(root).f_flag
            keep = sum(flag for bit, flag in (
                (os.ST_NOSUID, MS_NOSUID), (os.ST_NODEV, MS_NODEV), (os.ST_NOEXEC, MS_NOEXEC),
                (os.ST_NOATIME, MS_NOATIME), (os.ST_NODIRATIME, MS_NODIRATIME), (os.ST_RELATIME, MS_RELATIME))
                if present & bit)
            mount(None, root, flags=MS_REMOUNT | MS_BIND | MS_RDONLY | keep)
            os.chdir(root)
            if libc.syscall(SYS_PIVOT_ROOT, b".", b".") or libc.umount2(b".", MNT_DETACH):
                raise OSError(ctypes.get_errno(), "pivot_root")
            os.chdir(self.workdir)
            null = os.open("/dev/null", os.O_RDONLY)
            os.dup2(null, 0)
            os.umask(0o022)
            for number in (signal.SIGPIPE, signal.SIGXFSZ):
                signal.signal(number, signal.SIG_DFL)
            os.write(report, b"ready\n")
            os.execvpe(self.argv[0], self.argv, self.env)
        except BaseException:
            traceback.print_exc()
        os._exit(125)

    def exec(self, argv, env=None, timeout=60):
        """(exit status, output) of `argv` in the running container, as `docker exec` runs it."""
        receive, send = os.pipe()
        child = os.fork()
        if child == 0:
            code = 126
            try:
                os.close(receive)
                join(self.pid)
                os.chdir(self.workdir)
                grandchild = os.fork()
                if grandchild == 0:
                    libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
                    os.dup2(os.open("/dev/null", os.O_RDONLY), 0)
                    os.dup2(send, 1)
                    os.dup2(send, 2)
                    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
                    os.execvpe(argv[0], argv, self.env | (env or {}))
                code = exit_status(os.waitpid(grandchild, 0)[1])
            except BaseException:
                os.write(send, traceback.format_exc().encode())
            os._exit(code)
        os.close(send)
        output, deadline = b"", time.monotonic() + timeout
        while select.select([receive], [], [], max(0, deadline - time.monotonic()))[0]:
            if not (data := os.read(receive, 65536)):
                break
            output += data
        else:
            os.kill(child, signal.SIGKILL)
            output += b"\n[timed out]"
        os.close(receive)
        return exit_status(os.waitpid(child, 0)[1]), output.decode(errors="replace")

    def wait(self, timeout):
        """The exit status of PID 1, or None when it still runs after `timeout` seconds."""
        deadline = time.monotonic() + timeout
        while self.status is None:
            pid, status = os.waitpid(self.outer, os.WNOHANG)
            if pid:
                self.status = exit_status(status)
            elif time.monotonic() >= deadline:
                break
            else:
                time.sleep(0.05)
        return self.status

    def wait_for(self, check, what, timeout=120):
        deadline = time.monotonic() + timeout
        while True:
            assert self.wait(0) is None, f"{self.argv} ended with status {self.status} before {what}:\n{self.output()}"
            if check():
                return
            assert time.monotonic() < deadline, f"{self.argv}: no {what} within {timeout} s:\n{self.output()}"
            time.sleep(0.2)

    def stop(self):
        """`docker stop`: SIGTERM to PID 1, then 10 seconds."""
        os.kill(self.pid, signal.SIGTERM)
        status = self.wait(10)
        assert status is not None, f"{self.argv} ignored SIGTERM for 10 s:\n{self.output()}"
        return status


@contextmanager
def http_server(container, port, responses):
    """An HTTP server on 127.0.0.1:`port` in the network of `container`. `responses` maps a path to
    (status, body, extra header lines), or to None for no answer. Yields a function that returns the
    request lines received so far."""
    ready, report = os.pipe()
    requests, log = os.pipe()
    server = os.fork()
    if server == 0:
        try:
            join(container.pid, ("user", "net"))
            with socket.create_server(("127.0.0.1", port)) as listener:
                os.write(report, b"1")
                held = []
                while True:
                    connection, _ = listener.accept()
                    request = b""
                    while b"\r\n\r\n" not in request and (data := connection.recv(4096)):
                        request += data
                    line = request.split(b"\r\n", 1)[0].decode()
                    os.write(log, f"{line}\n".encode())
                    response = responses.get(line.split(" ")[1], (404, b""))
                    if response is None:
                        held.append(connection)
                        continue
                    status, body, *headers = response
                    head = [f"HTTP/1.1 {status} S", f"Content-Length: {len(body)}", "Connection: close", *headers]
                    connection.sendall("\r\n".join([*head, "", ""]).encode() + body)
                    connection.close()
        except BaseException:
            traceback.print_exc()
        os._exit(1)
    os.close(report)
    os.close(log)
    try:
        assert os.read(ready, 1) == b"1", f"no server on port {port}"
        os.set_blocking(requests, False)
        seen = []

        def received():
            try:
                while data := os.read(requests, 65536):
                    seen.extend(data.decode().splitlines())
            except BlockingIOError:
                pass
            return list(seen)

        yield received
    finally:
        os.kill(server, signal.SIGKILL)
        os.waitpid(server, 0)
        os.close(ready)
        os.close(requests)


def expect(result, status, text=None):
    code, output = result
    assert code == status, f"exit {code}, want {status}: {output}"
    assert text is None or output == text, f"output {output!r}, want {text!r}"


# The checks that need no image mode of the binary.

def idle(work, root, config, **options):
    """A container that only waits, for checks that run inside it."""
    return Container(work, root, config, entrypoint=["/usr/bin/busybox"], args=["sleep", "600"], **options)


def check_probes(work, root, config):
    """The health check of the Apex compose files and the curl that it calls."""
    with idle(work, root, config) as box:
        def sh(command, **env):
            return box.exec(["/bin/sh", "-c", command], env)

        compose = "curl -f 127.0.0.1:12788 || exit 1"
        expect(sh(compose), 1)
        with http_server(box, 12788, {"/": (200, b"ekg\n")}):
            expect(sh(compose), 0, "ekg\n")
        with http_server(box, 12788, {"/": (503, b"")}):
            expect(sh(compose), 1)
        passed(f"compose health check {compose!r}: 0 on 200, 1 on 503 and with no listener")

        responses = {"/ok": (200, b"body\n"), "/no": (404, b""), "/moved": (302, b"", "Location: /ok"), "/hang": None}
        url = "127.0.0.1:8080"
        with http_server(box, 8080, responses) as received:
            expect(box.exec(["curl", f"http://{url}/ok"]), 0, "body\n")
            expect(box.exec(["curl", "-sSf", "--max-time", "5", "-o", "/dev/null", f"{url}/ok"]), 0, "")
            expect(box.exec(["curl", "localhost:8080/ok"]), 0, "body\n")
            expect(box.exec(["curl", "-fsSL", f"{url}/moved"]), 0, "body\n")
            expect(box.exec(["curl", "-s", f"{url}/no"]), 22, "")
            expect(box.exec(["curl", "-s", "-m", "1", f"{url}/hang"]), 28)
            expect(box.exec(["curl", "-s", "127.0.0.1:9/"]), 7, "")
            before = len(received())
            for argv in (["-k", f"{url}/ok"], ["-X", "HEAD", f"{url}/ok"], ["--insecure", f"{url}/ok"],
                         ["-d", "x", f"{url}/ok"], [f"{url}/ok", f"{url}/ok"], ["-m", "1.5", f"{url}/ok"], []):
                expect(box.exec(["curl", *argv]), 2)
            expect(box.exec(["curl", f"https://{url}/ok"]), 1)
            expect(box.exec(["curl", f"{url}/ok"], {"http_proxy": "http://127.0.0.1:9"}), 0, "body\n")
            assert len(received()) == before + 1, f"a refused curl call sent a request: {received()}"
        passed("curl probe: 22 on HTTP errors, 28 on a time limit, 7 with no listener, refuses other options")


def check_dingo_healthcheck(work, root, config):
    """The HEALTHCHECK of the image, run as Docker runs it."""
    command = ["/bin/sh", "-c", config["Healthcheck"]["Test"][1]]
    assert config["Healthcheck"]["Test"][0] == "CMD-SHELL"
    with idle(work, root, config) as box:
        expect(box.exec(command), 1)
        with http_server(box, 12799, {"/health": (200, b"")}) as received:
            expect(box.exec(command), 0)
            assert received() == ["GET /health HTTP/1.1"], received()
        with http_server(box, 12799, {"/health": (503, b"")}):
            expect(box.exec(command), 1)
        with http_server(box, 12809, {"/health": (200, b"")}):
            expect(box.exec(command, {"DINGO_HEALTH_PORT": "12809"}), 0)
            expect(box.exec(command), 1)
        expect(box.exec(command, {"DINGO_HEALTH_PORT": "0"}), 0)
    passed("Dingo HEALTHCHECK: 0 on /health 200 (DINGO_HEALTH_PORT honored, 0 disables), 1 on 503 or no listener")


def check_binary(mode, work, root, config):
    """The loader, the profile lookup from /proc/self/exe and a volume write as the image user."""
    manifest = json.loads((root / "opt/marrow/share/marrow/manifest.json").read_text())
    with idle(work, root, config, volumes={"/data/db": None}) as box:
        code, trace = box.exec(["/opt/marrow/bin/marrow"], {"LD_TRACE_LOADED_OBJECTS": "1"})
        loaded = dict(line.strip().rsplit(" (", 1)[0].split(" => ") for line in trace.splitlines() if " => " in line)
        assert code == 0 and loaded, trace
        libraries = [root / "opt/marrow/lib", root / LIBDIR]
        for name, path in loaded.items():
            assert path != "not found" and resolve_in(root, path).parent in libraries, f"{name} => {path}"
        info = json.loads((root / "opt/marrow/share/marrow/bundle.json").read_text())
        source = info["source"]
        expect(box.exec(["marrow", "--version"]), 0,
               f"marrow {info['version']}\ngit rev {source['commit']}, tree {source['tree']}\n")
        for entry in manifest["profiles"]:
            code, out = box.exec(["marrow", "check-config", "--network", entry["name"]])
            assert code == 0, out
            report = json.loads(out)
            assert (report["profile"], report["magic"]) == (entry["name"], entry["network_magic"]), out
        for network in ("mainnet", "preprod"):
            expect(box.exec(["marrow", "check-config", "--config", f"/opt/cardano/config/{network}/config.json",
                             "--manifest", "/opt/marrow/share/marrow/manifest.json"]), 0,
                   box.exec(["marrow", "check-config", "--network", f"cardano-{network}"])[1])
        code, out = box.exec(["marrow", "follow", "--network", "vector-testnet", "--peer", "127.0.0.1:1",
                              "--database-path", "/data/db"])
        assert code == 1 and "Connection refused" in out, out
        assert (box.volumes["/data/db"] / "CURRENT").is_file(), out
    passed(f"{mode} image: {len(loaded)} libraries from the image, check-config for {len(manifest['profiles'])} "
           f"profiles, a database created in the /data/db volume as uid {box.uid}")


# The launch checks of the two image modes.

def check_socket(root, path, profile, version):
    """The network magic alone does not distinguish four of these chains."""
    pin = profile["genesis"]["shelley"]
    genesis = (root / "opt/marrow/share/marrow/profiles" / profile["name"] / pin["path"]).read_bytes()
    assert sha256(genesis) == pin["sha256"], f"{profile['name']}: wrong Shelley genesis"
    start = datetime.fromisoformat(json.loads(genesis)["systemStart"])
    seconds = start.hour * 3600 + start.minute * 60 + start.second
    with n2c.Client(path, profile["network_magic"], timeout=15, version=version) as client:
        assert n2c.decode(client.query([3])) == [], f"{profile['name']}: expected origin"
        found = n2c.decode(client.query([1]))
        assert found == [start.year, start.timetuple().tm_yday, seconds * 10**12], (profile["name"], found)


def check_cardano_launch(work, root, config, profiles):
    """Run the Apex compose services and both packaged Cardano configurations."""
    apex = {f["profile"]: f for f in json.loads((ROOT / "fixtures/operator/apex.json").read_text())}
    for name, profile in profiles.items():
        volumes = {"/data/db": None, "/ipc": None}
        if name.startswith("cardano-"):
            # Mainnet uses the entrypoint defaults. Preprod overrides both paths.
            directory = "/opt/cardano/config/preprod"
            env = [] if name == "cardano-mainnet" else [
                f"CARDANO_CONFIG={directory}/config.json", f"CARDANO_TOPOLOGY={directory}/topology.json"]
            args, where, version = ["run"], "12798/metrics", 23
        else:
            fixture = apex[name]
            volumes["/config"] = work / f"config-{name}"
            shutil.copytree(root / "opt/marrow/share/marrow/profiles" / name, volumes["/config"])
            args, env = fixture["command"], fixture["environment"]
            where = f"{fixture['ekg']}" if fixture["ekg"] else f"{fixture['prometheus']}/metrics"
            version = 18 if name.startswith("prime-") else 20
        with Container(work, root, config, args=args, env=env, volumes=volumes) as relay:
            check = ["/bin/sh", "-c", f"curl -f 127.0.0.1:{where} || exit 1"]
            node_socket = relay.volumes["/ipc"] / "node.socket"
            relay.wait_for(lambda: node_socket.is_socket() and relay.exec(check)[0] == 0, "a healthy relay")
            check_socket(root, node_socket, profile, version)
            status = relay.stop()
            assert status == 0, f"exit {status}:\n{relay.output()}"
        passed(f"cardano image, {name}: healthy on {where}, /ipc/node.socket v{version} at origin, stop exit 0")


def check_dingo_launch(work, root, config, profiles):
    health = ["/bin/sh", "-c", config["Healthcheck"]["Test"][1]]
    for name, profile in profiles.items():
        network = name.removeprefix("cardano-")
        with Container(work, root, config, env=[f"CARDANO_NETWORK={network}"],
                       volumes={"/data/db": None, "/ipc": None}) as relay:
            node_socket = relay.volumes["/ipc"] / "dingo.socket"
            relay.wait_for(lambda: node_socket.is_socket() and relay.exec(health)[0] == 0, "a healthy relay")
            check_socket(root, node_socket, profile, 23)
            expect(relay.exec(["wget", "-qO/dev/null", "http://127.0.0.1:12798/metrics"]), 0)
            # Without peers the relay is live and not ready.
            assert relay.exec(["wget", "-qO/dev/null", "http://127.0.0.1:12799/readyz"])[0] != 0
            status = relay.stop()
            assert status == 0, f"exit {status}:\n{relay.output()}"
        passed(f"dingo image, {name}: healthy, not ready, metrics, /ipc/dingo.socket v23 at origin, stop exit 0")


def check_refusals(work, cardano, dingo):
    """Launches that the images must refuse with exit 2, also through the entry paths of the
    reference images."""
    apex = next(f for f in json.loads((ROOT / "fixtures/operator/apex.json").read_text())
                if f["profile"] == "vector-testnet")
    cases = (
        (cardano, {"args": ["run"], "env": [*apex["environment"], "CARDANO_BLOCK_PRODUCER=true"]},
         "CARDANO_BLOCK_PRODUCER"),
        (cardano, {"entrypoint": ["entrypoint"], "args": ["cli"]}, "cardano-cli"),
        (dingo, {}, "CARDANO_NETWORK"),
        (dingo, {"entrypoint": ["/bin/entrypoint.sh"], "args": ["serve"]}, "CARDANO_NETWORK"),
    )
    for (root, config), options, reason in cases:
        with Container(work, root, config, **options) as container:
            status = container.wait(60)
            assert status == 2 and reason in container.output(), f"{container.argv}: {status}\n{container.output()}"
        passed(f"refused with exit 2 and a {reason} message: {' '.join(container.argv)}")


def main():
    args = sys.argv[1:]
    if len(args) > 1 or any(arg.startswith("-") for arg in args):
        print(__doc__, file=sys.stderr)
        return 2
    layout = Path(args[0]) if args else ROOT / ".build/image/oci"
    (ROOT / ".build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="image-smoke.", dir=ROOT / ".build") as directory:
        work = Path(directory)
        try:
            images = load(layout)
            passed(f"layout {layout}: {', '.join(ref for ref, _, _ in images.values())}; digests and diff_ids match")
            unpacked = {}
            for mode, (_, config, layers) in images.items():
                root = work / mode
                root.mkdir()
                check_image(mode, root, unpack(layers, root), config)
                unpacked[mode] = (root, config)
            check_probes(work, *unpacked["cardano"])
            check_dingo_healthcheck(work, *unpacked["dingo"])
            for mode, (root, config) in unpacked.items():
                check_binary(mode, work, root, config)
            manifest = json.loads((ROOT / "fixtures/profiles/manifest.json").read_bytes())
            profiles = {entry["name"]: entry for entry in manifest["profiles"]}
            check_cardano_launch(work, *unpacked["cardano"], profiles)
            check_dingo_launch(work, *unpacked["dingo"], profiles)
            check_refusals(work, unpacked["cardano"], unpacked["dingo"])
        except AssertionError as failure:
            print(f"smoke: FAILED: {failure}", file=sys.stderr)
            return 1
    print("smoke: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
