#!/usr/bin/python3 -I
"""Run a command without off-host network, or a compiled proof in a minimal runtime (Linux x86-64).

  isolate.py offline -- CMD [ARG...]
      CMD keeps the caller's files, directory and environment. Network: its own loopback and
      Unix sockets.
  isolate.py run [--data DIR] [--lib FILE]... [--env NAME=VALUE]... -- ELF [ARG...]
      ELF sees only itself (/app), its loader and libraries (/lib, plus each --lib file for
      dlopen), a discarded copy of DIR (/data, the working directory), /tmp, /proc of its own
      processes, /dev/null and /dev/urandom. Clean environment, loopback only.

Unprivileged user namespaces only: no root, no setup, no service. The exit status is that of
CMD or ELF (128+N for signal N), 125 when isolation is not available (nothing ran), 126 or 127
when the program cannot be executed.
"""
import argparse
import ctypes
import fcntl
import hashlib
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile

SETUP_FAILED = 125
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_BIND, MS_REC, MS_PRIVATE = 2, 4, 8, 0x1000, 0x4000, 0x40000
MNT_DETACH = 2
PR_SET_PDEATHSIG = 1
SYS_PIVOT_ROOT = 155  # x86-64
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 1
libc = ctypes.CDLL(None, use_errno=True)


def say(message):
    print(f"isolate: {message}", file=sys.stderr, flush=True)


def check(result, what):
    if result != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"{what}: {os.strerror(errno)}")


def mount(source, target, fstype=None, flags=0, options=None):
    check(libc.mount(source and source.encode(), target.encode(), fstype and fstype.encode(),
                     ctypes.c_ulong(flags), options and options.encode()), f"mount {target}")


def close_inherited():
    """An inherited descriptor (host file, connected socket) would bypass the namespaces."""
    os.closerange(3, 1 + max(map(int, os.listdir("/proc/self/fd"))))


def enter_namespaces(extra=0):
    """New user and network namespaces (same uid and gid), only loopback up, plus `extra`."""
    uid, gid = os.geteuid(), os.getegid()
    try:
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET | extra)
        for name, text in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"), ("gid_map", f"{gid} {gid} 1")):
            with open(f"/proc/self/{name}", "w") as file:
                file.write(text)
    except OSError as error:
        raise OSError(error.errno, f"unprivileged user namespaces are not available: {error.strerror} "
                      "(stock Ubuntu 24.04 blocks them with kernel.apparmor_restrict_unprivileged_userns=1)")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        ifreq = fcntl.ioctl(sock, SIOCGIFFLAGS, struct.pack("16s24x", b"lo"))
        flags = struct.unpack_from("16xH", ifreq)[0]
        fcntl.ioctl(sock, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))


def received_environment():
    """The environment as received: under a C locale Python adds LC_CTYPE to os.environ."""
    with open("/proc/self/environ", "rb") as file:
        return dict(entry.split(b"=", 1) for entry in file.read().split(b"\0") if b"=" in entry)


def execute(argv, env):
    """Replace this process with argv; return 127 or 126 when that is not possible."""
    for number in (signal.SIGPIPE, signal.SIGXFSZ):  # Python ignores these; a program must not
        signal.signal(number, signal.SIG_DFL)
    try:
        os.execvpe(argv[0], argv, env)
    except OSError as error:
        say(f"cannot execute {argv[0]}: {error.strerror}")
        return 127 if isinstance(error, FileNotFoundError) else 126


def fork(body):
    """Run body() in a child that exits with its result and never returns into the caller."""
    child = os.fork()
    if child:
        return child
    code = SETUP_FAILED
    try:
        code = body()
    except OSError as error:
        say(error)
    except BaseException:
        sys.excepthook(*sys.exc_info())
    finally:
        os._exit(code)


def wait(child):
    """Exit status of `child`; pass termination signals on to it and reap other children."""
    signals = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    for number in signals:
        signal.signal(number, lambda received, _frame: os.kill(child, received))
    while True:
        pid, status = os.wait()
        if pid == child:
            break
    for number in signals:
        signal.signal(number, signal.SIG_IGN)
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code


def interpreter(path):
    """PT_INTERP of an x86-64 ELF file, or None for a static one."""
    with open(path, "rb") as file:
        header = file.read(64)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise OSError(f"{path} is not an x86-64 ELF file")
        phoff = struct.unpack_from("<Q", header, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", header, 54)
        for index in range(phnum):
            file.seek(phoff + index * phentsize)
            kind, _, offset, _, _, size = struct.unpack("<IIQQQQ", file.read(40))
            if kind == 3:  # PT_INTERP
                file.seek(offset)
                return file.read(size).rstrip(b"\0").decode()
    return None


def runtime_files(binary, libraries):
    """Path in the runtime -> host file, for the binary, --lib files, loader and libraries."""
    files = {f"/app/{os.path.basename(binary)}": binary}
    files |= {f"/lib/{os.path.basename(library)}": library for library in libraries}
    loader = interpreter(binary)
    if loader:
        files[loader] = loader
        # The caller's LD_LIBRARY_PATH steers only this staging step; the program never gets it.
        search = {"LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", "")}
        for target in (binary, *libraries):
            listing = subprocess.run([loader, "--list", target], env=search, stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True)
            if listing.returncode:
                raise OSError(f"cannot resolve the libraries of {target}: {listing.stderr.strip()}")
            for line in listing.stdout.splitlines():
                name, arrow, path = line.strip().rsplit(" (", 1)[0].partition(" => ")
                if arrow or name.startswith("/"):
                    files[name if name.startswith("/") else f"/lib/{name}"] = path or name
    return files


def populate(root, files, data):
    for inside, host in sorted(files.items()):
        os.makedirs(os.path.dirname(root + inside), exist_ok=True)
        shutil.copy(host, root + inside)
        with open(root + inside, "rb") as file:
            say(f"{inside} <- {host} sha256={hashlib.file_digest(file, 'sha256').hexdigest()}")
    if data:
        shutil.copytree(data, f"{root}/data", symlinks=True)
    for name in ("data", "tmp", "proc", "dev"):
        os.makedirs(f"{root}/{name}", exist_ok=True)
    for name in ("null", "urandom"):
        open(f"{root}/dev/{name}", "w").close()


def init(root, argv, env):
    """PID 1: mount /proc, make `root` the only filesystem, run the program, reap orphans."""
    libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
    mount("proc", f"{root}/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=invisible")
    os.chdir(root)
    check(libc.syscall(SYS_PIVOT_ROOT, b".", b"."), "pivot_root")
    check(libc.umount2(b".", MNT_DETACH), "detach the host root")
    os.chdir("/data")
    # The program is not PID 1, so its own abort() and kill() work as usual.
    return wait(fork(lambda: execute(argv, env)))


def sandbox(root, argv, env):
    """Child in new namespaces: prepare the mounts, then start the init of the PID namespace."""
    enter_namespaces(os.CLONE_NEWNS | os.CLONE_NEWPID | os.CLONE_NEWIPC)
    libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
    mount(None, "/", flags=MS_REC | MS_PRIVATE)
    mount(root, root, flags=MS_BIND | MS_REC)
    for name in ("null", "urandom"):
        mount(f"/dev/{name}", f"{root}/dev/{name}", flags=MS_BIND)
    return wait(fork(lambda: init(root, argv, env)))


def run(options, command):
    binary = os.path.abspath(command[0])
    if not os.path.isfile(binary):
        say(f"no such program: {command[0]}")
        return 127
    close_inherited()
    files = runtime_files(binary, [os.path.abspath(library) for library in options.lib])
    argv = [f"/app/{os.path.basename(binary)}", *command[1:]]
    env = {"PATH": "/app", "HOME": "/tmp", "TMPDIR": "/tmp", "LD_LIBRARY_PATH": "/lib", **dict(options.env)}
    root = tempfile.mkdtemp(prefix="marrow-run.")
    try:
        populate(root, files, options.data)
        return wait(fork(lambda: sandbox(root, argv, env)))
    finally:
        shutil.rmtree(root, ignore_errors=True)
        if os.path.exists(root):
            say(f"warning: cannot remove {root}")


def assignment(text):
    name, equals, value = text.partition("=")
    if not name or not equals:
        raise argparse.ArgumentTypeError(f"expected NAME=VALUE, got {text!r}")
    return name, value


def main():
    parser = argparse.ArgumentParser(prog="isolate.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("offline")
    runtime = modes.add_parser("run")
    runtime.add_argument("--data", metavar="DIR")
    runtime.add_argument("--lib", metavar="FILE", action="append", default=[])
    runtime.add_argument("--env", metavar="NAME=VALUE", type=assignment, action="append", default=[])
    arguments = sys.argv[1:]
    split = arguments.index("--") if "--" in arguments else len(arguments)
    options = parser.parse_args(arguments[:split])
    command = arguments[split + 1:]
    if not command:
        parser.error("expected: -- PROGRAM [ARG...]")
    try:
        if os.uname().machine != "x86_64":
            raise OSError("only x86-64 Linux is supported")
        if options.mode == "run":
            return run(options, command)
        close_inherited()
        enter_namespaces()
        return execute(command, received_environment())
    except OSError as error:
        say(error)
        return SETUP_FAILED


sys.exit(main())
