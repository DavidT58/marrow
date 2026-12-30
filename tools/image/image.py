#!/usr/bin/env python3
"""Assemble the OCI images of a Linux bundle: no daemon, no root, no registry.

    python3 tools/image/image.py fetch                  # network: the packages of pins.sha256
    python3 tools/image/image.py build [BUNDLE.tar.gz]  # offline: after fetch and `bundle.py build`

`build` takes the one archive in .build/bundle by default, checks it against its SHA256SUMS and
writes .build/image/:

    oci/                                 OCI image layout: VERSION-cardano and VERSION-dingo
    marrow-VERSION-linux-amd64-oci.tar   the same layout in one file
    images.json                          digests of the manifests, configs and layers, and the inputs
    SHA256SUMS                           of images.json and the .tar

Both images share three layers: the base system (glibc, the GCC runtime, busybox, the curl probe),
the bundle at /opt/marrow, and the network files at the paths of the reference images. A fourth
layer gives each image its users, entry names and mount points. Marrow takes the mode from the
entry name. The same inputs give the same bytes with the same zlib.

Needs the toolchain environment ($MARROW_CACHE/env), dpkg-deb and readelf. Linux x86-64 only.
Python stdlib only.
"""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/release"))
import bundle  # noqa: E402  the bundle tool: its cache, and the libraries it leaves to the system

Failure = bundle.pins.Failure
HERE = Path(__file__).resolve().parent
PINS = HERE / "pins.sha256"
PLATFORM = {"architecture": "amd64", "os": "linux"}
PREFIX = "opt/marrow"
MARROW = f"/{PREFIX}/bin/marrow"
LIBDIR = "usr/lib/x86_64-linux-gnu"
SEARCH_PATH = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SECOND = 1_000_000_000
# The HEALTHCHECK of the Dingo 0.103.3 image, byte for byte. It asks for liveness, not readiness.
DINGO_HEALTHCHECK = {
    "Test": ["CMD-SHELL", 'health_port="${DINGO_HEALTH_PORT:-12799}";   [ "$health_port" = "0" ] && exit 0;   '
                          'wget -qO/dev/null "http://127.0.0.1:$health_port/health" || exit 1'],
    "Interval": 30 * SECOND, "Timeout": 5 * SECOND, "StartPeriod": 60 * SECOND, "Retries": 3,
}


class Layer:
    """One file tree of an image layer: path -> (tar type, mode, uid and gid, content)."""

    def __init__(self):
        self.entries = {}

    def add(self, path, kind, mode, owner, content):
        for parent in list(PurePosixPath(path).parents)[:-1]:
            self.entries.setdefault(str(parent), (tarfile.DIRTYPE, 0o755, 0, b""))
        self.entries[path] = (kind, mode, owner, content)

    def dir(self, path, mode=0o755, owner=0):
        self.add(path, tarfile.DIRTYPE, mode, owner, b"")

    def file(self, path, data, mode=0o644):
        self.add(path, tarfile.REGTYPE, mode, 0, data)

    def copy(self, source, path, mode=0o644):
        self.file(path, source.read_bytes(), mode)

    def link(self, path, target):
        self.add(path, tarfile.SYMTYPE, 0o777, 0, target.encode())

    def pack(self):
        """(gzip of the tar, SHA-256 of the tar): sorted, with fixed owners and times."""
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for path, (kind, mode, owner, content) in sorted(self.entries.items()):
                info = tarfile.TarInfo(path)
                info.type, info.mode, info.uid, info.gid = kind, mode, owner, owner
                if kind == tarfile.SYMTYPE:
                    info.linkname = content.decode()
                    content = b""
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content) if kind == tarfile.REGTYPE else None)
        plain = raw.getvalue()
        return gzip.compress(plain, compresslevel=9, mtime=0), hashlib.sha256(plain).hexdigest()


def package_pins():
    """(SHA-256, URL, package) of every line of pins.sha256."""
    lines = (line.split() for line in PINS.read_text().splitlines() if line and not line.startswith("#"))
    return [(expected, url, url.rsplit("/", 1)[1].split("_")[0]) for expected, url in lines]


def unpacked():
    """The extracted packages of this pins.sha256."""
    return bundle.directory("MARROW_CACHE") / "release" / f"image-{bundle.digest(PINS)}"


def fetch():
    downloads = bundle.downloads()
    downloads.mkdir(parents=True, exist_ok=True)
    for expected, url, _ in package_pins():
        file = downloads / expected
        if file.is_file() and bundle.digest(file) == expected:
            continue
        partial = file.with_name(f"{expected}.part")
        with urllib.request.urlopen(url, timeout=300) as response, partial.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        if bundle.digest(partial) != expected:
            partial.unlink()
            raise Failure(f"{url}: the download is not the pinned bytes")
        partial.replace(file)
        print(f"fetched {url.rsplit('/', 1)[1]}")
    target = unpacked()
    if not target.is_dir():
        stage = Path(tempfile.mkdtemp(prefix="stage.", dir=target.parent))
        for expected, _, package in package_pins():
            bundle.run("dpkg-deb", "-x", downloads / expected, stage / package)
            (stage / f"{package}.control").write_text(bundle.run("dpkg-deb", "-f", downloads / expected))
        stage.replace(target)
    print(f"packages in {target}")


def read_bundle(archive):
    """The files of the bundle archive, checked against its SHA256SUMS: path -> (mode, bytes)."""
    files, tops = {}, set()
    with tarfile.open(archive) as tar:
        for member in tar:
            top, _, path = member.name.partition("/")
            tops.add(top)
            if member.isdir():
                continue
            if not member.isreg() or not path or ".." in PurePosixPath(path).parts:
                raise Failure(f"{archive}: unexpected entry {member.name}")
            files[path] = (member.mode & 0o777, tar.extractfile(member).read())
    if len(tops) != 1 or "SHA256SUMS" not in files:
        raise Failure(f"{archive} is not a Marrow bundle")
    listed = dict(reversed(line.split("  ", 1)) for line in files["SHA256SUMS"][1].decode().splitlines())
    if listed != {path: hashlib.sha256(data).hexdigest() for path, (_, data) in files.items() if path != "SHA256SUMS"}:
        raise Failure(f"{archive}: SHA256SUMS does not describe the files")
    return files


def symbol_versions(library):
    """The symbol versions that a shared library defines."""
    defined = bundle.run("readelf", "-VW", library).partition("Version definition section")[2]
    return set(re.findall(r"Name: (\S+)", defined.partition("Version needs section")[0]))


def check_runtime(requires, packages):
    """The base layer has each system library and symbol version that the bundle needs."""
    if missing := set(requires["system_libraries"]) - bundle.SYSTEM:
        raise Failure(f"the bundle needs system libraries that the image lacks: {sorted(missing)}")
    for library, version in (("libc.so.6", f"GLIBC_{requires['glibc']}"),
                             ("libstdc++.so.6", f"GLIBCXX_{requires['glibcxx']}")):
        package = "libc6" if library == "libc.so.6" else "libstdc++6"
        if version not in symbol_versions(packages / package / LIBDIR / library):
            raise Failure(f"the pinned {package} has no {version}, which the bundle needs")


def notices(layer, packages):
    """The license texts and package records, where Debian tools and image scanners read them."""
    rows = ["The base layer of the Marrow images: files of these Ubuntu 24.04 packages, unchanged.", ""]
    referenced = set()
    for _, url, package in package_pins():
        control = (packages / f"{package}.control").read_text()
        layer.file(f"var/lib/dpkg/status.d/{package}", control.encode())
        doc = packages / package / "usr/share/doc" / package
        if doc.is_symlink():
            layer.link(f"usr/share/doc/{package}", os.readlink(doc))
        else:
            layer.copy(doc / "copyright", f"usr/share/doc/{package}/copyright")
            referenced.update(re.findall(r"/usr/share/common-licenses/([A-Za-z0-9.+-]*[A-Za-z0-9+])",
                                         (doc / "copyright").read_text(errors="replace")))
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line and line[0] != " ")
        source = fields.get("Source", package).split()[0]
        rows.append(f"{package} {fields['Version']}\n    source: https://launchpad.net/ubuntu/+source/{source}/"
                    f"{fields['Version']}\n    package: {url}")
    licenses = packages / "base-files/usr/share/common-licenses"
    for name in sorted(referenced):
        path = licenses / name
        if path.is_symlink():
            layer.link(f"usr/share/common-licenses/{name}", os.readlink(path))
            name = os.readlink(path)
        layer.copy(licenses / name, f"usr/share/common-licenses/{name}")
    layer.file("usr/share/doc/marrow-image/NOTICES", ("\n".join(rows) + "\n").encode())


def base_layer(packages):
    layer = Layer()
    for name in ("bin", "lib", "lib64", "sbin"):
        layer.link(name, f"usr/{name}")
    for name, mode in (("dev", 0o755), ("etc", 0o755), ("proc", 0o555), ("sys", 0o555), ("root", 0o700),
                       ("tmp", 0o1777), ("usr/sbin", 0o755), ("usr/local/bin", 0o755)):
        layer.dir(name, mode)

    libc = packages / "libc6" / LIBDIR
    layer.copy(libc / "ld-linux-x86-64.so.2", f"{LIBDIR}/ld-linux-x86-64.so.2", 0o755)
    layer.link("usr/lib64/ld-linux-x86-64.so.2", "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
    for name in ("libc.so.6", "libm.so.6"):
        layer.copy(libc / name, f"{LIBDIR}/{name}")
    layer.copy(packages / "libgcc-s1" / LIBDIR / "libgcc_s.so.1", f"{LIBDIR}/libgcc_s.so.1")
    cxx = packages / "libstdc++6" / LIBDIR
    real = os.readlink(cxx / "libstdc++.so.6")
    layer.link(f"{LIBDIR}/libstdc++.so.6", real)
    layer.copy(cxx / real, f"{LIBDIR}/{real}")

    # One static binary is /bin/sh, which CMD-SHELL health checks run, and the wget of the Dingo image.
    layer.copy(packages / "busybox-static/usr/bin/busybox", "usr/bin/busybox", 0o755)
    for applet in ("sh", "wget"):
        layer.link(f"usr/bin/{applet}", "busybox")
    layer.copy(HERE / "curl.sh", "usr/bin/curl", 0o755)

    layer.file("etc/nsswitch.conf", b"passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n")
    layer.copy(packages / "base-files/usr/lib/os-release", "usr/lib/os-release")
    layer.link("etc/os-release", "../usr/lib/os-release")
    notices(layer, packages)
    return layer


def bundle_layer(files):
    layer = Layer()
    for path, (mode, data) in files.items():
        layer.file(f"{PREFIX}/{path}", data, mode)
    return layer


def reference_layer(files):
    """The Cardano network files at the paths that both reference images use as defaults."""
    layer = Layer()
    for network in ("mainnet", "preprod"):
        prefix = f"share/marrow/profiles/cardano-{network}/"
        found = {path.removeprefix(prefix): data for path, (_, data) in files.items() if path.startswith(prefix)}
        if not {"config.json", "topology.json"} <= found.keys():
            raise Failure(f"the bundle has no cardano-{network} profile")
        for name, data in found.items():
            layer.file(f"opt/cardano/config/{network}/{name}", data)
    return layer


def users(layer, extra=()):
    passwd = ["root:x:0:0:root:/root:/bin/sh", "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin"]
    group = ["root:x:0:", "nogroup:x:65534:"]
    for name, ident in extra:
        passwd.append(f"{name}:x:{ident}:{ident}::/nonexistent:/usr/sbin/nologin")
        group.append(f"{name}:x:{ident}:")
    layer.file("etc/passwd", ("\n".join(passwd) + "\n").encode())
    layer.file("etc/group", ("\n".join(group) + "\n").encode())


def entry_script(mode):
    """The entrypoint path of the reference image, for service files that name it."""
    return f'#!/bin/sh\nexec /usr/local/bin/{mode} "$@"\n'.encode()


def cardano_layer():
    """The paths of the cardano-node image, which runs as root."""
    layer = Layer()
    users(layer)
    for name in ("marrow", "marrow-cardano-image", "cardano-node"):
        layer.link(f"usr/local/bin/{name}", MARROW)
    layer.file("usr/local/bin/entrypoint", entry_script("marrow-cardano-image"), 0o755)
    for name in ("data", "ipc", "logs"):
        layer.dir(name)
        layer.link(f"opt/cardano/{name}", f"/{name}")
    for name in ("config", "topology"):
        layer.link(f"opt/cardano/config/mainnet-{name}.json", f"mainnet/{name}.json")
    return layer


def dingo_layer():
    """The paths of the Dingo image, which runs as dingo (1000) and owns its two volumes."""
    layer = Layer()
    users(layer, [("dingo", 1000)])
    for name in ("marrow", "marrow-dingo-image"):
        layer.link(f"usr/local/bin/{name}", MARROW)
    layer.link("usr/bin/dingo", MARROW)
    layer.file("usr/bin/entrypoint.sh", entry_script("marrow-dingo-image"), 0o755)
    layer.dir("data")
    for name in ("data/db", "ipc"):
        layer.dir(name, owner=1000)
    return layer


def image_config(mode, version, bundle_digest):
    """The runtime configuration, after that of the reference image."""
    labels = {"org.opencontainers.image.title": "marrow", "org.opencontainers.image.version": version,
              "org.opencontainers.image.licenses": "Apache-2.0",
              "org.opencontainers.image.description": f"Marrow relay, {mode} mode. Experimental, not for production.",
              "marrow.bundle.sha256": bundle_digest, "marrow.cpu": "x86-64-v3"}
    if mode == "cardano":
        return {"Entrypoint": ["/usr/local/bin/marrow-cardano-image"], "Env": [SEARCH_PATH], "Labels": labels}
    socket = "/ipc/dingo.socket"
    # The Dingo image also sets CARDANO_NETWORK=preview. Marrow's Dingo entry applies that default
    # itself, refuses it, and can then tell it from a network that the operator set.
    env = [SEARCH_PATH, "CARDANO_NODE_BINARY=dingo", "CARDANO_DATABASE_PATH=/data/db",
           f"DINGO_SOCKET_PATH={socket}", f"CARDANO_NODE_SOCKET_PATH={socket}", f"CARDANO_SOCKET_PATH={socket}"]
    return {"User": "dingo", "Entrypoint": ["/usr/local/bin/marrow-dingo-image"], "Cmd": ["serve"], "Env": env,
            "ExposedPorts": {f"{port}/tcp": {} for port in (3001, 3002, 9090, 12798, 12799)},
            "Volumes": {"/data/db": {}, "/ipc": {}}, "Healthcheck": DINGO_HEALTHCHECK, "Labels": labels}


def encode(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def blob(layout, data):
    digest = hashlib.sha256(data).hexdigest()
    (layout / "blobs/sha256" / digest).write_bytes(data)
    return {"digest": f"sha256:{digest}", "size": len(data)}


def write_layer(layout, title, layer):
    data, diff_id = layer.pack()
    return {"title": title, "diff_id": f"sha256:{diff_id}"} | blob(layout, data)


def write_layout(layout, files, packages, version, bundle_digest):
    """The image layout in `layout`; the digests of both images."""
    (layout / "blobs/sha256").mkdir(parents=True)
    shared = [write_layer(layout, "base system", base_layer(packages)),
              write_layer(layout, "Marrow bundle", bundle_layer(files)),
              write_layer(layout, "reference network files", reference_layer(files))]
    index, images = [], {}
    for mode, own in (("cardano", cardano_layer()), ("dingo", dingo_layer())):
        layers = shared + [write_layer(layout, f"{mode} mode", own)]
        config = blob(layout, encode(PLATFORM | {
            "config": image_config(mode, version, bundle_digest),
            "rootfs": {"type": "layers", "diff_ids": [layer["diff_id"] for layer in layers]},
            "history": [{"created_by": f"tools/image/image.py: {layer['title']}"} for layer in layers]}))
        manifest_type = "application/vnd.oci.image.manifest.v1+json"
        manifest = blob(layout, encode({
            "schemaVersion": 2, "mediaType": manifest_type,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json"} | config,
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": layer["digest"], "size": layer["size"]} for layer in layers]}))
        ref = f"{version}-{mode}"
        index.append({"mediaType": manifest_type, "platform": PLATFORM,
                      "annotations": {"org.opencontainers.image.ref.name": ref}} | manifest)
        images[mode] = {"ref": ref, "manifest": manifest["digest"], "config": config["digest"], "layers": layers}
    (layout / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
    (layout / "index.json").write_bytes(encode({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": index}))
    return images


def archive_layout(layout, target):
    """A tar of the layout with fixed owners, times and modes."""
    with tarfile.open(target, "w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(layout.rglob("*")):
            info = tar.gettarinfo(path, arcname=path.relative_to(layout).as_posix())
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.isdir() else 0o644
            if info.isreg():
                with path.open("rb") as stream:
                    tar.addfile(info, stream)
            else:
                tar.addfile(info)


def build(archive):
    packages = unpacked()
    if not packages.is_dir():
        raise Failure("run image.py fetch first")
    if archive is None:
        found = sorted((ROOT / ".build/bundle").glob("*.tar.gz"))
        if len(found) != 1:
            raise Failure(".build/bundle does not hold one archive: name the bundle")
        [archive] = found
    files = read_bundle(archive)
    info = json.loads(files["share/marrow/bundle.json"][1])
    if (info["name"], info["platform"]) != ("marrow", bundle.PLATFORM):
        raise Failure(f"{archive} is not a {bundle.PLATFORM} bundle of Marrow")
    check_runtime(info["requires"], packages)
    version, bundle_digest = info["version"], bundle.digest(archive)

    output = ROOT / ".build/image"
    shutil.rmtree(output, ignore_errors=True)  # only this script writes there
    images = write_layout(output / "oci", files, packages, version, bundle_digest)
    packed = output / f"marrow-{version}-linux-amd64-oci.tar"
    archive_layout(output / "oci", packed)
    (output / "images.json").write_text(json.dumps(
        {"version": version, "platform": "linux/amd64", "bundle": {"file": archive.name, "sha256": bundle_digest},
         "pins_sha256": bundle.digest(PINS), "images": images}, indent=2) + "\n")
    (output / "SHA256SUMS").write_text("".join(
        f"{bundle.digest(output / name)}  {name}\n" for name in ("images.json", packed.name)))
    for image in images.values():
        print(f"{image['ref']}: manifest {image['manifest']}, {sum(layer['size'] for layer in image['layers'])} bytes")
    print(f"{packed.relative_to(ROOT)}: {packed.stat().st_size} bytes, sha256 {bundle.digest(packed)}")


def main():
    args = sys.argv[1:]
    try:
        if args == ["fetch"]:
            fetch()
        elif args[:1] == ["build"] and len(args) <= 2:
            build(Path(args[1]).resolve() if len(args) == 2 else None)
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Failure as failure:
        print(f"image: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
