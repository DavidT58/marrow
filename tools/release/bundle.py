#!/usr/bin/env python3
"""Assemble a relocatable Linux x86-64-v3 Marrow bundle under .build/bundle. It is not a release.

    python3 tools/release/bundle.py fetch   # network: the files of pins.sha256, into $MARROW_CACHE/release
    python3 tools/release/bundle.py build   # offline: after `make build` and `bash scripts/profiles.sh fetch`

Layout: bin/marrow; lib/ with every shared library outside glibc and the GCC runtime;
share/marrow/ with manifest.json, profiles/ and bundle.json, which also names the source commit
and whether the tree was clean; share/licenses/; SHA256SUMS.
The archive next to the directory is reproducible from the same inputs.

Needs the toolchain environment ($MARROW_CACHE/env), readelf and dpkg-deb. Linux x86-64 only.
Python stdlib only.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "fixtures/profiles"))
import pins  # noqa: E402  the reviewed pins of the network files

PINS = Path(__file__).resolve().with_name("pins.sha256")
PLATFORM = "linux-x86_64-v3"
# glibc and the GCC runtime stay the host's. The bundle carries every other library.
SYSTEM = {"libc.so.6", "libm.so.6", "libgcc_s.so.1", "libstdc++.so.6", "ld-linux-x86-64.so.2"}
# Opened with dlopen, so no DT_NEEDED entry names it.
PLUGINS = {"libmarrow_plutus_go.so"}
# The files find lib/ from their own location. DT_RPATH, unlike DT_RUNPATH, also serves the
# dependencies of the libraries and wins over LD_LIBRARY_PATH.
RPATHS = {"bin/marrow": "$ORIGIN/../lib", "lib/libmarrow_plutus.so": "$ORIGIN"}
NOTICE_NAMES = ("LICEN", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT")


def run(*argv, **options):
    argv = [str(arg) for arg in argv]
    return subprocess.run(argv, check=True, capture_output=True, text=True, **options).stdout


def directory(variable):
    value = os.environ.get(variable)
    if not value:
        raise pins.Failure(f"{variable} is not set: source $MARROW_CACHE/env")
    return Path(value)


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pinned_files():
    """(SHA-256, URL) of every file in pins.sha256."""
    return [line.split() for line in PINS.read_text().splitlines() if line and not line.startswith("#")]


def downloads():
    return directory("MARROW_CACHE") / "release/downloads"


def unpacked():
    """The extracted packages of this pins.sha256."""
    return directory("MARROW_CACHE") / "release" / digest(PINS)


def download(expected, url):
    """The file of one pin in downloads(), checked by its SHA-256. A busy server is asked again."""
    file = downloads() / expected
    if file.is_file() and digest(file) == expected:
        return
    partial = file.with_name(f"{expected}.part")
    for attempt in range(1, 6):
        try:
            with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as stream:
                shutil.copyfileobj(response, stream)
            break
        except OSError as error:  # a busy or slow server; a missing file is not asked again
            if attempt == 5 or getattr(error, "code", 503) not in (429, 500, 502, 503, 504):
                raise
            time.sleep(15 * attempt)
    if digest(partial) != expected:
        partial.unlink()
        raise pins.Failure(f"{url}: the download is not the pinned bytes")
    partial.replace(file)
    print(f"fetched {url.rsplit('/', 1)[1]}")


def fetch():
    downloads().mkdir(parents=True, exist_ok=True)
    for expected, url in pinned_files():
        download(expected, url)
    if not unpacked().is_dir():
        stage = Path(tempfile.mkdtemp(prefix="stage.", dir=unpacked().parent))
        for expected, url in pinned_files():
            if url.endswith(".deb"):
                run("dpkg-deb", "-x", downloads() / expected, stage)
        stage.replace(unpacked())
    print(f"packages in {unpacked()}")


def copy(source, target, mode=0o644):
    if not source.is_file():
        raise pins.Failure(f"{source} is missing")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(mode)


def install_programs(bundle, packages):
    plutus = ROOT / "pkg/plutus/lib"
    rocksdb = directory("MARROW_TOOLCHAIN") / "usr/lib/x86_64-linux-gnu"
    ubuntu = packages / "usr/lib/x86_64-linux-gnu"
    libraries = {
        "libmarrow_plutus.so": plutus, "libmarrow_plutus_go.so": plutus,
        "librocksdb.so.8.9": rocksdb, "libsnappy.so.1": rocksdb, "libgflags.so.2.2": rocksdb,
        "libz.so.1": ubuntu, "libbz2.so.1.0": ubuntu, "liblz4.so.1": ubuntu, "libzstd.so.1": ubuntu,
    }
    copy(ROOT / ".build/bin/marrow", bundle / "bin/marrow", 0o755)
    for name, source in libraries.items():
        copy(source / name, bundle / "lib" / name)
    for file, rpath in RPATHS.items():
        run(packages / "usr/bin/patchelf", "--force-rpath", "--set-rpath", rpath, bundle / file)


def check_linkage(bundle):
    """Every DT_NEEDED is bundled or part of glibc or GCC, and every bundled library is used.

    Returns the newest GLIBC and GLIBCXX version that any file needs, and the system libraries.
    """
    floor, system, used = {}, set(), set()
    for path in [bundle / "bin/marrow", *sorted((bundle / "lib").iterdir())]:
        file = path.relative_to(bundle).as_posix()
        dynamic = run("readelf", "-dW", path)
        search = re.findall(r"\((RPATH|RUNPATH)\).*\[(.*)\]", dynamic)
        expected = [("RPATH", RPATHS[file])] if file in RPATHS else []
        if search != expected:
            raise pins.Failure(f"{file}: search paths {search}, want {expected}")
        for soname in re.findall(r"\(SONAME\).*\[(.*)\]", dynamic):
            if soname != path.name:
                raise pins.Failure(f"{file} is named for another soname, {soname}")
        for name in re.findall(r"\(NEEDED\).*\[(.*)\]", dynamic):
            if name in SYSTEM:
                system.add(name)
            elif (bundle / "lib" / name).is_file():
                used.add(name)
            else:
                raise pins.Failure(f"{file} needs {name}: neither bundled nor part of glibc or GCC")
        for family, version in re.findall(r"Name: (GLIBC|GLIBCXX)_([0-9.]+)\s+Flags:", run("readelf", "-VW", path)):
            floor[family] = max(floor.get(family, ()), tuple(map(int, version.split("."))))
    unused = {path.name for path in (bundle / "lib").iterdir()} - used - PLUGINS
    if unused:
        raise pins.Failure(f"bundled but never needed: {sorted(unused)}")
    return {family: ".".join(map(str, version)) for family, version in floor.items()}, sorted(system)


def install_profiles(bundle):
    share = bundle / "share/marrow"
    manifest = pins.load_manifest()
    copy(pins.MANIFEST, share / "manifest.json")
    for entry in manifest["profiles"]:
        for pin in pins.artifacts(entry):
            source = pins.cache_root() / entry["name"] / pin["path"]
            if not pins.pinned(source, pin):
                raise pins.Failure(f"{source} is missing or changed: run bash scripts/profiles.sh fetch")
            copy(source, share / "profiles" / entry["name"] / pin["path"])
    return manifest


def rust_crates():
    """Packages linked into libmarrow_headers: normal dependencies, without build-time macros."""
    # The Cargo folder of scripts/clean-env.sh and, at /, no configuration file of the builder.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("CARGO_", "RUST"))}
    env["CARGO_HOME"] = str(directory("MARROW_CACHE") / "cargo")
    metadata = json.loads(run("cargo", "metadata", "--offline", "--locked", "--format-version", "1",
                              "--filter-platform", "x86_64-unknown-linux-gnu",
                              "--manifest-path", ROOT / "native/headers/Cargo.toml", cwd="/", env=env))
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    seen, todo = set(), [metadata["resolve"]["root"]]
    while todo:
        for dependency in nodes[todo.pop()]["deps"]:
            ident = dependency["pkg"]
            macro = any("proc-macro" in target["kind"] for target in packages[ident]["targets"])
            if ident not in seen and not macro and any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                seen.add(ident)
                todo.append(ident)
    return sorted((packages[ident] for ident in seen), key=lambda package: (package["name"], package["version"]))


def libsodium_license(target):
    """Copy the license out of the archive that scripts/headers.sh pins and builds."""
    script = (ROOT / "scripts/headers.sh").read_text()
    revision = re.search(r"^readonly sodium_rev=(\w+)$", script, re.M)[1]
    expected = re.search(r"^readonly sodium_sha256=(\w+)$", script, re.M)[1]
    archive = directory("MARROW_CACHE") / f"headers/libsodium-{revision}.tar.gz"
    if not archive.is_file() or digest(archive) != expected:
        raise pins.Failure(f"{archive} is missing or changed: run bash scripts/headers.sh fetch")
    with tarfile.open(archive) as tar:
        member = next(member for member in tar if member.name.split("/")[1:] == ["LICENSE"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(tar.extractfile(member).read())
    return revision


def package_url(package):
    """The pinned URL of an Ubuntu package, in the toolchain pins or in pins.sha256."""
    urls = [url for _, url in pinned_files()] + (ROOT / "tools/linux-amd64.sha256").read_text().split()
    return next(url for url in urls if url.rsplit("/", 1)[-1].startswith(f"{package}_"))


def install_notices(bundle, version, manifest, packages):
    """License texts in share/licenses/<component>/, and the index share/licenses/NOTICES."""
    toolchain = directory("MARROW_TOOLCHAIN")
    root = bundle / "share/licenses"
    rows = []

    def add(component, license, source, *files):
        for file in files:
            copy(file, root / component / file.name)
        rows.append((component, license, source))

    add("marrow", "Apache-2.0", "this repository", ROOT / "LICENSE")
    rows.append(("ogmios-texts", "MPL-2.0",
                 "the message texts in pkg/ogtexts/texts.blood of this repository, copied from "
                 "https://github.com/CardanoSolutions/ogmios at b3a830a1bf2fbfd0ce1fd0fb238aee2d73d7cdbe. "
                 "The license text is common-licenses/MPL-2.0."))
    add("blood", "MIT", "https://github.com/anomalyco/blood: compiler runtime, std and cbor",
        *(toolchain / "blood" / name for name in ("LICENSE", "THIRD-PARTY-NOTICES.md", "UNICODE-LICENSE.txt")))

    modules = ROOT / "pkg/plutus/lib/licenses"
    for file in modules.rglob("*"):
        if file.is_file():
            copy(file, root / "plutus-go" / file.relative_to(modules))
    rows.append(("plutus-go", "one per module",
                 "native/plutus: the Plutus evaluator, Go, its modules (plutigo with "
                 "native/plutus/plutigo.patch, blst) and libsecp256k1. The Blockfrost cost model "
                 "parameter names also use github.com/blinklabs-io/plutigo (Apache-2.0)."))

    rust = Path(run("rustc", "--print", "sysroot").strip()) / "share/doc/rust"
    add("rust-std", "MIT OR Apache-2.0", f"Rust {run('rustc', '--version').split()[1]} standard library",
        rust / "COPYRIGHT-library.html",
        *(rust / f"licenses/{name}.txt" for name in ("Apache-2.0", "MIT", "LLVM-exception", "Unicode-3.0")))
    for package in rust_crates():
        source = Path(package["manifest_path"]).parent
        files = sorted(file for file in source.iterdir()
                       if file.is_file() and file.name.upper().startswith(NOTICE_NAMES))
        if not files:
            raise pins.Failure(f"crate {package['name']} {package['version']} has no license file")
        add(f"rust/{package['name']}-{package['version']}", package["license"],
            package["repository"] or "https://crates.io", *files)
    revision = libsodium_license(root / "libsodium/LICENSE")
    rows.append(("libsodium", "ISC", f"https://github.com/IntersectMBO/libsodium at {revision}"))

    for component, package, license, prefix in (
            ("rocksdb", "librocksdb8.9", "Apache-2.0 (or GPL-2.0), parts BSD-3-Clause", toolchain),
            ("snappy", "libsnappy1v5", "BSD-3-Clause", toolchain),
            ("gflags", "libgflags2.2", "BSD-3-Clause", toolchain),
            ("zlib", "zlib1g", "Zlib", packages),
            ("bzip2", "libbz2-1.0", "bzip2-1.0.6", packages),
            ("lz4", "liblz4-1", "BSD-2-Clause", packages),
            ("zstd", "libzstd1", "BSD-3-Clause (or GPL-2.0)", packages)):
        add(component, license, package_url(package), prefix / "usr/share/doc" / package / "copyright")

    # The network files, with the attribution notice that their source repository carries.
    playground = next(entry["source"] for entry in manifest["profiles"]
                      if entry["source"]["repository"].endswith("/cardano-playground"))
    notice = f"/cardano-playground/{playground['commit']}/NOTICE"
    pin = next((expected for expected, url in pinned_files() if url.endswith(notice)), None)
    if pin is None:
        raise pins.Failure(f"pins.sha256 does not pin the NOTICE of cardano-playground {playground['commit']}")
    copy(downloads() / pin, root / "cardano-playground/NOTICE")
    for entry in manifest["profiles"]:
        source = entry["source"]
        rows.append((f"profile {entry['name']}", source["license"],
                     f"{source['repository']} at {source['commit']}, {source['directory']}"))

    referenced = {"Apache-2.0", "MPL-2.0"}
    for file in root.rglob("copyright"):
        referenced.update(re.findall(r"/usr/share/common-licenses/([A-Za-z0-9.+-]*[A-Za-z0-9+])",
                                     file.read_text(errors="replace")))
    for name in sorted(referenced):
        copy(packages / "usr/share/common-licenses" / name, root / "common-licenses" / name)

    lines = [f"Marrow {version}, {PLATFORM} bundle. Not a release.", "",
             "Each component has its license texts in the directory of its name next to this file.",
             "The license texts that Debian copyright files refer to are in common-licenses/.",
             "The network files in share/marrow/profiles/ are listed as profiles. Their license text is",
             "common-licenses/Apache-2.0. glibc, libgcc and libstdc++ are not part of this bundle.", ""]
    lines += [f"{component}\n    license: {license}\n    source: {source}" for component, license, source in rows]
    (root / "NOTICES").write_text("\n".join(lines) + "\n")


def archive(bundle):
    """A gzip tar of the bundle directory with fixed owners, times and modes."""
    target = bundle.with_name(f"{bundle.name}.tar.gz")
    with target.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed, \
            tarfile.open(fileobj=packed, mode="w") as tar:
        for path in [bundle, *sorted(bundle.rglob("*"))]:
            info = tar.gettarinfo(path, arcname=path.relative_to(bundle.parent).as_posix())
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.isdir() or path == bundle / "bin/marrow" else 0o644
            if info.isreg():
                with path.open("rb") as stream:
                    tar.addfile(info, stream)
            else:
                tar.addfile(info)
    return target


def source():
    """The commit of this checkout and whether its files differ from it. "unknown" outside one."""
    def git(*args):
        # Nothing of the user's Git settings decides which files count.
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        return run("git", "--no-optional-locks", "-c", f"core.excludesFile={os.devnull}", "-C", ROOT, *args,
                   env=env).strip()

    try:
        if Path(git("rev-parse", "--show-toplevel")).resolve() == ROOT:  # not a checkout around an archive
            commit = git("rev-parse", "--verify", "HEAD")
            changed = git("status", "--porcelain", "--untracked-files=normal")
            return {"commit": commit, "tree": "modified" if changed else "clean"}
    except (OSError, subprocess.CalledProcessError):
        pass  # no Git, or no repository
    return {"commit": "unknown", "tree": "unknown"}


def build():
    packages = unpacked()
    if not packages.is_dir():
        raise pins.Failure("run bundle.py fetch first")
    output = ROOT / ".build/bundle"
    shutil.rmtree(output, ignore_errors=True)  # only this script writes there
    stage = output / "stage"
    install_programs(stage, packages)
    floor, system = check_linkage(stage)
    version = re.match(r"marrow (\S+)\n", run(stage / "bin/marrow", "--version", env={}))[1]
    manifest = install_profiles(stage)
    install_notices(stage, version, manifest, packages)
    requires = {"cpu": "x86-64-v3", "glibc": floor["GLIBC"], "glibcxx": floor["GLIBCXX"],
                "system_libraries": system}
    (stage / "share/marrow/bundle.json").write_text(json.dumps(
        {"name": "marrow", "version": version, "platform": PLATFORM, "source": source(), "requires": requires,
         "profiles": [entry["name"] for entry in manifest["profiles"]]}, indent=2) + "\n")
    bundle = stage.rename(output / f"marrow-{version}-{PLATFORM}")
    sums = [f"{digest(path)}  {path.relative_to(bundle).as_posix()}\n"
            for path in sorted(bundle.rglob("*")) if path.is_file()]
    (bundle / "SHA256SUMS").write_text("".join(sums))
    package = archive(bundle)
    print(f"{package.relative_to(ROOT)}: {package.stat().st_size} bytes, sha256 {digest(package)}")
    print(f"needs x86-64-v3, glibc {floor['GLIBC']}, GLIBCXX {floor['GLIBCXX']}, {' '.join(system)}")


def main():
    command = {("fetch",): fetch, ("build",): build}.get(tuple(sys.argv[1:]))
    if command is None:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        command()
    except pins.Failure as failure:
        print(f"bundle: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
