#!/usr/bin/env python3
"""Build a sharun AppDir and append it to a pinned uruntime."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess


# Static archives linked into the helpers (see CMakeLists.txt and pkg-config --static libbpf).
STATIC_ARCHIVES = ("libbpf.a", "libelf.a", "libzstd.a", "libz.a", "libc.a", "libstdc++.a", "libgcc.a")


def debian_package(path):
    """Return the Debian package owning path, also trying the merged-/usr spelling."""
    candidates = [str(path)]
    text = str(path)
    if text.startswith("/lib/"):
        candidates.append("/usr" + text)
    elif text.startswith("/usr/lib/"):
        candidates.append(text[len("/usr"):])
    for candidate in candidates:
        result = subprocess.run(["dpkg-query", "-S", candidate], capture_output=True, text=True)
        if result.returncode == 0:
            return result.stdout.split(":", 1)[0].split(",", 1)[0].strip()
    raise RuntimeError(f"Cannot determine the package that provides {path} for licence collection")


def collect_licenses(root, build_dir, appdir, libraries):
    """Ship the licences of all bundled or statically linked third-party code."""
    licenses = appdir / "licenses"
    licenses.mkdir()
    index = ["Third-party licences bundled with NetactView", "",
             "NetactView: GPL-2.0-or-later (COPYING)"]
    own = {
        "nethogs": (root / "third_party/nethogs/COPYING",
                    "NetHogs library sources (netactview-bandwidth): GPL-2.0"),
        "libpcap": (build_dir / "libpcap/LICENSE",
                    "libpcap, statically linked (netactview-bandwidth): BSD-3-Clause"),
        "sharun": (root / "third_party/licenses/sharun/LICENSE", "sharun launcher: MIT"),
        "uruntime": (root / "third_party/licenses/uruntime/LICENSE", "uruntime AppImage runtime: MIT"),
    }
    for name, (source, description) in own.items():
        if not source.is_file():
            raise RuntimeError(f"Licence file missing: {source}")
        (licenses / name).mkdir()
        shutil.copy2(source, licenses / name / source.name)
        index.append(f"{description} ({name}/{source.name})")
    if not shutil.which("dpkg-query"):
        raise RuntimeError("dpkg-query is required to collect licences of bundled system libraries")
    packages = {debian_package(path) for path in libraries}
    compiler = shutil.which("cc") or shutil.which("gcc")
    if not compiler:
        raise RuntimeError("A C compiler is required to locate static archives for licence collection")
    for archive in STATIC_ARCHIVES:
        located = subprocess.check_output([compiler, f"-print-file-name={archive}"], text=True).strip()
        if not Path(located).is_absolute():
            raise RuntimeError(f"Static archive not found: {archive}")
        packages.add(debian_package(Path(located).resolve(strict=True)))
    index += ["", "Debian copyright files for bundled and statically linked system libraries:"]
    for package in sorted(packages):
        source = Path("/usr/share/doc") / package / "copyright"
        if not source.is_file():
            raise RuntimeError(f"Copyright file missing for package {package}: {source}")
        destination = licenses / "debian" / package
        destination.mkdir(parents=True)
        shutil.copy2(source, destination / "copyright")
        index.append(f"  debian/{package}/copyright")
    (licenses / "README").write_text("\n".join(index) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--dns-history", type=Path, required=True)
    parser.add_argument("--sharun", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version_file = args.binary.resolve().parent / "version.txt"
    version = version_file.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?", version):
        raise ValueError(f"Invalid build version in {version_file}: {version!r}")
    if args.output is None:
        args.output = Path("dist") / f"NetactView-{version}-x86_64.AppImage"
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=False)
    appdir = work / "AppDir"
    libdir = appdir / "shared/lib"
    bindir = appdir / "shared/bin"
    (appdir / "bin").mkdir(parents=True)
    libdir.mkdir(parents=True)
    bindir.mkdir(parents=True)

    shutil.copy2(args.sharun, appdir / "sharun")
    (appdir / "sharun").chmod(0o755)
    os.link(appdir / "sharun", appdir / "AppRun")
    os.link(appdir / "sharun", appdir / "bin/netactview-qt")
    shutil.copy2(args.binary, bindir / "netactview-qt")
    helperdir = appdir / "shared/libexec"
    helperdir.mkdir(parents=True)
    shutil.copy2(args.helper, helperdir / "netactview-helper")
    (helperdir / "netactview-helper").chmod(0o755)
    shutil.copy2(args.dns_history, helperdir / "netactview-dns-history")
    (helperdir / "netactview-dns-history").chmod(0o755)
    (appdir / ".app").write_text("netactview-qt\n", encoding="utf-8")
    (appdir / "VERSION").write_text(version + "\n", encoding="utf-8")
    desktop = (root / "data/netactview-qt.desktop").read_text(encoding="utf-8")
    if desktop.count("[Desktop Entry]\n") != 1 or re.search(r"^X-AppImage-Version=", desktop, re.MULTILINE):
        raise ValueError("Desktop entry must contain one [Desktop Entry] and no X-AppImage-Version")
    desktop = desktop.replace("[Desktop Entry]\n", f"[Desktop Entry]\nX-AppImage-Version={version}\n", 1)
    (appdir / "netactview-qt.desktop").write_text(desktop, encoding="utf-8")
    shutil.copy2(root / "legacy/data/netactview.png", appdir / "netactview-qt.png")
    shutil.copy2(root / "legacy/COPYING", appdir / "COPYING")
    translations = args.binary.resolve().parent / "locale"
    if not translations.is_dir():
        raise RuntimeError(f"Translations missing: {translations}")
    shutil.copytree(translations, appdir / "share/locale")

    qtpaths = shutil.which("qtpaths6") or "/usr/lib/qt6/bin/qtpaths"
    if not Path(qtpaths).is_file():
        raise RuntimeError("Qt 6 qtpaths utility not found")
    plugin_root = Path(subprocess.check_output([qtpaths, "--plugin-dir"], text=True).strip())
    plugin_dirs = ("platforms", "wayland-shell-integration", "wayland-decoration-client",
                   "wayland-graphics-integration-client", "platforminputcontexts",
                   "xcbglintegrations", "imageformats", "tls", "networkinformation",
                   "styles", "iconengines")
    for required in ("platforms/libqwayland-generic.so", "platforms/libqxcb.so",
                     "tls/libqopensslbackend.so"):
        if not (plugin_root / required).is_file():
            raise RuntimeError(f"Required Qt plugin missing: {plugin_root / required}")
    binaries = [args.binary.resolve()]
    for name in plugin_dirs:
        source = plugin_root / name
        if source.is_dir():
            destination = libdir / "qt6/plugins" / name
            shutil.copytree(source, destination, symlinks=False)
            binaries.extend(path for path in source.rglob("*.so") if path.is_file())

    # Qt loads OpenSSL at runtime, so lddtree alone does not find both libraries.
    openssl = {}
    for name in ("libssl.so.3", "libcrypto.so.3"):
        source = plugin_root.parents[1] / name
        if not source.is_file():
            raise RuntimeError(f"OpenSSL library required by Qt TLS is missing: {source}")
        openssl[name] = source.resolve(strict=True)
    libraries = openssl.copy()
    lddtree = Path("/usr/bin/lddtree")
    if not lddtree.is_file():
        raise RuntimeError("lddtree not found")
    with lddtree.open("rb") as scanner:
        shebang = scanner.readline()
    scanner_command = ["/usr/bin/python3", str(lddtree)] if b"python" in shebang else [str(lddtree)]
    for binary in [*binaries, *openssl.values()]:
        output = subprocess.check_output([*scanner_command, "-l", str(binary)], text=True)
        for line in output.splitlines()[1:]:
            path = Path(line)
            if not path.is_absolute() or not path.is_file():
                raise RuntimeError(f"Unresolved dependency of {binary}: {line}")
            resolved = path.resolve(strict=True)
            if path.name in libraries and libraries[path.name] != resolved:
                raise RuntimeError(f"Conflicting library name {path.name}: {libraries[path.name]} and {resolved}")
            libraries[path.name] = resolved
    # Mesa/EGL are host-provided on newer systems and may require Wayland
    # symbols newer than the packaging baseline. Keep the host's Wayland ABI
    # libraries paired with its host graphics stack.
    system_wayland_libraries = {
        "libwayland-client.so.0",
        "libwayland-cursor.so.0",
        "libwayland-egl.so.1",
    }
    for name, source in libraries.items():
        if name in system_wayland_libraries:
            continue
        shutil.copy2(source, libdir / name)
    # These are loaded dynamically rather than through DT_NEEDED.
    nss_sources = []
    for name in ("libnss_dns.so.2", "libnss_files.so.2"):
        matches = list(Path("/lib").glob(f"*/{name}"))
        if matches and not (libdir / name).exists():
            nss_sources.append(matches[0].resolve(strict=True))
            shutil.copy2(nss_sources[-1], libdir / name)

    bundled = [source for name, source in libraries.items() if name not in system_wayland_libraries]
    bundled += binaries[1:]  # Qt plugins
    bundled += nss_sources
    collect_licenses(root, args.binary.resolve().parent, appdir, bundled)

    subprocess.run([str(appdir / "sharun"), "--gen-lib-path"], check=True)
    image = work / "filesystem.squashfs"
    subprocess.run(["mksquashfs", str(appdir), str(image), "-noappend", "-comp", "zstd",
                    "-processors", "2"], check=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as output, args.runtime.open("rb") as runtime, image.open("rb") as filesystem:
        shutil.copyfileobj(runtime, output)
        shutil.copyfileobj(filesystem, output)
    args.output.chmod(0o755)
    print(f"Built {args.output}")


if __name__ == "__main__":
    main()
