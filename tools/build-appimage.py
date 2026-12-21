#!/usr/bin/env python3
"""Build a sharun AppDir and append it to a pinned uruntime."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--dns-capture", type=Path, required=True)
    parser.add_argument("--dns-attribution", type=Path, required=True)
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
    shutil.copy2(args.dns_capture, helperdir / "netactview-dns-capture")
    (helperdir / "netactview-dns-capture").chmod(0o755)
    shutil.copy2(args.dns_attribution, helperdir / "netactview-dns-attribution")
    (helperdir / "netactview-dns-attribution").chmod(0o755)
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
    for required in ("platforms/libqwayland-generic.so", "platforms/libqxcb.so"):
        if not (plugin_root / required).is_file():
            raise RuntimeError(f"Required Qt plugin missing: {plugin_root / required}")
    binaries = [args.binary.resolve()]
    for name in plugin_dirs:
        source = plugin_root / name
        if source.is_dir():
            destination = libdir / "qt6/plugins" / name
            shutil.copytree(source, destination, symlinks=False)
            binaries.extend(path for path in source.rglob("*.so") if path.is_file())

    libraries = {}
    lddtree = Path("/usr/bin/lddtree")
    if not lddtree.is_file():
        raise RuntimeError("lddtree not found")
    with lddtree.open("rb") as scanner:
        shebang = scanner.readline()
    scanner_command = ["/usr/bin/python3", str(lddtree)] if b"python" in shebang else [str(lddtree)]
    for binary in binaries:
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
    for name in ("libnss_dns.so.2", "libnss_files.so.2"):
        matches = list(Path("/lib").glob(f"*/{name}"))
        if matches and not (libdir / name).exists():
            shutil.copy2(matches[0].resolve(strict=True), libdir / name)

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
