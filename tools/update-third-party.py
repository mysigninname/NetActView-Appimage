#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check, apply and validate updates of third-party code listed in third_party/upstream.json.

Subcommands:
  check                 List components with newer upstream versions (JSON on stdout).
  apply NAME VERSION    Update one component in the working tree and write a PR description.
  validate-diff PATCH   Reject update patches that touch files outside the allowed paths.
  fetch-tools DEST      Download and verify the pinned sharun and uruntime executables.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("third_party/upstream.json")
# Update pull requests may only change these paths; workflows and tools are never touched.
ALLOWED_PREFIXES = ("third_party/",)
ALLOWED_FILES = {"CMakeLists.txt", "README.md", "src/mainwindow.cpp"}
VERSION_PATTERN = r"[0-9]+(?:\.[0-9]+){1,3}"
DOWNLOAD_LIMIT = 256 * 1024 * 1024


def version_key(version):
    return tuple(int(part) for part in version.split("."))


def tag_regex(template):
    prefix, _, suffix = template.partition("{version}")
    return re.compile(re.escape(prefix) + f"({VERSION_PATTERN})" + re.escape(suffix) + r"\Z")


def select_latest(tags, template, series=None):
    """Return the highest version among tags matching template (and series, if given)."""
    pattern = tag_regex(template)
    versions = []
    for tag in tags:
        match = pattern.match(tag)
        if not match:
            continue
        version = match.group(1)
        if series and not version.startswith(series + "."):
            continue
        versions.append(version)
    return max(versions, key=version_key) if versions else None


def request(url, accept="application/vnd.github+json"):
    headers = {"Accept": accept, "User-Agent": "netactview-upstream-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)


def github_json(path):
    with request(f"https://api.github.com/{path}") as response:
        return json.load(response)


def remote_tags(repo):
    output = subprocess.check_output(
        ["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repo}.git"], text=True)
    return [line.split("refs/tags/", 1)[1] for line in output.splitlines() if "refs/tags/" in line]


def latest_version(component):
    if component["track"] == "release":
        tag = github_json(f"repos/{component['repo']}/releases/latest")["tag_name"]
        return select_latest([tag], component["tag"])
    return select_latest(remote_tags(component["repo"]), component["tag"], component.get("series"))


def download(url, destination):
    digest = hashlib.sha256()
    size = 0
    with request(url, accept="application/octet-stream") as response, open(destination, "wb") as output:
        while chunk := response.read(1 << 20):
            size += len(chunk)
            if size > DOWNLOAD_LIMIT:
                raise RuntimeError(f"Download exceeds size limit: {url}")
            digest.update(chunk)
            output.write(chunk)
    return digest.hexdigest()


def archive_url(component, version):
    tag = component["tag"].format(version=version)
    return f"https://github.com/{component['repo']}/archive/refs/tags/{tag}.tar.gz"


def asset_url(component, version):
    tag = component["tag"].format(version=version)
    return f"https://github.com/{component['repo']}/releases/download/{tag}/{component['asset']}"


def replace_in_file(root, relative, old, new):
    path = root / relative
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count == 0:
        raise RuntimeError(f"Expected text {old!r} not found in {relative}; update the manifest references")
    path.write_text(text.replace(old, new), encoding="utf-8")
    return count


def replace_references(root, component, old_version, new_version, old_hash, new_hash):
    for reference in component.get("references", []):
        replace_in_file(root, reference["file"], reference["text"].format(version=old_version),
                        reference["text"].format(version=new_version))
    for relative in component.get("hash_files", []):
        replace_in_file(root, relative, old_hash, new_hash)


def safe_extract(archive, destination):
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not (member.isfile() or member.isdir()):
                if member.issym() or member.islnk():
                    continue
                raise RuntimeError(f"Unsafe archive member: {member.name}")
        members = [m for m in tar.getmembers() if m.isfile() or m.isdir()]
        if hasattr(tarfile, "data_filter"):
            tar.extractall(destination, members=members, filter="data")
        else:
            tar.extractall(destination, members=members)
    tops = [p for p in Path(destination).iterdir() if p.is_dir()]
    if len(tops) != 1:
        raise RuntimeError("Unexpected archive layout")
    return tops[0]


def makefile_sources(makefile):
    text = makefile.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"^OBJ_NAMES\s*=(.*)$", text, re.MULTILINE)
    if not match:
        return None
    return {name[:-2] for name in match.group(1).split() if name.endswith(".o")}


def update_vendored(root, component, archive, notes):
    directory = root / component["directory"]
    patches = sorted((directory / "patches").glob("*.patch"))
    with tempfile.TemporaryDirectory() as temporary:
        top = safe_extract(archive, temporary)
        source = top / component["source_dir"]
        keep = {"README.NetactView", "patches"}
        for path in sorted(directory.iterdir()):
            if path.name in keep:
                continue
            origin = top / path.name if path.name in component["root_files"] else source / path.name
            if not origin.is_file():
                raise RuntimeError(f"Upstream no longer provides {path.name}; update the vendored file list")
            shutil.copyfile(origin, path)
        makefile = top / component["makefile"]
        if makefile.is_file():
            upstream = makefile_sources(makefile)
            vendored = {p.stem for p in directory.iterdir() if p.suffix in (".c", ".cpp")}
            if upstream is not None and upstream - vendored:
                notes.append("Upstream library sources not vendored yet: " +
                             ", ".join(sorted(upstream - vendored)) +
                             ". Add them to third_party/nethogs and CMakeLists.txt.")
    for patch in patches:
        result = subprocess.run(["patch", "-p1", "--forward", "--batch", "--no-backup-if-mismatch",
                                 "-d", str(directory), "-i", str(patch)], capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f"Local patch {patch.name} no longer applies:\n{result.stdout}{result.stderr}")
    for leftover in directory.glob("*.rej"):
        raise RuntimeError(f"Patch rejects left behind: {leftover.name}")


def apply_update(root, name, version, source_archive=None, body=None):
    manifest_path = root / MANIFEST
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    component = manifest[name]
    if component["type"] == "watch":
        raise RuntimeError(f"{name} is watched for ideas only and cannot be applied automatically")
    if not re.fullmatch(VERSION_PATTERN, version):
        raise RuntimeError(f"Invalid version: {version}")
    old_version, old_hash = component["version"], component["sha256"]
    if version_key(version) <= version_key(old_version):
        raise RuntimeError(f"{name} {version} is not newer than {old_version}")
    notes = []
    with tempfile.TemporaryDirectory() as temporary:
        artifact = Path(temporary) / "download"
        if source_archive:
            shutil.copyfile(source_archive, artifact)
            new_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
        elif component["type"] == "asset":
            new_hash = download(asset_url(component, version), artifact)
        else:
            new_hash = download(archive_url(component, version), artifact)
        if component["type"] == "vendored":
            update_vendored(root, component, artifact, notes)
        if component["type"] == "asset" and component.get("license") and not source_archive:
            tag = component["tag"].format(version=version)
            download(f"https://raw.githubusercontent.com/{component['repo']}/{tag}/LICENSE",
                     root / component["license"])
    replace_references(root, component, old_version, version, old_hash, new_hash)
    component["version"], component["sha256"] = version, new_hash
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    old_tag, new_tag = (component["tag"].format(version=v) for v in (old_version, version))
    lines = [
        f"Automated update of **{name}** from {old_version} to {version}.",
        "",
        f"- Upstream: https://github.com/{component['repo']}/releases/tag/{new_tag}",
        f"- Changes: https://github.com/{component['repo']}/compare/{old_tag}...{new_tag}",
        f"- SHA-256: `{new_hash}`",
    ]
    if notes:
        lines += ["", "**Needs attention:**"] + [f"- {note}" for note in notes]
    lines += ["", "Review the upstream changes, especially for code that runs in privileged helpers, "
              "before merging. Live root tests are not run by this workflow."]
    if body:
        Path(body).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return new_hash, notes


def changed_paths(patch_text):
    paths = set()
    for line in patch_text.splitlines():
        match = re.match(r"^diff --git a/(\S+) b/(\S+)$", line)
        if match:
            paths.update(match.groups())
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            paths.add(line.split(" ", 2)[2])
    return paths


def validate_paths(paths):
    if not paths:
        raise RuntimeError("The update patch is empty")
    for path in paths:
        parts = PurePosixPath(path).parts
        if path.startswith("/") or ".." in parts or "\\" in path:
            raise RuntimeError(f"Unsafe path in update patch: {path}")
        if path not in ALLOWED_FILES and not path.startswith(ALLOWED_PREFIXES):
            raise RuntimeError(f"Update patch modifies a path outside the allowlist: {path}")


def check(root):
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    updates, watches = [], []
    for name, component in manifest.items():
        if component["type"] == "watch":
            head = github_json(f"repos/{component['repo']}/commits/{component['branch']}")["sha"]
            if head != component["reviewed"]:
                watches.append({"name": name, "repo": component["repo"], "reviewed": component["reviewed"],
                                "latest": head, "note": component.get("note", "")})
            continue
        latest = latest_version(component)
        if latest and version_key(latest) > version_key(component["version"]):
            updates.append({"name": name, "current": component["version"], "latest": latest})
    return {"updates": updates, "watches": watches}


def fetch_tools(root, destination):
    manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    destination.mkdir(parents=True, exist_ok=True)
    for name in ("sharun", "uruntime"):
        component = manifest[name]
        path = destination / name
        digest = download(asset_url(component, component["version"]), path)
        if digest != component["sha256"]:
            path.unlink()
            raise RuntimeError(f"SHA-256 mismatch for {name}: {digest}")
        path.chmod(0o755)
        print(f"{name} {component['version']} verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=ROOT)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    apply = commands.add_parser("apply")
    apply.add_argument("name")
    apply.add_argument("version")
    apply.add_argument("--body", type=Path)
    apply.add_argument("--source-archive", type=Path, help=argparse.SUPPRESS)
    validate = commands.add_parser("validate-diff")
    validate.add_argument("patch", type=Path)
    tools = commands.add_parser("fetch-tools")
    tools.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "check":
            print(json.dumps(check(args.root)))
        elif args.command == "apply":
            apply_update(args.root, args.name, args.version, args.source_archive, args.body)
        elif args.command == "validate-diff":
            validate_paths(changed_paths(args.patch.read_text(encoding="utf-8", errors="replace")))
        else:
            fetch_tools(args.root, args.destination)
    except (RuntimeError, OSError, KeyError, subprocess.CalledProcessError, tarfile.TarError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
