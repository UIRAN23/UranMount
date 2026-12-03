#!/usr/bin/env python3
import argparse
import io
import json
import os
import re
import struct
import subprocess
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KMIS = (
    "android12-5.10",
    "android13-5.10",
    "android13-5.15",
    "android14-5.15",
    "android14-6.1",
    "android15-6.6",
    "android16-6.12",
    "android17-6.18",
)
MODULE_ID = "nomount"
MODULE_NAME = "UranMount"
MODULE_AUTHOR = "UIRAN23"
ARTIFACT_PREFIX = "UranMount"
DEFAULT_REPO = "UIRAN23/UranMount"
MODULE_SCRIPTS = (
    "common.sh",
    "customize.sh",
    "metainstall.sh",
    "metamount.sh",
    "post-fs-data.sh",
    "service.sh",
    "uninstall.sh",
)


def resolve_repo(repo=None):
    value = (repo or os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        raise ValueError(f"Invalid GitHub repository: {value!r}")
    return value


def update_json_url(repo=None):
    return f"https://raw.githubusercontent.com/{resolve_repo(repo)}/main/update.json"


def changelog_url(repo=None):
    return f"https://raw.githubusercontent.com/{resolve_repo(repo)}/main/changelog.md"


def inspect_elf(data):
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected a little-endian ELF64 image")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    if header[2] != 183:
        raise ValueError("Expected AArch64")
    offset, size, count, names_index = header[6], header[11], header[12], header[13]
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size)
        for i in range(count)
    ]
    names_section = sections[names_index]
    names = data[names_section[4] : names_section[4] + names_section[5]]

    def string(table, index):
        end = table.find(b"\0", index)
        if end < 0:
            end = len(table)
        return table[index:end].decode("utf-8", "replace")

    named = {string(names, section[0]): section for section in sections}
    symbols = []
    for section in sections:
        if section[1] != 2:
            continue
        linked = sections[section[6]]
        strings = data[linked[4] : linked[4] + linked[5]]
        for i in range(section[5] // section[9]):
            entry = struct.unpack_from("<IBBHQQ", data, section[4] + i * section[9])
            name = string(strings, entry[0])
            if name:
                symbols.append(name)
    modinfo = []
    if ".modinfo" in named:
        section = named[".modinfo"]
        modinfo = [
            s.decode("utf-8", "replace")
            for s in data[section[4] : section[4] + section[5]].split(b"\0")
            if s
        ]
    return {
        "elf_type": header[1],
        "sections": list(named.keys()),
        "modinfo": modinfo,
        "kcfi_symbols": sum(name.startswith("__kcfi_typeid_") for name in symbols),
        "module_symbols": symbols,
    }


def check_ko(kernel_bytes, kmi, expected_version=None):
    module = inspect_elf(kernel_bytes)
    series = kmi.split("-", 1)[1]
    if module["elf_type"] != 1 or not any(
        v.startswith(f"vermagic={series}.") for v in module["modinfo"]
    ):
        raise ValueError(f"Kernel module does not match AArch64 kernel {series} ET_REL")
    if ".BTF" in module["sections"]:
        raise ValueError("Kernel module still contains .BTF section")
    for forbidden in ("page_pinner_put_page", "__page_pinner_put_page"):
        if forbidden in module["module_symbols"]:
            raise ValueError(f"Kernel module references unavailable symbol {forbidden}")
    if not module["kcfi_symbols"] and not any(
        name.startswith("__cfi_") for name in module["module_symbols"]
    ):
        raise ValueError("Kernel module has neither legacy CFI nor kCFI symbols")
    if f"author={MODULE_AUTHOR}" not in module["modinfo"]:
        raise ValueError(f"Missing author={MODULE_AUTHOR} in .modinfo")
    if "license=GPL" not in module["modinfo"]:
        raise ValueError("Missing license=GPL in .modinfo")
    if expected_version:
        if f"version={expected_version}" not in module["modinfo"]:
            raise ValueError(
                f"Expected version={expected_version} in .modinfo, got {module['modinfo']}"
            )
    return module


def check_exec_aarch64(elf_bytes, label):
    info = inspect_elf(elf_bytes)
    if info["elf_type"] not in (2, 3):
        raise ValueError(f"{label} is not an AArch64 executable (type={info['elf_type']})")


def resolve_version(publish_release=False, release_tag="", run_number=0):
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    raw_base = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    base_match = re.fullmatch(r"(v[0-9]+\.[0-9]+\.[0-9]+)(?:-r[0-9]+)?", raw_base)
    if not base_match:
        raise ValueError(f"Invalid VERSION contents: {raw_base!r}")
    base = base_match.group(1)

    short = commit[:7]
    tags_raw = subprocess.check_output(
        ["git", "tag", "-l", f"{base}-r*"], cwd=ROOT, text=True
    )
    revisions = []
    rev_re = re.compile(rf"^{re.escape(base)}-r([0-9]+)")
    for line in tags_raw.splitlines():
        match = rev_re.match(line.strip())
        if match:
            revisions.append(int(match.group(1)))
    max_r = max(revisions, default=0)

    clean_tag = (release_tag or "").strip()
    if publish_release:
        if clean_tag:
            if re.fullmatch(r"r[0-9]+(?:\.[0-9]+)*", clean_tag):
                tag = f"{base}-{clean_tag}"
            elif re.fullmatch(
                r"v[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+(?:\.[0-9]+)*(?:-[A-Za-z0-9._-]+)?",
                clean_tag,
            ):
                tag = clean_tag
            else:
                raise ValueError(f"Invalid release tag: {clean_tag!r}")
        else:
            tag = f"{base}-r{max_r + 1}"
        version = tag
    else:
        tag = f"{base}-r{max(max_r, 1)}"
        version = f"{tag}-{short}"

    version_code = 10000 + int(run_number)
    return {
        "commit": commit,
        "base": base,
        "tag": tag,
        "version": version,
        "version_code": str(version_code),
        "is_release": "true" if publish_release else "false",
    }


def write_github_outputs(mapping):
    output_path = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{k}={v}\n" for k, v in mapping.items())
    if output_path:
        with open(output_path, "a", encoding="utf-8") as stream:
            stream.write(lines)
    print(lines, end="")


def download_modules(run, destination, selected, version):
    repository = os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not run.isdecimal():
        raise ValueError("Invalid Actions context")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    base = f"repos/{repository}/actions/runs/{run}"
    metadata = json.loads(subprocess.check_output(["gh", "api", base]))
    if metadata["head_sha"] != commit:
        raise ValueError("Actions run does not match checked-out commit")
    assets = json.loads(
        subprocess.check_output(["gh", "api", base + "/artifacts?per_page=100"])
    )["artifacts"]
    destination.mkdir(parents=True, exist_ok=True)

    def fetch(kmi):
        name = f"{ARTIFACT_PREFIX}-{version}-{kmi}.ko"
        matching = [a for a in assets if a["name"] == name and not a["expired"]]
        if len(matching) != 1:
            raise ValueError(f"Missing or ambiguous artifact: {name}")
        raw = subprocess.check_output(
            ["gh", "api", f"repos/{repository}/actions/artifacts/{matching[0]['id']}/zip"]
        )
        if raw.startswith(b"PK"):
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if archive.namelist() != [name]:
                    raise ValueError(f"Unexpected artifact contents for {name}: {archive.namelist()}")
                raw = archive.read(name)
        (destination / name).write_bytes(raw)

    with ThreadPoolExecutor(max_workers=len(selected)) as pool:
        list(pool.map(fetch, selected))


def locate_ko(ko_dir, version, kmi):
    candidates = [
        ko_dir / f"{ARTIFACT_PREFIX}-{version}-{kmi}.ko",
        ko_dir / f"uranmount-{kmi}.ko",
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(f"Missing .ko for {kmi} in {ko_dir}")


def package_zip(cli, loader, ko_dir, output, requested, version_str, version_code, download_run=None):
    selected = list(KMIS) if requested == "universal" else [requested]
    if any(kmi not in KMIS for kmi in selected):
        raise ValueError(f"Unsupported KMI selection: {requested!r}")

    ko_dir = Path(ko_dir)
    if download_run:
        download_modules(download_run, ko_dir, selected, version_str)

    cli_data = Path(cli).read_bytes()
    loader_data = Path(loader).read_bytes()
    check_exec_aarch64(cli_data, "uranmount")
    check_exec_aarch64(loader_data, "lkm_loader")

    low = min(selected, key=lambda k: tuple(int(n) for n in k.split("-", 1)[1].split("."))).split("-", 1)[1]
    high = max(selected, key=lambda k: tuple(int(n) for n in k.split("-", 1)[1].split("."))).split("-", 1)[1]

    files = {}
    for script in MODULE_SCRIPTS:
        files[script] = (ROOT / "module" / script).read_bytes().replace(b"\r\n", b"\n")

    webroot_dir = ROOT / "module" / "webroot"
    if webroot_dir.is_dir():
        text_exts = {".html", ".css", ".js", ".json", ".svg", ".txt"}
        for path in sorted(webroot_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = "webroot/" + path.relative_to(webroot_dir).as_posix()
            raw = path.read_bytes()
            if path.suffix.lower() in text_exts:
                raw = raw.replace(b"\r\n", b"\n")
            files[rel] = raw

    files["LICENSE"] = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    files["module.prop"] = (
        f"id={MODULE_ID}\n"
        f"metamodule=true\n"
        f"name={MODULE_NAME}\n"
        f"version={version_str}\n"
        f"versionCode={version_code}\n"
        f"author={MODULE_AUTHOR}\n"
        f"description=Hybrid VFS + OverlayFS Metamodule ({len(selected)} arm64 KMIs, {low}-{high}).\n"
        f"updateJson={update_json_url()}\n"
    ).encode("utf-8")

    files["bin/uranmount"] = cli_data
    files["lkm/lkm_loader"] = loader_data

    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    for kmi in selected:
        ko_path = locate_ko(ko_dir, version_str, kmi)
        data = ko_path.read_bytes()
        check_ko(data, kmi, expected_version=version_str)
        files[f"lkm/uranmount-{kmi}.ko"] = data
        (output / f"{ARTIFACT_PREFIX}-{version_str}-{kmi}.ko").write_bytes(data)

    if requested == "universal":
        zip_name = f"{ARTIFACT_PREFIX}-{version_str}.zip"
    else:
        zip_name = f"{ARTIFACT_PREFIX}-{version_str}-{selected[0]}.zip"
    zip_path = output / zip_name

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, (2026, 12, 3, 0, 0, 0))
            entry.create_system = 3
            entry.compress_type = zipfile.ZIP_DEFLATED
            is_exec = (
                name.endswith(".sh")
                or name.startswith("bin/")
                or name == "lkm/lkm_loader"
            )
            entry.external_attr = (0o100755 if is_exec else 0o100644) << 16
            archive.writestr(entry, data)

    with zipfile.ZipFile(zip_path) as archive:
        if archive.testzip() or set(archive.namelist()) != set(files):
            raise ValueError("Invalid ZIP integrity check")
        for name, data in files.items():
            if archive.read(name) != data:
                raise ValueError(f"ZIP entry mismatch: {name}")

    print(f"Created {zip_path} ({len(files)} entries, {len(selected)} KMIs)")
    write_github_outputs({"zip_name": zip_name, "zip_path": str(zip_path)})

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(
                f"### {MODULE_NAME} (`{version_str}` / `{requested}`)\n"
                f"- ZIP: `{zip_name}`\n"
                f"- KMIs: {', '.join(f'`{k}`' for k in selected)}\n\n"
            )
    return zip_path


def write_update_metadata(
    update_json_path,
    tag,
    version_code,
    zip_name,
    repo=None,
    changelog_path=None,
    changelog_notes_path=None,
):
    tag = (tag or "").strip()
    zip_name = (zip_name or "").strip()
    if not tag or not zip_name:
        raise ValueError("Non-empty --tag and --zip-name are required")
    code = int(version_code)
    if code <= 0:
        raise ValueError(f"versionCode must be positive: {code}")

    repo_name = resolve_repo(repo)
    payload = {
        "version": tag,
        "versionCode": code,
        "zipUrl": f"https://github.com/{repo_name}/releases/download/{tag}/{zip_name}",
        "changelog": changelog_url(repo_name),
    }
    Path(update_json_path).write_bytes(
        (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    )

    if changelog_path:
        notes = ""
        if changelog_notes_path and Path(changelog_notes_path).is_file():
            notes = Path(changelog_notes_path).read_text(encoding="utf-8").strip()
        if notes:
            notes = re.sub(r"(?m)^#{1,2}\s+", "### ", notes)
        else:
            notes = (
                f"- Release `{tag}` "
                f"([GitHub Release](https://github.com/{repo_name}/releases/tag/{tag}))."
            )

        previous_sections = []
        target_changelog = Path(changelog_path)
        if target_changelog.is_file():
            existing = target_changelog.read_text(encoding="utf-8").strip()
            existing = re.sub(r"^#\s+Changelog\s*", "", existing, count=1).strip()
            if existing:
                for sec in re.split(r"(?m)(?=^## )", existing):
                    sec = sec.strip()
                    if not sec:
                        continue
                    header = sec.splitlines()[0].strip()
                    if header == f"## {tag}":
                        continue
                    previous_sections.append(sec)

        entry = f"## {tag}\n\n{notes}"
        body = "\n\n".join([entry] + previous_sections)
        target_changelog.write_bytes(f"# Changelog\n\n{body}\n".encode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="UranMount build & packaging tool")
    parser.add_argument("--resolve", action="store_true", help="Resolve CI/release version outputs")
    parser.add_argument("--publish-release", action="store_true")
    parser.add_argument("--release-tag", default="")
    parser.add_argument("--run-number", type=int, default=int(os.environ.get("GITHUB_RUN_NUMBER", "0")))

    parser.add_argument("--verify-ko", help="Verify a single compiled .ko file")
    parser.add_argument("--kmi", help="Target KMI for --verify-ko")
    parser.add_argument("--expected-version", help="Expected MODULE_VERSION")

    parser.add_argument("--package", action="store_true", help="Package KernelSU metamodule ZIP")
    parser.add_argument("--cli", help="Path to compiled uranmount binary")
    parser.add_argument("--loader", help="Path to compiled lkm_loader binary")
    parser.add_argument("--ko-dir", help="Directory containing compiled .ko modules")
    parser.add_argument("--download-run", help="GitHub Actions run id to download .ko artifacts from")
    parser.add_argument("--kernel", choices=("universal",) + KMIS, default="universal")
    parser.add_argument("--version-code", default="10000")
    parser.add_argument("--output", default=str(ROOT / "dist"))

    parser.add_argument("--write-update-json", help="Write update.json metadata")
    parser.add_argument("--tag", help="Release tag")
    parser.add_argument("--zip-name", help="Release ZIP filename")
    parser.add_argument("--repo", help="Optional owner/repo override")
    parser.add_argument("--write-changelog", help="Optional changelog.md path")
    parser.add_argument("--changelog-notes", help="Optional markdown notes file")
    args = parser.parse_args()

    if args.resolve:
        pub = args.publish_release or os.environ.get("PUBLISH_RELEASE", "").lower() == "true"
        tag = args.release_tag or os.environ.get("RELEASE_TAG", "")
        write_github_outputs(resolve_version(pub, tag, args.run_number))
        return

    if args.verify_ko:
        if not args.kmi:
            parser.error("--kmi is required with --verify-ko")
        check_ko(Path(args.verify_ko).read_bytes(), args.kmi, expected_version=args.expected_version)
        print(f"Verified {args.verify_ko} ({args.kmi}, version={args.expected_version})")
        return

    if args.package:
        if not args.cli or not args.loader or not args.ko_dir:
            parser.error("--cli, --loader, and --ko-dir are required with --package")
        ver = args.expected_version or resolve_version(run_number=args.run_number)["version"]
        package_zip(
            cli=args.cli,
            loader=args.loader,
            ko_dir=args.ko_dir,
            output=args.output,
            requested=args.kernel,
            version_str=ver,
            version_code=args.version_code,
            download_run=args.download_run,
        )
        return

    if args.write_update_json:
        if not args.tag or not args.zip_name:
            parser.error("--tag and --zip-name are required with --write-update-json")
        write_update_metadata(
            update_json_path=args.write_update_json,
            tag=args.tag,
            version_code=args.version_code,
            zip_name=args.zip_name,
            repo=args.repo,
            changelog_path=args.write_changelog,
            changelog_notes_path=args.changelog_notes,
        )
        print(f"Wrote {args.write_update_json} for {args.tag} ({args.zip_name})")
        return

    parser.error("Specify --resolve, --verify-ko, --package, or --write-update-json")


if __name__ == "__main__":
    main()
