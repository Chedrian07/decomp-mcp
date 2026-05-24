from __future__ import annotations

import hashlib
import os
import shutil
import sys
import urllib.request
import zipfile


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: install_tools.py <ghidra|jadx>")
    tool = sys.argv[1]
    if tool == "ghidra":
        install_ghidra()
    elif tool == "jadx":
        install_jadx()
    else:
        raise SystemExit(f"unknown tool: {tool}")


def install_ghidra() -> None:
    version = env("GHIDRA_VERSION", "12.0.4")
    date = env("GHIDRA_DATE", "20260303")
    expected = env("GHIDRA_ZIP_SHA256", "c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120")
    url = f"https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_{version}_build/ghidra_{version}_PUBLIC_{date}.zip"
    zip_path = "/tmp/ghidra.zip"
    extract_dir = "/opt/ghidra-extract"
    target_dir = "/opt/ghidra"

    download_checked(url, zip_path, expected, "Ghidra")
    roots = extract_single_root_zip(zip_path, extract_dir)
    root_dir = os.path.join(extract_dir, roots.pop())
    if not os.path.isdir(root_dir):
        raise SystemExit(f"Ghidra extracted root not found: {root_dir}")
    shutil.rmtree(target_dir, ignore_errors=True)
    os.rename(root_dir, target_dir)
    shutil.rmtree(extract_dir, ignore_errors=True)
    os.remove(zip_path)

    required_paths = [
        "support/analyzeHeadless",
        "support/launch.sh",
        "Ghidra/Features/Decompiler/os/linux_x86_64/decompile",
    ]
    missing = [path for path in required_paths if not os.path.exists(os.path.join(target_dir, path))]
    if missing:
        raise SystemExit(f"Ghidra install is missing required files: {missing}")


def install_jadx() -> None:
    version = env("JADX_VERSION", "1.5.4")
    expected = env("JADX_ZIP_SHA256", "f6f0d51a4af63e430045aa64c4f110b89b53e82eb596ccb3a4bd3f865adec70e")
    url = f"https://github.com/skylot/jadx/releases/download/v{version}/jadx-{version}.zip"
    zip_path = "/tmp/jadx.zip"
    target_dir = "/opt/jadx"

    download_checked(url, zip_path, expected, "jadx")
    os.makedirs(target_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.infolist():
            target = os.path.abspath(os.path.join(target_dir, member.filename))
            if not is_within(target, target_dir):
                raise SystemExit(f"Unsafe zip member: {member.filename}")
        archive.extractall(target_dir)
    os.remove(zip_path)


def download_checked(url: str, zip_path: str, expected: str, label: str) -> None:
    with urllib.request.urlopen(url) as response, open(zip_path, "wb") as out:
        digest = hashlib.sha256()
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            out.write(chunk)
    actual = digest.hexdigest()
    if actual != expected:
        raise SystemExit(f"{label} zip SHA256 mismatch: expected {expected}, got {actual}")


def extract_single_root_zip(zip_path: str, extract_dir: str) -> set[str]:
    with zipfile.ZipFile(zip_path) as archive:
        roots = set()
        for member in archive.infolist():
            target = os.path.abspath(os.path.join(extract_dir, member.filename))
            if not is_within(target, extract_dir):
                raise SystemExit(f"Unsafe zip member: {member.filename}")
            parts = member.filename.split("/", 1)
            if parts[0]:
                roots.add(parts[0])
        if len(roots) != 1:
            raise SystemExit(f"Unexpected zip roots: {sorted(roots)}")
        shutil.rmtree(extract_dir, ignore_errors=True)
        archive.extractall(extract_dir)
    return roots


def is_within(path: str, directory: str) -> bool:
    return os.path.commonpath([path, os.path.abspath(directory)]) == os.path.abspath(directory)


def env(name: str, default: str) -> str:
    return os.environ.get(name) or default


if __name__ == "__main__":
    main()
