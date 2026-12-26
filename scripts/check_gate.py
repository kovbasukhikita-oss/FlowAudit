#!/usr/bin/env python3
"""Unified Air-Gapped Quality & Security Gate for FlowAudit."""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MODULE_PREFIX = "github.com/kovbasukhikita-oss/FlowAudit"

FORBIDDEN_IMPORTS = {
    "net",
    "net/http",
    "net/http/cgi",
    "net/http/cookiejar",
    "net/http/fcgi",
    "net/http/httptest",
    "net/http/httptrace",
    "net/http/httputil",
    "net/http/pprof",
    "net/rpc",
    "net/rpc/jsonrpc",
    "net/smtp",
    "os/exec",
    "plugin",
    "syscall",
}

FORBIDDEN_CALL_PATTERNS = [
    re.compile(r"\bnet\s*\.\s*(Dial|DialTimeout|DialIP|DialTCP|DialUDP|DialUnix|Dialer)\b"),
    re.compile(r"\bnet\s*\.\s*(Listen|ListenPacket|ListenTCP|ListenUDP|ListenIP|ListenUnix|ListenConfig)\b"),
    re.compile(r"\bnet\s*\.\s*Resolve(IPAddr|TCPAddr|UDPAddr|UnixAddr)\b"),
    re.compile(r"\bhttp\s*\.\s*(Get|Post|Head|NewRequest|ListenAndServe)\b"),
    re.compile(r"\bexec\s*\.\s*(Command|CommandContext)\b"),
    re.compile(r"\bsyscall\s*\.\s*Socket\b"),
]

IMPORT_BLOCK_RE = re.compile(r'import\s*\((.*?)\)', re.DOTALL)
IMPORT_SINGLE_RE = re.compile(r'^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"', re.MULTILINE)
QUOTED_STR_RE = re.compile(r'"([^"]+)"')


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    extra_paths: list[str] = []

    if os.name == "nt":
        if shutil.which("go", path=env.get("PATH")) is None:
            go_bin = Path(r"C:\Program Files\Go\bin")
            if (go_bin / "go.exe").exists():
                extra_paths.append(str(go_bin))

        if shutil.which("gcc", path=env.get("PATH")) is None:
            local_app = env.get("LOCALAPPDATA", "")
            candidates: list[str] = []
            if local_app:
                pattern = str(
                    Path(local_app)
                    / "Microsoft"
                    / "WinGet"
                    / "Packages"
                    / "MartinStorsjo.LLVM-MinGW.UCRT*"
                    / "llvm-mingw-*"
                    / "bin"
                )
                candidates.extend(sorted(glob.glob(pattern), reverse=True))
            candidates.extend([r"C:\msys64\ucrt64\bin", r"C:\msys64\mingw64\bin", r"C:\mingw64\bin"])
            for cand in candidates:
                if (Path(cand) / "gcc.exe").exists():
                    extra_paths.append(cand)
                    break

    if extra_paths:
        env["PATH"] = os.pathsep.join(extra_paths + [env.get("PATH", "")])
    return env


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    lines = []
    for line in src.splitlines():
        idx = line.find("//")
        if idx != -1:
            line = line[:idx]
        lines.append(line)
    return "\n".join(lines)


def check_dependencies(root: Path) -> None:
    print("[1/6] Auditing go.mod for zero external dependencies...")
    go_mod = root / "go.mod"
    if not go_mod.exists():
        raise RuntimeError("go.mod not found")

    content = strip_comments(go_mod.read_text(encoding="utf-8"))
    for token in ("require", "replace", "exclude"):
        if re.search(rf"^\s*{token}\b", content, flags=re.MULTILINE):
            raise RuntimeError(f"Forbidden '{token}' directive found in go.mod (0 external dependencies allowed)")

    go_sum = root / "go.sum"
    if go_sum.exists() and go_sum.read_text(encoding="utf-8").strip():
        raise RuntimeError("go.sum must not contain external module checksums")


def extract_imports(clean_src: str) -> list[str]:
    imports: list[str] = []
    for m in IMPORT_SINGLE_RE.finditer(clean_src):
        imports.append(m.group(1))
    for block in IMPORT_BLOCK_RE.finditer(clean_src):
        for q in QUOTED_STR_RE.finditer(block.group(1)):
            imports.append(q.group(1))
    return imports


def check_forbidden_imports(root: Path) -> None:
    print("[2/6] Auditing Go source files for forbidden air-gap/socket imports...")
    go_files: list[Path] = []
    for sub in ("cmd", "internal"):
        target = root / sub
        if target.exists():
            go_files.extend(sorted(target.rglob("*.go")))

    if not go_files:
        raise RuntimeError("No Go source files found under cmd/ or internal/")

    for path in go_files:
        rel = path.relative_to(root)
        clean = strip_comments(path.read_text(encoding="utf-8"))
        for imp in extract_imports(clean):
            if imp in FORBIDDEN_IMPORTS or imp.startswith("net/http/"):
                raise RuntimeError(f"{rel}: forbidden import '{imp}'")
            first_seg = imp.split("/")[0]
            if "." in first_seg and not imp.startswith(MODULE_PREFIX):
                raise RuntimeError(f"{rel}: external non-stdlib import '{imp}'")

        for pat in FORBIDDEN_CALL_PATTERNS:
            m = pat.search(clean)
            if m:
                raise RuntimeError(f"{rel}: forbidden network/exec call '{m.group(0)}'")


def run_cmd(args: list[str], cwd: Path, env: dict[str, str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    cmd = list(args)
    resolved = shutil.which(cmd[0], path=env.get("PATH"))
    if resolved is not None:
        cmd[0] = resolved
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=capture,
        check=False,
    )


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    env = build_env()

    try:
        check_dependencies(root)
        check_forbidden_imports(root)

        print("[3/6] Checking formatting (gofmt -l .)...")
        fmt_res = run_cmd(["gofmt", "-l", "."], cwd=root, env=env, capture=True)
        if fmt_res.returncode != 0:
            raise RuntimeError(f"gofmt failed:\n{fmt_res.stderr}")
        if fmt_res.stdout.strip():
            raise RuntimeError(f"Unformatted Go files detected:\n{fmt_res.stdout.strip()}")

        print("[4/6] Running static analysis (go vet ./...)...")
        vet_res = run_cmd(["go", "vet", "./..."], cwd=root, env=env, capture=True)
        if vet_res.returncode != 0:
            raise RuntimeError(f"go vet failed:\n{vet_res.stdout}\n{vet_res.stderr}")

        print("[5/6] Running race-enabled test suite (go test -race ./...)...")
        race_env = env.copy()
        if os.name == "nt":
            race_env["CGO_ENABLED"] = "1"
        test_res = run_cmd(["go", "test", "-race", "./..."], cwd=root, env=race_env)
        if test_res.returncode != 0:
            raise RuntimeError("go test -race ./... failed")

        print("[6/6] Building ./cmd/flowaudit and verifying --help smoke run...")
        with tempfile.TemporaryDirectory(prefix="flowaudit-gate-") as tmpdir:
            bin_name = "flowaudit.exe" if os.name == "nt" else "flowaudit"
            bin_path = Path(tmpdir) / bin_name
            build_env_clean = env.copy()
            build_env_clean["CGO_ENABLED"] = "0"
            build_res = run_cmd(
                ["go", "build", "-trimpath", "-o", str(bin_path), "./cmd/flowaudit"],
                cwd=root,
                env=build_env_clean,
                capture=True,
            )
            if build_res.returncode != 0:
                raise RuntimeError(f"go build failed:\n{build_res.stdout}\n{build_res.stderr}")

            help_res = run_cmd([str(bin_path), "--help"], cwd=root, env=env, capture=True)
            if help_res.returncode != 0:
                raise RuntimeError(
                    f"--help smoke test exited with {help_res.returncode}:\n{help_res.stdout}\n{help_res.stderr}"
                )
            combined_help = (help_res.stdout + help_res.stderr).lower()
            if "flowaudit" not in combined_help:
                raise RuntimeError("Smoke test --help output did not mention flowaudit")

    except Exception as exc:
        print(f"\n[GATE FAIL] {exc}", file=sys.stderr)
        return 1

    print("\n[GATE PASS] All FlowAudit checks succeeded (exit 0).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
