#!/usr/bin/env python3
"""Mutation gate for Chief of Staff worker filtering (Python and Rust).

Copies production code and worker tests into a temporary tree, applies exact
single-anchor replacements (m01-m07 plus picker server-row check), runs the
named test suite, and requires FAIL (AssertionError) with zero ERRORs.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]

# (id, target_relpath, old_anchor, new_text, suite_kind)
# suite_kind: "unit" | "contract_py" | "contract_rust"
MUTATIONS = [
    (
        "m01",
        "ccs/workers.py",
        "if isinstance(cwd, str) and CWD_SEGMENT in cwd:",
        "if False:",
        "unit",
    ),
    (
        "m02",
        "ccs/workers.py",
        'CWD_SEGMENT = "/.local/state/chief-of-staff/"',
        'CWD_SEGMENT = "/.local/state/chief-of-staff"',
        "unit",
    ),
    (
        "m03",
        "ccs/workers.py",
        'r"^You are the [A-Za-z -]{0,40}(?:worker|reviewer) for (?:task [0-9a-f]{16}\\b|Chief of Staff)"',
        'r"You are the [A-Za-z -]{0,40}(?:worker|reviewer) for (?:task [0-9a-f]{16}\\b|Chief of Staff)"',
        "unit",
    ),
    (
        "m04",
        "ccs/fallback.py",
        "if not include_headless and s.cos_worker:",
        "if False:",
        "contract_py",
    ),
    (
        "m05",
        "ccs/cli.py",
        "if not include_workers and workers.row_is_worker(s):",
        "if False:",
        "contract_py",
    ),
    (
        "m05_picker",
        "ccs/picker.py",
        "if not include_workers and workers.row_is_worker(s):",
        "if False:",
        "contract_py",
    ),
    (
        "m06",
        "crates/ccs/src/fallback.rs",
        "if !options.include_headless && s.cos_worker() {",
        "if false {",
        "contract_rust",
    ),
    (
        "m07",
        "ccs/workers.py",
        'r"^cos-(?:[a-z][a-z0-9]*(?:-[a-z0-9]+)*-)?([0-9a-f]{8}|[0-9a-f]{16})-([1-9][0-9]{0,2})$"',
        'r"cos-(?:[a-z][a-z0-9]*(?:-[a-z0-9]+)*-)?([0-9a-f]{8}|[0-9a-f]{16})-([1-9][0-9]{0,2})$"',
        "unit",
    ),
]


def stage_tree(work: Path) -> None:
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copy2(REPO / name, work / name)
    for folder in ("ccs", "crates", "tests"):
        shutil.copytree(REPO / folder, work / folder, dirs_exist_ok=True, ignore=ignore)
    vendor_dst = work / "vendor" / "memory-mcp"
    vendor_dst.mkdir(parents=True, exist_ok=True)
    for name in ("session_redact.py", "session_codex.py"):
        shutil.copy2(REPO / "vendor" / "memory-mcp" / name, vendor_dst / name)


def build_rust(work: Path, target_dir: Path, build_commit: str) -> Path:
    env = dict(os.environ, CCS_BUILD_COMMIT=build_commit, CARGO_TARGET_DIR=str(target_dir))
    proc = subprocess.run(
        ["cargo", "build", "--locked", "--bin", "ccs"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise AssertionError(
            "cargo build failed (not a valid mutant):\n" + (proc.stdout + proc.stderr)[-2000:]
        )
    binary = target_dir / "debug" / "ccs"
    if not binary.is_file():
        raise AssertionError(f"built binary missing at {binary}")
    return binary


def run_suite(work: Path, kind: str, rust_bin: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    for key in ("CCS_UNDER_TEST", "CCS_RUST_CLIENT", "CCS_AUTH_DISK_CACHE", "PYTHONPATH"):
        env.pop(key, None)
    if kind == "unit":
        cmd = [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(work / "tests"),
            "-p",
            "test_workers.py",
            "-v",
        ]
    elif kind == "contract_py":
        cmd = [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(work / "tests" / "contract"),
            "-t",
            str(work / "tests"),
            "-p",
            "test_workers.py",
            "-v",
        ]
    elif kind == "contract_rust":
        if rust_bin is None:
            raise AssertionError("rust binary required for contract_rust")
        env["CCS_UNDER_TEST"] = str(rust_bin)
        env["CCS_RUST_CLIENT"] = "1"
        cmd = [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(work / "tests" / "contract"),
            "-t",
            str(work / "tests"),
            "-p",
            "test_workers.py",
            "-v",
        ]
    else:
        raise ValueError(f"unknown suite kind: {kind}")
    return subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=120)


def assert_killed(name: str, proc: subprocess.CompletedProcess) -> None:
    output = proc.stdout + "\n" + proc.stderr
    assert proc.returncode != 0, f"{name}: mutant survived (exit 0)\n{output[-1500:]}"
    assert "ERROR:" not in output and not re.search(r"\berrors=\d+", output), (
        f"{name}: suite errored instead of failing\n{output[-1500:]}"
    )
    assert "FAIL:" in output and "AssertionError" in output, (
        f"{name}: expected unittest FAIL with AssertionError\n{output[-1500:]}"
    )
    assert re.search(r"FAILED \([^)]*failures=\d+", output), (
        f"{name}: missing FAILED (failures=...) summary\n{output[-1500:]}"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", action="append", help="run only the named mutation ID(s)")
    args = parser.parse_args(argv)

    selected = [m for m in MUTATIONS if not args.only or m[0] in args.only]
    if not selected:
        raise SystemExit("no mutations matched --only")

    build_commit = os.environ.get("CCS_BUILD_COMMIT") or subprocess.check_output(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True
    ).strip()

    with tempfile.TemporaryDirectory(prefix="ccs-mutate-workers-") as tmp:
        root = Path(tmp)
        work = root / "source"
        work.mkdir()
        target_dir = root / "target"
        stage_tree(work)

        needed_kinds = {m[4] for m in selected}
        rust_bin = None
        if "contract_rust" in needed_kinds:
            rust_bin = build_rust(work, target_dir, build_commit)

        # Positive controls on the unmodified temp tree.
        for kind in ("unit", "contract_py", "contract_rust"):
            if kind not in needed_kinds:
                continue
            proc = run_suite(work, kind, rust_bin=rust_bin if kind == "contract_rust" else None)
            output = proc.stdout + "\n" + proc.stderr
            assert proc.returncode == 0 and "OK" in output and "NO TESTS RAN" not in output, (
                f"positive control ({kind}) failed:\n{output[-2000:]}"
            )
            print(f"PASS positive-control ({kind})", flush=True)

        for name, relpath, old, new, kind in selected:
            target = work / relpath
            original = target.read_text(encoding="utf-8")
            count = original.count(old)
            assert count == 1, f"{name}: anchor count={count} in {relpath} (expected 1)"
            try:
                target.write_text(original.replace(old, new, 1), encoding="utf-8")
                built = build_rust(work, target_dir, build_commit) if kind == "contract_rust" else None
                proc = run_suite(work, kind, rust_bin=built)
                assert_killed(name, proc)
                print(f"PASS killed {name} ({relpath} -> {kind})", flush=True)
            finally:
                target.write_text(original, encoding="utf-8")

    print(f"PASS worker mutation gate: {len(selected)}/{len(selected)} mutants killed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
