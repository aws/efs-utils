import os
import stat
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest

PACKAGE_ROOT: Path = Path(__file__).resolve().parents[2]

# What GNU make exports to its children when variables are given on its command line, e.g.
# `make deb CC=gcc RUSTFLAGS="-C linker=gcc"`.
OUTER_MAKEFLAGS: str = " -- CC=gcc RUSTFLAGS=-C\\ linker=gcc"


class CargoBuildFile(NamedTuple):
    """A file that runs `cargo build`, and the values its macros or variables take in the build."""

    path: str
    substitutions: dict[str, str]


CARGO_BUILD_FILES: list[CargoBuildFile] = [
    CargoBuildFile(
        path="build-deb.sh",
        substitutions={"${BASE_DIR}": "/base"},
    ),
    CargoBuildFile(
        path="amazon-efs-utils.spec",
        substitutions={
            "%{_builddir}": "/build",
            "%{name}": "pkg",
        },
    ),
]


def read_cargo_build_line(path: str) -> str:
    """Return the one uncommented line of path that runs `cargo build`, with backslash continuations
    joined."""
    text: str = (PACKAGE_ROOT / path).read_text().replace("\\\n", " ")
    lines: list[str] = [
        line.strip()
        for line in text.splitlines()
        if "cargo build" in line and not line.strip().startswith("#")
    ]
    assert len(lines) == 1, f"expected one cargo build line in {path}, found {lines}"
    return lines[0]


def run_with_stub_cargo(
    tmp_path: Path,
    command: str,
) -> str:
    """Run command under an outer make's MAKEFLAGS, MFLAGS, and CC, with a cargo on PATH that prints
    the MAKEFLAGS, MFLAGS, and CC it received."""
    stub: Path = tmp_path / "cargo"
    stub.write_text(
        '#!/bin/sh\nprintf "MAKEFLAGS=[%s] MFLAGS=[%s] CC=[%s]" "${MAKEFLAGS-unset}" "${MFLAGS-unset}" "${CC-unset}"\n'
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    env: dict[str, str] = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "MAKEFLAGS": OUTER_MAKEFLAGS,
        "MFLAGS": "-s",
        "CC": "gcc",
    }
    result: subprocess.CompletedProcess = subprocess.run(
        [
            "sh",
            "-c",
            command,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


@pytest.mark.parametrize("case", CARGO_BUILD_FILES, ids=lambda case: case.path)
def test_cargo_build_runs_without_an_outer_makes_makeflags(
    tmp_path: Path,
    case: CargoBuildFile,
) -> None:
    """tikv-jemalloc-sys appends cargo's -j to the MAKEFLAGS it inherits, after an outer make's " --"
    variables, and GNU make 4.4 and later reads that -j as a target ("No rule to make target '-j'").
    """
    command: str = read_cargo_build_line(case.path)
    for macro, value in case.substitutions.items():
        command = command.replace(macro, value)

    output: str = run_with_stub_cargo(
        tmp_path=tmp_path,
        command=command,
    )

    assert "MAKEFLAGS=[unset]" in output or "MAKEFLAGS=[]" in output, output
    assert "MFLAGS=[unset]" in output or "MFLAGS=[]" in output, output
    # Variables the caller set in the environment still reach cargo.
    assert "CC=[gcc]" in output, output
