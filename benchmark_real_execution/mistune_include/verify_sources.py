"""Read Git blobs as bytes and verify the pilot pins; never import target code.

This check neither prepares snapshots nor invokes Docker. Run on the host with
Python -I -S -B. JSON output includes every Git invocation's actual exit code
and content hashes instead of flooding the log with the complete package.
"""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_digest(files: list[dict]) -> str:
    pairs = sorted((item["path"], item["sha256"]) for item in files)
    return digest(json.dumps(pairs, separators=(",", ":")).encode())


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(repository: Path, report: dict) -> None:
    directory = Path(__file__).resolve().parent
    manifest = json.loads((directory / "sources.json").read_bytes())
    oracle = json.loads((directory / "oracle.json").read_bytes())

    def git(*arguments: str) -> bytes:
        command = ["git", "-C", str(repository), *arguments]
        completed = subprocess.run(command, capture_output=True, timeout=30, check=False)
        report["git_commands"].append({
            "argv": command, "exit_code": completed.returncode,
            "stdout_bytes": len(completed.stdout), "stdout_sha256": digest(completed.stdout),
            "stderr": completed.stderr.decode("utf-8", errors="replace"),
        })
        require(completed.returncode == 0, "Git read failed: " + " ".join(command))
        return completed.stdout

    require(git("remote", "get-url", "origin").decode().strip() == manifest["repository_url"],
            "repository origin mismatch")
    variants = manifest["variants"]
    require(set(variants) == {"vulnerable", "fixed"}, "expected two pinned source variants")
    require(git("rev-parse", variants["fixed"]["revision"] + "^").decode().strip()
            == variants["vulnerable"]["revision"], "first-parent relation mismatch")
    driver = directory / "driver.py"
    driver_bytes = driver.read_bytes()
    ast.parse(driver_bytes, filename=str(driver))
    require(digest(driver_bytes) == manifest["driver_sha256"], "driver pin mismatch")
    require(digest((directory / "oracle.json").read_bytes()) == manifest["oracle_file_sha256"],
            "oracle file pin mismatch")
    require(oracle["baseline_argv"] != oracle["security_argv"], "scenario argv must differ")
    outputs = [oracle[key].encode("utf-8") for key in (
        "baseline_stdout", "bypass_stdout", "enforced_stdout",
    )]
    require(len(set(outputs)) == 3 and all(0 < len(data) <= 65536 for data in outputs),
            "expected three distinct bounded observations")
    report["driver_sha256"] = manifest["driver_sha256"]
    report["oracle_file_sha256"] = manifest["oracle_file_sha256"]

    for name, variant in variants.items():
        revision = variant["revision"]
        require(git("rev-parse", "--verify", revision + "^{commit}").decode().strip()
                == revision, "revision mismatch")
        require(git("rev-parse", revision + ":src/mistune").decode().strip()
                == variant["package_git_tree"], "package Git tree mismatch")
        listed = git("ls-tree", "-r", "-z", revision, "src/mistune", "LICENSE")
        observed_files = []
        for entry in listed.split(b"\0"):
            if not entry:
                continue
            metadata, raw_path = entry.split(b"\t", 1)
            mode, kind, oid = metadata.decode("ascii").split()
            require(mode in {"100644", "100755"} and kind == "blob", "non-regular source")
            path = raw_path.decode("utf-8")
            data = git("cat-file", "blob", revision + ":" + path)
            if path.endswith(".py"):
                ast.parse(data, filename=path)
            observed_files.append({
                "path": path, "mode": mode, "git_blob": oid,
                "bytes": len(data), "sha256": digest(data),
            })
        require(observed_files == variant["files"], "package/license inventory mismatch")
        require(tree_digest(observed_files) == variant["source_files_sha256"],
                "source content digest mismatch")
        target_files = observed_files + [{"path": "driver.py", "sha256": digest(driver_bytes)}]
        require(tree_digest(target_files) == variant["target_sha256"],
                "snapshot with driver digest mismatch")
        require(len(target_files) <= 4096
                and sum(item["bytes"] for item in observed_files) + len(driver_bytes) <= 64 * 1024**2,
                "snapshot exceeds sandbox bounds")
        report["variants"][name] = {
            "revision": revision, "files": len(observed_files),
            "source_bytes": sum(item["bytes"] for item in observed_files),
            "package_git_tree": variant["package_git_tree"],
            "source_files_sha256": variant["source_files_sha256"],
            "target_sha256": variant["target_sha256"],
            "target_python_executed": False,
        }
    # Confirm this remains the already-known frozen pair without modifying it.
    frozen = directory.parents[1] / "benchmark_open_source_pairs/independent-v1/cases.json"
    case = next(item for item in json.loads(frozen.read_bytes())["cases"]
                if item["id"] == manifest["known_case_id"])
    for name, variant in variants.items():
        require(case[name + "_revision"] == variant["revision"], "frozen revision mismatch")
        include = next(item for item in variant["files"] if item["path"] == manifest["focus_path"])
        require(case["targets"][0][name + "_sha256"] == include["sha256"],
                "frozen include.py hash mismatch")
    report["frozen_manifest_sha256"] = digest(frozen.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    arguments = parser.parse_args()
    report = {"verification": "static_git_blobs_only", "git_commands": [], "variants": {}}
    try:
        verify(arguments.repository, report)
    except (OSError, ValueError, KeyError, SyntaxError, StopIteration, subprocess.SubprocessError) as exc:
        report.update(passed=False, error=f"{type(exc).__name__}: {exc}")
    else:
        report["passed"] = True
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
