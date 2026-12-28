"""Record the tested Git revision, environment and exact inputs and outputs."""
from hashlib import sha256
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def main():
    if Path(".git").exists():
        rev = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain"]))
    else:
        rev, dirty = os.getenv("SOURCE_REVISION", "unversioned"), None
    files = [Path("requirements-research.txt"), Path("Makefile"), Path("Dockerfile.research"), Path("pyproject.toml")]
    for root in ("results/research", "datasets", "examples", "formal", "configs",
                 "paygate", "docs/figures", "scripts", "tests"):
        files.extend(p for p in sorted(Path(root).rglob("*"))
                     if p.suffix in {".json", ".jsonl", ".py", ".yaml", ".spthy", ".svg", ".sh"})
    packages = {}
    for line in Path("requirements-research.txt").read_text().splitlines():
        if "==" in line:
            name = line.split("==")[0]
            try:
                packages[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                packages[name] = None
    report = dict(revision=rev, dirty=dirty, python=platform.python_version(),
                  system=platform.system(), arch=platform.machine(), installed=packages,
                  run_id=os.getenv("GITHUB_RUN_ID"), sha256={str(p): digest(p) for p in files})
    target = Path("build/manifest.json")
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    print(f"Recorded {len(files)} inputs and reports at {rev}")


if __name__ == "__main__":
    main()
