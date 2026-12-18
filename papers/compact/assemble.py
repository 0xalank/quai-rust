"""Build the standalone distribution in the quai-rust checkout. No publication."""
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parent
client = root.parents[1]
lab = client/"research/bgs-cc"
stage = root/"tmp/dist"
sources = lab/"src"
a = client/"results/bgs-compact-20261217"
b = client/"results/bgs-compact-paper-repeat-20261217"
name = "quai-compact-v1"


def copy(src, dest):
    path = stage/dest
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, path)


def benchmark():
    stage.mkdir(parents=True, exist_ok=True)
    if not (stage/"vendor").is_dir():
        subprocess.run(["cargo", "vendor", "--locked", "--offline", "--versioned-dirs",
                        str(stage/"vendor")], cwd=lab, check=True, stdout=subprocess.DEVNULL)
    for f in sources.rglob("*.rs"):
        copy(f, "lab/"+f.relative_to(lab).as_posix())
    for f in ("Cargo.toml", "Cargo.lock", "compact.sh", "check.py", "compact_check.py",
              "compact_summary.py", "coverage_bound.py", "model.py"):
        copy(lab/f, "lab/"+f)
    copy(client/"LICENSE", "lab/LICENSE")
    config = stage/"lab/.cargo/config.toml"
    config.parent.mkdir(exist_ok=True)
    config.write_text('[source.crates-io]\nreplace-with = "local"\n\n[source.local]\n'
                      'directory = "../vendor"\n\n[net]\noffline = true\n')
    for folder, run in ((a, "A"), (b, "B")):
        for f in ("compact.csv", "compact.jsonl", "summary.csv", "host.txt", "timing.txt",
                  "tests.txt", "check.txt", "smoke.jsonl", "smoke.txt", "output.sha256"):
            copy(folder/f, "data/"+run+"/"+f)
        copy(folder/("original-input.sha256" if run == "A" else "input.sha256"),
             "data/"+run+"/input.sha256")
    copy(a/"timed-compact.rs", "data/A/timed-compact.rs")
    copy(a/"coverage.jsonl", "data/coverage.jsonl")
    copy(b/"sensitivity.jsonl", "data/sensitivity.jsonl")
    copy(b/"tree18.jsonl", "data/tree18.jsonl")
    assert (a/"coverage.jsonl").read_bytes().splitlines()[1:] == (b/"coverage.jsonl").read_bytes().splitlines()
    for f in ("proof/Compact.lean", "proof/toy.py", "proof/sensitivity.py", "lean-toolchain", "reproduce.py"):
        copy(root/f, f)


def package():
    for f in ("README.md", "main.tex", "figures.py", "latency.pdf", "link.pdf"):
        copy(root/f, f)
    readme = stage/"README.md"
    readme.write_text(readme.read_text().replace("[Manuscript](output/pdf/quai-compact.pdf)",
                                                 "[Manuscript](quai-compact.pdf)"))
    copy(root/"output/pdf/quai-compact.pdf", "quai-compact.pdf")
    for f in sorted(root.glob("section-*.tex")):
        copy(f, f.name)
    manifest = stage/"SHA256SUMS"
    files = sorted(f for f in stage.rglob("*") if f.is_file() and f != manifest)
    allowed = {"data", "lab", "vendor", "proof"}
    assert all(f.relative_to(stage).parts[0] in allowed or f.parent == stage for f in files)
    assert not any(set(f.relative_to(stage).parts) & {"__pycache__", ".git", ".DS_Store"}
                   or "lab/target/" in f.relative_to(stage).as_posix() for f in files)
    manifest.write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+
                                f.relative_to(stage).as_posix()+"\n" for f in files))
    target = root/"output"/(name+".zip")
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for f in [manifest]+files:
            info = zipfile.ZipInfo(name+"/"+f.relative_to(stage).as_posix(), (2026,12,17,0,0,0))
            info.external_attr = 0o100644 << 16
            z.writestr(info, f.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
    print(target, len(files)+1, "members", hashlib.sha256(target.read_bytes()).hexdigest())


if __name__ == "__main__":
    benchmark()
    if "--stage" not in sys.argv:
        package()
