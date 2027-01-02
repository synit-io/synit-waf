"""Run the profile tests with the CRS and Coraza selected by the root Go module."""

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def module_dir(module):
    metadata = json.loads(subprocess.check_output(["go", "mod", "download", "-json", module]))
    print(f"{module} {metadata['Version']}", flush=True)
    return Path(metadata["Dir"])


def run_tests(root):
    coraza = module_dir("github.com/corazawaf/coraza/v3")
    crs = module_dir("github.com/corazawaf/coraza-coreruleset/crs/v4") / "rules"
    shutil.copyfile(coraza / "coraza.conf-recommended", root / "coraza.conf-recommended")
    shutil.copyfile(crs / "@crs-setup.conf.example", root / "crs-setup.conf")
    shutil.copytree(crs / "@owasp_crs", root / "rules")

    # Go exits successfully for an empty selection or a skipped integration test.
    passed = Counter()
    skipped = []
    command = [
        "go", "test", "-race", "-count=1", "-json", "./internal/waf",
        "-run", "^TestCRSProfiles$",
    ]
    env = dict(os.environ, SYNIT_TEST_CRS_DIR=str(root))
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env=env) as process:
        for line in process.stdout:
            event = json.loads(line)
            if "Output" in event:
                print(event["Output"], end="")
            if event["Action"] == "skip":
                skipped.append(event.get("Test", event["Package"]))
            parts = event.get("Test", "").split("/", 3)
            if event["Action"] == "pass" and len(parts) == 4:
                passed[parts[1], parts[2]] += 1
        if process.wait():
            raise SystemExit("CRS tests failed")

    if skipped:
        raise SystemExit(f"Skipped CRS tests: {', '.join(skipped)}")

    # Minimum request counts per level. Additional cases need no CI changes.
    minimum = {
        "wordpress": (55, 60, 60, 61),
        "api": (12, 12, 14, 15),
        "restricted": (2, 2, 2, 2),
    }
    for profile, counts in minimum.items():
        for level, expected in enumerate(counts, 1):
            actual = passed[profile, f"PL{level}"]
            print(f"{profile} PL{level}: {actual} passed")
            if actual < expected:
                raise SystemExit(f"Expected at least {expected} cases for {profile} PL{level}")
    print(f"CRS: {sum(passed.values())} requests passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="synit-crs-") as directory:
        run_tests(Path(directory))
