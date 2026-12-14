"""Run concurrent Compose scenarios and interrupt one after startup."""

import os
from pathlib import Path
import signal
import subprocess
from concurrent.futures import ThreadPoolExecutor


def scenario(interrupt):
    script = Path(__file__).with_name("run-docker-e2e.sh")
    with subprocess.Popen([script], stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            if line.startswith("Docker test project "):
                project, _, directory = line.rstrip().split(maxsplit=3)[3].partition(" in ")
            if interrupt and line.startswith("Started synit-e2e-"):
                os.kill(process.pid, signal.SIGTERM)
        code = process.wait()
    expected = 130 if interrupt else 0
    if code != expected:
        raise RuntimeError(f"expected exit {expected}, got {code}")
    if Path(directory).exists():
        raise RuntimeError(f"temporary directory remains for {project}")
    for command in (["ps", "-aq"], ["network", "ls", "-q"], ["volume", "ls", "-q"]):
        if subprocess.check_output(["docker", *command, "--filter", f"label=com.docker.compose.project={project}"]):
            raise RuntimeError(f"resources remain for {project}: {command}")
    if subprocess.check_output(["docker", "image", "ls", "-q", f"{project}-synit-waf"]):
        raise RuntimeError(f"build image remains for {project}")
    return project


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=2) as pool:
        if len(set(pool.map(scenario, [False, True]))) != 2:
            raise RuntimeError("concurrent tests shared a Compose project")
