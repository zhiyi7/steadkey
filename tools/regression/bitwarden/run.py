"""Bitwarden Web Vault and SteadKey CTAP regression. No ports or hardware."""
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tarfile
import uuid

from steadkey_shared.steadkey_workflow import ROOT, IMAGE

HERE = Path(__file__).resolve().parent

VAULT = "ghcr.io/bitwarden/lite@sha256:6cbb03e10bf4ec85e92bc3fa39e94d9e90e8ea7cdd68e427340c67c50441e8a9"


def docker(*args, timeout=120, env=None):
    return subprocess.check_output(["docker", *args], timeout=timeout, text=True,
                                   env=env, stderr=subprocess.PIPE).strip()


def start(stack, network, image, *args, env=None):
    opts = [item for key in (env or {}) for item in ("-e", key)]
    cid = docker("run", "--rm", "--pull=never", "--log-driver=none", "-d", "--network", network,
                 *opts, image, *args, env={**os.environ, **(env or {})})
    if len(cid) != 64 or not all(c in "0123456789abcdef" for c in cid):
        raise RuntimeError("Unexpected container ID")
    stack.callback(docker, "rm", "-fv", cid)
    return cid


def services(stack):
    # Single loopback-only network namespace. The offline fixture uses local
    # instance identifiers, never an installation registered with the cloud.
    vault = start(stack, "none", VAULT, env={
        "BW_DOMAIN": "localhost", "BW_DB_PROVIDER": "sqlite", "BW_ENABLE_SSL": "true",
        "BW_INSTALLATION_ID": str(uuid.uuid4()), "BW_INSTALLATION_KEY": secrets.token_hex(32),
        "globalSettings__baseServiceUri__vault": "https://localhost:8443",
        "globalSettings__disableUserRegistration": "false",
    })
    network = "container:" + vault
    for url in ("api/config", "identity/.well-known/openid-configuration"):
        data = docker("exec", vault, "curl", "-kfs", "--retry", "45", "--retry-delay", "1",
                      "--retry-all-errors", "https://localhost:8443/" + url)
        if url == "api/config":
            print("Bitwarden Lite", json.loads(data)["version"], flush=True)
    return network


def fixture_sources():
    # Select tracked source names, but read working-tree contents so edits are exercised.
    paths = subprocess.check_output([
        "git", "ls-files", "-z", "--", "firmware", "tools/regression/vault_host",
        "tools/regression/private_protocol_host_stubs", "tools/regression/*host_test.c",
    ], cwd=ROOT, stderr=subprocess.PIPE)
    for name in os.fsdecode(paths).split("\0"):
        if name.endswith((".c", ".h", ".inc", ".cmake", "/CMakeLists.txt")):
            yield name
    yield from (
        "protocol/steadkey-private.json", "protocol/steadkey-private-vectors.json",
        "tools/steadkey_shared/steadkey_workflow.py", "tools/regression/steadkey_regression_host.py",
        "tools/regression/steadkey_protocol_generated.py", "tools/regression/private_protocol_vector_test.py",
    )


def copy_sources(container, destination, names):
    # No host bind mount, filesystem owner, timestamp or absolute path in the archive.
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name in names:
            path = ROOT / name
            if Path(name).is_absolute() or ".." in Path(name).parts or path.resolve() != path or not path.is_file():
                raise ValueError("Expected a regular source file")
            item = tarfile.TarInfo(name)
            item.size = path.stat().st_size
            with path.open("rb") as source:
                archive.addfile(item, source)
    subprocess.run(["docker", "cp", "-", f"{container}:{destination}"], input=data.getvalue(),
                   check=True, timeout=60, stderr=subprocess.PIPE)


def run_browser(browser, fixture):
    sys.path.insert(0, str(HERE.parent))
    from authenticator import Authenticator

    command = ["docker", "exec", "-i", "-w", "/tmp/project", fixture, "/opt/esp/entrypoint.sh",
               "env", "PYTHONPATH=/tmp/project/tools", "python", "-B",
               "tools/regression/steadkey_regression_host.py", "--wire-only"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as native:
        try:
            for line in native.stdout:
                if line == b"CTAP ready\n":
                    break
            else:
                raise RuntimeError("Native CTAP fixture did not start")
            device = Authenticator(native)
            with subprocess.Popen(["docker", "exec", "-i", browser, "node", "tools/regression/bitwarden/vault.cjs"],
                                  text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as driver:
                try:
                    for line in driver.stdout:
                        request = json.loads(line)
                        print(json.dumps(device.respond(request)), file=driver.stdin, flush=True)
                finally:
                    driver.stdin.close()
                if driver.wait(timeout=15):
                    raise RuntimeError("Web Vault regression failed")
        finally:
            native.stdin.close()
        if native.wait(timeout=15):
            raise RuntimeError("Native CTAP fixture failed")


def main():
    with (HERE / "Dockerfile").open("rb") as recipe:
        image = subprocess.check_output(["docker", "build", "-q", "-"], stdin=recipe, stderr=subprocess.PIPE,
                                        text=True, timeout=600).strip()
    if subprocess.run(["docker", "image", "inspect", VAULT], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        docker("pull", VAULT, timeout=900)
    with ExitStack() as stack:
        browser = start(stack, services(stack), image)
        fixture = start(stack, "none", IMAGE, "sleep", "infinity")
        docker("exec", fixture, "mkdir", "/tmp/project")
        copy_sources(fixture, "/tmp/project", fixture_sources())
        copy_sources(browser, "/test", ["tools/regression/bitwarden/vault.cjs"])
        signal.alarm(480)
        run_browser(browser, fixture)
        signal.alarm(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    signal.signal(signal.SIGALRM, lambda *_: sys.exit("Bitwarden regression timed out"))
    try:
        main()
    except Exception as error:
        # Raw exceptions can include local paths, command arguments or CTAP data.
        import traceback
        stage = traceback.extract_tb(error.__traceback__, limit=2)[-1].name
        sys.exit(f"Bitwarden regression failed in {stage} ({type(error).__name__})")
