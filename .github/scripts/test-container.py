#!/usr/bin/env python3
# Copyright (c) 2024-2026 Zuplu
# SPDX-License-Identifier: MIT

"""Test a locally loaded image offline, optionally comparing its build artifacts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=45)
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args)}: {result.stderr}")
    return result


def wait_for_fetch(container, attempts):
    # With no external network every attempt must fail without affecting readiness.
    for _ in range(30):
        logs = docker("logs", container)
        if (logs.stdout + logs.stderr).count("WARNING: UPKI refresh failed") >= attempts:
            return
        time.sleep(1)
    raise RuntimeError(f"Missing offline UPKI fetch attempt {attempts}")


def wait_healthy(container):
    for _ in range(30):
        state = json.loads(docker("inspect", container).stdout)[0]["State"]
        if state.get("Health", {}).get("Status") == "healthy":
            return
        if not state["Running"]:
            logs = docker("logs", container)
            raise RuntimeError(logs.stdout + logs.stderr)
        time.sleep(1)
    raise RuntimeError("Container did not become healthy")


def check_legacy_mount(image, directory, run):
    legacy = Path(directory) / "legacy"
    legacy.mkdir()
    legacy.chmod(0o755)
    key = legacy / "trusted-key.key"
    original = (ROOT / "deployments/trusted-key.initial").read_bytes()
    key.write_bytes(original)
    key.chmod(0o644)
    old = f"type=bind,source={legacy},target=/var/lib/unbound,readonly"
    container = docker(*run, "-e", "TLSPOL_UPKI_FETCH=0", "--mount", old, image).stdout.strip()
    try:
        for start in (1, 2):
            if start == 2:
                docker("restart", "--time=15", container)
            wait_healthy(container)
            logs = docker("logs", container).stderr
            assert logs.count("Remove the obsolete /var/lib/unbound mount") == start
            assert logs.count("Imported the Unbound DNSSEC trust anchor") == 1
            assert key.read_bytes() == original
            docker("exec", container, "sh", "-ec", """
                test "$(/bin/busybox stat -c %a /data/unbound)" = 700
                test "$(/bin/busybox stat -c %a /data/unbound/trusted-key.key)" = 600
            """)
    finally:
        docker("rm", "-fv", container)


def check_artifacts(container, root):
    programs = {
        "postfix-tlspol": "go-artifact/postfix-tlspol",
        "unbound": "unbound-artifact/usr/sbin/unbound",
        "unbound-checkconf": "unbound-artifact/usr/sbin/unbound-checkconf",
        "upki": "upki-artifact/usr/bin/upki",
    }
    for program, artifact in programs.items():
        expected = hashlib.sha256((root / artifact).read_bytes()).hexdigest()
        actual = docker("exec", container, "/bin/busybox", "sha256sum", "/tlspol-bin/" + program)
        assert actual.stdout.split()[0] == expected, f"Image differs from {artifact}"


def main(image, artifacts=None):
    config = json.loads(docker("image", "inspect", image).stdout)[0]["Config"]
    assert config["Labels"]["org.opencontainers.image.licenses"] == "MIT"
    assert config["User"] == "default"
    assert set(config["ExposedPorts"]) == {"8642/tcp"}
    assert config["Entrypoint"] == ["/entrypoint.sh"]
    with tempfile.TemporaryDirectory(prefix="tlspol-container-test-") as directory:
        Path(directory).chmod(0o755)  # The Docker daemon may run as a separate unprivileged user.
        # No public network: local SOA satisfies the existing readiness check.
        path = Path(directory) / "unbound.conf"
        text = (ROOT / "deployments/unbound.conf").read_text()
        text = text.replace("remote-control:", '''  local-zone: "." static
  local-data: ". 60 IN SOA ns.test. hostmaster.test. 1 60 60 60 60"
  local-data: "example.test. 60 IN MX 10 mail.example.test."
  local-data: "mail.example.test. 60 IN A 192.0.2.1"
remote-control:''')
        path.write_text(text)
        path.chmod(0o644)
        run = ("run", "-d", "--network=none", "--read-only", "--cap-drop=ALL",
               "-e", "TLSPOL_VERSION_CHECK=0",
               "--security-opt=no-new-privileges", "--pids-limit=256",
               "--volume", "/data", "--tmpfs", "/tmp:noexec,nosuid,nodev,size=16m",
               "--mount", f"type=bind,source={path},target=/etc/unbound/unbound.conf,readonly",
               "--health-interval=1s", "--health-start-period=1s")
        check_legacy_mount(image, directory, run)
        container = docker(*run, image).stdout.strip()
        try:
            wait_healthy(container)
            assert "/var/lib/unbound" not in docker("logs", container).stderr
            if artifacts is not None:
                check_artifacts(container, Path(artifacts))
            version = json.loads((ROOT / "deployments/dependencies/upki.json").read_text())["version"]
            assert docker("exec", container, "upki", "--version").stdout.strip() == f"upki {version}"
            assert 'cache-dir = "/data/upki"' in docker("exec", container, "upki", "show-config").stdout
            for name in ("LICENSE", "THIRD_PARTY_LICENSES"):
                shipped = docker("exec", container, "/bin/busybox", "cat", "/usr/share/postfix-tlspol/" + name)
                assert shipped.stdout == (ROOT / name).read_text(), name
            wait_for_fetch(container, 1)
            docker("exec", container, "sh", "-ec", """
                test ! -w /tlspol-bin
                for program in postfix-tlspol unbound unbound-checkconf upki; do
                    test "$(command -v "$program")" = "/tlspol-bin/$program"
                    test ! -w "/tlspol-bin/$program"
                    test ! -e "/usr/bin/$program"
                    test ! -e "/usr/sbin/$program"
                done
                for notice in LICENSE.OpenSSL LICENSE.Unbound go-dependencies.txt upki-dependencies.txt; do
                    test -s "/usr/share/postfix-tlspol/$notice"
                done
                test ! -e /usr/bin/cargo
                test ! -e /usr/bin/rustc
                test ! -e /usr/lib/rustlib
                test ! -e /root/.cargo
                mkdir -p /data/upki/revocation
                echo preserved > /data/upki/revocation/marker
                # Advance the actual two-hour timer without waiting two hours.
                timer=$(/bin/busybox ps -o pid,args | /bin/busybox awk '$2=="sleep" && $3=="7200" {print $1}')
                kill "$timer"
            """)
            wait_for_fetch(container, 2)
            docker("exec", container, "unbound-checkconf", "/etc/unbound/unbound.conf")
            modules = docker("exec", container, "unbound-checkconf", "-o", "module-config", "/etc/unbound/unbound.conf").stdout
            assert "validator iterator" in modules, modules
            docker("exec", container, "nslookup", "-type=MX", "example.test", "127.0.0.1:8053")
            typo = docker("exec", container, "postfix-tlspol", "query", "example.test", check=False)
            assert typo.returncode != 0 and "-query DOMAIN" in typo.stderr
            query = docker("exec", container, "postfix-tlspol", "-query", "example.test").stdout
            assert json.loads(query) and "TEMP" not in query, query
            anchor = docker("exec", container, "unbound-checkconf", "-o", "auto-trust-anchor-file", "/etc/unbound/unbound.conf").stdout
            assert anchor.strip() == "/data/unbound/trusted-key.key", anchor
            docker("exec", container, "sh", "-ec", "test ! -d /var/lib/unbound; test -s /data/unbound/trusted-key.key; test -w /data/unbound/trusted-key.key; test -r /etc/ssl/certs/ca-certificates.crt; test ! -e /sbin/apk; test ! -e /usr/local/go; test ! -e /usr/include; test ! -e /sources; test ! -e /work")
            docker("stop", "--time=15", container)
            assert docker("inspect", "--format={{.State.ExitCode}}", container).stdout.strip() == "0"
            # The same supervisor must fail when either child exits unexpectedly.
            for process in ("unbound", "postfix-tlspol"):
                docker("start", container)
                for _ in range(30):
                    ready = docker("exec", container, "wget", "-q", "-T", "1", "-O", "/dev/null", "http://127.0.0.1:8642/metrics", check=False)
                    if ready.returncode == 0:
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("Restart did not become ready")
                docker("exec", container, "sh", "-ec", "test -s /data/upki/revocation/marker")
                if process == "unbound":
                    wait_for_fetch(container, 3)
                docker("exec", container, "/bin/busybox", "killall", "-TERM", process)
                code = docker("wait", container).stdout.strip()
                assert code != "0", f"Unexpected {process} exit was hidden"
        finally:
            docker("rm", "-fv", container)
    print("Offline checks passed for legacy mounts, startup, health, UPKI retries and persistence, DNSSEC, DNS, application query, shutdown and child failures")


if __name__ == "__main__":
    main(*sys.argv[1:])
