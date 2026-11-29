#!/usr/bin/env python3
"""drain-scan GitHub Action runner (stdlib only).

1. validate inputs; refuse anything but Linux x64 (solc release binaries are linux-amd64 ELF)
2. pick the solc versions the scanned files need (pinned manifest action/solc-linux-amd64.sha256,
   default 0.8.24 like the validated CLI; for other pragmas the highest pinned 0.8.x that satisfies
   them); download each official release and refuse it unless it is an ELF with the pinned sha256
3. run the drain-scan CLI once (`scanner/scan.py --format json`), core engine only
4. render the text report (log + job summary) and optional SARIF with the CLI's own renderers
5. exit 0 = below the fail-on threshold, 1 = threshold reached, 2 = tool / compile / input error

No telemetry. The only network access is the solc download from binaries.soliditylang.org.
Inputs arrive as environment variables set by action.yml.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request

ACTION_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(ACTION_DIR)
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.join(REPO_ROOT, "scanner"))

from core import compile as core_compile  # noqa: E402  (our own module; pragma parsing)
import scan as cli  # noqa: E402  (the CLI module: same file list and renderers as `scan`)

SOLC_BASE_URL = "https://binaries.soliditylang.org/linux-amd64/"
DEFAULT_SOLC = "0.8.24"  # the validated CLI default (scan / validate/all.sh)
SEV_RANK = {"high": 3, "medium": 2, "low": 1}
FAIL_ON = {"high": 3, "medium": 2, "low": 1, "none": 99}


def die(msg, code=2):
    print(f"::error title=drain-scan::{msg}")
    sys.exit(code)


def env(name, default=""):
    return os.environ.get(name, default).strip()


def load_manifest():
    pins = {}
    with open(os.path.join(ACTION_DIR, "solc-linux-amd64.sha256")) as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                ver, fname, sha = line.split()
                pins[ver] = (fname, sha)
    return pins


def vkey(v):
    return tuple(int(x) for x in v.split("."))


def needed_versions(files, pins):
    """DEFAULT_SOLC plus, for each pragma it does not satisfy, the highest pinned version that
    does. A pragma no pinned 0.8.x satisfies is an explicit error."""
    need = {DEFAULT_SOLC}
    bad = {}
    for f in files:
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        c = core_compile._parse_pragma(text)
        if not c or core_compile._satisfies(DEFAULT_SOLC, c):
            continue
        sat = [v for v in pins if core_compile._satisfies(v, c)]
        if sat:
            need.add(max(sat, key=vkey))
        else:
            bad.setdefault(c, []).append(f)
    return need, bad


def fetch(url, tries=3):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "drain-scan-action"})
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except Exception as exc:  # network hiccup: retry, then fail loudly
            last = exc
            time.sleep(2 * (i + 1))
    die(f"could not download solc from {url}: {last}")


def install_solc(versions, pins, install_dir):
    """Lay the binaries out the way core/compile.py reads them (SOLC_SELECT_INSTALL_DIR)."""
    local = env("DRAIN_SCAN_SOLC_LOCAL_DIR")  # local testing only: pre-provisioned binaries
    art = os.path.join(install_dir, "artifacts")
    for v in sorted(versions, key=vkey):
        fname, sha = pins[v]
        if local:
            src = os.path.join(local, v, f"solc-{v}")
            if os.path.islink(src):
                die(f"refusing symlinked local solc {v}")
            data = open(src, "rb").read()
        else:
            data = fetch(SOLC_BASE_URL + fname)
        if data[:4] != b"\x7fELF":
            die(f"solc {v} is not an ELF binary; refusing to run it")
        got = hashlib.sha256(data).hexdigest()
        if got != sha:
            die(f"solc {v} sha256 {got} does not match the pinned {sha}; refusing to run it")
        d = os.path.join(art, f"solc-{v}")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, f"solc-{v}")
        with open(p, "wb") as fh:
            fh.write(data)
        os.chmod(p, 0o755)
    with open(os.path.join(install_dir, "global-version"), "w") as fh:
        fh.write(DEFAULT_SOLC)


def write_output(key, value):
    out = env("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write(f"{key}={value}\n")


def summary(lines):
    s = env("GITHUB_STEP_SUMMARY")
    if s:
        with open(s, "a") as fh:
            fh.write("\n".join(lines) + "\n")


def main():
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        die(f"drain-scan action runs on Linux x64 runners only (got {platform.system()} "
            f"{platform.machine()}); use runs-on: ubuntu-latest")

    root = env("INPUT_ROOT", ".") or "."
    path = env("INPUT_PATH", ".") or "."
    exclude = [x.strip() for x in env("INPUT_EXCLUDE").replace("\n", ",").split(",") if x.strip()]
    remap = env("INPUT_REMAPPINGS")
    fail_on = env("INPUT_FAIL_ON", "high").lower()
    sarif = env("INPUT_SARIF", "false").lower()
    on_err = env("INPUT_ON_COMPILE_ERROR", "fail").lower()
    if fail_on not in FAIL_ON:
        die(f"fail-on must be one of high|medium|low|none (got {fail_on!r})")
    if sarif not in ("true", "false"):
        die(f"sarif must be true or false (got {sarif!r})")
    if on_err not in ("fail", "warn"):
        die(f"on-compile-error must be fail or warn (got {on_err!r})")
    for name, val in (("root", root), ("path", path), ("remappings", remap)):
        if val and (os.path.isabs(val) or ".." in os.path.normpath(val).split(os.sep)):
            die(f"{name} must be relative to the repository root and stay inside it")
    if not os.path.isdir(root):
        die(f"root is not a directory: {root}")
    if not os.path.exists(path):
        die(f"path not found: {path}")
    try:
        files = cli._targets_for(path, exclude)
    except SystemExit:
        die(f"no .sol files to scan under {path} (after exclude)")

    pins = load_manifest()
    need, bad = needed_versions(files, pins)
    if bad:
        for c, fs in bad.items():
            print(f"::error title=drain-scan::pragma '{c}' is not satisfied by any pinned solc 0.8.x "
                  f"(drain-scan supports Solidity >=0.8): {', '.join(fs[:5])}")
        sys.exit(2)
    tmp = env("RUNNER_TEMP") or "/tmp"
    install_dir = os.path.join(tmp, "drain-scan-solc")
    shutil.rmtree(install_dir, ignore_errors=True)
    install_solc(need, pins, install_dir)

    cmd = [sys.executable, os.path.join(REPO_ROOT, "scanner", "scan.py"), path,
           "--root", root, "--format", "json", "--no-fail", "--color", "never"]
    if remap:
        cmd += ["--remappings", remap]
    for x in exclude:
        cmd += ["--exclude", x]
    run_env = dict(os.environ, SOLC_SELECT_INSTALL_DIR=install_dir, NO_COLOR="1")
    r = subprocess.run(cmd, capture_output=True, text=True, env=run_env)
    # The action runs the core engine only (it covers all 15 rules; the CLI keeps a Semgrep hit
    # only for a rule without a core detector - none today), so the "semgrep not installed" note
    # is noise here.
    for line in (r.stderr or "").splitlines():
        if "semgrep rules present but `semgrep` not installed" not in line:
            sys.stderr.write(line + "\n")
    if r.returncode != 0:
        die(f"drain-scan exited {r.returncode} (input or compile error)")
    try:
        res = json.loads(r.stdout)
    except json.JSONDecodeError:
        die("drain-scan produced no JSON report")

    findings, skipped = res["findings"], res["skipped"]
    print(cli.render_pretty(findings, path, skipped, color=False))

    sevs = [f["severity"].split("/")[0] for f in findings]
    highest = max(sevs, key=lambda s: SEV_RANK.get(s, 0)) if sevs else "none"
    hit = any(SEV_RANK.get(s, 0) >= FAIL_ON[fail_on] for s in sevs)

    write_output("findings", len(findings))
    write_output("highest-severity", highest)
    if sarif == "true":
        sp = "drain-scan.sarif"
        with open(sp, "w") as fh:
            fh.write(cli.render_sarif(findings, path))
        write_output("sarif-file", sp)

    tally = {s: sevs.count(s) for s in ("high", "medium", "low")}
    lines = ["### drain-scan", "",
             f"{cli._TOOL_NAME} {cli._VERSION} · solc {', '.join(sorted(need, key=vkey))} · "
             f"fail-on `{fail_on}`", "",
             f"**{len(findings)} finding(s)** — high {tally['high']}, medium {tally['medium']}, "
             f"low {tally['low']}; {len(skipped)} file(s) not compiled", ""]
    if findings:
        lines += ["| rule | severity | vector | location |", "|---|---|---|---|"]
        lines += [f"| {f['rule_id']} | {f['severity']} | {f['vector']} | `{f['location']}` |"
                  for f in findings]
    if skipped:
        lines += ["", "Not compiled (no verdict for these files):", ""]
        lines += [f"- `{s['file']}`" for s in skipped]
    lines += ["", "A clean result is not an audit or a security guarantee."]
    summary(lines)

    if skipped:
        msg = (f"{len(skipped)} file(s) could not be compiled, so they were not analyzed: "
               + ", ".join(s["file"] for s in skipped[:5]))
        if on_err == "fail":
            die(msg + " (set on-compile-error: warn to report findings anyway)")
        print(f"::warning title=drain-scan::{msg}")
    if hit:
        print(f"::error title=drain-scan::finding(s) at or above fail-on={fail_on} "
              f"(highest: {highest})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
