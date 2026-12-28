"""Run PacketExplorer Chromium tests and collect a portable diagnostics archive.

Default suite targets release gates. Full suite additionally runs Python browser
workflow commands, including grid-double tests, not native Linux-only checks.
"""
from pathlib import Path
import argparse, datetime, hashlib, importlib.metadata, json, os, platform, re, shlex
import signal, subprocess, sys, time, zipfile
from release_integrity import suite_digest

ROOT = Path(__file__).resolve().parents[1]
QUICK = [
    "tests/w2ui-real.py --origin localhost",
    "tests/w2ui-real.py --origin file",
    "tests/pages-demo-browser.py",
    "tests/analysis-dialogs-rc93-browser.py",
    "tests/mobile-dialogs.py",
    "tests/lua-watch-browser.py",
    "tests/wasmoon-desegment-rc87-browser.py",
    "tests/wasmoon-modules-rc80-browser.py",
    "tests/wasmoon-live.py",
    "tests/expert-rc85-browser.py",
    "tests/reconstructed-events-rc88-browser.py",
    "tests/js-dissectors-browser.py",
    "tests/js-tree-browser.py",
    "tests/opcua-password-rc76-browser.py",
    "tests/frame-navigation-rc72-browser.py",
    "tests/websocket-latency-rc90-browser.py",
    "tests/websocket-stability-rc89-browser.py",
    "tests/performance.py --counts 10000 100000",
    "tests/filter-interaction-rc96-browser.py",
    "tests/detail-ui-rc97-browser.py",
    "tests/filter-rc17-browser.py",
    "tests/plugin-editor-rc102-browser.py",
    "tests/opcua-sdu-rc105-browser.py",
    "tests/sdu-rc107-browser.py",
    "tests/reassembly-rc112-browser.py",
    "tests/reassembly-rc113-browser.py",
    "tests/row-type-rc116-browser.py",
    "tests/tcp-replay-rc118-browser.py",
    "tests/tcp-replay-rc118-browser.py --cache-entries 16",
    "tests/chunked-engine-browser.py",
    "tests/trdp-detail-rc132-browser.py",
    "tests/qa-detail-corpus-rc133-browser.py",
    "tests/qa-analysis-workflow-rc134-browser.py",
    "tests/qa-live-soak-rc136-browser.py",
    "tests/standard-headers-browser.py",
    "tests/websocket-live-controls.py",
    "tests/websocket-live-views.py",
    "tests/workspace.py",
]

# Eight failed RC96 tests from the external Windows report, plus the new RC97 UI gate.
RC96_RETEST = [QUICK[i] for i in (0,1,2,3,4,5,9,11,18)]

ASSET_TESTS = {"tests/qa-live-soak-rc136-browser.py","tests/qa-analysis-workflow-rc134-browser.py","tests/qa-detail-corpus-rc133-browser.py","tests/trdp-detail-rc132-browser.py","tests/analysis-dialogs-rc93-browser.py", "tests/mobile-dialogs.py", "tests/lua-watch-browser.py", "tests/filter-interaction-rc96-browser.py", "tests/detail-ui-rc97-browser.py", "tests/plugin-editor-rc102-browser.py", "tests/opcua-sdu-rc105-browser.py", "tests/sdu-rc107-browser.py","tests/sdu-performance-rc108-browser.py","tests/reassembly-rc112-browser.py","tests/reassembly-rc113-browser.py","tests/ip-live-rc115-browser.py","tests/row-type-rc116-browser.py","tests/tcp-replay-rc118-browser.py"}
NON_BROWSER_TESTS = {"tests/release-integrity-rc129.py","tests/qa-gate-rc133.py","tests/qa-gate-rc134.py","tests/qa-live-gate-rc136.py"}
ASSET_NAMES = ("w2ui-2.0.es6.min.js", "w2ui-2.0.min.css")

def suite(full=False):
    commands = list(QUICK)
    if full: commands.append("tests/sdu-performance-rc108-browser.py")
    if full: commands.append("tests/ip-live-rc115-browser.py")
    if full:
        workflow = (ROOT / ".github/workflows/test.yml").read_text(encoding="utf-8")
        for cmd in re.findall(r"^\s*- run: python (tests/[^\n]+)$", workflow, re.M):
            if cmd.split()[0] in ("tests/lua-shim.py", "tests/syslog-text-native-lua.py", "tests/websocket-wrapper.py"):
                continue
            if cmd not in commands:
                commands.append(cmd)
    return commands

def run_one(argv, label, directory, seconds, number):
    name = f"{number:03d}-{re.sub(r'[^A-Za-z0-9._-]+', '-', label)[:85]}.log"
    log = directory / name
    start = time.monotonic()
    env = os.environ.copy()
    env.update(PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    code = None
    status = "ERROR"
    with log.open("wb") as out:
        out.write(("Command: " + " ".join(argv) + "\n\n").encode("utf-8")); out.flush()
        try:
            kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
            p = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, **kwargs)
            try:
                code = p.wait(timeout=seconds)
                status = "PASS" if code == 0 else "FAIL"
            except subprocess.TimeoutExpired:
                status = "TIMEOUT"
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], stdout=out, stderr=subprocess.STDOUT, check=False)
                else:
                    try: os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                try: p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill(); p.wait()
                code = p.returncode
        except OSError as e:
            out.write(("\nCould not start: " + str(e) + "\n").encode("utf-8"))
    return {"name": label, "status": status, "exit_code": code, "seconds": round(time.monotonic()-start, 3), "log": name}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retest-rc96", action="store_true", help="Run the eight failed RC96 Windows tests and the new detail UI test.")
    parser.add_argument("--coverage", action="store_true", help="Opt-in Chromium main-page V8 coverage; requires Node.js and may affect timing.")
    parser.add_argument("--full", action="store_true", help="Run the expanded browser suite.")
    parser.add_argument("--install", action="store_true", help="Install required packages and Playwright-managed Chromium.")
    parser.add_argument("--assets", type=Path, help="Use authentic local W2UI 2.0.0 files instead of fetching pinned CDN assets.")
    parser.add_argument("--reports-dir", type=Path, help="Override output directory for collection of release evidence.")
    parser.add_argument("--list", action="store_true", help="List test commands without executing or installing anything.")
    parser.add_argument("--test", action="append", help="Run only commands whose name contains this text; repeatable.")
    parser.add_argument("--soak-seconds", type=int, default=45, help="Timed RC136 live test duration, 45..1800 seconds.")
    parser.add_argument("--timeout", type=int, default=300, help="Per-test timeout in seconds (default: 300).")
    args = parser.parse_args()
    if not 45 <= args.soak_seconds <= 1800: parser.error("--soak-seconds must be 45..1800")
    if args.timeout <= 0: parser.error("--timeout must be positive")
    commands = RC96_RETEST.copy() if args.retest_rc96 else suite(args.full)
    if args.test:
        commands = [c for c in suite(True) if any(x.lower() in c.lower() for x in args.test)]
    if not commands: parser.error("No matching tests")
    if args.list:
        print("\n".join(commands)); return 0
    reports = args.reports_dir.resolve() if args.reports_dir else ROOT / "reports"
    ident = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    index_bytes = (ROOT / "index.html").read_bytes()
    match = re.search(rb'data-build="([^"]+)"', index_bytes)
    build = match.group(1).decode("ascii") if match else "unknown"
    rc_match = re.search(r"-rc\.(\d+)$", build)
    label = "RC" + rc_match.group(1) if rc_match else build
    directory = reports / f"{label}-{ident}"
    directory.mkdir(parents=True, exist_ok=False)
    archive = reports / f"PacketExplorer-Chromium-Report-{ident}.zip"
    report = {"build": build, "index_sha256": hashlib.sha256(index_bytes).hexdigest(), "test_suite_sha256": suite_digest(ROOT),
              "timestamp": datetime.datetime.now().astimezone().isoformat(), "platform": platform.platform(),
              "architecture": platform.machine(), "processor": platform.processor(), "logical_cpus": os.cpu_count(),
              "python": platform.python_version(), "suite": "rc96-retest" if args.retest_rc96 else "full" if args.full else "focused" if args.test else "quick",
              "requested": commands, "setup": [], "results": [], "not_run": []}
    report["soak_seconds"]=args.soak_seconds
    coverage_runs=[]
    no_browser=NON_BROWSER_TESTS
    if args.coverage: report["coverage"]={"status":"PENDING","scope":"Chromium main page; no workers/popups"}
    seq = 0
    def execute(argv, label, timeout):
        nonlocal seq
        seq += 1
        print(f"[{seq:02d}] {label}", flush=True)
        result = run_one(argv, label, directory, timeout, seq)
        print(f"     {result['status']} ({result['seconds']} s)", flush=True)
        return result

    try:
        if args.install:
            for label, params in [
                ("setup-python-packages", ["-m", "pip", "install", "-r", "tests/requirements.txt"]),
                ("setup-chromium", ["-m", "playwright", "install", "chromium"])
            ]:
                result = execute([sys.executable, *params], label, 900)
                report["setup"].append(result)
                if result["status"] != "PASS": break
        for pkg in ("playwright", "websockets"):
            try: report[pkg] = importlib.metadata.version(pkg)
            except importlib.metadata.PackageNotFoundError: report[pkg] = None
        if not any(r["status"] != "PASS" for r in report["setup"]):
            probe = """from playwright.sync_api import sync_playwright
from pathlib import Path
with sync_playwright() as pw:
    opts={'executable_path':'/usr/bin/chromium'} if Path('/usr/lib/chromium/chromium').exists() else {}
    b=pw.chromium.launch(**opts,args=['--no-sandbox','--disable-dev-shm-usage'])
    print('Chromium version:',b.version)
    p=b.new_page(); p.set_content('<h1>PacketExplorer</h1>')
    assert p.locator('h1').inner_text()=='PacketExplorer'
    b.close()
"""
            report["setup"].append(execute([sys.executable, "-c", probe], "chromium-preflight", 90))
        if all(r["status"] == "PASS" for r in report["setup"]):
            assets_ok = True
            assets = args.assets.resolve() if args.assets else directory / "w2ui-assets"
            if any(c.split()[0] in ASSET_TESTS for c in commands):
                # Fetch the same pinned upstream URLs used by the online analyzer.
                # This uses HTTPS verification, bounded reads and records hashes.
                asset_probe = """import hashlib,sys,urllib.request
from pathlib import Path
d=Path(sys.argv[1]); local=sys.argv[2]=='local'
d.mkdir(parents=True,exist_ok=True)
for name in ('w2ui-2.0.es6.min.js','w2ui-2.0.min.css'):
    p=d/name
    if not local:
        with urllib.request.urlopen('https://cdn.jsdelivr.net/npm/w2ui@2.0.0/'+name,timeout=30) as r:
            data=r.read(8*1024*1024+1)
        if not 0<len(data)<=8*1024*1024: raise ValueError('W2UI asset size invalid')
        p.write_bytes(data)
    if not 0<p.stat().st_size<=8*1024*1024: raise ValueError('W2UI asset size invalid')
    data=p.read_bytes()
    if name.endswith('.js') and b'w2ui 2.0.0' not in data[:2048].lower(): raise ValueError('Unexpected W2UI JS header')
    print(name,hashlib.sha256(data).hexdigest())
"""
                result=execute([sys.executable,"-c",asset_probe,str(assets),"local" if args.assets else "cdn"],"setup-w2ui-assets",90)
                report["setup"].append(result); assets_ok=result["status"]=="PASS"
            for cmd in commands:
                parts=shlex.split(cmd)
                if parts[0] in ASSET_TESTS:
                    if not assets_ok: continue
                    if parts[0] in ("tests/qa-live-soak-rc136-browser.py","tests/qa-analysis-workflow-rc134-browser.py","tests/qa-detail-corpus-rc133-browser.py","tests/trdp-detail-rc132-browser.py","tests/analysis-dialogs-rc93-browser.py","tests/filter-interaction-rc96-browser.py","tests/detail-ui-rc97-browser.py","tests/plugin-editor-rc102-browser.py","tests/opcua-sdu-rc105-browser.py","tests/sdu-rc107-browser.py","tests/sdu-performance-rc108-browser.py","tests/reassembly-rc112-browser.py","tests/reassembly-rc113-browser.py","tests/ip-live-rc115-browser.py","tests/row-type-rc116-browser.py","tests/tcp-replay-rc118-browser.py"):
                        parts.extend(["--assets",str(assets)])
                    else: parts.extend(str(assets/n) for n in ASSET_NAMES)
                if parts[0]=="tests/qa-live-soak-rc136-browser.py": parts.extend(["--seconds",str(args.soak_seconds)])
                if args.coverage and parts[0] not in no_browser:
                    snapshot=directory/f"coverage-{len(coverage_runs)+1:03d}.json"
                    row=execute([sys.executable,"tools/browser_coverage_wrapper.py",str(snapshot),*parts],cmd,args.timeout)
                    ok=False
                    if snapshot.is_file():
                        try:
                            d=json.loads(snapshot.read_text(encoding="utf-8"));ok=bool(d["snapshots"]) and not d["errors"]
                        except Exception:pass
                    coverage_runs.append({"command":cmd,"snapshot":snapshot.name,"runtime":"chromium","status":"PASS" if row["status"]=="PASS" and ok else "FAIL"})
                    report["results"].append(row)
                else:
                    report["results"].append(execute([sys.executable, *parts], cmd, args.timeout))
    except KeyboardInterrupt:
        report["interrupted"] = True
    finally:
        executed = {r["name"] for r in report["results"]}
        report["not_run"] = [c for c in commands if c not in executed]
        report["counts"] = {s:sum(r["status"]==s for r in report["results"]) for s in ("PASS","FAIL","TIMEOUT","ERROR")}
        if args.coverage:
            (directory/"runs.json").write_text(json.dumps(coverage_runs,indent=2),encoding="utf-8")
            (directory/"identity.json").write_text(json.dumps({k:report[k] for k in ("build","index_sha256","test_suite_sha256")}),encoding="utf-8")
            required_coverage=sum(c.split()[0] not in no_browser for c in commands)
            if coverage_runs and len(coverage_runs)==required_coverage and all(x["status"]=="PASS" for x in coverage_runs):
                result=execute(["node","--expose-internals","tools/coverage-report.mjs",str(directory)],"chromium-coverage-report",300)
                report["coverage"]={"status":result["status"],"commands":len(coverage_runs),"log":result["log"]}
            else:
                report["coverage"]={"status":"INCOMPLETE","commands":len(coverage_runs),"required":required_coverage}
        (directory/"summary.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n", encoding="utf-8")
        summary = [f"PacketExplorer {label} Chromium - {report['timestamp']}", str(report["counts"]), f"NOT RUN: {len(report['not_run'])}", ""]
        summary.extend(f"{r['status']:8} {r['seconds']:8.3f}s  {r['name']}  ({r['log']})" for r in report["setup"]+report["results"])
        (directory/"REPORT.txt").write_text("\n".join(summary)+"\n", encoding="utf-8")
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for file in sorted(directory.iterdir()):
                if file.is_file(): z.write(file,file.name)
        print("\n"+"\n".join(summary[:3]), flush=True)
        print(f"Report: {archive}", flush=True)
    return 0 if all(r["status"]=="PASS" for r in report["setup"]+report["results"]) and not report["not_run"] and (not args.coverage or report["coverage"]["status"]=="PASS") else 1

if __name__ == "__main__":
    raise SystemExit(main())
