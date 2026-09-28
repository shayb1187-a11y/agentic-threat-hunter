"""Build the self-contained Colab notebook that runs a sealed real-case bundle on a GPU.

The notebook embeds the application source (Python, package metadata and named offline
tests only), installs Ollama, asks for the case-bundle ZIP built locally with
``python -m ath.evaluation.real_cases build``, and runs:

1. the three synthetic development cases as a smoke gate (the stack works on this GPU);
2. the bundle's investigable real cases, both arms, under the frozen profile.

No telemetry, labels, credentials or results are embedded; the case bundle is uploaded
at run time and copied into the exported results so they are self-contained.

It now emits the holdout-v1-windows notebook. The earlier v6 regression notebook
(tag ``v6-regression-frozen``) is a historical artifact kept outside the repository;
this builder no longer regenerates it, because its embedded source must stay
byte-identical to the run it belongs to.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import textwrap
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "notebooks" / "ath_holdout_gpu.ipynb"
LADDER_TARGET = ROOT / "notebooks" / "ath_dev_seen_ladder_gpu.ipynb"
LADDER = ("operational-v8a", "operational-v8b", "operational-v8c", "operational-v8d", "operational-v8")
"""The v8 ablation rungs, in order. v6 is not rerun: its sealed holdout-v1 rows are the baseline."""
DEV_SEEN_BANNER = (
    "**DEV-SEEN: these cases were already evaluated and examined. Nothing this notebook "
    "produces is a result.** It reruns the v8 ablation ladder on the holdout-v1 bundle to see "
    "where each change helps or hurts before a fresh holdout measures it.")

TESTS = ("tests/_builders.py", "tests/test_real_cases.py", "tests/test_control_plane_v6.py", "tests/test_observation_references.py",
         "tests/test_auth_execution.py", "tests/test_evidence_verification.py", "tests/test_d1_investigator.py")
LADDER_TESTS = TESTS + ("tests/test_operational_v8.py", "tests/test_benign_guard_v2.py",
                        "tests/fixtures/frozen_identity.json")
"""The ladder notebook also ships and runs the v8 and guard-v2 contract tests (the v8
tests read the frozen tool-surface fixture). The holdout notebook's set is unchanged."""
HOLDOUT_V2_TARGET = ROOT / "notebooks" / "ath_holdout_v2_gpu.ipynb"
HOLDOUT_V2_TESTS = LADDER_TESTS + ("tests/test_holdout_v2.py",)
"""The holdout-v2 notebook ships the ladder set plus the holdout-v2 protocol tests."""
HOLDOUT_V2_BANNER = (
    "**Pre-registered holdout-v2.** One sealed primary endpoint: the primary arm against the "
    "baseline arm, both named, with their profile hashes, in the spec and sealed in the freeze "
    "before any model call. Every other arm is a secondary diagnostic: its full panel is "
    "reported, and where it beats the primary that is a finding, never the conclusion.")


def source_bundle(tests=TESTS):
    paths = sorted((ROOT / "src" / "ath").rglob("*.py"))
    paths += [ROOT / name for name in ("pyproject.toml", "main.py", *tests)]
    contents = {p.relative_to(ROOT).as_posix(): p.read_bytes().replace(b"\r\n", b"\n") for p in paths}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(contents.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 9, 24, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    bundle = buffer.getvalue()
    source_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()
                     if name.startswith("src/ath/")}
    source_hash = hashlib.sha256(json.dumps(source_hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return bundle, hashlib.sha256(bundle).hexdigest(), source_hash


def build(target: Path = TARGET, ladder: tuple[str, ...] | None = None, holdout_v2: bool = False) -> Path:
    """Build the holdout notebook, with ``ladder`` the DEV-SEEN ablation-ladder notebook, or
    with ``holdout_v2`` the pre-registered holdout-v2 notebook (arms come from the sealed spec)."""
    if ladder and holdout_v2:
        raise ValueError("choose one variant")
    bundle, bundle_hash, source_hash = source_bundle(
        HOLDOUT_V2_TESTS if holdout_v2 else LADDER_TESTS if ladder else TESTS)
    cells = []

    def add(kind, source):
        cell = {"cell_type": kind, "metadata": {}, "source": textwrap.dedent(source).strip().splitlines(keepends=True)}
        if kind == "code":
            cell.update(execution_count=None, outputs=[])
        cells.append(cell)

    add("markdown", """
        # Agentic Threat Hunter — holdout-v1-windows evaluation on Colab GPU

        **Start a fresh session: Runtime → Change runtime type → T4 GPU, then Run all.**
        You will be asked to upload one ZIP: the case bundle you built locally with
        `python -m ath.evaluation.real_cases build --spec <spec.json> --bundle <dir>`.
        Zip the bundle folder as it is; the notebook finds its `BUNDLE.json`.

        The notebook first runs the three synthetic development cases as a smoke gate.
        Only if all three complete does it run the bundle's investigable real cases,
        comparing deterministic specialists with `qwen3.5:9b` under the frozen
        operational-v6 profile. Undetected, ambiguous and unresolved-label cases are
        listed in the results, never dropped.

        A bundle built with `"seed_mode": "analyst"` is **analyst-seeded investigation,
        not end-to-end ATH**: each case starts from its labelled anchor events whether or
        not ATH detection raised it. The notebook prints the mode, and every summary
        records it.

        **Disconnects.** With `USE_DRIVE = True` (the default) every result is written to
        your Google Drive as it is produced, under `MyDrive/ath-holdout-runs/`. If Colab
        disconnects, reconnect a T4 runtime and choose Run all again: saved rows are
        validated and skipped, the bundle is reused from Drive without a new upload, and
        the run continues with the next unfinished case. Keep the tab open while it runs.
        Each stage's duration is printed and appended to `timings.log` in the results.

        **Holdout-v1-windows.** The headline verdict covers the 12 primary Windows cases
        only, under rules sealed in the freeze before any model call. The Kubernetes
        cases are a benign-only secondary check reported apart from the verdict, and
        Kubernetes malicious discrimination was not evaluated. The summary states this.

        **RAM guard.** If free host RAM falls below the guard's floor, the blocked row is
        recorded as an attempt stub, Ollama is restarted, the page cache dropped, the
        model preloaded again, and the run resumes. At most two restarts.

        Results are exploratory unless the cases were sealed before any prompt change.
        The verifier checks cited evidence, not the model's prose or intent.
    """)
    add("code", f'''
        from pathlib import Path
        import sys, os, json, subprocess, hashlib, time, urllib.request

        MODEL = "qwen3.5:9b"
        PROFILE = "operational-v6"
        OLLAMA_VERSION = "0.34.1"
        BUNDLE_SHA256 = "{bundle_hash}"
        EXPECTED_SOURCE_SHA256 = "{source_hash}"
        RUN_ID = "holdout-9b-v6-" + BUNDLE_SHA256[:12]
        REPO = Path("/content") / ("ath-source-" + BUNDLE_SHA256[:12])
        USE_DRIVE = True  # Save results to Google Drive as they are produced; survives disconnects.
        DRIVE_ROOT = Path("/content/drive/MyDrive/ath-holdout-runs")
        if USE_DRIVE:
            from google.colab import drive
            drive.mount("/content/drive")
        OUTPUT = (DRIVE_ROOT if USE_DRIVE else Path("/content")) / ("ath-results-" + RUN_ID)
        OUTPUT.mkdir(parents=True, exist_ok=True)
        DEV, REAL = OUTPUT / "dev-gate", OUTPUT / "real"
        RESTORE_CHECKPOINT = False  # Only for USE_DRIVE = False: restore this notebook's checkpoint ZIP.

        STARTED = [time.perf_counter(), time.perf_counter()]
        def stage_done(name):
            now = time.perf_counter()
            line = f"{{time.strftime('%Y-%m-%d %H:%M:%S')}} {{name}}: {{now - STARTED[1]:.0f}} s (session total {{now - STARTED[0]:.0f}} s)"
            STARTED[1] = now
            print(line, flush=True)
            with (OUTPUT / "timings.log").open("a", encoding="utf-8") as handle: handle.write(line + "\\n")

        print({{"model": MODEL, "profile": PROFILE, "output": str(OUTPUT)}})
        print("Resuming: rows already saved will be validated and skipped." if (REAL / "FREEZE.json").exists() else "New run.")
    ''')
    add("markdown", "## 1. Check the GPU and install the bundled source\nRun this in a fresh session to avoid importing an older ATH version.")
    add("code", f'''
        #@title Verify GPU and install the application
        import base64, io, zipfile, shutil
        assert shutil.which("nvidia-smi"), "Select a T4 GPU runtime and reconnect."
        gpu_info = subprocess.check_output(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"], text=True)
        print(gpu_info)
        assert not any(key == "ath" or key.startswith("ath.") for key in sys.modules), "Restart the session before reinstalling ATH."
        payload = base64.b64decode({base64.b64encode(bundle).decode()!r})
        assert hashlib.sha256(payload).hexdigest() == BUNDLE_SHA256, "Source bundle is damaged."
        REPO.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for member in archive.infolist():
                target = (REPO / member.filename).resolve()
                assert REPO.resolve() in target.parents, "Invalid source path"
                data = archive.read(member)
                if target.exists():
                    assert target.read_bytes() == data, f"Source changed: {{target}}; use a fresh runtime."
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as handle: handle.write(data)
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-e", str(REPO), "pandas==2.2.3", "pytest>=7.4"], check=True)
        sys.path.insert(0, str(REPO / "src"))
        from ath.evaluation.auth_execution import source_hash
        assert source_hash() == EXPECTED_SOURCE_SHA256, "Source identity differs."
        tests_marker = OUTPUT / "TESTS_PASSED"
        if tests_marker.exists():
            print("Offline contract tests already passed for this source; skipping them on resume.")
        else:
            subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_real_cases.py", "tests/test_control_plane_v6.py",
                            "tests/test_observation_references.py", "tests/test_auth_execution.py"], cwd=REPO, check=True)
            tests_marker.write_text(EXPECTED_SOURCE_SHA256, encoding="utf-8")
        print("Source verified; offline contract tests passed.")
        stage_done("install and verify source")
    ''')
    cells[-1]["metadata"]["cellView"] = "form"
    add("markdown", "## 2. Install Ollama and download 9B\nIncludes the zstd dependency needed by the installer. No API key is required.")
    add("code", '''
        def get_json(path):
            with urllib.request.urlopen("http://127.0.0.1:11434" + path, timeout=10) as response:
                return json.load(response)

        def daemon_up():
            try: return bool(get_json("/api/version").get("version"))
            except Exception: return False

        if not shutil.which("zstd"):
            subprocess.run(["apt-get", "-qq", "update"], check=True)
            subprocess.run(["apt-get", "-qq", "install", "-y", "zstd"], check=True)
        if not shutil.which("ollama"):
            subprocess.run(f"curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION={OLLAMA_VERSION} sh", shell=True, check=True)
        def start_daemon():
            with open("/content/ollama-ath-real.log", "ab") as handle:
                subprocess.Popen(["ollama", "serve"], stdout=handle, stderr=subprocess.STDOUT,
                                 start_new_session=True,
                                 env={**os.environ, "OLLAMA_NUM_PARALLEL": "1", "OLLAMA_KEEP_ALIVE": "-1"})
            for _ in range(120):
                if daemon_up(): break
                time.sleep(1)
            else: raise RuntimeError("Ollama failed to start; inspect /content/ollama-ath-real.log")

        def restart_daemon():
            """Release host memory held by the daemon and the page cache; weights stay on disk."""
            subprocess.run(["pkill", "-f", "ollama serve"], check=False)
            for _ in range(30):
                if not daemon_up(): break
                time.sleep(1)
            subprocess.run("sync; echo 3 > /proc/sys/vm/drop_caches", shell=True, check=False)
            start_daemon()

        if not daemon_up():
            start_daemon()
        assert get_json("/api/version")["version"] == OLLAMA_VERSION, "Use a fresh session with the pinned daemon."
        subprocess.run(["ollama", "pull", MODEL], check=True)
        stage_done("install Ollama and pull the model")
    ''')
    add("markdown", "## 3. Upload the sealed case bundle\nUpload one ZIP of the bundle folder. Its seal and every case's telemetry digest are checked before anything runs.")
    add("code", '''
        from google.colab import files
        from ath.evaluation.real_cases import read_bundle, real_cases
        saved_zip = OUTPUT / "CASES.zip"
        if saved_zip.exists():
            zip_bytes = saved_zip.read_bytes()
            print("Reusing the case bundle saved with this run:", saved_zip)
        else:
            uploaded = files.upload()
            assert len(uploaded) == 1, "Upload exactly one case-bundle ZIP."
            (zip_name, zip_bytes), = uploaded.items()
            with saved_zip.open("xb") as handle: handle.write(zip_bytes)
        CASES_ZIP_SHA256 = hashlib.sha256(zip_bytes).hexdigest()
        CASES_ROOT = Path("/content") / ("ath-cases-" + CASES_ZIP_SHA256[:12])
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            for member in archive.infolist():
                target = (CASES_ROOT / member.filename).resolve()
                assert CASES_ROOT.resolve() in target.parents or target == CASES_ROOT.resolve(), "Invalid path in ZIP"
                if member.is_dir(): continue
                data = archive.read(member)
                if target.exists():
                    assert target.read_bytes() == data, f"Conflicting file: {target}"
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as handle: handle.write(data)
        found = sorted(p.parent for p in CASES_ROOT.rglob("BUNDLE.json"))
        assert len(found) == 1, f"Expected one BUNDLE.json in the ZIP, found {len(found)}"
        CASE_BUNDLE = found[0]
        case_bundle = read_bundle(CASE_BUNDLE)
        investigable = real_cases(CASE_BUNDLE)
        statuses = {}
        for entry in case_bundle["cases"]:
            statuses[entry["status"]] = statuses.get(entry["status"], 0) + 1
        SEED_MODE = case_bundle.get("seed_mode", "detection")
        print(json.dumps({"bundle": case_bundle["name"], "bundle_sha256": case_bundle["bundle_sha256"],
                          "seed_mode": SEED_MODE, "statuses": statuses}, indent=2))
        if SEED_MODE == "analyst":
            print("ANALYST-SEEDED INVESTIGATION, NOT END-TO-END ATH: cases start from the labelled anchor "
                  "events, whatever ATH detection raised. Results measure investigation, not detection.")
        assert investigable, "No investigable case in this bundle (detection mode: ATH raised none of the labelled incidents)."
        stage_done("load and verify the case bundle")
    ''')
    add("markdown", "## 4. Optional restore and result export\nOnly this notebook's checkpoints are accepted. Existing files cannot be overwritten with conflicting contents.")
    add("code", '''
        if RESTORE_CHECKPOINT and not USE_DRIVE:
            for name, blob in files.upload().items():
                with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                    pending = []
                    for member in archive.infolist():
                        target = (OUTPUT.parent / member.filename).resolve()
                        assert OUTPUT.resolve() in target.parents, "Wrong experiment or invalid path"
                        if member.is_dir(): continue
                        data = archive.read(member)
                        if target.exists():
                            assert target.read_bytes() == data, f"Conflicting checkpoint file: {target}"
                        else: pending.append((target, data))
                    for target, data in pending:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with target.open("xb") as handle: handle.write(data)

        def export_results(stage):
            from datetime import datetime, timezone
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            target = Path("/content") / f"ath_{RUN_ID}_{stage}_{stamp}.zip"
            with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(OUTPUT.rglob("*")):
                    if path.is_file(): archive.write(path, path.relative_to(OUTPUT.parent))
            print("Saved", target)
            try:
                files.download(str(target))
            except Exception as exc:
                print(f"Browser download failed ({type(exc).__name__}); download it from the Files pane.")
            if USE_DRIVE:
                print("All results are also in Google Drive:", OUTPUT)

        def run_module(module, *args, allow=(0,)):
            command = [sys.executable, "-m", module, *map(str, args)]
            print("+", " ".join(command), flush=True)
            result = subprocess.run(command, cwd=REPO)
            if result.returncode not in allow: raise RuntimeError(f"Evaluator exited {result.returncode}")
            return result.returncode

        pilot = lambda *a, **k: run_module("ath.evaluation.auth_execution", *a, **k)
        real = lambda *a, **k: run_module("ath.evaluation.real_cases", "--bundle", CASE_BUNDLE, *a, **k)
    ''')
    add("markdown", "## 5. Freeze and preload before timed cases\nWeights are loaded with an empty request, not an investigation prompt. Placement and loading time are recorded separately.")
    add("code", '''
        from ath.evaluation.auth_execution import _client, profile_for
        profile = profile_for(PROFILE)
        client = _client(MODEL, profile)
        if (DEV / "FREEZE.json").exists(): pilot("summarise", "--out", DEV)
        else: pilot("freeze", "--out", DEV, "--split", "dev", "--repeats", 1, "--model", MODEL, "--profile", PROFILE)
        if (REAL / "FREEZE.json").exists(): real("summarise", "--out", REAL)
        else: real("freeze", "--out", REAL, "--repeats", 1, "--model", MODEL, "--profile", PROFILE)
        for path in (DEV, REAL):
            frozen = json.loads((path / "FREEZE.json").read_text())
            assert frozen["profile"] == profile.to_dict() and frozen["model_configuration"] == client.configuration()
        context = {"run_id": RUN_ID, "model": MODEL, "profile": profile.to_dict(),
                   "source_sha256": source_hash(), "bundle_sha256": BUNDLE_SHA256,
                   "case_bundle_sha256": case_bundle["bundle_sha256"], "case_zip_sha256": CASES_ZIP_SHA256,
                   "preload_before_cases": True}
        context_path = OUTPUT / "RUN_CONTEXT.json"
        if context_path.exists(): assert json.loads(context_path.read_text()) == context, "Different bundle or source for this run"
        else:
            with context_path.open("x") as handle: json.dump(context, handle, indent=2)
        for name, data in (("SOURCE.zip", payload), ("CASES.zip", zip_bytes)):
            copy = OUTPUT / name
            if copy.exists(): assert copy.read_bytes() == data
            else:
                with copy.open("xb") as handle: handle.write(data)
        def preload(reason="initial"):
            request = urllib.request.Request("http://127.0.0.1:11434/api/generate",
                data=json.dumps({"model": MODEL, "stream": False, "keep_alive": -1,
                                 "options": {"num_ctx": client.num_ctx}}).encode(),
                headers={"Content-Type": "application/json"})
            started = time.perf_counter()
            with urllib.request.urlopen(request, timeout=600) as response: loaded = json.load(response)
            assert not loaded.get("error"), loaded
            residency = client.residency()
            from datetime import datetime, timezone
            record = {"gpu": gpu_info, "model": MODEL, "residency": residency, "reason": reason,
                      "load_seconds": time.perf_counter() - started, "task_prompt_sent": False}
            preloads = OUTPUT / "preloads"
            preloads.mkdir(exist_ok=True)
            with (preloads / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json")).open("x") as handle:
                json.dump(record, handle, indent=2)
            print(json.dumps(record, indent=2))
            assert residency["size"] and residency["size_vram"] >= residency["size"], "Model is not fully on GPU. Use a fresh T4 GPU session; do not start a CPU run."

        preload()
        stage_done("freeze and preload the model")
    ''')
    add("markdown", "## 6. Smoke gate: the three synthetic development cases\nThe checkpoint downloads before the gate is checked. Every failed row is preserved.")
    add("code", '''
        try:
            pilot("run", "--out", DEV, "--arm", "both", allow=(0, 3))
        finally:
            try: pilot("summarise", "--out", DEV)
            finally: export_results("gate_checkpoint")
        gate = json.loads((DEV / "SUMMARY.json").read_text())
        print(json.dumps(gate["arms"]["d1"], indent=2))
        stage_done("smoke gate")
        assert gate["complete_comparison"] and gate["arms"]["d1"]["complete"] == gate["arms"]["d1"]["rows"] == 3, "Smoke gate failed. Keep the checkpoint for review; do not delete failed rows."
    ''')
    add("markdown", "## 7. Real cases\nRuns only after the gate passes. The results ZIP includes the case bundle, so it is self-contained.")
    add("code", '''
        gate = json.loads((DEV / "SUMMARY.json").read_text())
        assert gate["arms"]["d1"]["complete"] == gate["arms"]["d1"]["rows"] == 3, "Smoke gate must pass first."
        MAX_RESTARTS = 2
        try:
            for attempt in range(MAX_RESTARTS + 1):
                code = real("run", "--out", REAL, "--arm", "both", allow=(0, 3))
                if code == 0 or attempt == MAX_RESTARTS: break
                # The blocked row is already recorded as an attempt stub; it is retried, not skipped.
                print(f"RAM guard blocked a row; restarting Ollama ({attempt + 1}/{MAX_RESTARTS}) and resuming.", flush=True)
                restart_daemon()
                preload(reason=f"restart after RAM guard block {attempt + 1}")
        finally:
            try: real("summarise", "--out", REAL)
            finally: export_results("real_results")
        result = json.loads((REAL / "SUMMARY.json").read_text())
        print(json.dumps({k: result.get(k) for k in ("evaluation", "conclusion", "holdout", "secondary_check", "not_evaluated",
                                                     "blocked_rows", "errored_rows", "investigable_cases",
                                                     "not_investigable_counts", "arms")}, indent=2))
        stage_done("real cases")
    ''')
    add("markdown", """
        ## What to send back
        Keep the gate checkpoint and the real-results ZIP; with Drive on, the same files are
        in `MyDrive/ath-holdout-runs/`. They include `timings.log` and the frozen
        settings, source snapshot, the case bundle, full bounded model replies, GPU
        preload records, reports and summaries.

        Read accuracy, malicious cases cleared as benign, false accusations, abstention
        and the not-investigable counts together. A case ATH never detected tells you
        about detection coverage, not about the model.
    """)
    if ladder:
        _ladder_variant(cells, ladder)
    if holdout_v2:
        _holdout_v2_variant(cells)
    notebook = {"cells": cells, "metadata": {"accelerator": "GPU",
        "colab": {"name": target.name, "provenance": []},
        "kernelspec": {"display_name": "Python 3", "name": "python3"},
        "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(notebook, indent=1, ensure_ascii=False) + "\n")
    print(f"Built {target.name}: {len(bundle):,} source ZIP bytes; sha256 {bundle_hash}")
    return target


def _rewrite(cells, index, old, new):
    text = "".join(cells[index]["source"])
    assert text.count(old) == 1, f"cell {index}: {old[:60]!r}"
    cells[index]["source"] = text.replace(old, new).splitlines(keepends=True)


def _cell_with(cells, needle):
    matches = [i for i, c in enumerate(cells) if needle in "".join(c["source"])]
    assert len(matches) == 1, (needle, matches)
    return matches[0]


def _ladder_variant(cells, ladder):
    title = _cell_with(cells, "# Agentic Threat Hunter")
    _rewrite(cells, title, "# Agentic Threat Hunter — holdout-v1-windows evaluation on Colab GPU",
             "# Agentic Threat Hunter — DEV-SEEN v8 ablation ladder on Colab GPU\n\n" + DEV_SEEN_BANNER)
    _rewrite(cells, title, "under the frozen\noperational-v6 profile.",
             "under each frozen v8 rung\n(operational-v8a to operational-v8, one freeze and folder per rung).")
    _rewrite(cells, title, "MyDrive/ath-holdout-runs/", "MyDrive/ath-dev-runs/")
    _rewrite(cells, title, "At most two restarts.", "At most two restarts per rung.")
    send_back = _cell_with(cells, "## What to send back")
    _rewrite(cells, send_back, "MyDrive/ath-holdout-runs/", "MyDrive/ath-dev-runs/")
    config = _cell_with(cells, 'RUN_ID = "holdout-9b-v6-"')
    _rewrite(cells, config, 'PROFILE = "operational-v6"',
             'PROFILE = "operational-v8"  # gate and preload profile\n'
             f'LADDER = {list(ladder)!r}  # each rung is frozen and run in its own folder')
    _rewrite(cells, config, 'RUN_ID = "holdout-9b-v6-"', 'RUN_ID = "devseen-ladder-"')
    _rewrite(cells, config, 'MyDrive/ath-holdout-runs', 'MyDrive/ath-dev-runs')
    # The ladder freezes each rung under REAL/<rung>, so resuming is any rung's freeze.
    _rewrite(cells, config, 'if (REAL / "FREEZE.json").exists() else "New run.")',
             'if any((REAL / rung / "FREEZE.json").exists() for rung in LADDER) else "New run.")')
    install = _cell_with(cells, '"tests/test_observation_references.py", "tests/test_auth_execution.py"], cwd=REPO')
    _rewrite(cells, install, '"tests/test_observation_references.py", "tests/test_auth_execution.py"], cwd=REPO',
             '"tests/test_observation_references.py", "tests/test_auth_execution.py",\n'
             '                    "tests/test_operational_v8.py", "tests/test_benign_guard_v2.py"], cwd=REPO')
    freeze = _cell_with(cells, 'real("freeze", "--out", REAL')
    _rewrite(cells, freeze, '''if (REAL / "FREEZE.json").exists(): real("summarise", "--out", REAL)
else: real("freeze", "--out", REAL, "--repeats", 1, "--model", MODEL, "--profile", PROFILE)
for path in (DEV, REAL):
    frozen = json.loads((path / "FREEZE.json").read_text())
    assert frozen["profile"] == profile.to_dict() and frozen["model_configuration"] == client.configuration()''',
             '''frozen = json.loads((DEV / "FREEZE.json").read_text())
assert frozen["profile"] == profile.to_dict() and frozen["model_configuration"] == client.configuration()
RUNG_FREEZES = {}
for rung in LADDER:
    rung_dir = REAL / rung
    if not (rung_dir / "FREEZE.json").exists():
        rung_dir.parent.mkdir(parents=True, exist_ok=True)
        real("freeze", "--out", rung_dir, "--repeats", 1, "--model", MODEL, "--profile", rung)
    frozen = json.loads((rung_dir / "FREEZE.json").read_text())
    rung_profile = profile_for(rung)
    assert frozen["profile"] == rung_profile.to_dict(), rung
    assert frozen["model_configuration"] == _client(MODEL, rung_profile).configuration(), rung
    RUNG_FREEZES[rung] = frozen["freeze_sha256"]''')
    _rewrite(cells, freeze, '''"preload_before_cases": True}''',
             '''"preload_before_cases": True, "ladder": list(LADDER), "rung_freeze_sha256": RUNG_FREEZES}''')
    run = _cell_with(cells, 'real("run", "--out", REAL')
    _rewrite(cells, run, '''MAX_RESTARTS = 2
try:
    for attempt in range(MAX_RESTARTS + 1):
        code = real("run", "--out", REAL, "--arm", "both", allow=(0, 3))
        if code == 0 or attempt == MAX_RESTARTS: break
        # The blocked row is already recorded as an attempt stub; it is retried, not skipped.
        print(f"RAM guard blocked a row; restarting Ollama ({attempt + 1}/{MAX_RESTARTS}) and resuming.", flush=True)
        restart_daemon()
        preload(reason=f"restart after RAM guard block {attempt + 1}")
finally:
    try: real("summarise", "--out", REAL)
    finally: export_results("real_results")
result = json.loads((REAL / "SUMMARY.json").read_text())
print(json.dumps({k: result.get(k) for k in ("evaluation", "conclusion", "holdout", "secondary_check", "not_evaluated",
                                             "blocked_rows", "errored_rows", "investigable_cases",
                                             "not_investigable_counts", "arms")}, indent=2))''',
             '''MAX_RESTARTS = 2
try:
    for rung in LADDER:
        rung_dir = REAL / rung
        for attempt in range(MAX_RESTARTS + 1):
            code = real("run", "--out", rung_dir, "--arm", "both", allow=(0, 3))
            if code == 0 or attempt == MAX_RESTARTS: break
            # The blocked row is already recorded as an attempt stub; it is retried, not skipped.
            print(f"{rung}: RAM guard blocked a row; restarting Ollama ({attempt + 1}/{MAX_RESTARTS}).", flush=True)
            restart_daemon()
            preload(reason=f"{rung}: restart after RAM guard block {attempt + 1}")
        real("summarise", "--out", rung_dir)
        stage_done(f"rung {rung}")
finally:
    export_results("ladder_results")
print("DEV-SEEN: not a result. Per-rung D1 metrics on the 12 primary Windows cases:")
for rung in LADDER:
    summary_path = REAL / rung / "SUMMARY.json"
    if not summary_path.exists():
        print(rung, "no summary"); continue
    result = json.loads(summary_path.read_text())
    print(rung, json.dumps({"conclusion": result.get("conclusion"),
                            "tallies_d1": (result.get("holdout") or {}).get("tallies", {}).get("d1"),
                            "primary_d1": (result["arms"]["d1"].get("by_role") or {}).get("primary"),
                            "latency": result["arms"]["d1"]["metrics"].get("latency_seconds"),
                            "tool_usage": result["arms"]["d1"]["metrics"].get("tool_usage")}, indent=1))''')


H2_FREEZE_OLD = '''if (REAL / "FREEZE.json").exists(): real("summarise", "--out", REAL)
else: real("freeze", "--out", REAL, "--repeats", 1, "--model", MODEL, "--profile", PROFILE)
for path in (DEV, REAL):
    frozen = json.loads((path / "FREEZE.json").read_text())
    assert frozen["profile"] == profile.to_dict() and frozen["model_configuration"] == client.configuration()'''
H2_FREEZE_NEW = '''assert case_bundle.get("protocol") == "holdout-v2", "This notebook runs holdout-v2 bundles only."
SPEC = json.loads((CASE_BUNDLE / "SPEC.json").read_text(encoding="utf-8"))
assert SPEC.get("final") is True, "DRAFT bundle: a draft proves the pipeline and is never frozen or run."
if not (REAL / "FREEZE.json").exists():
    # One multi-arm freeze. The arms, their profiles and the primary and baseline come from
    # the sealed spec; real_cases refuses --profile for a holdout-v2 bundle.
    real("freeze", "--out", REAL, "--repeats", 1, "--model", MODEL)
frozen = json.loads((DEV / "FREEZE.json").read_text())
assert frozen["profile"] == profile.to_dict() and frozen["model_configuration"] == client.configuration()
FREEZE = json.loads((REAL / "FREEZE.json").read_text())
assert FREEZE["version"] == "real-cases-eval-v2", "Not a multi-arm (holdout-v2) freeze."
ARMS = [arm["name"] for arm in FREEZE["arms"]]
for arm in FREEZE["arms"]:
    arm_profile = profile_for(arm["profile_name"])
    assert arm["profile_sha256"] == arm_profile.sha256() and arm["profile"] == arm_profile.to_dict(), arm["name"]
    if arm["engine"] == "d1":
        assert arm["model_configuration"] == _client(MODEL, arm_profile).configuration(), arm["name"]
RULES = FREEZE["protocol"]["holdout_rules"]
print(json.dumps({"primary": RULES["primary_arm"], "baseline": RULES["baseline_arm"],
                  "secondary": RULES["secondary_arms"], "min_correct_gain": RULES["min_correct_gain"],
                  "planned_counts": RULES["planned_counts"]}, indent=1))'''
H2_RUN_OLD = '''MAX_RESTARTS = 2
try:
    for attempt in range(MAX_RESTARTS + 1):
        code = real("run", "--out", REAL, "--arm", "both", allow=(0, 3))
        if code == 0 or attempt == MAX_RESTARTS: break
        # The blocked row is already recorded as an attempt stub; it is retried, not skipped.
        print(f"RAM guard blocked a row; restarting Ollama ({attempt + 1}/{MAX_RESTARTS}) and resuming.", flush=True)
        restart_daemon()
        preload(reason=f"restart after RAM guard block {attempt + 1}")
finally:
    try: real("summarise", "--out", REAL)
    finally: export_results("real_results")
result = json.loads((REAL / "SUMMARY.json").read_text())
print(json.dumps({k: result.get(k) for k in ("evaluation", "conclusion", "holdout", "secondary_check", "not_evaluated",
                                             "blocked_rows", "errored_rows", "investigable_cases",
                                             "not_investigable_counts", "arms")}, indent=2))'''
H2_RUN_NEW = '''MAX_RESTARTS = 2
try:
    for arm in ARMS:
        for attempt in range(MAX_RESTARTS + 1):
            code = real("run", "--out", REAL, "--arm", arm, allow=(0, 3))
            if code == 0 or attempt == MAX_RESTARTS: break
            # The blocked row is already recorded as an attempt stub; it is retried, not skipped.
            print(f"{arm}: RAM guard blocked a row; restarting Ollama ({attempt + 1}/{MAX_RESTARTS}) and resuming.", flush=True)
            restart_daemon()
            preload(reason=f"{arm}: restart after RAM guard block {attempt + 1}")
        stage_done(f"arm {arm}")
finally:
    try: real("summarise", "--out", REAL)
    finally: export_results("holdout2_results")
result = json.loads((REAL / "SUMMARY.json").read_text())

def share(p):
    if p is None or p.get("rate") is None: return "n/a"
    low, high = p["ci95"]
    return f"{p['count']}/{p['of']} = {p['rate']:.2f} [95% CI {low:.2f}-{high:.2f}]"

endpoint = result["primary_endpoint"]
verdict = endpoint["verdict"]
print("=" * 78)
print("PRIMARY ENDPOINT:", endpoint["primary_arm"]["name"], "vs", endpoint["baseline_arm"]["name"],
      "| result:", verdict["result"], "| scripted:", result["scripted"])
print("CONCLUSION:", result["conclusion"])
for criterion in verdict["criteria"]:
    print(" ", "PASS" if criterion["passed"] else "FAIL", criterion["criterion"], "|", criterion["rule"],
          "| observed:", criterion["observed"])
for note in verdict["notes"]: print("  note:", note)
paired = result["paired_comparison"]
print("Paired (descriptive only):", paired["table"], "exact McNemar p =", round(paired["mcnemar_exact_p"], 4))
print("=" * 78)
print("PANEL (every arm; Wilson 95% intervals; balanced accuracy by stratified bootstrap)")
for name, arm in result["arms"].items():
    panel = arm["panel"]
    balanced = panel["balanced_accuracy"]
    ci = balanced.get("ci95")
    print(f"{name} [{arm['role']}] {arm['engine']} {arm['profile_name']} rows={panel['rows']} "
          f"missing={panel['missing']} incomplete={panel['incomplete']}")
    print("   balanced accuracy:", "n/a" if balanced["value"] is None else f"{balanced['value']:.2f} [95% CI {ci[0]:.2f}-{ci[1]:.2f}]")
    for metric in ("correct", "malicious_recall", "benign_accuracy", "abstention_rate", "unsafe_clear_rate",
                   "false_accusation_rate", "decision_coverage"):
        print(f"   {metric}: {share(panel[metric])}")
    for source, source_panel in arm["by_source"].items():
        print(f"   source {source}: correct {share(source_panel['correct'])}, malicious recall "
              f"{share(source_panel['malicious_recall'])}, benign accuracy {share(source_panel['benign_accuracy'])}")
print("=" * 78)
print("COST (per arm; recorded values only; unknown_rows could not say)")
for name, arm in result["arms"].items():
    cost = arm["cost"]
    print(name, json.dumps({k: {f: v[f] for f in ("total", "mean_per_case", "unknown_rows")}
                            for k, v in cost.items() if isinstance(v, dict)}))
    print("   latency seconds:", {f: cost["latency_seconds"].get(f) for f in ("median", "p90", "max")},
          "| not recorded:", cost["not_recorded"])
print("=" * 78)
print("SECONDARY FINDINGS (reported, not tested; they never change the conclusion)")
for finding in result["secondary_findings"] or [{"statement": "none"}]:
    print("  -", finding["statement"], finding.get("arm_value", ""), "vs", finding.get("primary_value", ""))
print("Source confounding:", json.dumps(result["source_confounding"], indent=1))
print("Leak lint:", json.dumps(result["leak_lint"]))
print("=" * 78)
print("NOT EVALUATED (quote in every report):")
for key, text in SPEC.get("not_evaluated", {}).items(): print(f"  - {key}: {text}")
print("LIMITATIONS (declared before any run):")
for text in SPEC.get("limitations", []): print("  -", text)
print("Blocked rows:", result.get("blocked_rows"), "| errored rows:", result.get("errored_rows"),
      "| missing rows:", len(result.get("missing_rows", [])))'''


def _holdout_v2_variant(cells):
    """Holdout-v2: one multi-arm freeze whose arms come from the sealed spec, every arm run
    with the RAM-guard restart loop, and a summary that leads with the primary endpoint."""
    title = _cell_with(cells, "# Agentic Threat Hunter")
    _rewrite(cells, title, "# Agentic Threat Hunter — holdout-v1-windows evaluation on Colab GPU",
             "# Agentic Threat Hunter — holdout-v2 evaluation on Colab GPU\n\n" + HOLDOUT_V2_BANNER)
    _rewrite(cells, title, "comparing deterministic specialists with `qwen3.5:9b` under the frozen\n"
                           "operational-v6 profile.",
             "running every arm the sealed spec names (deterministic and `qwen3.5:9b` D1 arms,\n"
             "each under its own frozen profile) under one freeze. A DRAFT bundle is refused.")
    _rewrite(cells, title, "MyDrive/ath-holdout-runs/", "MyDrive/ath-holdout2-runs/")
    _rewrite(cells, title, """**Holdout-v1-windows.** The headline verdict covers the 12 primary Windows cases
only, under rules sealed in the freeze before any model call. The Kubernetes
cases are a benign-only secondary check reported apart from the verdict, and
Kubernetes malicious discrimination was not evaluated. The summary states this.""",
             """**Holdout-v2.** The verdict is computed for the sealed primary arm against the
sealed baseline arm only, by the five sealed criteria (criterion 5 within each
source that holds both labels). The notebook prints the verdict, every arm's panel
with 95% intervals, the cost table, the secondary findings, and the spec's
not-evaluated and limitations text, which every report must quote.""")
    _rewrite(cells, title, "At most two restarts.", "At most two restarts per arm.")
    send_back = _cell_with(cells, "## What to send back")
    _rewrite(cells, send_back, "MyDrive/ath-holdout-runs/", "MyDrive/ath-holdout2-runs/")
    config = _cell_with(cells, 'RUN_ID = "holdout-9b-v6-"')
    _rewrite(cells, config, 'PROFILE = "operational-v6"',
             'PROFILE = "operational-v8.1"  # smoke gate and preload only; the arms come from the sealed spec')
    _rewrite(cells, config, 'RUN_ID = "holdout-9b-v6-"', 'RUN_ID = "holdout2-9b-"')
    _rewrite(cells, config, 'MyDrive/ath-holdout-runs', 'MyDrive/ath-holdout2-runs')
    install = _cell_with(cells, '"tests/test_observation_references.py", "tests/test_auth_execution.py"], cwd=REPO')
    _rewrite(cells, install, '"tests/test_observation_references.py", "tests/test_auth_execution.py"], cwd=REPO',
             '"tests/test_observation_references.py", "tests/test_auth_execution.py",\n'
             '                    "tests/test_operational_v8.py", "tests/test_benign_guard_v2.py",\n'
             '                    "tests/test_holdout_v2.py"], cwd=REPO')
    freeze = _cell_with(cells, 'real("freeze", "--out", REAL')
    _rewrite(cells, freeze, H2_FREEZE_OLD, H2_FREEZE_NEW)
    _rewrite(cells, freeze, '"preload_before_cases": True}',
             '"preload_before_cases": True, "arms": ARMS, "freeze_sha256": FREEZE["freeze_sha256"]}')
    run = _cell_with(cells, 'real("run", "--out", REAL')
    _rewrite(cells, run, H2_RUN_OLD, H2_RUN_NEW)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--ladder"]:
        build(LADDER_TARGET, LADDER)
    elif sys.argv[1:2] == ["--holdout-v2"]:
        # An optional target path: the final notebook is built only after the VM data lands
        # and the pre-registration is written; until then build it outside notebooks/.
        build(Path(sys.argv[2]) if len(sys.argv) > 2 else HOLDOUT_V2_TARGET, holdout_v2=True)
    else:
        build()
