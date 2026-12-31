"""Leg execution, run assembly, leg-helper CLIs."""

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from evidence import check_leg, check_run, is_run_relative, load_json, safe_leg, sha256_file, unknown_placeholders, write_json
from staging import DEFAULT_TIMEOUT, FAILURE_BY_RULE, SetupRefusal, classify_row, config_template_for, ensure_provider_cfg, find_src_root, find_verifies, hash_run_file, install_bundle, module_provenance, probe_client_versions, probe_setup_note, substitute_config_template, substitute_text, synthesize_config_text


def run_one_leg(run_dir, row, profile_rows, clients, ctx):
    name = row["name"]
    tag = safe_leg(name)
    store = row.get("store") or "default"
    stores_dir = run_dir / "stores" / store
    stores_dir.mkdir(parents=True, exist_ok=True)
    cfg_rel = f"cfg/{tag}.toml"
    cfg_path = run_dir / cfg_rel
    template = config_template_for(row.get("store"), ctx["src_root"])
    if template is not None:
        try:
            text = template.read_text(encoding="utf-8")
        except OSError as exc:
            raise SetupRefusal(
                f"config template unreadable for {name}: {exc}")
        text = substitute_config_template(
            text, str(run_dir / "stores" / store),
            ctx["module_path"])
    else:
        text = synthesize_config_text(name)
    cfg_path.write_text(text, encoding="utf-8")
    cfg_sha = sha256_file(cfg_path)
    ensure_provider_cfg(run_dir, ctx)
    mapping = {
        "@MODULE@": ctx["module_path"],
        "@RUN@": str(run_dir),
        "@CFG@": str(cfg_path),
        "@NATIVE@": ctx["native_dir"],
        "@SRC@": str(ctx["src_root"]),
    }
    argv_raw = row.get("argv", [])
    problems = unknown_placeholders("\n".join(
        a for a in argv_raw if isinstance(a, str)))
    cwd_raw = row.get("cwd")
    if isinstance(cwd_raw, str):
        problems.extend(unknown_placeholders(cwd_raw))
    env_raw = row.get("env") or {}
    if isinstance(env_raw, dict):
        joined = "\n".join(
            [k for k in env_raw if isinstance(k, str)]
            + [v for v in env_raw.values()
               if isinstance(v, str)])
        problems.extend(unknown_placeholders(joined))
    log_rel = f"logs/{tag}.log"
    log_path = run_dir / log_rel
    record_path = run_dir / "records" / f"{tag}.json"
    started_ns = time.time_ns()
    mono_start = time.monotonic()
    exit_code = 0
    setup_note = None
    timed_out = False
    probe_note = None
    if not problems:
        probe_note = probe_setup_note(argv_raw, ctx)
    if problems:
        setup_note = ("setup: unknown placeholder "
                      + ", ".join(sorted(set(problems))))
        exit_code = None
        log_path.write_text(setup_note + "\n", encoding="utf-8")
    elif probe_note is not None:
        setup_note = probe_note
        exit_code = None
        log_path.write_text(probe_note + "\n", encoding="utf-8")
    else:
        argv = [substitute_text(a, mapping) for a in argv_raw]
        if isinstance(cwd_raw, str):
            cwd = substitute_text(cwd_raw, mapping)
        else:
            cwd = str(run_dir)
        home = run_dir / "home"
        home.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "HASKOKI_CONFIG": str(cfg_path),
        }
        for key, value in env_raw.items():
            env[substitute_text(key, mapping)] = substitute_text(
                value, mapping)
        timeout = row.get("timeout_seconds")
        if type(timeout) is not int or timeout < 1:
            timeout = DEFAULT_TIMEOUT
        unchanged_rel = row.get("unchanged")
        if not is_run_relative(unchanged_rel):
            unchanged_rel = None
        before = (hash_run_file(run_dir, unchanged_rel)
                  if unchanged_rel else None)
        try:
            with open(log_path, "wb") as handle:
                proc = subprocess.Popen(
                    argv, cwd=cwd, env=env, stdout=handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True)
                try:
                    proc.wait(timeout=timeout)
                    exit_code = proc.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    exit_code = None
                    with open(log_path, "ab") as append:
                        append.write(
                            f"\ntimeout after {timeout}s\n".encode(
                                "utf-8", "replace"))
                finally:
                    # Reap the whole group on every path: a leg that
                    # exits while a holder child still runs must not
                    # leave it behind.
                    # recycled pids may be signalled; setsid children escape.
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (OSError, ProcessLookupError):
                        pass
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
        except FileNotFoundError as exc:
            if exc.filename == cwd:
                setup_note = f"setup: cwd not found: {exc.filename}"
            else:
                setup_note = f"setup: binary not found: {exc.filename}"
            exit_code = None
            with open(log_path, "ab") as append:
                append.write((setup_note + "\n").encode(
                    "utf-8", "replace"))
        except OSError as exc:
            setup_note = f"setup: cannot start leg: {exc}"
            exit_code = None
            with open(log_path, "ab") as append:
                append.write((setup_note + "\n").encode(
                    "utf-8", "replace"))
        ended_ns = time.time_ns()
        mono_end = time.monotonic()
        after = (hash_run_file(run_dir, unchanged_rel)
                 if unchanged_rel else None)
        return finish_leg_record(
            run_dir, row, profile_rows, clients, ctx, name, tag,
            argv, timeout, env, log_rel, record_path, cfg_rel,
            cfg_sha, exit_code, setup_note, timed_out,
            unchanged_rel, before, after, started_ns, ended_ns,
            mono_end - mono_start)
    ended_ns = time.time_ns()
    mono_end = time.monotonic()
    return finish_leg_record(
        run_dir, row, profile_rows, clients, ctx, name, tag,
        list(argv_raw), DEFAULT_TIMEOUT, {}, log_rel,
        record_path, cfg_rel, cfg_sha, exit_code, setup_note,
        timed_out, None, None, None, started_ns, ended_ns,
        mono_end - mono_start)


def finish_leg_record(run_dir, row, profile_rows, clients, ctx,
                      name, tag, argv, timeout, env, log_rel,
                      record_path, cfg_rel, cfg_sha, exit_code,
                      setup_note, timed_out, unchanged_rel,
                      before, after, started_ns, ended_ns,
                      elapsed):
    client_name = row.get("client")
    pin = clients.get(client_name)
    if not isinstance(pin, dict):
        pin = {}
    seen = ctx["versions"].get(client_name, {})
    compile_target = pin.get("compile_target")
    if not isinstance(compile_target, str):
        compile_target = None
    record = {
        "name": name,
        "command": list(argv),
        "timeout_seconds": timeout,
        "classification": classify_row(row),
        "env_overrides": dict(env),
        "log": log_rel,
        "exit_code": exit_code,
        "status": "pass",
        "elapsed_seconds": elapsed,
        "journey": ctx["profile"],
        "client": {
            "name": client_name,
            "package": pin.get("package"),
            "package_version": seen.get("package_version"),
            "runtime_version": seen.get("runtime_version"),
            "compile_target": compile_target,
        },
        "module": {"path": ctx["module_path"],
                   "sha256": ctx["start_hash"]},
        "config": {"file": cfg_rel, "sha256": cfg_sha},
        "expect": {
            "status": "pass",
            "exit": row.get("expect", {}).get("exit"),
            "markers": list(row.get("expect", {}).get("markers")
                            or []),
        },
        "source": {"sha": ctx["source_sha"],
                   "dirty": ctx["source_dirty"]},
        "artifact": dict(ctx["artifact"]),
        "phase": row.get("phase"),
        "failure_stage": None,
        "verifies": find_verifies(name, profile_rows),
        "unchanged": ({"path": unchanged_rel,
                       "sha256_before": before,
                       "sha256_after": after}
                      if unchanged_rel else None),
        "started_utc_ns": started_ns,
        "ended_utc_ns": ended_ns,
    }
    absent = row.get("expect", {}).get("absent_markers")
    if isinstance(absent, list) and absent:
        record["expect"]["absent_markers"] = list(absent)
    if "expect_refusal" in row and isinstance(
            row.get("expect_refusal"), dict):
        record["expect_refusal"] = dict(row["expect_refusal"])
    if setup_note is not None or seen.get("setup_failed"):
        record["status"] = "fail"
        record["failure_stage"] = "setup"
        record["exit_code"] = None
    elif timed_out:
        record["status"] = "fail"
        record["failure_stage"] = "timeout"
        record["exit_code"] = None
    else:
        probe = []
        check_leg(name, row, record, run_dir, clients,
                  ctx["start_hash"], probe)
        if probe:
            record["status"] = "fail"
            record["failure_stage"] = FAILURE_BY_RULE.get(
                probe[0][0], "exit")
    write_json(record_path, record)
    return record


def compute_first_verified(required, by_name, records, run_dir,
                           t0_ns, t0_basis):
    for name in required:
        row = by_name.get(name)
        record = records.get(name)
        if row is None or record is None:
            continue
        if record.get("status") != "pass":
            continue
        target = row.get("requires_verification")
        if target:
            other = records.get(target)
            if other is not None and other.get("status") == "pass":
                ended = record.get("ended_utc_ns")
                if isinstance(ended, int) and isinstance(
                        t0_ns, int):
                    return {"leg": name,
                            "seconds": (ended - t0_ns) / 1e9,
                            "t0_basis": t0_basis}
            continue
        if row.get("verification") == "in-leg":
            marker = row.get("verification_marker")
            log_rel = record.get("log")
            if (isinstance(marker, str) and marker
                    and isinstance(log_rel, str)):
                try:
                    text = (run_dir / log_rel).read_text(
                        encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if marker in text:
                    ended = record.get("ended_utc_ns")
                    if isinstance(ended, int) and isinstance(
                            t0_ns, int):
                        return {"leg": name,
                                "seconds": (ended - t0_ns) / 1e9,
                                "t0_basis": t0_basis}
    return None


def load_table_or_refuse(legs_path):
    try:
        table = load_json(legs_path)
    except (OSError, ValueError) as exc:
        raise SetupRefusal(f"cannot read leg table: {exc}")
    if not isinstance(table, dict):
        raise SetupRefusal("leg table is not an object")
    return table


def profile_rows(table, profile):
    rows = [row for row in table.get("legs", [])
            if isinstance(row, dict)
            and isinstance(row.get("name"), str)
            and isinstance(row.get("profiles"), list)
            and profile in row.get("profiles")]
    return rows


def capture_versions(rows, clients):
    versions = {}
    for row in rows:
        client = row.get("client")
        if client in versions:
            continue
        pin = clients.get(client)
        if not isinstance(pin, dict):
            versions[client] = {"package_version": None,
                                "runtime_version": None,
                                "setup_failed": True}
            continue
        pkg_obs, rt_obs, failed = probe_client_versions(pin)
        versions[client] = {"package_version": pkg_obs,
                            "runtime_version": rt_obs,
                            "setup_failed": failed}
    return versions


def cmd_run(args):
    try:
        return run_impl(args)
    except SetupRefusal as exc:
        print(f"JOURNEY-SETUP: {exc}", file=sys.stderr)
        return 2


def run_impl(args):
    legs_path = args.legs or str(
        Path(__file__).with_name("legs.json"))
    table = load_table_or_refuse(legs_path)
    profiles_map = table.get("profiles", {})
    if not isinstance(profiles_map, dict) \
            or args.profile not in profiles_map:
        raise SetupRefusal(f"unknown profile {args.profile!r}")
    clients = table.get("clients", {})
    if not isinstance(clients, dict):
        clients = {}
    if args.out and args.out_existing:
        raise SetupRefusal("choose one output root")
    if args.out_existing:
        return run_verifier_append(args, table, clients,
                                   legs_path)
    if not args.out:
        raise SetupRefusal("output root missing")
    return run_new(args, table, clients, legs_path)


def parse_source_flags(args):
    sha = args.source_sha
    if not isinstance(sha, str) or not sha:
        raise SetupRefusal("source sha unavailable")
    dirty_flag = args.source_dirty
    if dirty_flag == "true":
        dirty = True
    elif dirty_flag == "false":
        dirty = False
    else:
        raise SetupRefusal("source dirty flag required")
    basis = args.source_dirty_basis
    if basis not in ("measured", "caller"):
        raise SetupRefusal("source dirty basis required")
    return sha, dirty, basis


def parse_client_setup(args):
    raw = args.client_setup_seconds
    if raw is None or raw == "":
        return None, "not-measured"
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise SetupRefusal("client setup seconds malformed")
    if value < 0:
        raise SetupRefusal("client setup seconds malformed")
    return value, "caller"


def run_new(args, table, clients, legs_path):
    out = args.out
    if not os.path.isabs(out):
        raise SetupRefusal("output root not absolute")
    run_dir = Path(out)
    if run_dir.exists() or run_dir.is_symlink():
        raise SetupRefusal("output root exists")
    phase = args.phase or "all"
    if phase not in ("all", "module"):
        raise SetupRefusal("verifier phase needs an existing run")
    if args.module and args.bundle_tar:
        raise SetupRefusal("choose one module source")
    if not args.module and not args.bundle_tar:
        raise SetupRefusal("module source missing")
    if not args.native_dir or not os.path.isabs(args.native_dir):
        raise SetupRefusal("native dir not absolute")
    fixture = os.path.join(args.native_dir, "token_fixture")
    if not os.path.isfile(fixture) or not os.access(fixture, os.X_OK):
        raise SetupRefusal("native binary missing")
    sha, dirty, dirty_basis = parse_source_flags(args)
    setup_seconds, setup_basis = parse_client_setup(args)
    run_dir.mkdir(parents=True, exist_ok=False)
    for sub in ("records", "logs", "cfg", "stores", "home",
                "out"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    src_root = find_src_root()
    if args.bundle_tar:
        if not os.path.isabs(args.bundle_tar):
            raise SetupRefusal("bundle path not absolute")
        (module_path, bundle_sha, version, toolchain_sha,
         t0_ns) = install_bundle(args.bundle_tar, run_dir)
        t0_basis = "bundle-extract"
        try:
            start_hash = sha256_file(module_path)
        except OSError:
            raise SetupRefusal("module file missing")
        image_id = args.artifact_image or None
        kind = "image" if image_id else "bundle"
        artifact = {"kind": kind, "haskoki_version": version,
                    "bundle_sha256": bundle_sha,
                    "image_id": image_id,
                    "toolchain_record_sha256": toolchain_sha}
    else:
        if not os.path.isabs(args.module):
            raise SetupRefusal("module path not absolute")
        try:
            t0_ns = time.time_ns()
        except OSError as exc:
            raise SetupRefusal(f"clock unreadable: {exc}")
        t0_basis = "module-phase-start"
        (module_path, start_hash,
         artifact) = module_provenance(args.module,
                                       args.artifact_image)
    rows = profile_rows(table, args.profile)
    if phase == "module":
        selected = [row for row in rows
                    if row.get("phase") == "module"]
    else:
        selected = list(rows)
    versions = capture_versions(selected, clients)
    probes = table.get("probes")
    if not isinstance(probes, dict):
        probes = {}
    ctx = {"module_path": module_path,
           "native_dir": str(Path(args.native_dir).resolve()),
           "src_root": src_root,
           "profile": args.profile,
           "source_sha": sha,
           "source_dirty": dirty,
           "artifact": artifact,
           "start_hash": start_hash,
           "versions": versions,
           "probes": probes}
    records = {}
    for row in selected:
        record = run_one_leg(run_dir, row, rows, clients, ctx)
        records[row["name"]] = record
    try:
        end_hash = sha256_file(module_path)
    except OSError:
        end_hash = "missing"
    required = [row["name"] for row in selected]
    by_name = {row["name"]: row for row in rows}
    first = compute_first_verified(required, by_name, records,
                                   run_dir, t0_ns, t0_basis)
    entry = profiles_map_entry(table, args.profile)
    if phase == "module":
        phases_complete = ["module"]
        aggregate = "fail"
    else:
        phases_complete = list(entry.get("phases") or [])
        aggregate = ("pass" if required and all(
            record.get("status") == "pass"
            for record in records.values()) else "fail")
    summary = {
        "$schema": "haskoki-journey-summary/1",
        "profile": args.profile,
        "required": required,
        "results": {name: records[name].get("status", "fail")
                    for name in required},
        "aggregate": aggregate,
        "phases_complete": phases_complete,
        "module_sha256_start": start_hash,
        "module_sha256_end": end_hash,
        "first_verified_signature": first,
        "client_setup_seconds": setup_seconds,
        "client_setup_seconds_basis": setup_basis,
        "versions": {name: {
            "package_version": seen.get("package_version"),
            "runtime_version": seen.get("runtime_version")}
            for name, seen in versions.items()},
        "source": {"sha": sha, "dirty": dirty,
                   "dirty_basis": dirty_basis},
        "artifact": dict(artifact),
        "module_path": module_path,
        "native_dir": ctx["native_dir"],
        "src_root": str(src_root),
        "t0_ns": t0_ns,
        "t0_basis": t0_basis,
    }
    write_json(run_dir / "summary.json", summary)
    if phase == "module":
        done = sum(1 for name in required
                   if records[name].get("status") == "pass")
        print(f"JOURNEYS: PARTIAL {done}/{len(required)} "
              "(module phase complete)")
        return 0 if done == len(required) else 1
    failures, _required = check_run(str(run_dir), args.profile,
                                    legs_path)
    # The stored claim follows the recomputed verdict, so the two
    # never disagree; this only ever downgrades a pass to a fail.
    summary["aggregate"] = "fail" if failures else "pass"
    write_json(run_dir / "summary.json", summary)
    for rule, leg, detail in failures:
        print(f"{rule}: {leg}: {detail}")
    total = len(_required)
    if failures:
        print(f"JOURNEYS: FAIL {len(failures)}/{total}")
        return 1
    print(f"JOURNEYS: PASS {total}/{total}")
    return 0


def profiles_map_entry(table, profile):
    profiles_map = table.get("profiles", {})
    entry = profiles_map.get(profile)
    return entry if isinstance(entry, dict) else {}


def run_verifier_append(args, table, clients, legs_path):
    if args.module or args.bundle_tar or args.native_dir \
            or args.source_sha or args.source_dirty \
            or args.client_setup_seconds or args.artifact_image:
        raise SetupRefusal(
            "existing run reuses its module and provenance")
    phase = args.phase or "verifier"
    if phase != "verifier":
        raise SetupRefusal(
            "existing run takes the verifier phase only")
    run_dir = Path(args.out_existing)
    if not run_dir.is_dir():
        raise SetupRefusal("run directory missing")
    try:
        summary = load_json(run_dir / "summary.json")
    except (OSError, ValueError) as exc:
        raise SetupRefusal(
            f"summary unreadable: {exc}")
    if not isinstance(summary, dict):
        raise SetupRefusal("summary is not an object")
    complete = summary.get("phases_complete")
    if not isinstance(complete, list) or "module" not in complete:
        raise SetupRefusal("module phase incomplete")
    if "verifier" in complete:
        raise SetupRefusal("verifier phase already complete")
    module_path = summary.get("module_path")
    native_dir = summary.get("native_dir")
    src_root = summary.get("src_root")
    source = summary.get("source")
    artifact = summary.get("artifact")
    t0_ns = summary.get("t0_ns")
    t0_basis = summary.get("t0_basis")
    if not isinstance(module_path, str) or not module_path \
            or not isinstance(native_dir, str) or not native_dir:
        raise SetupRefusal("stored module path missing")
    if not isinstance(source, dict) \
            or not isinstance(source.get("sha"), str) \
            or not isinstance(source.get("dirty"), bool):
        raise SetupRefusal("stored source missing")
    if not isinstance(artifact, dict):
        raise SetupRefusal("stored artifact missing")
    try:
        start_hash = sha256_file(module_path)
        start_ok = True
    except OSError:
        start_ok = False
        start_hash = summary.get("module_sha256_start")
    stored_start = summary.get("module_sha256_start")
    if start_ok and isinstance(stored_start, str) \
            and stored_start and start_hash != stored_start:
        start_hash = stored_start
    elif not isinstance(stored_start, str) or not stored_start:
        raise SetupRefusal("stored module hash missing")
    else:
        start_hash = stored_start
    rows = profile_rows(table, args.profile)
    selected = [row for row in rows
                if row.get("phase") == "verifier"]
    versions = capture_versions(selected, clients)
    # The module phase may have run under a different mount (the
    # image profile runs module in-image, verifier on the host), so
    # the recorded root is reused only when it still resolves to a
    # journey tree; otherwise the local checkout root wins.
    src_path = None
    if isinstance(src_root, str) and src_root:
        candidate = Path(src_root)
        if (candidate / "tests" / "journeys").is_dir():
            src_path = candidate
    if src_path is None:
        src_path = find_src_root()
    probes = table.get("probes")
    if not isinstance(probes, dict):
        probes = {}
    ctx = {"module_path": module_path,
           "native_dir": native_dir,
           "src_root": src_path,
           "profile": args.profile,
           "source_sha": source["sha"],
           "source_dirty": source["dirty"],
           "artifact": artifact,
           "start_hash": start_hash,
           "versions": versions,
           "probes": probes}
    records = {}
    records_dir = run_dir / "records"
    if records_dir.is_dir():
        for path in sorted(records_dir.glob("*.json")):
            try:
                record = load_json(path)
            except (OSError, ValueError):
                continue
            name = record.get("name") if isinstance(
                record, dict) else None
            if isinstance(name, str):
                records.setdefault(name, record)
    for row in selected:
        if row["name"] in records:
            raise SetupRefusal(
                f"verifier leg already recorded: {row['name']}")
        record = run_one_leg(run_dir, row, rows, clients, ctx)
        records[row["name"]] = record
    try:
        end_hash = sha256_file(module_path)
    except OSError:
        # The module is legitimately unobservable from the verifier
        # only in the image profile, whose module phase ran in-image
        # while the verifier runs on the host; the module phase
        # already pinned start==end there, so carry it forward. Any
        # other vanished module stays "missing" and fails the
        # start/end comparison.
        if args.profile == "image" \
                and artifact.get("kind") == "image":
            end_hash = start_hash
        else:
            end_hash = "missing"
    required = [row["name"] for row in rows]
    by_name = {row["name"]: row for row in rows}
    first = compute_first_verified(required, by_name, records,
                                   run_dir, t0_ns, t0_basis)
    entry = profiles_map_entry(table, args.profile)
    phases = list(entry.get("phases") or ["module", "verifier"])
    merged_versions = dict(summary.get("versions") or {})
    for name, seen in versions.items():
        merged_versions[name] = {
            "package_version": seen.get("package_version"),
            "runtime_version": seen.get("runtime_version")}
    stored_results = summary.get("results")
    if not isinstance(stored_results, dict):
        stored_results = {}
    results = dict(stored_results)
    for row in selected:
        results[row["name"]] = records[row["name"]].get(
            "status", "fail")
    aggregate = ("pass" if all(
        results.get(name) == "pass" for name in required)
        else "fail")
    summary.update({
        "required": required,
        "results": results,
        "aggregate": aggregate,
        "phases_complete": phases,
        "module_sha256_start": start_hash,
        "module_sha256_end": end_hash,
        "first_verified_signature": first,
        "versions": merged_versions,
    })
    write_json(run_dir / "summary.json", summary)
    failures, _required = check_run(str(run_dir), args.profile,
                                    legs_path)
    # The stored claim follows the recomputed verdict, so the two
    # never disagree; this only ever downgrades a pass to a fail.
    summary["aggregate"] = "fail" if failures else "pass"
    write_json(run_dir / "summary.json", summary)
    for rule, leg, detail in failures:
        print(f"{rule}: {leg}: {detail}")
    total = len(_required)
    if failures:
        print(f"JOURNEYS: FAIL {len(failures)}/{total}")
        return 1
    print(f"JOURNEYS: PASS {total}/{total}")
    return 0



def cmd_decrypt_staged(args):
    """Stage a plaintext file into the run, then run the tool argv.

    The engine judges byte equality between run files only, so the
    source-tree plaintext must exist under the run before the tool
    runs. Prints JOURNEY-DECRYPT staged, then replaces this process
    with the tool, whose exit becomes the leg's exit. Any staging
    problem, an empty tool argv, or a missing tool exits 1, never a
    pass.
    """
    rel = args.plaintext_run
    if not is_run_relative(rel):
        print("JOURNEY-DECRYPT-FAIL: staged path is not run-relative: "
              f"{rel!r}")
        return 1
    tool_argv = list(args.tool_argv or [])
    if tool_argv[:1] == ["--"]:
        tool_argv.pop(0)
    if not tool_argv:
        print("JOURNEY-DECRYPT-FAIL: no tool argv")
        return 1
    try:
        data = Path(args.plaintext_src).read_bytes()
    except OSError as exc:
        print("JOURNEY-DECRYPT-FAIL: cannot read "
              f"{args.plaintext_src}: {exc}")
        return 1
    dest = Path(args.run) / rel
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    except OSError as exc:
        print(f"JOURNEY-DECRYPT-FAIL: cannot stage {rel}: {exc}")
        return 1
    print(f"JOURNEY-DECRYPT staged {rel} ({len(data)} bytes)",
          flush=True)
    try:
        os.execvp(tool_argv[0], tool_argv)
    except OSError as exc:
        print("JOURNEY-DECRYPT-FAIL: cannot run "
              f"{tool_argv[0]}: {exc}")
        return 1
    return 1


def _stop_holder(proc):
    """Best-effort holder shutdown; never raises."""
    if proc is None:
        return
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except (BrokenPipeError, OSError, ValueError):
        pass
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.SubprocessError, OSError):
            proc.wait(timeout=5)


def cmd_store_owned_refusal(args):
    """Keep a session in a fixture child while a tool argv runs.

    Starts token_fixture hold, waits up to 30 s for its ready file,
    runs the tool argv (whose init-token attempt must exit 1 while
    the session is open), closes the holder's stdin, and requires the
    holder to exit 0. Holder and tool output pass through to the leg
    log untouched, so the aggregate judges the refusal markers
    itself. Prints JOURNEY-STORE-OWNED-REFUSED on success; every
    failed step prints JOURNEY-STORE-OWNED-FAIL and exits 1.
    """
    tool_argv = list(args.tool_argv or [])
    if tool_argv[:1] == ["--"]:
        tool_argv.pop(0)
    if not tool_argv:
        print("JOURNEY-STORE-OWNED-FAIL: no tool argv")
        return 1
    run_dir = Path(args.run)
    ready = run_dir / "ready"
    try:
        ready.unlink(missing_ok=True)
    except OSError as exc:
        print(f"JOURNEY-STORE-OWNED-FAIL: cannot clear {ready}: {exc}")
        return 1
    fixture = Path(args.native) / "token_fixture"
    if not fixture.is_file() or not os.access(fixture, os.X_OK):
        print(f"JOURNEY-STORE-OWNED-FAIL: holder missing: {fixture}")
        return 1
    try:
        holder = subprocess.Popen(
            [str(fixture), args.module, "hold", str(ready)],
            stdin=subprocess.PIPE, stdout=None,
            stderr=subprocess.STDOUT)
    except OSError as exc:
        print("JOURNEY-STORE-OWNED-FAIL: cannot start the holder: "
              f"{exc}")
        return 1
    deadline = time.monotonic() + 30
    seen = False
    early = None
    while time.monotonic() < deadline:
        if ready.exists():
            seen = True
            break
        early = holder.poll()
        if early is not None:
            break
        time.sleep(0.05)
    if not seen:
        _stop_holder(holder)
        if early is not None:
            print("JOURNEY-STORE-OWNED-FAIL: holder exited "
                  f"{early} before ready")
        else:
            print("JOURNEY-STORE-OWNED-FAIL: holder never "
                  "signalled ready")
        return 1
    print("JOURNEY-STORE-OWNED holder ready", flush=True)
    try:
        tool = subprocess.run(tool_argv)
    except OSError as exc:
        _stop_holder(holder)
        print("JOURNEY-STORE-OWNED-FAIL: cannot run "
              f"{tool_argv[0]}: {exc}")
        return 1
    if tool.returncode != 1:
        _stop_holder(holder)
        print("JOURNEY-STORE-OWNED-FAIL: init-token exit "
              f"{tool.returncode}, want 1")
        return 1
    print("JOURNEY-STORE-OWNED init-token refused exit=1", flush=True)
    try:
        if holder.stdin is not None:
            holder.stdin.close()
    except (BrokenPipeError, OSError, ValueError):
        pass
    try:
        holder.wait(timeout=30)
    except subprocess.TimeoutExpired:
        _stop_holder(holder)
        print("JOURNEY-STORE-OWNED-FAIL: holder did not release")
        return 1
    if holder.returncode != 0:
        print("JOURNEY-STORE-OWNED-FAIL: holder exit "
              f"{holder.returncode}, want 0")
        return 1
    print("JOURNEY-STORE-OWNED holder exit=0", flush=True)
    print("JOURNEY-STORE-OWNED-REFUSED")
    return 0


def _tool_argv_or_fail(tool_argv, tag):
    """The tool argv after one leading separator, or None with a line."""
    argv = list(tool_argv or [])
    if argv[:1] == ["--"]:
        argv.pop(0)
    if not argv:
        print(f"{tag}-FAIL: no tool argv")
        return None
    return argv


def _run_tool(argv, tag, stage, capture=False, cwd=None):
    """Run one argv; return (returncode, combined text) or (None, text).

    Output passes through to the leg log unless captured; a missing
    tool is (None, reason), never a pass.
    """
    try:
        if capture:
            proc = subprocess.run(argv, capture_output=True,
                                  text=True, errors="replace",
                                  cwd=cwd)
            return proc.returncode, ((proc.stdout or "")
                                     + (proc.stderr or ""))
        proc = subprocess.run(argv, cwd=cwd)
        return proc.returncode, ""
    except OSError as exc:
        return None, f"{tag}-FAIL: cannot run {stage}: {exc}"


def _jar_signature_names(tag, jar_path):
    """The single (SF, EC) pair from `jar tf`, or (None, reason)."""
    if shutil.which("jar") is None:
        return None, f"{tag}-FAIL: jar tool missing"
    rc, listing = _run_tool(["jar", "tf", str(jar_path)], tag,
                            "jar tf", capture=True)
    if rc is None:
        return None, listing
    if rc != 0:
        return None, (f"{tag}-FAIL: jar tf exit {rc} "
                      f"stage=list")
    sfs = [line for line in listing.splitlines()
           if line.startswith("META-INF/") and line.endswith(".SF")
           and "/" not in line[len("META-INF/"):]]
    ecs = [line for line in listing.splitlines()
           if line.startswith("META-INF/") and line.endswith(".EC")
           and "/" not in line[len("META-INF/"):]]
    if len(sfs) != 1 or len(ecs) != 1:
        return None, (f"{tag}-FAIL: want one META-INF signature "
                      f"file and one block, saw {len(sfs)} SF "
                      f"and {len(ecs)} EC stage=list")
    if sfs[0][:-len(".SF")] != ecs[0][:-len(".EC")]:
        return None, (f"{tag}-FAIL: signature stems differ: "
                      f"{sfs[0]} vs {ecs[0]} stage=list")
    return (sfs[0], ecs[0]), ""


def _jar_cms_core(tag, run_dir, jar_rel, ca_rel, sig_rel):
    """Verify a jar signature block with openssl cms.

    Lists the jar, extracts the single META-INF SF/EC pair into the
    sig dir, and verifies the block against the run CA. The openssl
    output passes through to the leg log. Returns True only when
    every step succeeds; prints one stage line per step.
    """
    run_dir = Path(run_dir)
    if not is_run_relative(jar_rel) or not is_run_relative(ca_rel) \
            or not is_run_relative(sig_rel):
        print(f"{tag}-FAIL: path is not run-relative: "
              f"{jar_rel} {ca_rel} {sig_rel}")
        return False
    jar_path = run_dir / jar_rel
    ca_path = run_dir / ca_rel
    sig_dir = run_dir / sig_rel
    if not jar_path.is_file():
        print(f"{tag}-FAIL: jar missing: {jar_rel} stage=list")
        return False
    if not ca_path.is_file():
        print(f"{tag}-FAIL: ca missing: {ca_rel} stage=cms")
        return False
    names, reason = _jar_signature_names(tag, jar_path)
    if names is None:
        print(reason)
        return False
    sfn, ecn = names
    print(f"{tag} sig={sfn} block={ecn} stage=list", flush=True)
    try:
        sig_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"{tag}-FAIL: cannot create {sig_rel}: {exc}")
        return False
    rc, reason = _run_tool(["jar", "xf", str(jar_path), sfn, ecn],
                           tag, "jar xf", cwd=str(sig_dir))
    if rc is None:
        print(reason)
        return False
    if rc != 0:
        print(f"{tag}-FAIL: jar xf exit {rc} stage=extract")
        return False
    print(f"{tag} extracted stage=extract", flush=True)
    if shutil.which("openssl") is None:
        print(f"{tag}-FAIL: openssl tool missing")
        return False
    rc, reason = _run_tool(
        ["openssl", "cms", "-verify", "-inform", "DER",
         "-in", str(sig_dir / ecn), "-content", str(sig_dir / sfn),
         "-binary", "-CAfile", str(ca_path), "-purpose", "any",
         "-out", os.devnull],
        tag, "openssl cms -verify")
    if rc is None:
        print(reason)
        return False
    if rc != 0:
        print(f"{tag}-FAIL: openssl cms exit {rc} stage=cms")
        return False
    print(f"{tag} cms verified stage=cms", flush=True)
    return True


def cmd_jar_cms_verify(args):
    """Verify a jar signature block outside the JDK (openssl cms).

    Prints JOURNEY-JAR-INDEPENDENT-VERIFIED with the openssl marker
    when every step succeeds; any failed step prints
    JOURNEY-JAR-FAIL and exits 1.
    """
    ok = _jar_cms_core("JOURNEY-JAR", args.run, args.jar, args.ca,
                       args.sig_dir)
    if not ok:
        return 1
    print("JOURNEY-JAR-INDEPENDENT-VERIFIED")
    return 0


def cmd_jar_tamper(args):
    """Tamper a signed jar copy, then require verify to refuse it.

    Copies the signed jar, replaces the payload with the changed
    bytes via `jar uf`, and runs the verify argv (whose output passes
    through). Prints JOURNEY-TAMPER-DETECTED and exits 0 only when
    the setup steps succeed and verification refuses; a verified
    tampered jar or any failed step prints JOURNEY-TAMPER-FAIL and
    exits 1.
    """
    tag = "JOURNEY-TAMPER"
    verify_argv = _tool_argv_or_fail(args.tool_argv, tag)
    if verify_argv is None:
        return 1
    run_dir = Path(args.run)
    if not is_run_relative(args.signed) \
            or not is_run_relative(args.tampered):
        print(f"{tag}-FAIL: jar path is not run-relative: "
              f"{args.signed} {args.tampered}")
        return 1
    signed = run_dir / args.signed
    tampered = run_dir / args.tampered
    try:
        blob = signed.read_bytes()
    except OSError as exc:
        print(f"{tag}-FAIL: cannot read {args.signed}: {exc}")
        return 1
    try:
        tampered.parent.mkdir(parents=True, exist_ok=True)
        tampered.write_bytes(blob)
    except OSError as exc:
        print(f"{tag}-FAIL: cannot stage {args.tampered}: {exc}")
        return 1
    print(f"{tag} staged {args.tampered} ({len(blob)} bytes) "
          "stage=copy", flush=True)
    if shutil.which("jar") is None:
        print(f"{tag}-FAIL: jar tool missing")
        return 1
    rc, reason = _run_tool(["jar", "uf", str(tampered), "-C",
                            args.payload_dir, "payload.txt"],
                           tag, "jar uf")
    if rc is None:
        print(reason)
        return 1
    if rc != 0:
        print(f"{tag}-FAIL: jar uf exit {rc} stage=tamper")
        return 1
    print(f"{tag} payload replaced stage=tamper", flush=True)
    rc, reason = _run_tool(verify_argv, tag, "jarsigner -verify")
    if rc is None:
        print(reason)
        return 1
    if rc == 0:
        print(f"{tag}-FAIL: tampered jar verified "
              "stage=verify")
        return 1
    print(f"{tag} verify refused exit={rc} stage=verify",
          flush=True)
    print("JOURNEY-TAMPER-DETECTED")
    return 0


def cmd_mismatch_refusal(args):
    """Sign with a mismatched alias; no step may verify a signature.

    Runs the sign argv (whose output passes through). A refused sign
    ends the leg. When the sign succeeds, jarsigner must refuse the
    result and the openssl cms check over the extracted signature
    block must fail too. Prints JOURNEY-NO-VERIFIED-SIGNATURE with
    the deciding stage and exits 0 when no step yields a verified
    signature; a verified signature anywhere prints
    JOURNEY-MISMATCH-VERIFIED-UNEXPECTED and exits 1.
    """
    tag = "JOURNEY-MISMATCH"
    sign_argv = _tool_argv_or_fail(args.tool_argv, tag)
    if sign_argv is None:
        return 1
    run_dir = Path(args.run)
    if not is_run_relative(args.signed):
        print(f"{tag}-FAIL: signed path is not run-relative: "
              f"{args.signed}")
        return 1
    rc, reason = _run_tool(sign_argv, tag, "jarsigner sign")
    if rc is None:
        print(reason)
        return 1
    if rc != 0:
        print(f"{tag} sign exit={rc} stage=sign", flush=True)
        print("JOURNEY-NO-VERIFIED-SIGNATURE stage=sign")
        return 0
    print(f"{tag} sign exit=0 stage=sign", flush=True)
    if shutil.which("jarsigner") is None:
        print(f"{tag}-FAIL: jarsigner tool missing")
        return 1
    rc, output = _run_tool(
        ["jarsigner", "-verify", str(run_dir / args.signed)],
        tag, "jarsigner -verify", capture=True)
    if rc is None:
        print(output)
        return 1
    sys.stdout.write(output)
    sys.stdout.flush()
    verified = "jar verified." in output
    print(f"{tag} verify exit={rc} verified={verified} "
          "stage=verify", flush=True)
    cms_ok = _jar_cms_core(tag, run_dir, args.signed, args.ca,
                           args.sig_dir)
    if not verified and not cms_ok:
        print("JOURNEY-NO-VERIFIED-SIGNATURE stage=verify")
        return 0
    print("JOURNEY-MISMATCH-VERIFIED-UNEXPECTED "
          f"verified={verified} cms={cms_ok} stage=verify")
    return 1
