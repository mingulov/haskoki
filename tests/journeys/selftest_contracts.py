"""Self-test structural/path checks, self-test driver."""

import argparse
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from evidence import JR_MODULE, JR_SETUP, RUN_LEG, check_run, load_json, validate_legs_table, write_json
from staging import LINK_CHAIN_BOUND, SetupRefusal, find_src_root, install_bundle, substitute_config_template, substitute_text
from runner import run_new, run_one_leg, run_verifier_append
from selftest_mutations import EC_PUBLIC_KEY_OID, FIXED_EC_SPKI_HEX, FIXTURE_BUNDLE_SHA, FIXTURE_LEGS, FIXTURE_MODULE_SHA, FIXTURE_TOOLCHAIN_SHA, PINNED_FIXTURE_SPKI_HEX, PROBE_PATH, PROBE_SHA, RSA_ENCRYPTION_OID, SELF_TEST_CASES, V1_CERT_HEX, V1_SPKI_HEX, build_clean_run


_DISPATCHER = str(Path(__file__).with_name("journeys.py").resolve())


def check_cli_shape(tmp, legs_path, want):
    """Run the real CLI over the fixture; return an error string or None."""
    want_rc, want_last, want_line = want
    proc = subprocess.run(
        [sys.executable, "-I", _DISPATCHER,
         "check", tmp, "--profile", "portfolio",
         "--legs", str(legs_path)],
        capture_output=True, text=True, timeout=120)
    lines = proc.stdout.splitlines()
    if proc.returncode != want_rc:
        return (f"cli exit {proc.returncode}, want {want_rc}: "
                f"{proc.stderr.strip()[:200]}")
    if not lines or lines[-1] != want_last:
        return f"cli last line {lines[-1:]}, want {want_last!r}"
    if want_line is not None and not any(line.startswith(want_line)
                                         for line in lines):
        return f"cli lacks line starting {want_line!r}"
    return None


def fixture_versions_problems():
    """Problems when the fixture summary versions diverge from `run`.

    The producer writes one object per client with exactly the
    package_version and runtime_version keys; the fixture must keep
    that shape so receipts read one form.
    """
    with tempfile.TemporaryDirectory(
            prefix="journeys-versions-") as tmp:
        build_clean_run(tmp)
        summary = load_json(Path(tmp) / "summary.json")
    versions = summary.get("versions")
    if not isinstance(versions, dict) or not versions:
        return [(RUN_LEG,
                 "fixture summary versions is not a non-empty object")]
    for name in sorted(versions):
        seen = versions[name]
        if not isinstance(seen, dict):
            return [(RUN_LEG,
                     f"fixture summary versions[{name}] is not an object")]
        if set(seen) != {"package_version", "runtime_version"}:
            return [(RUN_LEG,
                     f"fixture summary versions[{name}] lacks the "
                     "producer keys")]
    return []


def structural_checks():
    """Yield (label, problems) for the leg-table shape positives."""
    yield ("fixture leg table validates",
           validate_legs_table(FIXTURE_LEGS))
    yield ("fixture summary versions match the producer shape",
           fixture_versions_problems())
    here = Path(__file__).resolve().parent
    try:
        schema = load_json(here / "legs-schema.json")
    except (OSError, ValueError) as exc:
        yield ("committed leg table validates",
               [(RUN_LEG, f"legs-schema.json unreadable: {exc}")])
        return
    if not isinstance(schema, dict) \
            or schema.get("$id") != "haskoki-journey-legs/1":
        yield ("committed leg table validates",
               [(RUN_LEG,
                 "legs-schema.json lacks $id haskoki-journey-legs/1")])
        return
    try:
        committed = load_json(here / "legs.json")
    except (OSError, ValueError) as exc:
        yield ("committed leg table validates",
               [(RUN_LEG, f"legs.json unreadable: {exc}")])
        return
    yield ("committed leg table validates",
           validate_legs_table(committed))
    yield ("committed table carries the busy-split rows",
           committed_busy_rows_problems(committed))
    yield ("committed table carries the application rows",
           committed_application_rows_problems(committed))


def committed_busy_rows_problems(table):
    """Problems when the committed rows miss the split busy shapes.

    Both must expect CKR_SESSION_EXISTS: for the session of another
    process and for one of the same instance. The decrypt leg needs an
    equal file assertion. Subset assertions: later rows never disturb
    them.
    """
    rows = table.get("legs")
    if not isinstance(rows, list):
        return [(RUN_LEG, "committed legs is not a list")]
    by_name = {row.get("name"): row for row in rows
               if isinstance(row, dict)}
    want = (("opensc-refuse-init-token-store-owned",
             "CKR_SESSION_EXISTS"),
            ("native-init-token-session-exists",
             "CKR_SESSION_EXISTS"))
    for name, rv in want:
        row = by_name.get(name)
        if not isinstance(row, dict):
            return [(RUN_LEG, f"committed table lacks {name}")]
        refusal = row.get("expect_refusal")
        if not isinstance(refusal, dict) or refusal.get("rv") != rv:
            return [(RUN_LEG,
                     f"committed {name} lacks refusal {rv}")]
    row = by_name.get("opensc-decrypt")
    if not isinstance(row, dict):
        return [(RUN_LEG, "committed table lacks opensc-decrypt")]
    expect = row.get("expect")
    files = expect.get("files") if isinstance(expect, dict) else None
    if not isinstance(files, list) or not any(
            isinstance(entry, dict) and entry.get("op") == "equal"
            for entry in files):
        return [(RUN_LEG,
                 "committed opensc-decrypt lacks an equal assertion")]
    return []


APPLICATION_ROWS = (
    "gnutls-discovery",
    "gnutls-list-key",
    "gnutls-test-sign",
    "gnutls-test-sign-by-id",
    "gnutls-refuse-wrong-pin",
    "gnutls-list-after-refusal",
    "gnutls-refuse-unknown-url",
    "gnutls-refuse-wrong-token",
    "java-probe-compile",
    "java-connect-sign",
    "java-refuse-wrong-pin",
    "keystore-create-key",
    "keystore-export-pubkey",
    "keystore-issue-cert",
    "keystore-write-cert",
    "keystore-read-cert",
    "keystore-spki-match",
    "java-keystore-refuse-pin",
    "java-keystore-list",
    "java-keystore-refuse-token",
    "keystore-make-jar",
    "java-keystore-sign",
    "java-keystore-verify",
    "java-keystore-verify-independent",
    "java-keystore-tamper",
    "java-keystore-refuse-alias",
    "keystore-mismatch-create",
    "keystore-mismatch-export-pubkey",
    "keystore-mismatch-write-cert",
    "keystore-mismatch-spki",
    "java-keystore-refuse-mismatched",
)


def committed_application_rows_problems(table):
    """Problems when the committed rows miss the application shapes.

    Every GnuTLS, Java probe and KeyStore row is portfolio-only; the
    two test-sign legs and the probe sign leg verify in-leg; the
    application sign leg names its independent verifier; the wrong
    alias leg guards the jar bytes and the alias output; the mismatch
    control refuses only at its verify stage; the keytool refusal legs
    run verbose and pin their cause-chain CKR; the three setup legs
    are module-phase setup rows. Subset assertions: later rows never
    disturb them.
    """
    rows = table.get("legs")
    if not isinstance(rows, list):
        return [(RUN_LEG, "committed legs is not a list")]
    by_name = {row.get("name"): row for row in rows
               if isinstance(row, dict)}
    for name in APPLICATION_ROWS:
        row = by_name.get(name)
        if not isinstance(row, dict):
            return [(RUN_LEG, f"committed table lacks {name}")]
        if row.get("profiles") != ["portfolio"]:
            return [(RUN_LEG,
                     f"committed {name} is not portfolio-only")]
    for name in ("gnutls-test-sign", "gnutls-test-sign-by-id",
                 "java-connect-sign"):
        row = by_name[name]
        if row.get("verification") != "in-leg":
            return [(RUN_LEG,
                     f"committed {name} lacks in-leg verification")]
        if not isinstance(row.get("verification_marker"), str) \
                or not row.get("verification_marker"):
            return [(RUN_LEG,
                     f"committed {name} lacks a verification marker")]
    row = by_name["java-keystore-sign"]
    if row.get("requires_verification") != \
            "java-keystore-verify-independent":
        return [(RUN_LEG,
                 "committed java-keystore-sign lacks its verifier")]
    row = by_name["java-keystore-refuse-alias"]
    if row.get("unchanged") != "out/app.jar":
        return [(RUN_LEG,
                 "committed java-keystore-refuse-alias lacks "
                 "its unchanged jar")]
    expect = row.get("expect")
    files = expect.get("files") if isinstance(expect, dict) else None
    if not isinstance(files, list) or not any(
            isinstance(entry, dict) and entry.get("op") == "absent"
            and entry.get("path") == "out/alias.jar"
            for entry in files):
        return [(RUN_LEG,
                 "committed java-keystore-refuse-alias lacks "
                 "its absent alias jar")]
    row = by_name["keystore-mismatch-spki"]
    if not isinstance(row.get("expect"), dict) \
            or row["expect"].get("exit") != 1:
        return [(RUN_LEG,
                 "committed keystore-mismatch-spki lacks exit 1")]
    refusal = row.get("expect_refusal")
    if not isinstance(refusal, dict) \
            or refusal.get("markers") != ["SPKI-MISMATCH"]:
        return [(RUN_LEG,
                 "committed keystore-mismatch-spki lacks "
                 "its refusal marker")]
    for name in ("keystore-issue-cert", "keystore-make-jar",
                 "java-probe-compile"):
        row = by_name[name]
        if row.get("phase") != "module" \
                or row.get("classification") != "setup":
            return [(RUN_LEG,
                     f"committed {name} is not a module setup leg")]
    if by_name["java-keystore-verify-independent"].get("phase") != \
            "verifier":
        return [(RUN_LEG,
                 "committed java-keystore-verify-independent "
                 "is not a verifier leg")]
    row = by_name["java-keystore-refuse-mismatched"]
    refusal = row.get("expect_refusal")
    if not isinstance(refusal, dict) \
            or refusal.get("markers") != \
            ["JOURNEY-NO-VERIFIED-SIGNATURE stage=sign",
             "private key algorithm does not match "
             "algorithm of public key"]:
        return [(RUN_LEG,
                 "committed java-keystore-refuse-mismatched lacks "
                 "its sign-stage refusal markers")]
    row = by_name["java-keystore-refuse-pin"]
    if "-v" not in (row.get("argv") or []):
        return [(RUN_LEG,
                 "committed java-keystore-refuse-pin lacks -v")]
    refusal = row.get("expect_refusal")
    if not isinstance(refusal, dict) \
            or refusal.get("rv") != "CKR_PIN_INCORRECT":
        return [(RUN_LEG,
                 "committed java-keystore-refuse-pin lacks "
                 "its CKR_PIN_INCORRECT refusal")]
    markers = refusal.get("markers") or []
    if "Caused by: sun.security.pkcs11.wrapper.PKCS11Exception: " \
            "CKR_PIN_INCORRECT" not in markers:
        return [(RUN_LEG,
                 "committed java-keystore-refuse-pin lacks "
                 "its cause-chain marker")]
    row = by_name["java-keystore-refuse-token"]
    if "-v" not in (row.get("argv") or []):
        return [(RUN_LEG,
                 "committed java-keystore-refuse-token lacks -v")]
    refusal = row.get("expect_refusal")
    if not isinstance(refusal, dict) \
            or refusal.get("rv") != "CKR_SLOT_ID_INVALID":
        return [(RUN_LEG,
                 "committed java-keystore-refuse-token lacks "
                 "its CKR_SLOT_ID_INVALID refusal")]
    markers = refusal.get("markers") or []
    if "Caused by: sun.security.pkcs11.wrapper.PKCS11Exception: " \
            "CKR_SLOT_ID_INVALID" not in markers:
        return [(RUN_LEG,
                 "committed java-keystore-refuse-token lacks "
                 "its cause-chain marker")]
    return []


RUN_CHECK_PROFILE = "portfolio"
RUN_CHECK_IMAGE_PROFILE = "image"


def _run_check_ctx(run_dir,
                   module_path="/opt/fixture/lib/libhaskoki.so"):
    return {
        "module_path": module_path,
        "native_dir": "/opt/fixture/native",
        "src_root": find_src_root(),
        "profile": RUN_CHECK_PROFILE,
        "source_sha": "ab" * 20,
        "source_dirty": False,
        "artifact": {
            "kind": "bundle",
            "haskoki_version": "0.5.0.0",
            "bundle_sha256": FIXTURE_BUNDLE_SHA,
            "image_id": None,
            "toolchain_record_sha256": FIXTURE_TOOLCHAIN_SHA,
        },
        "start_hash": FIXTURE_MODULE_SHA,
        "versions": {
            "runner": {"package_version": None,
                       "runtime_version": None},
        },
        "probes": {},
    }


def _run_check_row(name, argv, env=None, cwd=None, timeout=10,
                   expect_exit=0):
    row = {
        "name": name,
        "profiles": [RUN_CHECK_PROFILE],
        "phase": "module",
        "client": "runner",
        "store": "synthetic-store",
        "argv": list(argv),
        "env": dict(env or {}),
        "timeout_seconds": timeout,
        "expect": {"exit": expect_exit, "markers": []},
        "depends_on": [],
    }
    if cwd is not None:
        row["cwd"] = cwd
    return row


def _run_check_leg(tmp, row, ctx=None):
    run_dir = Path(tmp) / "run"
    for sub in ("records", "logs", "cfg", "stores", "home", "out"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    if ctx is None:
        ctx = _run_check_ctx(run_dir)
    clients = {"runner": {"package": None, "package_version": None,
                          "runtime_argv": None,
                          "runtime_version": None}}
    record = run_one_leg(run_dir, row, [row], clients, ctx)
    return run_dir, record


def _empty_profile_table(desc):
    return {
        "$schema": "haskoki-journey-legs/1",
        "clients": {},
        "profiles": {RUN_CHECK_PROFILE: {
            "description": desc,
            "clients": [],
            "phases": ["module", "verifier"],
        }},
        "legs": [],
    }


def _run_check_args(tmp, legs_path, out="run", module="/abs/fake/x.so",
                    native_dir="/abs/fake/native"):
    return argparse.Namespace(
        profile=RUN_CHECK_PROFILE, out=str(Path(tmp) / out),
        out_existing=None, module=module, bundle_tar=None,
        native_dir=native_dir, phase="all", legs=str(legs_path),
        source_sha="ab" * 20, source_dirty="false",
        source_dirty_basis="caller", client_setup_seconds=None,
        artifact_image=None)


def check_substitute_once(_tmp):
    mapping = {"@MODULE@": "M-@RUN@", "@RUN@": "R"}
    if substitute_text("@MODULE@", mapping) != "M-@RUN@":
        return "a value holding another token was expanded again"
    multi = substitute_text("@A@/@B@", {"@A@": "x@B@", "@B@": "y"})
    if multi != "x@B@/y":
        return f"multi-token expansion gave {multi!r}"
    return None


def check_config_template_once(_tmp):
    got = substitute_config_template(
        "dir=@JOURNEY_DIR@ mod=@MODULE@", "J-@MODULE@", "M")
    if got != "dir=J-@MODULE@ mod=M":
        return f"the template pass expanded twice: {got!r}"
    return None


def check_native_fixture_is_file(tmp):
    native = Path(tmp) / "dir-native"
    (native / "token_fixture").mkdir(parents=True)
    table = _empty_profile_table("native shape probe")
    legs_path = Path(tmp) / "legs.json"
    write_json(legs_path, table)
    args = _run_check_args(tmp, legs_path, native_dir=str(native))
    try:
        run_new(args, table, {}, str(legs_path))
    except SetupRefusal as exc:
        if "native binary missing" in str(exc):
            return None
        return f"wrong refusal: {exc}"
    return "a directory named token_fixture passed the native guard"


HOLDER_SCRIPT = (
    "import fcntl\n"
    "import os\n"
    "import sys\n"
    "import time\n"
    "from pathlib import Path\n"
    "lock, pidfile, seconds = (sys.argv[1], sys.argv[2],\n"
    "                          float(sys.argv[3]))\n"
    "fh = open(lock, 'w')\n"
    "fcntl.flock(fh, fcntl.LOCK_EX)\n"
    "Path(pidfile).write_text(str(os.getpid()))\n"
    "time.sleep(seconds)\n"
)

SPAWNER_SCRIPT = (
    "import subprocess\n"
    "import sys\n"
    "import time\n"
    "from pathlib import Path\n"
    "holder, lock, pidfile, seconds = (sys.argv[1], sys.argv[2],\n"
    "                                  sys.argv[3], sys.argv[4])\n"
    "subprocess.Popen([sys.executable, holder, lock, pidfile, seconds])\n"
    "for _ in range(100):\n"
    "    if Path(pidfile).exists():\n"
    "        break\n"
    "    time.sleep(0.1)\n"
)


def check_holder_reaped(tmp):
    import fcntl
    tmp = Path(tmp)
    holder = tmp / "holder.py"
    spawner = tmp / "spawner.py"
    holder.write_text(HOLDER_SCRIPT, encoding="utf-8")
    spawner.write_text(SPAWNER_SCRIPT, encoding="utf-8")
    lock = tmp / "holder.lock"
    pidfile = tmp / "holder.pid"
    row = _run_check_row(
        "holder-probe",
        [sys.executable, str(spawner), str(holder), str(lock),
         str(pidfile), "60"])
    _run_dir, record = _run_check_leg(tmp, row)
    if record.get("status") != "pass":
        return ("the spawner leg did not pass: "
                f"{record.get('failure_stage')}")
    if not pidfile.exists():
        return "the holder never signalled readiness"
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except ValueError:
        return "the holder pid file is malformed"
    # Death by signal is asynchronous; poll for release. A survivor
    # holds its lock for the full minute, far beyond this window.
    held = True
    with open(lock, "w") as handle:
        for _ in range(50):
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                time.sleep(0.1)
                continue
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            except OSError:
                pass
            held = False
            break
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    if held:
        return "an orphaned holder still holds its lock"
    return None


def _write_tar_member(tar, name, data=b"ok", mode=0o644,
                      linkname=None, linktype=None):
    info = tarfile.TarInfo(name)
    if linktype is not None:
        info.type = linktype
        info.linkname = linkname or ""
        info.mode = mode
        tar.addfile(info)
        return
    info.size = len(data)
    info.mode = mode
    tar.addfile(info, io.BytesIO(data))


def _write_tar_dir(tar, name, mode=0o755):
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    tar.addfile(info)


def _bundle_layout(tar, leaf="haskoki-9", module_link=None):
    _write_tar_member(tar, f"{leaf}/ok.txt", data=b"benign")
    if module_link is None:
        _write_tar_member(tar, f"{leaf}/lib/libhaskoki.so",
                           data=b"fake-module-bytes")
    else:
        _write_tar_member(tar, f"{leaf}/lib/libhaskoki.so",
                           linkname=module_link,
                           linktype=tarfile.SYMTYPE)
    _write_tar_member(tar, f"{leaf}/toolchain-record.txt",
                       data=b"fake-toolchain")
    _write_tar_member(tar, f"{leaf}/closure/review.txt",
                       data=b"fake-review")
    _write_tar_member(tar, f"{leaf}/bin/haskoki-ctl",
                       data=b"#!/bin/sh\nexit 0\n", mode=0o755)


def _screen_case(workdir, build, label):
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    run_dir = workdir / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    bundle = workdir / "bundle.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        build(tar)
    try:
        install_bundle(str(bundle), run_dir)
    except SetupRefusal:
        leftovers = list((run_dir / "prefix").iterdir())
        if leftovers:
            return (f"{label} was refused after extracting "
                    f"{len(leftovers)} entries")
        return None
    return f"{label} was accepted"


def check_bundle_absolute_member(tmp):
    def build(tar):
        _bundle_layout(tar)
        _write_tar_member(tar, "/abs-evil")
    return _screen_case(tmp, build,
                        "a bundle member with an absolute path")


def check_bundle_dotdot_member(tmp):
    def build(tar):
        _bundle_layout(tar)
        _write_tar_member(tar, "../evil")
    return _screen_case(tmp, build,
                        "a bundle member with a .. component")


def check_bundle_outside_links(tmp):
    tmp = Path(tmp)
    cases = [
        ("absolute symlink", "haskoki-9/lib/evil-abs", "/etc/passwd",
         tarfile.SYMTYPE),
        ("escaping symlink", "haskoki-9/lib/evil-rel",
         "../../../etc/passwd", tarfile.SYMTYPE),
        ("escaping hardlink", "haskoki-9/lib/evil-hard", "../outside",
         tarfile.LNKTYPE),
    ]
    for label, name, target, kind in cases:
        def build(tar, name=name, target=target, kind=kind):
            _bundle_layout(tar)
            _write_tar_member(tar, name, linkname=target,
                               linktype=kind)
        problem = _screen_case(tmp / label.replace(" ", "-"), build,
                               f"a bundle with an {label}")
        if problem is not None:
            return problem
    return None


def check_bundle_module_is_regular(tmp):
    def build(tar):
        _bundle_layout(tar, module_link="../real-lib")
        _write_tar_member(tar, "haskoki-9/real-lib",
                           data=b"real-module-bytes")
    workdir = Path(tmp)
    run_dir = workdir / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    bundle = workdir / "bundle.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        build(tar)
    try:
        install_bundle(str(bundle), run_dir)
    except SetupRefusal:
        return None
    return "a bundle whose module is a link was accepted"


def _chain_build_dangling(tar):
    _bundle_layout(tar)
    _write_tar_member(tar, "haskoki-9/lib/dangling",
                       linkname="no-such-member",
                       linktype=tarfile.SYMTYPE)


def _chain_build_to_dir(tar):
    _bundle_layout(tar)
    _write_tar_dir(tar, "haskoki-9/share")
    _write_tar_member(tar, "haskoki-9/lib/to-dir",
                       linkname="../share",
                       linktype=tarfile.SYMTYPE)


def _chain_build_through_link(tar):
    _bundle_layout(tar)
    _write_tar_member(tar, "haskoki-9/l/y", linkname="..",
                       linktype=tarfile.SYMTYPE)
    _write_tar_member(tar, "haskoki-9/l/x", linkname="y/..",
                       linktype=tarfile.SYMTYPE)


def _chain_build_cycle(tar):
    _bundle_layout(tar)
    _write_tar_member(tar, "haskoki-9/lib/cyc-a",
                       linkname="cyc-b",
                       linktype=tarfile.SYMTYPE)
    _write_tar_member(tar, "haskoki-9/lib/cyc-b",
                       linkname="cyc-a",
                       linktype=tarfile.SYMTYPE)


def _chain_build_long(tar):
    _bundle_layout(tar)
    depth = LINK_CHAIN_BOUND + 8  # past the screen bound
    for index in range(depth):
        if index == depth - 1:
            target = "libhaskoki.so"
        else:
            target = "chain-%02d" % (index + 1)
        _write_tar_member(tar, "haskoki-9/lib/chain-%02d" % index,
                           linkname=target,
                           linktype=tarfile.SYMTYPE)


def _chain_build_direct(tar):
    _bundle_layout(tar)
    _write_tar_member(tar, "haskoki-9/lib/alias.so",
                       linkname="libhaskoki.so",
                       linktype=tarfile.SYMTYPE)


def _chain_build_two_hop(tar):
    _bundle_layout(tar)
    _write_tar_member(tar, "haskoki-9/lib/hop-b",
                       linkname="libhaskoki.so",
                       linktype=tarfile.SYMTYPE)
    _write_tar_member(tar, "haskoki-9/lib/hop-a",
                       linkname="hop-b",
                       linktype=tarfile.SYMTYPE)


def _install_case(workdir, build, label):
    """Expect build() to install; return an error string or None."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    run_dir = workdir / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    bundle = workdir / "bundle.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        build(tar)
    try:
        module_path, _sha, _ver, _tool, _t0 = install_bundle(
            str(bundle), run_dir)
    except SetupRefusal as exc:
        return f"{label} was refused: {exc}"
    if not Path(module_path).is_file():
        return f"{label} installed without a module file"
    return None


def check_bundle_special_members(tmp):
    tmp = Path(tmp)
    cases = [
        ("char device", tarfile.CHRTYPE),
        ("block device", tarfile.BLKTYPE),
        ("fifo", tarfile.FIFOTYPE),
    ]
    for label, kind in cases:
        def build(tar, kind=kind):
            _bundle_layout(tar)
            _write_tar_member(tar, "haskoki-9/evil-node",
                               linkname="",
                               linktype=kind)
        problem = _screen_case(tmp / label.replace(" ", "-"), build,
                               f"a bundle with a {label} member")
        if problem is not None:
            return problem
    return None


def check_bundle_symlink_chains(tmp):
    tmp = Path(tmp)
    refuse = [
        ("dangling symlink", _chain_build_dangling),
        ("symlink to a directory", _chain_build_to_dir),
        ("symlinks chained through another link",
         _chain_build_through_link),
        ("symlink cycle", _chain_build_cycle),
        ("symlink chain past the bound", _chain_build_long),
    ]
    for label, build in refuse:
        problem = _screen_case(tmp / ("refuse-" + label.replace(
            " ", "-")), build, f"a bundle with a {label}")
        if problem is not None:
            return problem
    accept = [
        ("symlink to a regular file", _chain_build_direct),
        ("two-hop symlink to a regular file", _chain_build_two_hop),
    ]
    for label, build in accept:
        problem = _install_case(tmp / ("accept-" + label.replace(
            " ", "-")), build, f"a bundle with a {label}")
        if problem is not None:
            return problem
    return None


def check_bundle_installs(tmp):
    tmp = Path(tmp)
    run_dir = tmp / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    bundle = tmp / "bundle.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        _bundle_layout(tar)
    try:
        module_path, _sha, _ver, _tool, _t0 = install_bundle(
            str(bundle), run_dir)
    except SetupRefusal as exc:
        return f"a well-formed bundle was refused: {exc}"
    if not module_path.endswith("libhaskoki.so"):
        return f"unexpected module path {module_path!r}"
    if not Path(module_path).is_file():
        return "the derived module is not a file"
    try:
        Path(module_path).relative_to(run_dir / "prefix")
    except ValueError:
        return "the derived module sits outside the prefix"
    return None


def check_cwd_failure_message(tmp):
    missing = _run_check_row(
        "cwd-probe", [sys.executable, "-c", "pass"],
        cwd="@RUN@/no-such-dir")
    run_dir, record = _run_check_leg(tmp, missing)
    if record.get("failure_stage") != "setup":
        return "a missing cwd did not become a setup leg"
    log_text = (run_dir / record["log"]).read_text(
        encoding="utf-8", errors="replace")
    if "cwd not found" not in log_text:
        return f"a missing cwd was reported as: {log_text.strip()[:80]}"
    absent = _run_check_row(
        "binary-probe", ["/nonexistent-journey-binary-xyz"])
    run_dir, record = _run_check_leg(tmp, absent)
    log_text = (run_dir / record["log"]).read_text(
        encoding="utf-8", errors="replace")
    if "binary not found" not in log_text:
        return "a missing binary lost its message"
    return None


def check_setup_exit_null(tmp):
    row = _run_check_row("setup-probe",
                         ["/nonexistent-journey-binary-xyz"])
    _run_dir, record = _run_check_leg(tmp, row)
    if record.get("failure_stage") != "setup":
        return "a missing binary did not become a setup leg"
    if record.get("exit_code") is not None:
        return f"a setup leg recorded exit {record['exit_code']!r}"
    return None


def check_timeout_exit_null(tmp):
    row = _run_check_row(
        "timeout-probe", [sys.executable, "-c",
                           "import time; time.sleep(30)"],
        timeout=1)
    _run_dir, record = _run_check_leg(tmp, row)
    if record.get("failure_stage") != "timeout":
        return "an overrunning leg did not time out"
    if record.get("exit_code") is not None:
        return f"a timeout leg recorded exit {record['exit_code']!r}"
    return None


def check_empty_profile_claims_failure(tmp):
    tmp = Path(tmp)
    table = _empty_profile_table("empty profile probe")
    legs_path = tmp / "legs.json"
    write_json(legs_path, table)
    fake = tmp / "fake"
    (fake / "lib").mkdir(parents=True)
    (fake / "lib" / "libhaskoki.so").write_bytes(b"fake-module-bytes")
    (fake / "toolchain-record.txt").write_text("fake-toolchain\n")
    (fake / "closure").mkdir()
    (fake / "closure" / "review.txt").write_text("fake-review\n")
    ctl = fake / "bin" / "haskoki-ctl"
    ctl.parent.mkdir()
    ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ctl.chmod(0o755)
    native = tmp / "native"
    native.mkdir()
    fixture = native / "token_fixture"
    fixture.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fixture.chmod(0o755)
    args = _run_check_args(
        tmp, legs_path, module=str(fake / "lib" / "libhaskoki.so"),
        native_dir=str(native))
    with contextlib.redirect_stdout(io.StringIO()):
        rc = run_new(args, table, {}, str(legs_path))
    summary = load_json(tmp / "run" / "summary.json")
    if rc != 1:
        return f"an empty profile run exited {rc}, want 1"
    if summary.get("aggregate") != "fail":
        return "an empty profile run claimed aggregate pass"
    return None


def _verifier_probe_run(tmp, profile, description,
                          artifact_image):
    """Build the module/verifier probe, run the module phase.

    Returns (problem, table, legs_path, summary_path, module).
    """
    tmp = Path(tmp)
    table = {
        "$schema": "haskoki-journey-legs/1",
        "clients": {"runner": {"package": None, "package_version": None,
                               "runtime_argv": None,
                               "runtime_version": None}},
        "profiles": {profile: {
            "description": description,
            "clients": ["runner"],
            "phases": ["module", "verifier"],
        }},
        "legs": [
            {"name": "mod-leg", "profiles": [profile],
             "phase": "module", "client": "runner",
             "argv": [sys.executable, "-c", "print('mod-ok')"],
             "timeout_seconds": 30,
             "expect": {"exit": 0, "markers": ["mod-ok"]},
             "depends_on": []},
            {"name": "ver-leg", "profiles": [profile],
             "phase": "verifier", "client": "runner",
             "argv": [sys.executable, "-c",
                      "print(open('@SRC@/tests/journeys/legs-schema.json')"
                      ".read())"],
             "timeout_seconds": 30,
             "expect": {"exit": 0,
                        "markers": ["haskoki-journey-legs/1"]},
             "depends_on": ["mod-leg"]},
        ],
    }
    legs_path = tmp / "legs.json"
    write_json(legs_path, table)
    fake = tmp / "fake"
    (fake / "lib").mkdir(parents=True)
    module = fake / "lib" / "libhaskoki.so"
    module.write_bytes(b"fake-module-bytes")
    (fake / "toolchain-record.txt").write_text("fake-toolchain\n")
    (fake / "closure").mkdir()
    (fake / "closure" / "review.txt").write_text("fake-review\n")
    ctl = fake / "bin" / "haskoki-ctl"
    ctl.parent.mkdir()
    ctl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ctl.chmod(0o755)
    native = tmp / "native"
    native.mkdir()
    fixture = native / "token_fixture"
    fixture.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fixture.chmod(0o755)
    args = argparse.Namespace(
        profile=profile, out=str(tmp / "run"),
        out_existing=None, module=str(module), bundle_tar=None,
        native_dir=str(native), phase="module", legs=str(legs_path),
        source_sha="ab" * 20, source_dirty="false",
        source_dirty_basis="caller", client_setup_seconds=None,
        artifact_image=artifact_image)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = run_new(args, table, table["clients"], str(legs_path))
    if rc != 0:
        return (f"module phase exited {rc}, want 0",
                None, None, None, None)
    summary_path = tmp / "run" / "summary.json"
    return None, table, legs_path, summary_path, module


def check_verifier_cross_boundary(tmp):
    tmp = Path(tmp)
    problem, table, legs_path, summary_path, module = \
        _verifier_probe_run(tmp, RUN_CHECK_IMAGE_PROFILE,
                            "cross-boundary probe",
                            "sha256:" + "cd" * 32)
    if problem is not None:
        return problem
    summary = load_json(summary_path)
    summary["src_root"] = "/nonexistent-journey-src-xyz"
    write_json(summary_path, summary)
    module.unlink()
    vargs = argparse.Namespace(profile=RUN_CHECK_IMAGE_PROFILE,
                               out_existing=str(tmp / "run"),
                               module=None, bundle_tar=None,
                               native_dir=None, source_sha=None,
                               source_dirty=None,
                               client_setup_seconds=None,
                               artifact_image=None, phase="verifier")
    with contextlib.redirect_stdout(io.StringIO()):
        run_verifier_append(vargs, table, table["clients"],
                            str(legs_path))
    done = load_json(summary_path)
    results = done.get("results") or {}
    if results.get("ver-leg") != "pass":
        return "verifier leg failed across the mount boundary"
    if (done.get("artifact") or {}).get("kind") != "image":
        return "cross-boundary run recorded no image artifact"
    if done.get("module_sha256_end") != done.get("module_sha256_start"):
        return "module end hash was not carried across the boundary"
    if done.get("aggregate") != "pass":
        return "cross-boundary run claimed aggregate fail"
    return None


def check_verifier_removed_module_fails(tmp):
    tmp = Path(tmp)
    problem, table, legs_path, summary_path, module = \
        _verifier_probe_run(tmp, RUN_CHECK_PROFILE,
                            "removed-module probe", None)
    if problem is not None:
        return problem
    module.unlink()
    vargs = argparse.Namespace(profile=RUN_CHECK_PROFILE,
                               out_existing=str(tmp / "run"),
                               module=None, bundle_tar=None,
                               native_dir=None, source_sha=None,
                               source_dirty=None,
                               client_setup_seconds=None,
                               artifact_image=None, phase="verifier")
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        rc = run_verifier_append(vargs, table, table["clients"],
                                 str(legs_path))
    if rc != 1:
        return (f"verifier append exited {rc} after the module "
                "vanished, want 1")
    done = load_json(summary_path)
    if done.get("module_sha256_end") != "missing":
        return ("vanished module recorded "
                f"{done.get('module_sha256_end')!r}, want 'missing'")
    failures, _required = check_run(str(tmp / "run"),
                                    RUN_CHECK_PROFILE, str(legs_path))
    if (JR_MODULE, RUN_LEG, "module changed during run") not in failures:
        return ("vanished module drew no start/end mismatch finding: "
                f"{failures!r}")
    if "FAIL" not in buf.getvalue():
        return "verifier append printed no FAIL verdict"
    return None


def _spki_cli(tmp, cert_bytes, key_bytes):
    tmp = Path(tmp)
    cert_path = tmp / "spki-cert.der"
    key_path = tmp / "spki-key.der"
    cert_path.write_bytes(cert_bytes)
    key_path.write_bytes(key_bytes)
    return subprocess.run(
        [sys.executable, "-I", _DISPATCHER,
         "spki-match", str(cert_path), str(key_path)],
        capture_output=True, text=True, timeout=60)


def _fixture_cert_bytes():
    fixture = find_src_root() / "tests" / "fixtures" / "cert-selfsigned.der"
    try:
        return fixture.read_bytes(), None
    except OSError as exc:
        return None, f"fixture certificate unreadable: {exc}"


def check_spki_pinned_match(tmp):
    cert_bytes, problem = _fixture_cert_bytes()
    if problem is not None:
        return problem
    proc = _spki_cli(tmp, cert_bytes,
                     bytes.fromhex(PINNED_FIXTURE_SPKI_HEX))
    if proc.returncode != 0:
        return ("fixture certificate against its pinned SPKI exited "
                f"{proc.returncode}: "
                f"{(proc.stderr or '').strip()[:120]}")
    if "SPKI-MATCH" not in (proc.stdout or ""):
        return "fixture certificate against its pinned SPKI lacks SPKI-MATCH"
    return None


def check_spki_mismatch(tmp):
    cert_bytes, problem = _fixture_cert_bytes()
    if problem is not None:
        return problem
    proc = _spki_cli(tmp, cert_bytes,
                     bytes.fromhex(FIXED_EC_SPKI_HEX))
    if proc.returncode != 1:
        return (f"RSA certificate against an EC SPKI exited "
                f"{proc.returncode}, want 1")
    lines = (proc.stdout or "").strip().splitlines()
    want = ("SPKI-MISMATCH cert=" + RSA_ENCRYPTION_OID
            + " key=" + EC_PUBLIC_KEY_OID)
    if not lines or lines[0] != want:
        return f"mismatch line {lines[:1]}, want {want!r}"
    return None


def check_spki_truncated(tmp):
    cert_bytes, problem = _fixture_cert_bytes()
    if problem is not None:
        return problem
    proc = _spki_cli(tmp, cert_bytes[:100],
                     bytes.fromhex(PINNED_FIXTURE_SPKI_HEX))
    if proc.returncode != 2:
        return (f"truncated certificate exited {proc.returncode}, "
                "want 2")
    if "SPKI-ERROR" not in (proc.stderr or ""):
        return "truncated certificate lacks the SPKI-ERROR diagnostic"
    return None


def check_probe_provenance(tmp):
    tmp = Path(tmp)
    fake_src = tmp / "fake-src"
    probe_file = fake_src / PROBE_PATH
    probe_file.parent.mkdir(parents=True)
    probe_file.write_bytes(b"tampered probe bytes\n")
    probes = {"java-token-probe": {"path": PROBE_PATH,
                                  "sha256": PROBE_SHA}}
    ctx = _run_check_ctx(tmp)
    ctx["src_root"] = fake_src
    ctx["probes"] = probes
    row = _run_check_row("probe-tampered",
                         [sys.executable, "-c", "pass",
                          "@SRC@/" + PROBE_PATH])
    run_dir, record = _run_check_leg(tmp, row, ctx)
    if record.get("failure_stage") != "setup":
        return "probe bytes differ from provenance but no setup leg resulted"
    try:
        log_text = (run_dir / record["log"]).read_text(
            encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"tampered probe log unreadable: {exc}"
    if "probe provenance mismatch" not in log_text:
        return "tampered probe log lacks the provenance marker"
    ctx_clean = _run_check_ctx(tmp)
    ctx_clean["probes"] = probes
    row_clean = _run_check_row("probe-clean",
                               [sys.executable, "-c", "pass",
                                "@SRC@/" + PROBE_PATH])
    _run_dir, clean = _run_check_leg(tmp, row_clean, ctx_clean)
    if clean.get("status") != "pass":
        return ("clean probe bytes did not pass: "
                f"{clean.get('failure_stage')}")
    table = {
        "$schema": "haskoki-journey-legs/1",
        "clients": {"runner": {"package": None,
                              "package_version": None,
                              "runtime_argv": None,
                              "runtime_version": None}},
        "profiles": {RUN_CHECK_PROFILE: {
            "clients": ["runner"],
            "phases": ["module", "verifier"],
        }},
        "legs": [row, row_clean],
    }
    legs_path = tmp / "probe-legs.json"
    write_json(legs_path, table)
    write_json(run_dir / "summary.json", {
        "$schema": "haskoki-journey-summary/1",
        "profile": RUN_CHECK_PROFILE,
        "required": ["probe-tampered", "probe-clean"],
        "results": {"probe-tampered": "fail", "probe-clean": "pass"},
        "aggregate": "fail",
        "phases_complete": ["module", "verifier"],
        "module_sha256_start": FIXTURE_MODULE_SHA,
        "module_sha256_end": FIXTURE_MODULE_SHA,
        "first_verified_signature": None,
        "client_setup_seconds": None,
        "versions": {},
    })
    failures, _required = check_run(str(run_dir), RUN_CHECK_PROFILE,
                                    str(legs_path))
    observed = {rule for rule, leg, _detail in failures
                if leg == "probe-tampered"}
    if observed != {JR_SETUP}:
        return (f"probe bytes differ from provenance drew "
                f"{sorted(observed)}, want JR-SETUP")
    return None


def check_sunpkcs11_cfg_written(tmp):
    here = Path(__file__).resolve().parent
    try:
        table = load_json(here / "legs.json")
    except (OSError, ValueError) as exc:
        return f"committed leg table unreadable: {exc}"
    probes = table.get("probes")
    if not isinstance(probes, dict):
        return "committed leg table lacks a probes block"
    entry = probes.get("java-token-probe")
    if not isinstance(entry, dict):
        return "committed leg table lacks the Java probe entry"
    run = entry.get("run")
    if not isinstance(run, list):
        return "Java probe entry lacks a run template"
    if "@RUN@/cfg/sunpkcs11.cfg" not in run:
        return ("Java probe run template lacks "
                "@RUN@/cfg/sunpkcs11.cfg")
    if any(isinstance(item, str) and "@CFG@/sunpkcs11.cfg" in item
           for item in run):
        return "Java probe run template still uses the file path"
    ctx = _run_check_ctx(Path(tmp),
                         module_path="/opt/fixture/lib/libhaskoki.so")
    row = _run_check_row("sunpkcs11-probe",
                         [sys.executable, "-c", "pass"])
    run_dir, record = _run_check_leg(tmp, row, ctx)
    if record.get("status") != "pass":
        return ("synthetic leg did not pass: "
                f"{record.get('failure_stage')}")
    try:
        text = (run_dir / "cfg" / "sunpkcs11.cfg").read_text(
            encoding="utf-8")
    except OSError as exc:
        return f"engine did not write cfg/sunpkcs11.cfg: {exc}"
    if "@MODULE@" in text:
        return "substituted cfg still holds its placeholder"
    want_lib = "library = " + ctx["module_path"]
    if want_lib not in text:
        return "substituted cfg lacks the module library line"
    try:
        template = (find_src_root() / "tests" / "journeys"
                    / "sunpkcs11" / "sunpkcs11.cfg").read_text(
                        encoding="utf-8")
    except OSError as exc:
        return f"provider template unreadable: {exc}"
    want = substitute_text(template, {"@MODULE@": ctx["module_path"]})
    if text != want:
        return "substituted cfg bytes differ from the template"
    return None


def check_spki_v1_match(tmp):
    proc = _spki_cli(tmp, bytes.fromhex(V1_CERT_HEX),
                     bytes.fromhex(V1_SPKI_HEX))
    if proc.returncode != 0:
        return ("version-less certificate against its pinned SPKI "
                f"exited {proc.returncode}: "
                f"{(proc.stderr or '').strip()[:120]}")
    if "SPKI-MATCH" not in (proc.stdout or ""):
        return ("version-less certificate against its pinned SPKI "
                "lacks SPKI-MATCH")
    return None


def helper_cli(*argv, timeout=120):
    """Run this engine's CLI over argv; used by the helper checks."""
    return subprocess.run(
        [sys.executable, "-I", _DISPATCHER,
         *argv],
        capture_output=True, text=True, timeout=timeout)


def check_decrypt_staged(tmp):
    tmp = Path(tmp)
    src = tmp / "message.txt"
    run = tmp / "run"
    try:
        (run / "out").mkdir(parents=True)
    except OSError as exc:
        return f"cannot create the run out dir: {exc}"
    try:
        src.write_bytes(b"stage me exactly")
    except OSError as exc:
        return f"cannot write the plaintext fixture: {exc}"
    tool = tmp / "fake-decrypt.sh"
    try:
        tool.write_text("#!/bin/sh\nprintf 'tool saw: %s\\n' \"$*\"\n",
                        encoding="utf-8")
        tool.chmod(0o755)
    except OSError as exc:
        return f"cannot write the stub tool: {exc}"
    proc = helper_cli("decrypt-staged", "--run", str(run),
                      "--plaintext-src", str(src),
                      "--plaintext-run", "out/message.txt",
                      "--", str(tool), "--decrypt")
    combined = ((proc.stdout or "") + "\n"
                + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        return (f"decrypt-staged exited {proc.returncode}: "
                f"{combined[:160]}")
    if "JOURNEY-DECRYPT staged" not in combined:
        return "decrypt-staged lacks its staging marker"
    if "tool saw: --decrypt" not in combined:
        return "decrypt-staged did not run the tool argv"
    try:
        staged = (run / "out" / "message.txt").read_bytes()
    except OSError as exc:
        return f"staged plaintext unreadable: {exc}"
    if staged != b"stage me exactly":
        return "staged plaintext bytes differ"
    missing = helper_cli("decrypt-staged", "--run", str(run),
                         "--plaintext-src", str(src),
                         "--plaintext-run", "out/message.txt",
                         "--", str(tmp / "no-such-tool"))
    if missing.returncode == 0:
        return "decrypt-staged passed with a missing tool"
    return None


def _write_stub(path, text):
    try:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)
    except OSError as exc:
        return f"cannot write {path.name}: {exc}"
    return None


def check_store_owned_refusal(tmp):
    tmp = Path(tmp)
    native = tmp / "native"
    try:
        native.mkdir()
    except OSError as exc:
        return f"cannot create the native dir: {exc}"
    problem = _write_stub(
        native / "token_fixture",
        "#!/bin/sh\n"
        "set -eu\n"
        "ready=$3\n"
        "printf 'FIXTURE hold ready\\n'\n"
        "printf 'ready\\n' >\"$ready\"\n"
        "cat >/dev/null\n"
        "printf 'FIXTURE hold released\\n'\n")
    if problem is not None:
        return problem
    tool = tmp / "fake-init-token.sh"
    problem = _write_stub(
        tool,
        "#!/bin/sh\n"
        "printf 'error: PKCS11 function C_InitToken failed: "
        "rv = CKR_SESSION_EXISTS (0xb6)\\n'\n"
        "exit 1\n")
    if problem is not None:
        return problem

    def attempt(native_dir, *tool_argv):
        run = tmp / f"run-{attempt.count}"
        attempt.count += 1
        run.mkdir(parents=True, exist_ok=True)
        proc = helper_cli("store-owned-refusal",
                          "--module", "/fake/x.so",
                          "--native", str(native_dir),
                          "--run", str(run),
                          "--", *[str(part) for part in tool_argv])
        combined = ((proc.stdout or "") + "\n"
                    + (proc.stderr or "")).strip()
        return proc.returncode, combined
    attempt.count = 0

    rc, combined = attempt(native, tool, "--init-token")
    if rc != 0:
        return (f"store-owned-refusal exited {rc}: "
                f"{combined[:200]}")
    for marker in ("FIXTURE hold released", "C_InitToken failed",
                   "JOURNEY-STORE-OWNED-REFUSED"):
        if marker not in combined:
            return f"store-owned-refusal lacks {marker}"
    ok_tool = tmp / "fake-ok.sh"
    problem = _write_stub(ok_tool, "#!/bin/sh\nexit 0\n")
    if problem is not None:
        return problem
    rc, _combined = attempt(native, ok_tool)
    if rc == 0:
        return "store-owned-refusal passed when the tool succeeded"
    rc, _combined = attempt(native, tmp / "no-such-tool")
    if rc == 0:
        return "store-owned-refusal passed with a missing tool"
    early = tmp / "native-early"
    early.mkdir(exist_ok=True)
    problem = _write_stub(early / "token_fixture",
                          "#!/bin/sh\nexit 3\n")
    if problem is not None:
        return problem
    rc, _combined = attempt(early, tool, "--init-token")
    if rc == 0:
        return "store-owned-refusal passed when the holder died early"
    return None


def check_issue_cert(tmp):
    tmp = Path(tmp)
    pub = tmp / "issue-pub.der"
    out = tmp / "issue-out"
    try:
        pub.write_bytes(bytes.fromhex(FIXED_EC_SPKI_HEX))
    except OSError as exc:
        return f"cannot write the pinned SPKI: {exc}"
    proc = subprocess.run(
        [sys.executable, "-I", _DISPATCHER,
         "issue-cert", "--pub", str(pub), "--out-dir", str(out),
         "--cn", "journey-app"],
        capture_output=True, text=True, timeout=120)
    # A missing openssl tool fails here, never passes silently: any
    # non-zero exit is an error string.
    if proc.returncode != 0:
        detail = (((proc.stderr or "").strip() + " "
                   + (proc.stdout or "").strip()).strip()[:200]
                   or "openssl step failed")
        return ("issue-cert over the pinned EC SPKI exited "
                f"{proc.returncode}: {detail}")
    if "SPKI-MATCH" not in (proc.stdout or ""):
        return "issue-cert over the pinned EC SPKI lacks SPKI-MATCH"
    try:
        leaf_bytes = (out / "leaf.der").read_bytes()
    except OSError as exc:
        return f"issue-cert leaf unreadable: {exc}"
    if not leaf_bytes:
        return "issue-cert leaf is empty"
    return None


def helper_cli_env(argv, env, timeout=120):
    """Run this engine's CLI over argv with an explicit environment."""
    return subprocess.run(
        [sys.executable, "-I", _DISPATCHER,
         *argv],
        capture_output=True, text=True, timeout=timeout, env=env)


def _stub_env(tmp, stubs, inherit=True):
    """Write stub tools under tmp/bin; return (bin, env) for helpers."""
    tmp = Path(tmp)
    bindir = tmp / "bin"
    try:
        bindir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return None, f"cannot create the stub dir: {exc}"
    for name, text in stubs.items():
        try:
            (bindir / name).write_text(text, encoding="utf-8")
            (bindir / name).chmod(0o755)
        except OSError as exc:
            return None, f"cannot write stub {name}: {exc}"
    env = dict(os.environ)
    if inherit:
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    else:
        env["PATH"] = str(bindir)
    return env, None


STUB_JAR_LISTING = (
    "#!/bin/sh\n"
    "set -eu\n"
    "if [ \"$1\" = \"tf\" ]; then\n"
    "  printf 'META-INF/MANIFEST.MF\\n"
    "META-INF/APP-KEY.SF\\nMETA-INF/APP-KEY.EC\\npayload.txt\\n'\n"
    "elif [ \"$1\" = \"xf\" ]; then\n"
    "  mkdir -p META-INF\n"
    "  printf 'stub-sf' > META-INF/APP-KEY.SF\n"
    "  printf 'stub-ec' > META-INF/APP-KEY.EC\n"
    "elif [ \"$1\" = \"uf\" ]; then\n"
    "  exit 0\n"
    "else\n"
    "  echo \"stub jar: unknown $1\" >&2\n"
    "  exit 2\n"
    "fi\n")

STUB_OPENSSL_OK = (
    "#!/bin/sh\n"
    "set -eu\n"
    "if [ \"$1\" = \"cms\" ]; then\n"
    "  echo 'CMS Verification successful'\n"
    "else\n"
    "  echo \"stub openssl: unknown $1\" >&2\n"
    "  exit 2\n"
    "fi\n")

STUB_OPENSSL_FAIL = "#!/bin/sh\necho 'CMS Verification failure' >&2\nexit 1\n"


def check_jar_cms_verify(tmp):
    tmp = Path(tmp)
    run = tmp / "run"
    try:
        (run / "out").mkdir(parents=True)
        (run / "ca").mkdir(parents=True)
        (run / "out" / "app-signed.jar").write_bytes(b"fake-jar")
        (run / "ca" / "ca.pem").write_bytes(b"fake-ca")
    except OSError as exc:
        return f"cannot stage the run files: {exc}"

    def attempt(stubs, inherit=True):
        env, problem = _stub_env(tmp / f"env-{attempt.count}",
                                 stubs, inherit)
        attempt.count += 1
        if problem is not None:
            return None, problem
        proc = helper_cli_env(
            ["jar-cms-verify", "--run", str(run),
             "--jar", "out/app-signed.jar", "--ca", "ca/ca.pem",
             "--sig-dir", f"sig-{attempt.count}"], env)
        combined = ((proc.stdout or "") + "\n"
                    + (proc.stderr or "")).strip()
        return proc.returncode, combined
    attempt.count = 0

    rc, combined = attempt({"jar": STUB_JAR_LISTING,
                            "openssl": STUB_OPENSSL_OK})
    if rc is None:
        return combined
    if rc != 0:
        return (f"jar-cms-verify exited {rc}: {combined[:200]}")
    for marker in ("CMS Verification successful",
                   "JOURNEY-JAR-INDEPENDENT-VERIFIED"):
        if marker not in combined:
            return f"jar-cms-verify lacks {marker}"
    try:
        blob = (run / "sig-1" / "META-INF" / "APP-KEY.EC").read_bytes()
    except OSError as exc:
        return f"extracted signature block unreadable: {exc}"
    if blob != b"stub-ec":
        return "extracted signature block holds the wrong bytes"
    rc, _combined = attempt({"jar": STUB_JAR_LISTING,
                             "openssl": STUB_OPENSSL_FAIL})
    if rc is None:
        return _combined
    if rc == 0:
        return "jar-cms-verify passed when cms verification failed"
    rc, _combined = attempt({"jar": "#!/bin/sh\nexit 1\n",
                             "openssl": STUB_OPENSSL_OK})
    if rc is None:
        return _combined
    if rc == 0:
        return "jar-cms-verify passed when the jar listing failed"
    rc, _combined = attempt({"jar": STUB_JAR_LISTING}, inherit=False)
    if rc is None:
        return _combined
    if rc == 0:
        return "jar-cms-verify passed with openssl missing"
    two_sf = STUB_JAR_LISTING.replace(
        "META-INF/APP-KEY.SF\\n",
        "META-INF/APP-KEY.SF\\nMETA-INF/OTHER.SF\\n")
    rc, _combined = attempt({"jar": two_sf,
                             "openssl": STUB_OPENSSL_OK})
    if rc is None:
        return _combined
    if rc == 0:
        return "jar-cms-verify passed with two signature files"
    return None


def check_jar_tamper(tmp):
    tmp = Path(tmp)
    run = tmp / "run"
    changed = tmp / "changed"
    try:
        (run / "out").mkdir(parents=True)
        changed.mkdir(parents=True)
        (run / "out" / "app-signed.jar").write_bytes(b"signed-jar")
        (changed / "payload.txt").write_bytes(b"changed-bytes")
    except OSError as exc:
        return f"cannot stage the run files: {exc}"
    refused = tmp / "fake-verify-refused.sh"
    problem = _write_stub(
        refused,
        "#!/bin/sh\n"
        "echo 'jarsigner error: java.lang.SecurityException: "
        "SHA-384 digest error for payload.txt'\n"
        "exit 1\n")
    if problem is not None:
        return problem
    passed = tmp / "fake-verify-passed.sh"
    problem = _write_stub(passed, "#!/bin/sh\necho 'jar verified.'\n")
    if problem is not None:
        return problem
    env, problem = _stub_env(tmp / "env", {"jar": STUB_JAR_LISTING})
    if problem is not None:
        return problem

    def attempt(verify_argv, signed="out/app-signed.jar",
                tampered="out/tampered.jar"):
        proc = helper_cli_env(
            ["jar-tamper", "--run", str(run),
             "--payload-dir", str(changed),
             "--signed", signed, "--tampered", tampered,
             "--", *[str(part) for part in verify_argv]], env)
        combined = ((proc.stdout or "") + "\n"
                    + (proc.stderr or "")).strip()
        return proc.returncode, combined

    rc, combined = attempt([str(refused)])
    if rc != 0:
        return f"jar-tamper exited {rc}: {combined[:200]}"
    for marker in ("JOURNEY-TAMPER-DETECTED", "digest error"):
        if marker not in combined:
            return f"jar-tamper lacks {marker}"
    if "jar verified." in combined:
        return "jar-tamper log carries the verified marker"
    try:
        staged = (run / "out" / "tampered.jar").read_bytes()
    except OSError as exc:
        return f"tampered jar unreadable: {exc}"
    if staged != b"signed-jar":
        return "tampered jar does not start as a copy"
    rc, _combined = attempt([str(passed)],
                            tampered="out/tampered-pass.jar")
    if rc == 0:
        return "jar-tamper passed when verification succeeded"
    rc, _combined = attempt([str(refused)],
                            signed="out/no-such.jar",
                            tampered="out/tampered-missing.jar")
    if rc == 0:
        return "jar-tamper passed with the signed jar missing"
    rc, _combined = attempt([str(tmp / "no-such-tool")],
                            tampered="out/tampered-notool.jar")
    if rc == 0:
        return "jar-tamper passed with a missing verify tool"
    return None


def check_mismatch_refusal(tmp):
    tmp = Path(tmp)
    run = tmp / "run"
    try:
        (run / "out").mkdir(parents=True)
        (run / "ca").mkdir(parents=True)
        (run / "out" / "app.jar").write_bytes(b"unsigned-jar")
        (run / "ca" / "ca.pem").write_bytes(b"fake-ca")
    except OSError as exc:
        return f"cannot stage the run files: {exc}"
    sign_refused = tmp / "fake-sign-refused.sh"
    problem = _write_stub(
        sign_refused,
        "#!/bin/sh\n"
        "echo 'jarsigner error: CKR_ATTRIBUTE_TYPE_INVALID 0x162'\n"
        "exit 1\n")
    if problem is not None:
        return problem
    sign_ok = tmp / "fake-sign-ok.sh"
    problem = _write_stub(
        sign_ok,
        "#!/bin/sh\n"
        "printf 'signed-by-mismatch' > \"$MISMATCH_JAR\"\n"
        "echo 'jar signed.'\n")
    if problem is not None:
        return problem

    def attempt(stubs, sign_argv, count, inherit=True):
        env, problem = _stub_env(tmp / f"env-{count}", stubs,
                                 inherit)
        if problem is not None:
            return None, problem
        env["MISMATCH_JAR"] = str(run / "out" / "mismatch.jar")
        try:
            (run / "out" / "mismatch.jar").unlink(missing_ok=True)
        except OSError as exc:
            return None, f"cannot clear the signed jar: {exc}"
        proc = helper_cli_env(
            ["mismatch-refusal", "--run", str(run),
             "--signed", "out/mismatch.jar", "--ca", "ca/ca.pem",
             "--sig-dir", f"sigm-{count}",
             "--", *[str(part) for part in sign_argv]], env)
        combined = ((proc.stdout or "") + "\n"
                    + (proc.stderr or "")).strip()
        return proc.returncode, combined

    rc, combined = attempt({}, [str(sign_refused)], 0)
    if rc is None:
        return combined
    if rc != 0:
        return (f"mismatch-refusal exited {rc} on a refused sign: "
                f"{combined[:200]}")
    if "JOURNEY-NO-VERIFIED-SIGNATURE" not in combined:
        return "mismatch-refusal lacks its refusal marker"
    if "stage=sign" not in combined:
        return "mismatch-refusal lacks the sign stage record"
    verify_refused = ("#!/bin/sh\n"
                      "echo 'jarsigner error: digest error'\n"
                      "exit 1\n")
    rc, combined = attempt(
        {"jarsigner": verify_refused, "jar": STUB_JAR_LISTING,
         "openssl": STUB_OPENSSL_FAIL}, [str(sign_ok)], 1)
    if rc is None:
        return combined
    if rc != 0:
        return ("mismatch-refusal exited "
                f"{rc} when verify and cms refused: "
                f"{combined[:200]}")
    if "JOURNEY-NO-VERIFIED-SIGNATURE" not in combined:
        return "mismatch-refusal lacks its refusal marker"
    verify_passed = "#!/bin/sh\necho 'jar verified.'\n"
    rc, combined = attempt(
        {"jarsigner": verify_passed, "jar": STUB_JAR_LISTING,
         "openssl": STUB_OPENSSL_FAIL}, [str(sign_ok)], 2)
    if rc is None:
        return combined
    if rc == 0:
        return ("mismatch-refusal passed when jarsigner verified "
                "the mismatched signature")
    if "JOURNEY-MISMATCH-VERIFIED-UNEXPECTED" not in combined:
        return "mismatch-refusal lacks its unexpected marker"
    rc, combined = attempt(
        {"jarsigner": verify_refused, "jar": STUB_JAR_LISTING,
         "openssl": STUB_OPENSSL_OK}, [str(sign_ok)], 3)
    if rc is None:
        return combined
    if rc == 0:
        return ("mismatch-refusal passed when cms verified "
                "the mismatched signature")
    rc, _combined = attempt({}, [], 4)
    if rc is None:
        return _combined
    if rc == 0:
        return "mismatch-refusal passed without a sign argv"
    return None


def check_keystore_cfg_written(tmp):
    ctx = _run_check_ctx(Path(tmp),
                         module_path="/opt/fixture/lib/libhaskoki.so")
    row = _run_check_row("keystore-probe",
                         [sys.executable, "-c", "pass"])
    run_dir, record = _run_check_leg(tmp, row, ctx)
    if record.get("status") != "pass":
        return ("synthetic leg did not pass: "
                f"{record.get('failure_stage')}")
    try:
        template = (find_src_root() / "tests" / "journeys"
                    / "keystore").resolve(strict=False)
    except OSError as exc:
        return f"keystore template dir unreadable: {exc}"
    for name, slot in (("sunpkcs11-keystore.cfg", "slot = 0"),
                       ("sunpkcs11-wrong-slot.cfg", "slot = 9")):
        try:
            text = (run_dir / "cfg" / name).read_text(
                encoding="utf-8")
        except OSError as exc:
            return f"engine did not write cfg/{name}: {exc}"
        if "@MODULE@" in text:
            return f"substituted {name} still holds its placeholder"
        want_lib = "library = " + ctx["module_path"]
        if want_lib not in text:
            return f"substituted {name} lacks the module line"
        if slot not in text:
            return f"substituted {name} lacks {slot!r}"
        try:
            want = substitute_text(
                (template / name).read_text(encoding="utf-8"),
                {"@MODULE@": ctx["module_path"]})
        except OSError as exc:
            return f"provider template {name} unreadable: {exc}"
        if text != want:
            return f"substituted {name} differs from its template"
    return None


def run_path_checks():
    """Yield (label, check) for live run-path behavior.

    Each check takes a temp dir and returns None or an error string.
    """
    yield ("substitution expands each token once",
           check_substitute_once)
    yield ("config template substitution expands once",
           check_config_template_once)
    yield ("a directory named token_fixture is refused",
           check_native_fixture_is_file)
    yield ("a leg that orphans a child leaves nothing running",
           check_holder_reaped)
    yield ("a bundle member with an absolute path is refused",
           check_bundle_absolute_member)
    yield ("a bundle member with a .. component is refused",
           check_bundle_dotdot_member)
    yield ("bundle links outside the prefix are refused",
           check_bundle_outside_links)
    yield ("bundle device and fifo members are refused",
           check_bundle_special_members)
    yield ("bundle symlinks resolve to regular files",
           check_bundle_symlink_chains)
    yield ("a bundle whose module is a link is refused",
           check_bundle_module_is_regular)
    yield ("a well-formed bundle installs", check_bundle_installs)
    yield ("a missing leg cwd is reported as the cwd",
           check_cwd_failure_message)
    yield ("a setup leg records a null exit", check_setup_exit_null)
    yield ("a timeout leg records a null exit",
           check_timeout_exit_null)
    yield ("an empty profile run claims failure like its verdict",
           check_empty_profile_claims_failure)
    yield ("fixture certificate matches its own SPKI",
           check_spki_pinned_match)
    yield ("RSA certificate against an EC SPKI",
           check_spki_mismatch)
    yield ("truncated certificate", check_spki_truncated)
    yield ("probe bytes differ from provenance",
           check_probe_provenance)
    yield ("engine writes the substituted provider cfg",
           check_sunpkcs11_cfg_written)
    yield ("version-less certificate matches its pinned SPKI",
           check_spki_v1_match)
    yield ("issue-cert over the pinned EC SPKI",
           check_issue_cert)
    yield ("decrypt-staged stages the plaintext then runs the tool",
           check_decrypt_staged)
    yield ("store-owned refusal holds the store while the tool fails",
           check_store_owned_refusal)
    yield ("jar-cms-verify checks the signature block with openssl",
           check_jar_cms_verify)
    yield ("jar-tamper detects the changed payload",
           check_jar_tamper)
    yield ("mismatch-refusal reports no verified signature",
           check_mismatch_refusal)
    yield ("engine writes the substituted keystore cfgs",
           check_keystore_cfg_written)
    yield ("a verifier append across mounts reuses the local tree",
           check_verifier_cross_boundary)
    yield ("a removed module fails the verifier append with a mismatch",
           check_verifier_removed_module_fails)


def self_test():
    passed = 0
    checks = list(structural_checks())
    run_checks = list(run_path_checks())
    total = len(SELF_TEST_CASES) + len(checks) + len(run_checks)
    for label, problems in checks:
        if not problems:
            passed += 1
            print(f"  ok: {label}")
        else:
            print(f"  FAIL: {label}: {problems[0][1]}")
    for label, check in run_checks:
        with tempfile.TemporaryDirectory(
                prefix="journeys-runcheck-") as tmp:
            try:
                problem = check(tmp)
            except Exception as exc:
                problem = f"raised {type(exc).__name__}: {exc}"
        if problem is None:
            passed += 1
            print(f"  ok: {label}")
        else:
            print(f"  FAIL: {label}: {problem}")
    for label, expected, mutate, cli in SELF_TEST_CASES:
        with tempfile.TemporaryDirectory(prefix="journeys-selftest-") as tmp:
            legs_path = build_clean_run(tmp)
            if mutate is not None:
                mutate(tmp)
            failures, _required = check_run(tmp, "portfolio",
                                            str(legs_path))
            observed = {rule for rule, _leg, _detail in failures}
            problem = None
            if observed != expected:
                problem = (f"expected {sorted(expected)}, "
                           f"observed {sorted(observed)}")
            elif cli is not None:
                problem = check_cli_shape(tmp, legs_path, cli)
            if problem is None:
                passed += 1
                print(f"  ok: {label}")
            else:
                print(f"  FAIL: {label}: {problem}")
    if passed == total:
        print(f"SELF-TEST: PASS {passed}/{total}")
        return 0
    print(f"SELF-TEST: FAIL {passed}/{total}")
    return 1
