"""Self-test fixture run, mutations, expectation table."""

import hashlib
import json
from pathlib import Path
from evidence import JR_CONFIG, JR_DUPLICATE, JR_EXIT, JR_FILE, JR_MARKER, JR_MISSING, JR_MODULE, JR_ORDER, JR_PHASE, JR_PIN, JR_RECORD, JR_REFUSAL_UNREACHED, JR_SELF_REPORT, JR_SETUP, JR_STATUS, JR_TABLE, JR_TIMEOUT, JR_UNCHANGED, JR_UNKNOWN, JR_VERIFY, sha256_file, write_json


# ------------------------------------------------------------------
# Self-test: a synthetic five-leg fixture run plus one mutation per
# rule, plus live run-path checks over tiny synthetic legs, bundles
# and runs. Everything lives in temp dirs only, never in the real
# table.
# ------------------------------------------------------------------

SETUP_LEG = "setup-client-versions"
SUCCESS_LEG = "client-action-succeeds"
VERIFIER_LEG = "action-independently-verified"
REFUSAL_LEG = "client-action-refused"
KEPT_LEG = "client-output-kept"

FIXTURE_MODULE_SHA = hashlib.sha256(b"fixture-module-bytes").hexdigest()
FIXTURE_SOURCE_SHA = hashlib.sha256(b"fixture-source").hexdigest()
FIXTURE_TOOLCHAIN_SHA = hashlib.sha256(b"fixture-toolchain").hexdigest()
FIXTURE_BUNDLE_SHA = hashlib.sha256(b"fixture-bundle").hexdigest()
FIXTURE_KEPT_SHA = hashlib.sha256(b"fixture-kept-output").hexdigest()
FIXTURE_T0 = 1780000000000000000

# Pinned SPKI bytes for the spki-match self-test. The fixture pin was
# derived once with the openssl CLI (`x509 -pubkey` then `pkey
# -outform DER`) from tests/fixtures/cert-selfsigned.der, so the
# walker is judged against an independent source, never against
# itself. The EC pin is one fixed P-256 public key for the mismatch
# control. Both are frozen; the input bytes must not churn.
PINNED_FIXTURE_SPKI_HEX = (
    "30820122300d06092a864886f70d01010105000382010f003082010a0282"
    "010100bf06cfc7c613df6425b568f13697625708a0b97f49b1343d29ce09"
    "61bb67730e6fa4fe794c2afc6ca0b6380404018619d7a7f6947476a91d21"
    "1dc342912580583b2ee50853fa7b6a550cd9b5b7a54579d08c7eadfc5e7f"
    "9357731665acdc6c4ed6fe2d24c0f8b895431caf126be76206eda8207baa"
    "ee1a0735eb653ba96bd962b0554a7cb009059b98ece07d99dec5e5f7b2ac"
    "5c1ca708ac23233707c796dc94079d9c545da66dd490b9e8ced298173b5b"
    "baed83adc6c1a3dbc1a609fa4ced6e66a56ac18dccad5b049387def33adf"
    "cf7c4d854b920f1418ce82350a5330fc3cf68da2a99e5f5814c50f0ff218"
    "a96240aef3d757be14eb3e198eb855d6f79a3d0203010001"
)
FIXED_EC_SPKI_HEX = (
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004175172"
    "1e2f28eb0a73c04b96b1eb25bfc9fc7b018054f38c7d51b7939e7062599a"
    "6f358d6c95037ff34243583e86f3c0b60818d4b53a4bf8c7c15cdf963d16"
    "b5"
)
# A version-less certificate for the walker control. The DER was built
# once by stripping the leading [0] version and the trailing extensions
# from a fresh openssl P-256 self-signed certificate, so openssl still
# parses it as Version 1. The SPKI below came from that DER via the
# openssl CLI (`x509 -pubkey` then `pkey -outform DER`), never from the
# walker. Both are frozen; the input bytes must not churn. The
# signature is intentionally invalid: it was computed over the
# original bytes before the version and extensions were stripped, so
# this DER is a parsing fixture only and must never verify.
V1_CERT_HEX = (
    "308201263081cd021471d23441c44dc7e10fdd72230736afdc2ae3d7ea30"
    "0a06082a8648ce3d04030230163114301206035504030c0b7434612d7631"
    "70726f6265301e170d3236313031363130343232365a170d333631303133"
    "3130343232365a30163114301206035504030c0b7434612d763170726f62"
    "653059301306072a8648ce3d020106082a8648ce3d030107034200046406"
    "2c73fa3b6c60d105721ec50584ced67426ae1308ee2233a4358fda7d59f5"
    "bf8b0adaf815a5a7272cbd8d1637389f020c88711cc1764cdb6c74da682c"
    "88fc300a06082a8648ce3d04030203480030450220316678f51fae38adfc"
    "e2f6aeb63747b47b2eef13c52cdb1ec709fa143678963a022100a036965a"
    "35df2d68726fd55eda2e53613021c292ba7a8da182ccfe5d3c9ccd28"
)
V1_SPKI_HEX = (
    "3059301306072a8648ce3d020106082a8648ce3d0301070342000464062c"
    "73fa3b6c60d105721ec50584ced67426ae1308ee2233a4358fda7d59f5bf"
    "8b0adaf815a5a7272cbd8d1637389f020c88711cc1764cdb6c74da682c88"
    "fc"
)
RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1"
EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1"

# Java probe provenance for the self-test. The bytes live at
# tests/journeys/java/JavaTokenProbe.java; the SHA-256 below is the
# value the engine requires before any leg that compiles the probe.
PROBE_PATH = "tests/journeys/java/JavaTokenProbe.java"
PROBE_SHA = (
    "c1c77e8459f1c45de3fae2dcf8279848f206a60fc8379e50480d57d7ec24"
    "3eb6"
)

FIXTURE_LEGS = {
    "$schema": "haskoki-journey-legs/1",
    "clients": {
        "opensc": {
            "package": "opensc",
            "package_version": "0.27.0~rc1-1",
            "runtime_argv": ["dpkg-query", "-W", "-f=${Version}",
                             "opensc"],
            "runtime_version": "0.27.0~rc1-1",
        },
        "openssl": {
            "package": "openssl",
            "package_version": "3.5.5-1ubuntu3.7",
            "runtime_argv": ["openssl", "version"],
            "runtime_version": "OpenSSL 3.5.5",
        },
        "java": {
            "package": "default-jdk-headless",
            "package_version": "2:1.25-77",
            "runtime_argv": ["java", "-version"],
            "runtime_version": "25.0.5.1",
            "compile_target": "17",
        },
        "runner": {
            "package": None,
            "package_version": None,
            "runtime_argv": None,
            "runtime_version": None,
        },
        "native": {
            "package": None,
            "package_version": None,
            "runtime_argv": None,
            "runtime_version": None,
        },
    },
    "profiles": {
        "portfolio": {
            "description": "self-test fixture profile",
            "clients": ["opensc", "openssl", "runner"],
            "phases": ["module", "verifier"],
        },
    },
    "legs": [
        {
            "name": SETUP_LEG,
            "profiles": ["portfolio"],
            "phase": "module",
            "client": "runner",
            "store": "setup-store",
            "argv": ["probe-versions", "@MODULE@", "@NATIVE@"],
            "env": {},
            "timeout_seconds": 60,
            "expect": {"exit": 0, "markers": ["setup complete"]},
            "depends_on": [],
        },
        {
            "name": SUCCESS_LEG,
            "profiles": ["portfolio"],
            "phase": "module",
            "client": "opensc",
            "store": "shared-store",
            "argv": ["client-action", "@RUN@/action.out"],
            "env": {},
            "timeout_seconds": 60,
            "expect": {"exit": 0,
                       "markers": ["action done"],
                       "absent_markers": ["traceback"]},
            "requires_verification": VERIFIER_LEG,
            "depends_on": [],
        },
        {
            "name": VERIFIER_LEG,
            "profiles": ["portfolio"],
            "phase": "verifier",
            "client": "openssl",
            "store": "shared-store",
            "argv": ["verify-action", "@CFG@"],
            "env": {},
            "timeout_seconds": 60,
            "expect": {"exit": 0,
                       "markers": ["independently verified"]},
            "depends_on": [SUCCESS_LEG],
        },
        {
            "name": REFUSAL_LEG,
            "profiles": ["portfolio"],
            "phase": "module",
            "client": "opensc",
            "store": "busy-store",
            "argv": ["client-action", "--busy"],
            "env": {"HASKOKI_SRC": "@SRC@"},
            "timeout_seconds": 60,
            "expect": {"exit": 1, "markers": []},
            "expect_refusal": {"rv": "CKR_SESSION_EXISTS",
                               "markers": ["token busy"]},
            "depends_on": [],
        },
        {
            "name": KEPT_LEG,
            "profiles": ["portfolio"],
            "phase": "module",
            "client": "opensc",
            "store": "shared-store",
            "argv": ["client-action", "--keep"],
            "cwd": "@RUN@/kept",
            "env": {},
            "timeout_seconds": 60,
            "expect": {"exit": 0,
                       "markers": ["output kept"],
                       "files": [
                           {"path": "files/equal-a.bin",
                            "op": "equal",
                            "other": "files/equal-b.bin"},
                           {"path": "files/nonempty.bin",
                            "op": "nonempty"},
                           {"path": "files/never-created.bin",
                            "op": "absent"},
                       ]},
            "verification": "in-leg",
            "verification_marker": "verified in-leg",
            "unchanged": "files/output.bin",
            "depends_on": [SUCCESS_LEG],
        },
    ],
}

# name -> (classification, client, phase, exit, log, verifies, unchanged)
FIXTURE_RECORDS = [
    (SETUP_LEG, "setup", "runner", "module", 0,
     "setup complete\n", None, False),
    (SUCCESS_LEG, "independent-client", "opensc", "module", 0,
     "action done\n", None, False),
    (VERIFIER_LEG, "independent-verifier", "openssl", "verifier", 0,
     "independently verified\n", SUCCESS_LEG, False),
    (REFUSAL_LEG, "independent-client", "opensc", "module", 1,
     "token busy: CKR_SESSION_EXISTS\n", None, False),
    (KEPT_LEG, "independent-client", "opensc", "module", 0,
     "output kept\nverified in-leg\n", None, True),
]

FIXTURE_CLIENTS = {
    "opensc": {"name": "opensc", "package": "opensc",
               "package_version": "0.27.0~rc1-1",
               "runtime_version": "0.27.0~rc1-1",
               "compile_target": None},
    "openssl": {"name": "openssl", "package": "openssl",
                "package_version": "3.5.5-1ubuntu3.7",
                "runtime_version": "OpenSSL 3.5.5",
                "compile_target": None},
    "java": {"name": "java", "package": "default-jdk-headless",
             "package_version": "2:1.25-77",
             "runtime_version": "25.0.5.1",
             "compile_target": "17"},
    "runner": {"name": "runner", "package": None,
               "package_version": None, "runtime_version": None,
               "compile_target": None},
    "native": {"name": "native", "package": None,
               "package_version": None, "runtime_version": None,
               "compile_target": None},
}


def build_clean_run(root):
    """Write a fully passing fixture run under root. Returns the legs file."""
    root = Path(root)
    (root / "records").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "cfg").mkdir()
    (root / "files").mkdir()
    paired = b"fixture-paired-output"
    (root / "files" / "equal-a.bin").write_bytes(paired)
    (root / "files" / "equal-b.bin").write_bytes(paired)
    (root / "files" / "nonempty.bin").write_bytes(b"fixture-bytes")
    legs_path = root / "legs.json"
    write_json(legs_path, FIXTURE_LEGS)
    names = []
    for index, spec in enumerate(FIXTURE_RECORDS):
        (name, classification, client, phase, exit_code, log_text,
         verifies, kept) = spec
        names.append(name)
        (root / "logs" / f"{name}.log").write_text(log_text,
                                                   encoding="utf-8")
        config_bytes = (f"# substituted config for {name}\n"
                        f"module = '/opt/fixture/lib/libhaskoki.so'\n"
                        ).encode("utf-8")
        config_rel = f"cfg/{name}.toml"
        (root / config_rel).write_bytes(config_bytes)
        row = next(item for item in FIXTURE_LEGS["legs"]
                   if item["name"] == name)
        record = {
            "name": name,
            "command": list(row["argv"]),
            "timeout_seconds": row["timeout_seconds"],
            "classification": classification,
            "env_overrides": {"HASKOKI_CONFIG": config_rel},
            "log": f"logs/{name}.log",
            "exit_code": exit_code,
            "status": "pass",
            "elapsed_seconds": 0.5,
            "journey": "self-test-fixture",
            "client": dict(FIXTURE_CLIENTS[client]),
            "module": {"path": "/opt/fixture/lib/libhaskoki.so",
                       "sha256": FIXTURE_MODULE_SHA},
            "config": {"file": config_rel,
                       "sha256": hashlib.sha256(config_bytes).hexdigest()},
            "expect": {"status": "pass", "exit": row["expect"]["exit"],
                       "markers": list(row["expect"]["markers"])},
            "source": {"sha": FIXTURE_SOURCE_SHA, "dirty": False},
            "artifact": {"kind": "bundle",
                         "haskoki_version": "0.5.0.0",
                         "bundle_sha256": FIXTURE_BUNDLE_SHA,
                         "image_id": None,
                         "toolchain_record_sha256": FIXTURE_TOOLCHAIN_SHA},
            "phase": phase,
            "failure_stage": None,
            "verifies": verifies,
            "unchanged": ({"path": "files/output.bin",
                           "sha256_before": FIXTURE_KEPT_SHA,
                           "sha256_after": FIXTURE_KEPT_SHA}
                          if kept else None),
            "started_utc_ns": FIXTURE_T0 + index * 20,
            "ended_utc_ns": FIXTURE_T0 + index * 20 + 10,
        }
        if "expect_refusal" in row:
            record["expect_refusal"] = dict(row["expect_refusal"])
        write_json(root / "records" / f"{name}.json", record)
    write_json(root / "summary.json", {
        "$schema": "haskoki-journey-summary/1",
        "profile": "portfolio",
        "required": names,
        "results": {name: "pass" for name in names},
        "aggregate": "pass",
        "phases_complete": ["module", "verifier"],
        "module_sha256_start": FIXTURE_MODULE_SHA,
        "module_sha256_end": FIXTURE_MODULE_SHA,
        "first_verified_signature": {"leg": SUCCESS_LEG,
                                     "seconds": 3.5,
                                     "t0_basis": "bundle-extract"},
        "client_setup_seconds": 12.0,
        "versions": {
            "opensc": {"package_version": "0.27.0~rc1-1",
                       "runtime_version": "0.27.0~rc1-1"},
            "openssl": {"package_version": "3.5.5-1ubuntu3.7",
                        "runtime_version": "OpenSSL 3.5.5"},
        },
    })
    return legs_path


def mutate_record(root, name, update):
    path = Path(root) / "records" / f"{name}.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    update(record)
    write_json(path, record)


def mutate_summary(root, update):
    path = Path(root) / "summary.json"
    summary = json.loads(path.read_text(encoding="utf-8"))
    update(summary)
    write_json(path, summary)


def drop_record(root, name):
    (Path(root) / "records" / f"{name}.json").unlink()


def mutate_legs(root, update):
    path = Path(root) / "legs.json"
    table = json.loads(path.read_text(encoding="utf-8"))
    update(table)
    write_json(path, table)


def legs_row(table, name):
    return next(item for item in table["legs"]
                if item["name"] == name)


def set_status_fail(record):
    record["status"] = "fail"


# -- one mutation per rule -------------------------------------------

def mut_omit_leg(root):
    drop_record(root, REFUSAL_LEG)


def mut_duplicate_record(root):
    first = Path(root) / "records" / f"{SUCCESS_LEG}.json"
    (Path(root) / "records" / f"{SUCCESS_LEG}-copy.json").write_text(
        first.read_text(encoding="utf-8"), encoding="utf-8")


def mut_unknown_record(root):
    stray = {
        "name": "stray-leg",
        "command": ["stray"],
        "timeout_seconds": 60,
        "classification": "independent-client",
        "env_overrides": {},
        "log": f"logs/{SUCCESS_LEG}.log",
        "exit_code": 0,
        "status": "pass",
        "elapsed_seconds": 0.5,
        "journey": "self-test-fixture",
        "client": dict(FIXTURE_CLIENTS["opensc"]),
        "module": {"path": "/opt/fixture/lib/libhaskoki.so",
                   "sha256": FIXTURE_MODULE_SHA},
        "config": {"file": f"cfg/{SUCCESS_LEG}.toml",
                   "sha256": sha256_file(Path(root) / "cfg"
                                         / f"{SUCCESS_LEG}.toml")},
        "expect": {"status": "pass", "exit": 0,
                   "markers": ["action done"]},
        "source": {"sha": FIXTURE_SOURCE_SHA, "dirty": False},
        "artifact": {"kind": "bundle", "haskoki_version": "0.5.0.0",
                     "bundle_sha256": FIXTURE_BUNDLE_SHA,
                     "image_id": None,
                     "toolchain_record_sha256": FIXTURE_TOOLCHAIN_SHA},
        "phase": "module",
        "failure_stage": None,
        "verifies": None,
        "unchanged": None,
        "started_utc_ns": FIXTURE_T0 + 200,
        "ended_utc_ns": FIXTURE_T0 + 210,
    }
    write_json(Path(root) / "records" / "stray-leg.json", stray)


def mut_skip_status(root):
    def update(record):
        record["status"] = "skip"
    mutate_record(root, SUCCESS_LEG, update)


def mut_bad_exit(root):
    def update(record):
        record["exit_code"] = 3
    mutate_record(root, SUCCESS_LEG, update)


def mut_marker_missing(root):
    (Path(root) / "logs" / f"{SUCCESS_LEG}.log").write_text(
        "nothing useful here\n", encoding="utf-8")
    mutate_record(root, SUCCESS_LEG, set_status_fail)


def mut_refusal_unreached(root):
    (Path(root) / "logs" / f"{REFUSAL_LEG}.log").write_text(
        "token busy: CKR_GENERAL_ERROR\n", encoding="utf-8")
    mutate_record(root, REFUSAL_LEG, set_status_fail)


def mut_verifier_absent(root):
    drop_record(root, VERIFIER_LEG)
    mutate_record(root, SUCCESS_LEG, set_status_fail)


def mut_verifier_failing(root):
    mutate_record(root, VERIFIER_LEG, set_status_fail)
    mutate_record(root, SUCCESS_LEG, set_status_fail)


def mut_unchanged_output(root):
    def update(record):
        record["unchanged"]["sha256_after"] = hashlib.sha256(
            b"something-else").hexdigest()
        record["status"] = "fail"
    mutate_record(root, KEPT_LEG, update)


def mut_module_hash(root):
    def update(record):
        record["module"]["sha256"] = hashlib.sha256(
            b"other-module").hexdigest()
        record["status"] = "fail"
    mutate_record(root, KEPT_LEG, update)


def mut_module_drift(root):
    def update(summary):
        summary["module_sha256_end"] = hashlib.sha256(
            b"other-module").hexdigest()
    mutate_summary(root, update)


def mut_config_bytes(root):
    def update(record):
        record["config"]["sha256"] = hashlib.sha256(
            b"other-config").hexdigest()
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_pin_drift(root):
    def update(record):
        record["client"]["runtime_version"] = "p11tool 9.9.9"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_setup_failed(root):
    mutate_record(root, SETUP_LEG, set_status_fail)


def mut_order_swapped(root):
    def update(record):
        record["started_utc_ns"] = FIXTURE_T0 + 20
    mutate_record(root, KEPT_LEG, update)


def mut_files_equal(root):
    (Path(root) / "files" / "equal-b.bin").write_bytes(b"other-bytes")
    mutate_record(root, KEPT_LEG, set_status_fail)


def mut_files_nonempty(root):
    (Path(root) / "files" / "nonempty.bin").write_bytes(b"")
    mutate_record(root, KEPT_LEG, set_status_fail)


def mut_files_absent(root):
    (Path(root) / "files" / "never-created.bin").write_bytes(b"oops")
    mutate_record(root, KEPT_LEG, set_status_fail)


def mut_placeholder_argv(root):
    def update(table):
        legs_row(table, SUCCESS_LEG)["argv"].append("@BOGUS@")
    mutate_legs(root, update)


def mut_placeholder_cwd(root):
    def update(table):
        legs_row(table, KEPT_LEG)["cwd"] = "@BOGUS@/work"
    mutate_legs(root, update)


def mut_placeholder_env(root):
    def update(table):
        legs_row(table, REFUSAL_LEG)["env"]["HASKOKI_EXTRA"] = "@BOGUS@"
    mutate_legs(root, update)


def mut_files_bad_op(root):
    def update(table):
        legs_row(table, KEPT_LEG)["expect"]["files"][0]["op"] = "bogus"
    mutate_legs(root, update)


def mut_verification_no_marker(root):
    def update(table):
        del legs_row(table, KEPT_LEG)["verification_marker"]
    mutate_legs(root, update)


def mut_refusal_vacuous(root):
    def update(table):
        legs_row(table, REFUSAL_LEG)["expect_refusal"] = {"rv": "",
                                                         "markers": []}
    mutate_legs(root, update)
    mutate_record(root, REFUSAL_LEG, set_status_fail)


def mut_refusal_empty_log(root):
    (Path(root) / "logs" / f"{REFUSAL_LEG}.log").write_text(
        "", encoding="utf-8")
    mutate_record(root, REFUSAL_LEG, set_status_fail)


def mut_refusal_markers_only(root):
    def update(table):
        legs_row(table, REFUSAL_LEG)["expect_refusal"] = {
            "markers": ["token busy"]}
    mutate_legs(root, update)


def mut_phase_partial(root):
    def update(summary):
        summary["phases_complete"] = ["module"]
    mutate_summary(root, update)


def mut_inleg_marker_missing(root):
    (Path(root) / "logs" / f"{KEPT_LEG}.log").write_text(
        "output kept\n", encoding="utf-8")
    mutate_record(root, KEPT_LEG, set_status_fail)


def mut_pin_runtime_substring(root):
    def update(record):
        record["client"]["runtime_version"] = "0.27.0~rc1-1+local"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_pin_runtime_token(root):
    def update(record):
        record["client"]["runtime_version"] = "0.27.0~rc1-1 (amd64)"
    mutate_record(root, SUCCESS_LEG, update)


def mut_summary_shapeless(root):
    write_json(Path(root) / "summary.json", ["not", "an", "object"])


def mut_pin_package_nearmiss(root):
    def update(record):
        record["client"]["package_version"] = "0.27.0~rc1-1+local"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_status_fail_clean(root):
    mutate_record(root, SUCCESS_LEG, set_status_fail)


def mut_empty_profile(root):
    def update(table):
        table["legs"] = []
    mutate_legs(root, update)
    for spec in FIXTURE_RECORDS:
        drop_record(root, spec[0])


def mut_client_pin_bypass(root):
    def update(record):
        record["client"] = dict(FIXTURE_CLIENTS["runner"])
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_order_missing_started(root):
    def update(record):
        del record["started_utc_ns"]
    mutate_record(root, KEPT_LEG, update)


def mut_order_bad_ended(root):
    # Drop the verification link so the bad stamp draws only JR-ORDER
    # instead of cascading through the verifier into JR-VERIFY.
    def update_table(table):
        del legs_row(table, SUCCESS_LEG)["requires_verification"]
    mutate_legs(root, update_table)

    def update(record):
        record["ended_utc_ns"] = "soon"
    mutate_record(root, SUCCESS_LEG, update)


def mut_refusal_rv_substring(root):
    (Path(root) / "logs" / f"{REFUSAL_LEG}.log").write_text(
        "token busy: CKR_SESSION_EXISTS_NOT\n", encoding="utf-8")
    mutate_record(root, REFUSAL_LEG, set_status_fail)


def mut_exit_bool(root):
    def update(record):
        record["exit_code"] = False
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_exit_float(root):
    def update(record):
        record["exit_code"] = 0.0
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_log_other_leg(root):
    def update(record):
        record["log"] = f"logs/{REFUSAL_LEG}.log"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_record_client_shapeless(root):
    def update(record):
        record["client"] = "opensc"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_exit_null_setup(root):
    def update(record):
        record["exit_code"] = None
        record["failure_stage"] = "setup"
        record["status"] = "fail"
    mutate_record(root, SETUP_LEG, update)


def mut_exit_null_normal(root):
    def update(record):
        record["exit_code"] = None
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_exit_null_timeout_markers_missing(root):
    (Path(root) / "logs" / f"{SUCCESS_LEG}.log").write_text(
        "nothing useful here\n", encoding="utf-8")

    def update(record):
        record["exit_code"] = None
        record["failure_stage"] = "timeout"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_exit_null_timeout_clean(root):
    def update(record):
        record["exit_code"] = None
        record["failure_stage"] = "timeout"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_timeout_stage_pass_null(root):
    def update(record):
        record["exit_code"] = None
        record["failure_stage"] = "timeout"
        record["status"] = "pass"
    mutate_record(root, SUCCESS_LEG, update)


def mut_timeout_stage_pass_zero(root):
    def update(record):
        record["exit_code"] = 0
        record["failure_stage"] = "timeout"
        record["status"] = "pass"
    mutate_record(root, SUCCESS_LEG, update)


def mut_timeout_stage_fail_zero(root):
    def update(record):
        record["exit_code"] = 0
        record["failure_stage"] = "timeout"
        record["status"] = "fail"
    mutate_record(root, SUCCESS_LEG, update)


def mut_setup_stage_pass(root):
    def update(record):
        record["exit_code"] = None
        record["failure_stage"] = "setup"
        record["status"] = "pass"
    mutate_record(root, SUCCESS_LEG, update)


def append_named_leg(root, row, log_text, exit_code, status,
                     files=None):
    """Append one leg under its committed row name to a fixture copy.

    The row carries the committed table's name, client and refusal
    shape; the record claims the given status honestly. Extra run
    files map run-relative paths to bytes.
    """
    root = Path(root)
    table = json.loads((root / "legs.json").read_text(encoding="utf-8"))
    table["legs"].append(row)
    write_json(root / "legs.json", table)
    name = row["name"]
    (root / "logs" / f"{name}.log").write_text(log_text,
                                               encoding="utf-8")
    config_bytes = (f"# substituted config for {name}\n"
                    "module = '/opt/fixture/lib/libhaskoki.so'\n"
                    ).encode("utf-8")
    config_rel = f"cfg/{name}.toml"
    (root / config_rel).write_bytes(config_bytes)
    client_name = row["client"]
    record = {
        "name": name,
        "command": list(row["argv"]),
        "timeout_seconds": row.get("timeout_seconds", 60),
        "classification": ("native-consumer"
                           if client_name == "native"
                           else "independent-client"),
        "env_overrides": {"HASKOKI_CONFIG": config_rel},
        "log": f"logs/{name}.log",
        "exit_code": exit_code,
        "status": status,
        "elapsed_seconds": 0.5,
        "journey": "self-test-fixture",
        "client": dict(FIXTURE_CLIENTS[client_name]),
        "module": {"path": "/opt/fixture/lib/libhaskoki.so",
                   "sha256": FIXTURE_MODULE_SHA},
        "config": {"file": config_rel,
                   "sha256": hashlib.sha256(config_bytes).hexdigest()},
        "expect": {"status": status, "exit": row["expect"]["exit"],
                   "markers": list(row["expect"].get("markers") or [])},
        "source": {"sha": FIXTURE_SOURCE_SHA, "dirty": False},
        "artifact": {"kind": "bundle", "haskoki_version": "0.5.0.0",
                     "bundle_sha256": FIXTURE_BUNDLE_SHA,
                     "image_id": None,
                     "toolchain_record_sha256": FIXTURE_TOOLCHAIN_SHA},
        "phase": row["phase"],
        "failure_stage": None,
        "verifies": None,
        "unchanged": None,
        "started_utc_ns": FIXTURE_T0 + 500,
        "ended_utc_ns": FIXTURE_T0 + 510,
    }
    if "expect_refusal" in row:
        record["expect_refusal"] = dict(row["expect_refusal"])
    write_json(root / "records" / f"{name}.json", record)
    for rel, data in (files or {}).items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def mut_store_owned_expects_session_exists(root):
    row = {
        "name": "opensc-refuse-init-token-store-owned",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "opensc",
        "store": "shared-store",
        "argv": ["pkcs11-tool", "--module", "@MODULE@",
                 "--init-token"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0, "markers": []},
        "expect_refusal": {"rv": "CKR_SESSION_EXISTS",
                           "markers": []},
        "depends_on": [],
    }
    log = ("Main C_Initialize(NULL) rv:CKR_GENERAL_ERROR\n"
           "error: PKCS11 function C_Initialize failed: "
           "rv = CKR_GENERAL_ERROR (0x5)\n"
           "Aborting.\n")
    append_named_leg(root, row, log, 0, "fail")


def mut_native_expects_general_error(root):
    row = {
        "name": "native-init-token-session-exists",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "native",
        "store": "native-store",
        "argv": ["@NATIVE@/token_fixture", "@MODULE@",
                 "init-busy"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0,
                   "markers": ["FIXTURE init-busy unchanged"]},
        "expect_refusal": {"rv": "CKR_GENERAL_ERROR"},
        "depends_on": [],
    }
    log = ('FIXTURE init-busy rv="CKR_SESSION_EXISTS"\n'
           "FIXTURE init-busy unchanged\n")
    append_named_leg(root, row, log, 0, "fail")


def mut_decrypt_output_differs(root):
    row = {
        "name": "opensc-decrypt",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "opensc",
        "store": "shared-store",
        "argv": ["python3", "@SRC@/tests/journeys/journeys.py",
                 "decrypt-staged"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0,
                   "markers": ["JOURNEY-DECRYPT staged"],
                   "files": [{"path": "out/rsa.dec", "op": "equal",
                              "other": "out/message.txt"}]},
        "depends_on": [],
    }
    log = "JOURNEY-DECRYPT staged out/message.txt (42 bytes)\n"
    append_named_leg(root, row, log, 0, "fail",
                     files={"out/rsa.dec": b"d" * 42,
                            "out/message.txt": b"m" * 42})


def mut_unsigned_jar_verify_passes(root):
    row = {
        "name": "java-keystore-verify",
        "profiles": ["portfolio"],
        "phase": "verifier",
        "client": "java",
        "argv": ["jarsigner", "-verify", "@RUN@/out/app-signed.jar"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0,
                   "markers": ["jar verified."],
                   "absent_markers": ["jar is unsigned."]},
        "depends_on": [],
    }
    log = "jar is unsigned.\n"
    append_named_leg(root, row, log, 0, "fail")


def mut_mismatch_verified_signature(root):
    row = {
        "name": "java-keystore-refuse-mismatched",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "java",
        "store": "keystore-store",
        "argv": ["python3", "@SRC@/tests/journeys/journeys.py",
                 "mismatch-refusal"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0, "markers": []},
        "expect_refusal": {
            "markers": ["JOURNEY-NO-VERIFIED-SIGNATURE stage=sign",
                        "private key algorithm does not match "
                        "algorithm of public key"]},
        "depends_on": [],
    }
    log = ("JOURNEY-MISMATCH sign exit=0 stage=sign\n"
           "jar verified.\n"
           "JOURNEY-MISMATCH-VERIFIED-UNEXPECTED stage=verify\n")
    append_named_leg(root, row, log, 1, "fail")


def mut_mismatch_sign_stage_passes(root):
    row = {
        "name": "java-keystore-refuse-mismatched",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "java",
        "store": "keystore-store",
        "argv": ["python3", "@SRC@/tests/journeys/journeys.py",
                 "mismatch-refusal"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 0, "markers": []},
        "expect_refusal": {
            "markers": ["JOURNEY-NO-VERIFIED-SIGNATURE stage=sign",
                        "private key algorithm does not match "
                        "algorithm of public key"]},
        "depends_on": [],
    }
    log = ("jarsigner error: java.security.ProviderException: "
           "sun.security.pkcs11.wrapper.PKCS11Exception: "
           "CKR_ATTRIBUTE_TYPE_INVALID 0x162\n"
           "JOURNEY-MISMATCH sign exit=1 stage=sign\n"
           "JOURNEY-NO-VERIFIED-SIGNATURE stage=sign\n")
    append_named_leg(root, row, log, 0, "pass")


def mut_wrong_alias_changed_jar(root):
    row = {
        "name": "java-keystore-refuse-alias",
        "profiles": ["portfolio"],
        "phase": "module",
        "client": "java",
        "store": "keystore-store",
        "argv": ["jarsigner", "@RUN@/out/app.jar", "no-such-alias"],
        "env": {},
        "timeout_seconds": 60,
        "expect": {"exit": 1,
                   "markers": ["Certificate chain not found for: "
                               "no-such-alias"],
                   "files": [{"path": "out/alias.jar",
                              "op": "absent"}]},
        "unchanged": "out/app.jar",
        "depends_on": [],
    }
    log = ("jarsigner: Certificate chain not found for: "
           "no-such-alias.\n")
    append_named_leg(root, row, log, 1, "fail")

    def update(record):
        record["unchanged"] = {
            "path": "out/app.jar",
            "sha256_before": hashlib.sha256(b"jar-before").hexdigest(),
            "sha256_after": hashlib.sha256(b"jar-after").hexdigest(),
        }
    mutate_record(root, "java-keystore-refuse-alias", update)


SELF_TEST_CASES = [
    ("clean run", set(), None,
     (0, "JOURNEYS: PASS 5/5", None)),
    ("omitted required leg", {JR_MISSING}, mut_omit_leg,
     (1, "JOURNEYS: FAIL 1/5",
      f"{JR_MISSING}: {REFUSAL_LEG}: ")),
    ("duplicated record", {JR_DUPLICATE}, mut_duplicate_record, None),
    ("record outside the profile", {JR_UNKNOWN}, mut_unknown_record,
     None),
    ("skip status", {JR_STATUS}, mut_skip_status, None),
    ("bad exit with pass status", {JR_EXIT, JR_SELF_REPORT},
     mut_bad_exit, None),
    ("marker missing from log", {JR_MARKER}, mut_marker_missing, None),
    ("refusal rv absent", {JR_REFUSAL_UNREACHED},
     mut_refusal_unreached, None),
    ("verifier leg absent", {JR_VERIFY}, mut_verifier_absent, None),
    ("verifier leg failing", {JR_VERIFY, JR_SELF_REPORT},
     mut_verifier_failing, None),
    ("unchanged output changed", {JR_UNCHANGED}, mut_unchanged_output,
     None),
    ("record module hash differs", {JR_MODULE}, mut_module_hash, None),
    ("module changed during run", {JR_MODULE}, mut_module_drift, None),
    ("config bytes differ from record", {JR_CONFIG}, mut_config_bytes,
     None),
    ("client runtime differs from pin", {JR_PIN}, mut_pin_drift, None),
    ("setup leg failed", {JR_SETUP}, mut_setup_failed, None),
    ("dependent leg ran first", {JR_ORDER}, mut_order_swapped, None),
    ("paired files differ", {JR_FILE}, mut_files_equal, None),
    ("file empty where nonempty expected", {JR_FILE},
     mut_files_nonempty, None),
    ("file present where absent expected", {JR_FILE},
     mut_files_absent, None),
    ("unknown placeholder in argv", {JR_TABLE},
     mut_placeholder_argv, None),
    ("unknown placeholder in cwd", {JR_TABLE},
     mut_placeholder_cwd, None),
    ("unknown placeholder in env", {JR_TABLE},
     mut_placeholder_env, None),
    ("file assertion with unknown op", {JR_TABLE},
     mut_files_bad_op, None),
    ("in-leg verification without marker", {JR_TABLE},
     mut_verification_no_marker, None),
    ("refusal expects neither rv nor markers",
     {JR_REFUSAL_UNREACHED}, mut_refusal_vacuous, None),
    ("refusal with empty log", {JR_REFUSAL_UNREACHED},
     mut_refusal_empty_log, None),
    ("markers-only refusal satisfied", set(),
     mut_refusal_markers_only, None),
    ("profile phase incomplete", {JR_PHASE}, mut_phase_partial, None),
    ("in-leg verification marker missing", {JR_VERIFY},
     mut_inleg_marker_missing, None),
    ("client runtime pin only as substring", {JR_PIN},
     mut_pin_runtime_substring, None),
    ("client runtime pin as whole token", set(),
     mut_pin_runtime_token, None),
    ("client package version near-miss", {JR_PIN},
     mut_pin_package_nearmiss, None),
    ("summary is not an object", {JR_MODULE},
     mut_summary_shapeless, None),
    ("fail status with clean evidence", {JR_SELF_REPORT},
     mut_status_fail_clean, None),
    ("profile with no legs", {JR_TABLE},
     mut_empty_profile, None),
    ("record names a different client than the leg", {JR_PIN},
     mut_client_pin_bypass, None),
    ("dependent leg without a start stamp", {JR_ORDER},
     mut_order_missing_started, None),
    ("dependency without a valid end stamp", {JR_ORDER},
     mut_order_bad_ended, None),
    ("refusal rv only as a substring", {JR_REFUSAL_UNREACHED},
     mut_refusal_rv_substring, None),
    ("boolean exit code", {JR_EXIT},
     mut_exit_bool, None),
    ("float exit code", {JR_EXIT},
     mut_exit_float, None),
    ("record points at another leg's log", {JR_RECORD},
     mut_log_other_leg, None),
    ("record client is not an object", {JR_RECORD},
     mut_record_client_shapeless, None),
    ("setup leg with a null exit", {JR_SETUP},
     mut_exit_null_setup, None),
    ("ordinary leg with a null exit", {JR_EXIT},
     mut_exit_null_normal, None),
    ("timeout leg with a null exit and missing markers",
     {JR_MARKER, JR_TIMEOUT},
     mut_exit_null_timeout_markers_missing, None),
    ("timeout leg with a null exit and clean evidence",
     {JR_TIMEOUT}, mut_exit_null_timeout_clean, None),
    ("pass status with a timeout stage and a null exit",
     {JR_TIMEOUT, JR_SELF_REPORT},
     mut_timeout_stage_pass_null, None),
    ("pass status with a timeout stage and a zero exit",
     {JR_TIMEOUT, JR_SELF_REPORT},
     mut_timeout_stage_pass_zero, None),
    ("fail status with a timeout stage and a zero exit",
     {JR_TIMEOUT}, mut_timeout_stage_fail_zero, None),
    ("pass status with a setup stage",
     {JR_SETUP, JR_SELF_REPORT}, mut_setup_stage_pass, None),
    ("store-owned leg expecting CKR_SESSION_EXISTS",
     {JR_REFUSAL_UNREACHED},
     mut_store_owned_expects_session_exists, None),
    ("same-instance leg expecting CKR_GENERAL_ERROR",
     {JR_REFUSAL_UNREACHED},
     mut_native_expects_general_error, None),
    ("decrypt output differs from the staged plaintext",
     {JR_FILE}, mut_decrypt_output_differs, None),
    ("unsigned jar verify passes on exit 0 alone",
     {JR_MARKER}, mut_unsigned_jar_verify_passes, None),
    ("mismatched alias produced a verified signature",
     {JR_EXIT, JR_REFUSAL_UNREACHED},
     mut_mismatch_verified_signature, None),
    ("mismatched alias refused without the cause pin",
     {JR_REFUSAL_UNREACHED, JR_SELF_REPORT},
     mut_mismatch_sign_stage_passes, None),
    ("wrong alias changed the jar",
     {JR_UNCHANGED}, mut_wrong_alias_changed_jar, None),
]


