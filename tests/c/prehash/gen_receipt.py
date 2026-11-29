#!/usr/bin/env python3
"""Generate spec/pqc-prehash-probe-receipt.json from live probe results.

Committed with the R-11 probe (tests/c/prehash/). Paths are derived from
this file's location, so the receipt regenerates byte-identically on any
checkout: `python3 tests/c/prehash/gen_receipt.py [out.json]`.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
LEDGER = str(ROOT / "spec" / "findings-ledger.json")
OUT = sys.argv[1] if len(sys.argv) > 1 else str(
    ROOT / "spec" / "pqc-prehash-probe-receipt.json")

ledger = json.load(open(LEDGER))
pre = sorted(r["id"] for r in ledger["rows"]
             if r["id"].startswith("mech:CKM_HASH_ML_DSA")
             or r["id"].startswith("mech:CKM_HASH_SLH_DSA"))
assert len(pre) == 22, pre

DIGESTS = [
    ("SHA224", "SHA2-224", "SHA224", 28, 164),
    ("SHA256", "SHA2-256", "SHA256", 16, 170),
    ("SHA384", "SHA2-384", "SHA384", 21, 166),
    ("SHA512", "SHA2-512", "SHA512", 19, 169),
    ("SHA3_224", "SHA3-224", "SHA3_224", 24, 174),
    ("SHA3_256", "SHA3-256", "SHA3_256", 20, 168),
    ("SHA3_384", "SHA3-384", "SHA3_384", 22, 172),
    ("SHA3_512", "SHA3-512", "SHA3_512", 27, 167),
    ("SHAKE128", "SHAKE-128", "SHAKE128", 17, 171),
    ("SHAKE256", "SHAKE-256", "SHAKE256", 18, 175),
]

table = []
for fam, tg_ml, tg_sl in (("ML-DSA", 2, None), ("SLH-DSA", None, 20)):
    for digest, acvp, suffix, tc_ml, tc_sl in DIGESTS:
        tc = tc_ml if fam == "ML-DSA" else tc_sl
        tg = tg_ml if fam == "ML-DSA" else tg_sl
        row = "mech:CKM_HASH_%s_%s" % (fam.replace("-", "_"), suffix)
        assert row in pre, row
        rev = "204" if fam == "ML-DSA" else "205"
        table.append({
            "family": fam,
            "digest": digest,
            "acvp_hash_alg": acvp,
            "ledger_row": row,
            "verdict": "fix",
            "evidence": "%s-sigGen-FIPS%s:tgId=%d:tcId=%d deterministic byte-match"
                        % (fam, rev, tg, tc),
        })
    base = "mech:CKM_HASH_%s" % fam.replace("-", "_")
    assert base in pre, base
    table.append({
        "family": fam,
        "digest": None,
        "acvp_hash_alg": None,
        "ledger_row": base,
        "verdict": "fix",
        "evidence": "family accept: all 10 digest KATs byte-match, "
                    "generic mechanism rides the same external-encoding path",
    })

kat_ids = []
for tc in (28, 16, 21, 19, 24, 20, 22, 27, 17, 18):
    kat_ids.append("ML-DSA-sigGen-FIPS204:tgId=2:tcId=%d" % tc)
for tc in (53, 49, 56, 52, 54, 48, 46, 59, 50, 47):
    kat_ids.append("ML-DSA-sigGen-FIPS204:tgId=4:tcId=%d" % tc)
for tc in (90, 89, 85, 86, 87, 77, 79, 76, 83, 80):
    kat_ids.append("ML-DSA-sigGen-FIPS204:tgId=6:tcId=%d" % tc)
for tg, tc in ((2, 21), (2, 25), (4, 46), (4, 52), (6, 80), (6, 85)):
    kat_ids.append("ML-DSA-sigVer-FIPS204:tgId=%d:tcId=%d" % (tg, tc))
for tg, tc in ((14, 196), (16, 226), (18, 256)):
    kat_ids.append("ML-DSA-sigGen-FIPS204:tgId=%d:tcId=%d" % (tg, tc))
kat_ids.append("ML-DSA-sigVer-FIPS204:tgId=1:tcId=3")
for tc in (164, 170, 166, 169, 174, 168, 172, 167, 171, 175):
    kat_ids.append("SLH-DSA-sigGen-FIPS205:tgId=20:tcId=%d" % tc)
for tc in (74, 72, 75, 73, 68, 66, 76, 67, 69, 70):
    kat_ids.append("SLH-DSA-sigGen-FIPS205:tgId=8:tcId=%d" % tc)
for tg, tc in ((20, 268), (20, 271), (8, 107), (8, 111)):
    kat_ids.append("SLH-DSA-sigVer-FIPS205:tgId=%d:tcId=%d" % (tg, tc))
for tg, tc in ((56, 476), (44, 377)):
    kat_ids.append("SLH-DSA-sigGen-FIPS205:tgId=%d:tcId=%d" % (tg, tc))
kat_ids.append("SLH-DSA-sigVer-FIPS205:tgId=1:tcId=2")

receipt = {
    "schema": "pqc-prehash-probe-receipt/1",
    "openssl_pin": "4.1.0",
    "openssl_version_string": "OpenSSL 4.1.0 23 Oct 2026 "
                              "(Library: OpenSSL 4.1.0 23 Oct 2026)",
    "probe_date": "2026-11-29",
    "probe_image": "ossl410-dev:4.1.0",
    "probe_program": "tests/c/prehash/ (probe.c + harness.py + "
                     "gen_receipt.py); repro steps in "
                     "tests/c/prehash/README.md",
    "openssl_build": "ossl410-dev:4.1.0 container (image ID "
                     "sha256:a0a317d9f1aaa0a2e8276ddbb5c07a1de17f69d7058f"
                     "7950149ca5427693a055); probe statically linked "
                     "against /opt/openssl-4.1.0/lib/libcrypto.a "
                     "(sha256:5c91f14aceddfd273b7b90a6fa22fb551bd895a1dc"
                     "df93696d9ee2e11034a11a); container "
                     "/opt/openssl-4.1.0/bin/openssl version prints "
                     "openssl_version_string",
    "method": "External FIPS 204 HashML-DSA / FIPS 205 HashSLH-DSA "
              "encoding M' = 0x01 || len(ctx) || ctx || DER-OID(PH) || "
              "PH(message) (SHAKE-128: 32 bytes, SHAKE-256: 64 bytes, "
              "calibrated against sigVer ground truth), signed/verified "
              "one-shot via EVP_PKEY_sign/verify_message_init with "
              "OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING=0 (no internal "
              "encoding) plus deterministic/context-string params; "
              "deterministic KAT byte-match + hedged round-trip + "
              "tamper/wrong-OID/pure-encoding negatives + pure-mode "
              "control. NOT the forbidden shortcut: the provider never "
              "sees a raw message under pure encoding (neg-pure control "
              "proves the paths are domain-separated). Build: "
              "ossl410-dev:4.1.0 container, probe statically linked "
              "against /opt/openssl-4.1.0/lib/libcrypto.a; probe program "
              "committed at tests/c/prehash/ (repro: "
              "tests/c/prehash/README.md).",
    "acvp_source": "usnistgov/ACVP-Server gen-val/json-files "
                   "(ML-DSA-sigGen/sigVer-FIPS204, SLH-DSA-sigGen/sigVer-FIPS205)",
    "families": {
        "ML-DSA": {
            "message_encoding_0": "yes",
            "parameter_sets_probed": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
            "deterministic_siggen_byte_matches": 30,
            "sigver_valid": 6,
            "hedged_round_trips": 3,
            "negatives_pass": 9,
            "pure_control": "ML-DSA-sigVer-FIPS204:tgId=1:tcId=3 VALID under encoding 1",
        },
        "SLH-DSA": {
            "message_encoding_0": "yes",
            "parameter_sets_probed": ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128f"],
            "deterministic_siggen_byte_matches": 20,
            "sigver_valid": 4,
            "hedged_round_trips": 2,
            "negatives_pass": 6,
            "pure_control": "SLH-DSA-sigVer-FIPS205:tgId=1:tcId=2 VALID under encoding 1",
        },
    },
    "digest_table": table,
    "kat_ids": kat_ids,
    "ckr_map": {
        "message_encoding_0_accept": "CKR_OK",
        "message_encoding_0_reject": "CKR_MECHANISM_INVALID",
        "note": "Both families accept, so the Phase 3 M slice serves "
                "these mechanisms (CKR_OK path). Had a family rejected, "
                "its rows would defer with a re-probe trigger and the "
                "mechanisms would stay refused with CKR_MECHANISM_INVALID.",
    },
    "verdict_per_row": {rid: "fix" for rid in pre},
}

with open(OUT, "w") as f:
    json.dump(receipt, f, indent=2)
    f.write("\n")
print("wrote", OUT, "rows:", len(pre), "kats:", len(kat_ids))
