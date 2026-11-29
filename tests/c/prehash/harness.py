#!/usr/bin/env python3
"""R-11 probe harness (committed; receipt spec/pqc-prehash-probe-receipt.json).
Drives /work/probe in the pinned ossl410-dev:4.1.0 image over ACVP
pre-hash KATs. See README.md in this directory for the reproduction.

External encoding (FIPS 204 HashML-DSA / FIPS 205 HashSLH-DSA):
  M' = 0x01 || len(ctx) || ctx || DER-OID(PH) || PH(message)
signed/verified with message-encoding 0. Calibration tries the open
variants (context-string ignored vs applied; SHAKE PH length) against
sigVer ground truth, then the full matrix runs with the winner.

Argv flags (defaults reproduce the recorded run):
  --work      host work dir mounted at /work (holds probe + cases/)
  --acvp-dir  dir holding the 8 ACVP prompt/expected JSONs
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

DEFAULT_WORK = "/tmp/prehash-probe"
DEFAULT_ACVP_DIR = "/tmp"
WORK = DEFAULT_WORK
ACVP_DIR = DEFAULT_ACVP_DIR
CASES = WORK + "/cases"
IMG = "ossl410-dev:4.1.0"

OIDS = {
    "SHA2-224": "0609608648016503040204",
    "SHA2-256": "0609608648016503040201",
    "SHA2-384": "0609608648016503040202",
    "SHA2-512": "0609608648016503040203",
    "SHA2-512/224": "0609608648016503040205",
    "SHA2-512/256": "0609608648016503040206",
    "SHA3-224": "0609608648016503040207",
    "SHA3-256": "0609608648016503040208",
    "SHA3-384": "0609608648016503040209",
    "SHA3-512": "060960864801650304020a",
    "SHAKE-128": "060960864801650304020b",
    "SHAKE-256": "060960864801650304020c",
}

# PKCS#11's 10 pre-hash digests (the ledger's digest variants).
P11_DIGESTS = ["SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512",
               "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
               "SHAKE-128", "SHAKE-256"]


def ph(name, msg, shake_len=64):
    if name == "SHA2-224":
        return hashlib.sha224(msg).digest()
    if name == "SHA2-256":
        return hashlib.sha256(msg).digest()
    if name == "SHA2-384":
        return hashlib.sha384(msg).digest()
    if name == "SHA2-512":
        return hashlib.sha512(msg).digest()
    if name == "SHA2-512/224":
        return hashlib.new("sha512_224", msg).digest()
    if name == "SHA2-512/256":
        return hashlib.new("sha512_256", msg).digest()
    if name == "SHA3-224":
        return hashlib.sha3_224(msg).digest()
    if name == "SHA3-256":
        return hashlib.sha3_256(msg).digest()
    if name == "SHA3-384":
        return hashlib.sha3_384(msg).digest()
    if name == "SHA3-512":
        return hashlib.sha3_512(msg).digest()
    if name == "SHAKE-128":
        return hashlib.shake_128(msg).digest(shake_len)
    if name == "SHAKE-256":
        return hashlib.shake_256(msg).digest(shake_len)
    raise ValueError(name)


SHAKE_LEN = {"SHAKE-128": 32, "SHAKE-256": 64}


def encode(ctx, hashalg, msg, shake_len=None, ctx_mode="embed"):
    """ctx_mode embed: M' = 01||len||ctx||OID||PH. strip: 01||00||OID||PH
    (context passed via context-string instead). shake_len defaults to
    the calibrated per-hash rule (SHAKE-128: 32, SHAKE-256: 64)."""
    if shake_len is None:
        shake_len = SHAKE_LEN.get(hashalg, 64)
    digest = ph(hashalg, msg, shake_len)
    if ctx_mode == "embed":
        return b"\x01" + bytes([len(ctx)]) + ctx + bytes.fromhex(OIDS[hashalg]) + digest
    return b"\x01\x00" + bytes.fromhex(OIDS[hashalg]) + digest


def run_probe(args):
    cmd = ["docker", "run", "--rm", "--network", "host",
           "-v", "%s:/work" % WORK, IMG, "/work/probe"] + args
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return p.returncode, (p.stdout + p.stderr).strip()


def w(name, data):
    p = os.path.join(CASES, name)
    with open(p, "wb") as f:
        f.write(data)
    return "/work/cases/" + name


def verify_case(tag, alg, pub, msg, sig, encoding, ctx_hex=None):
    a = ["verify", alg, w("k", pub), w("m", msg), w("s", sig), str(encoding)]
    if ctx_hex is not None:
        a.append(ctx_hex)
    rc, out = run_probe(a)
    ok = rc == 0 and out == "VALID"
    print("%-58s enc=%d ctxparam=%s -> %s" %
          (tag, encoding, "Y" if ctx_hex else "n", out.split("\n")[0][:60]))
    return ok


def sign_case(tag, alg, priv, msg, encoding, det, ctx_hex=None):
    a = ["sign", alg, w("k", priv), w("m", msg), "/work/cases/o",
         str(encoding), str(det)]
    if ctx_hex is not None:
        a.append(ctx_hex)
    rc, out = run_probe(a)
    print("%-58s enc=%d det=%d ctxparam=%s -> %s" %
          (tag, encoding, det, "Y" if ctx_hex else "n", out.split("\n")[0][:60]))
    if rc != 0:
        return None
    with open(os.path.join(CASES, "o"), "rb") as f:
        return f.read()


def load(suite):
    return json.load(open(os.path.join(ACVP_DIR, "%s-prompt.json" % suite)))


def expmap(suite):
    e = json.load(open(os.path.join(ACVP_DIR, "%s-expected.json" % suite)))
    m = {}
    for g in e["testGroups"]:
        for t in g["tests"]:
            m[t["tcId"]] = t
    return m


def group(prompt, tgId):
    for g in prompt["testGroups"]:
        if g["tgId"] == tgId:
            return g
    raise KeyError(tgId)


def main(argv=None):
    global WORK, ACVP_DIR, CASES
    ap = argparse.ArgumentParser(description="R-11 pre-hash probe harness")
    ap.add_argument("family", choices=["ML-DSA", "SLH-DSA"])
    ap.add_argument("--work", default=DEFAULT_WORK,
                    help="host work dir mounted at /work (default: %(default)s)")
    ap.add_argument("--acvp-dir", default=DEFAULT_ACVP_DIR,
                    help="dir holding the 8 ACVP JSONs (default: %(default)s)")
    args = ap.parse_args(argv)
    WORK, ACVP_DIR = args.work, args.acvp_dir
    CASES = WORK + "/cases"
    os.makedirs(CASES, exist_ok=True)
    fam = args.family
    sg_suite = "mldsa-siggen" if fam == "ML-DSA" else "slhdsa-siggen"
    sv_suite = "mldsa-sigver" if fam == "ML-DSA" else "slhdsa-sigver"
    sg, sv = load(sg_suite), load(sv_suite)
    sv_exp = expmap(sv_suite)
    sg_exp = expmap(sg_suite)

    # Parameter set under test + deterministic preHash sigGen group.
    if fam == "ML-DSA":
        sets = [("ML-DSA-44", 2, 2, 14), ("ML-DSA-65", 4, 4, 16),
                ("ML-DSA-87", 6, 6, 18)]
    else:
        sets = [("SLH-DSA-SHA2-128s", 20, 20, 56),
                ("SLH-DSA-SHAKE-128f", 8, 8, 44)]
    fails = []

    def check(name, cond):
        print(("PASS " if cond else "FAIL ") + name)
        if not cond:
            fails.append(name)

    for alg, sg_det_tg, sv_tg, sg_hed_tg in sets:
        print("=" * 70)
        print("SET", alg, "siggen-det tg", sg_det_tg, "sigver tg", sv_tg,
              "siggen-hedged tg", sg_hed_tg)
        detg = group(sg, sg_det_tg)
        if not (detg["parameterSet"] == alg and detg["deterministic"]
                and detg.get("preHash") == "preHash"):
            check("group-shape %s tg%d" % (alg, sg_det_tg), False)
            continue
        svg = group(sv, sv_tg)
        if not (svg["parameterSet"] == alg and svg.get("preHash") == "preHash"):
            check("sigver-group-shape %s tg%d" % (alg, sv_tg), False)
            continue
        # --- calibration on first passing sigVer case ---
        passing = [t for t in svg["tests"] if sv_exp[t["tcId"]]["testPassed"]]
        print("passing sigver cases:", [(t["tcId"], t.get("hashAlg")) for t in passing])
        t0 = passing[0]
        ctx0, msg0 = bytes.fromhex(t0["context"]), bytes.fromhex(t0["message"])
        pub0, sig0 = bytes.fromhex(t0["pk"]), bytes.fromhex(t0["signature"])
        cands = []
        for mode in ("embed", "strip"):
            m = encode(ctx0, t0["hashAlg"], msg0, None, mode)
            cp = t0["context"] if mode == "strip" else None
            r = verify_case("calib tc%d %s" % (t0["tcId"], mode),
                            alg, pub0, m, sig0, 0, cp)
            cands.append((r, mode))
        win = [c for c in cands if c[0]]
        check("calibration-unique-%s" % alg, len(win) == 1)
        if len(win) != 1:
            continue
        _, mode = win[0]
        print("calibrated: ctx_mode=%s" % mode)
        # confirm on 2nd passing case
        if len(passing) > 1:
            t1 = passing[1]
            m1 = encode(bytes.fromhex(t1["context"]), t1["hashAlg"],
                        bytes.fromhex(t1["message"]), None, mode)
            cp1 = t1["context"] if mode == "strip" else None
            check("calib-confirm tc%d" % t1["tcId"],
                  verify_case("confirm", alg, bytes.fromhex(t1["pk"]), m1,
                              bytes.fromhex(t1["signature"]), 0, cp1))
        # --- deterministic sigGen byte-match, all 10 PKCS#11 digests ---
        by_digest = {}
        for t in detg["tests"]:
            by_digest.setdefault(t.get("hashAlg"), t)
        for dg in P11_DIGESTS:
            t = by_digest.get(dg)
            if t is None:
                check("siggen-det %s %s present" % (alg, dg), False)
                continue
            m = encode(bytes.fromhex(t["context"]), dg,
                       bytes.fromhex(t["message"]), None, mode)
            cp = t["context"] if mode == "strip" else None
            got = sign_case("siggen-det tc%d %s" % (t["tcId"], dg),
                            alg, bytes.fromhex(t["sk"]), m, 0, 1, cp)
            want = bytes.fromhex(sg_exp[t["tcId"]]["signature"])
            check("siggen-det-match tc%d %s %s" % (t["tcId"], alg, dg),
                  got == want)
        # --- hedged round-trip ---
        hg = group(sg, sg_hed_tg)
        if hg["parameterSet"] == alg and not hg["deterministic"] \
                and hg.get("preHash") == "preHash":
            t = hg["tests"][0]
            m = encode(bytes.fromhex(t["context"]), t["hashAlg"],
                       bytes.fromhex(t["message"]), None, mode)
            cp = t["context"] if mode == "strip" else None
            priv = bytes.fromhex(t["sk"])
            s1 = sign_case("hedged-sign tc%d" % t["tcId"], alg, priv, m, 0, 0, cp)
            s2 = sign_case("hedged-sign2 tc%d" % t["tcId"], alg, priv, m, 0, 0, cp)
            # derive pub by verifying: use sigver passing pub? No - verify
            # s1 against itself needs pub; instead check determinism split:
            # deterministic signs twice must be equal, hedged must differ.
            d1 = sign_case("det-sign tc%d" % t["tcId"], alg, priv, m, 0, 1, cp)
            d2 = sign_case("det-sign2 tc%d" % t["tcId"], alg, priv, m, 0, 1, cp)
            check("hedged-randomized %s" % alg, s1 is not None and s2 is not None and s1 != s2)
            check("det-reproducible %s" % alg, d1 is not None and d1 == d2)
        # --- negative controls on t0 ---
        bad = bytearray(sig0)
        bad[len(bad) // 2] ^= 1
        m0 = encode(ctx0, t0["hashAlg"], msg0, None, mode)
        cp0 = t0["context"] if mode == "strip" else None
        check("neg-tampered-sig %s" % alg,
              not verify_case("neg-tamper", alg, pub0, m0, bytes(bad), 0, cp0))
        # wrong-OID encoding must not verify
        other = "SHA2-512" if t0["hashAlg"] != "SHA2-512" else "SHA2-256"
        mw = encode(ctx0, other, msg0, None, mode)
        check("neg-wrong-oid %s" % alg,
              not verify_case("neg-oid", alg, pub0, mw, sig0, 0, cp0))
        # prehash sig under pure encoding must not verify (domain separation)
        check("neg-pure-encoding %s" % alg,
              not verify_case("neg-pure", alg, pub0, msg0, sig0, 1,
                              t0["context"] or None))
    # --- pure-mode control: ACVP pure sigVer verifies under encoding 1 ---
    print("=" * 70)
    print("PURE-MODE CONTROL")
    pg = group(sv, 1)
    assert pg.get("preHash") == "pure", pg
    tp = [t for t in pg["tests"] if sv_exp[t["tcId"]]["testPassed"]][0]
    palg = pg["parameterSet"]
    check("pure-control tc%d %s" % (tp["tcId"], palg),
          verify_case("pure", palg, bytes.fromhex(tp["pk"]),
                      bytes.fromhex(tp["message"]),
                      bytes.fromhex(tp["signature"]), 1, tp["context"] or None))
    print("=" * 70)
    if fails:
        print("FAILURES (%d):" % len(fails))
        for f in fails:
            print("  -", f)
        return 1
    print("ALL PROBE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
