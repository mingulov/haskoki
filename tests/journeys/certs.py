"""SPKI comparison and ephemeral-CA issue-cert tooling."""

import subprocess
import sys
from pathlib import Path


# ------------------------------------------------------------------
# Matched-certificate tooling: a stdlib DER walk to the
# subjectPublicKeyInfo inside tbsCertificate, compared byte for byte
# with a standalone SPKI file; plus a per-run ephemeral CA that
# issues a leaf over a token SPKI with the openssl CLI (argv form,
# no shell) and then runs the same comparison.
# ------------------------------------------------------------------

class DerError(Exception):
    pass


def _der_tlv(data, offset, end):
    """One TLV at offset as (tag, value_offset, value_len, next)."""
    if offset >= end:
        raise DerError("truncated tag")
    tag = data[offset]
    pos = offset + 1
    if tag & 0x1F == 0x1F:
        while True:
            if pos >= end:
                raise DerError("truncated tag")
            byte = data[pos]
            pos += 1
            if not byte & 0x80:
                break
    if pos >= end:
        raise DerError("truncated length")
    first = data[pos]
    pos += 1
    if first & 0x80 == 0:
        length = first
    else:
        count = first & 0x7F
        if count == 0:
            raise DerError("indefinite length")
        if pos + count > end:
            raise DerError("truncated length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > end:
        raise DerError("truncated value")
    return tag, pos, length, pos + length


def _der_children(data, offset, end):
    """Children of one constructed value as (tag, value, full) triples."""
    nodes = []
    pos = offset
    while pos < end:
        tag, val_off, val_len, nxt = _der_tlv(data, pos, end)
        nodes.append((tag, data[val_off:val_off + val_len],
                      data[pos:nxt]))
        pos = nxt
    return nodes


def _der_oid(value):
    """Dotted string for OID value bytes (without tag or length)."""
    if not value:
        raise DerError("empty OID")
    first = value[0]
    parts = [first // 40, first % 40]
    num = 0
    pending = False
    for byte in value[1:]:
        num = (num << 7) | (byte & 0x7F)
        if byte & 0x80:
            pending = True
        else:
            parts.append(num)
            num = 0
            pending = False
    if pending:
        raise DerError("truncated OID")
    return ".".join(str(part) for part in parts)


def _cert_spki(cert_bytes):
    """Full TLV bytes of the SPKI inside tbsCertificate.

    The SPKI is the 7th child (index 6) when the leading [0] version
    is present, else the 6th child (index 5).
    """
    top = _der_children(cert_bytes, 0, len(cert_bytes))
    if len(top) != 1 or top[0][0] != 0x30:
        raise DerError("certificate shape")
    outer = _der_children(top[0][1], 0, len(top[0][1]))
    if not outer or outer[0][0] != 0x30:
        raise DerError("tbsCertificate shape")
    tbs = _der_children(outer[0][1], 0, len(outer[0][1]))
    if not tbs:
        raise DerError("tbsCertificate children")
    # A leading 0xA0 tag means the [0] version is present.
    index = 6 if tbs[0][0] == 0xA0 else 5
    if len(tbs) <= index:
        raise DerError("tbsCertificate children")
    tag, _value, full = tbs[index]
    if tag != 0x30:
        raise DerError("subjectPublicKeyInfo shape")
    return full


def _spki_alg_oid(spki_bytes):
    """Dotted algorithm OID of one DER SubjectPublicKeyInfo."""
    top = _der_children(spki_bytes, 0, len(spki_bytes))
    if len(top) != 1 or top[0][0] != 0x30:
        raise DerError("SPKI shape")
    inner = _der_children(top[0][1], 0, len(top[0][1]))
    if not inner or inner[0][0] != 0x30:
        raise DerError("SPKI algorithm")
    alg = _der_children(inner[0][1], 0, len(inner[0][1]))
    if not alg or alg[0][0] != 0x06:
        raise DerError("SPKI algorithm OID")
    return _der_oid(alg[0][1])


def report_spki(cert_bytes, key_bytes):
    """Compare and print; return the process exit code."""
    try:
        cert_spki = _cert_spki(cert_bytes)
    except DerError as exc:
        print(f"SPKI-ERROR malformed certificate: {exc}",
              file=sys.stderr)
        return 2
    if cert_spki == key_bytes:
        print("SPKI-MATCH")
        return 0
    try:
        cert_oid = _spki_alg_oid(cert_spki)
        key_oid = _spki_alg_oid(key_bytes)
    except DerError as exc:
        print(f"SPKI-ERROR malformed public key: {exc}",
              file=sys.stderr)
        return 2
    print(f"SPKI-MISMATCH cert={cert_oid} key={key_oid}")
    return 1


def cmd_spki_match(args):
    try:
        cert_bytes = Path(args.cert_der).read_bytes()
        key_bytes = Path(args.spki_der).read_bytes()
    except OSError as exc:
        print(f"SPKI-ERROR cannot read input: {exc}", file=sys.stderr)
        return 2
    return report_spki(cert_bytes, key_bytes)


def cmd_issue_cert(args):
    out_dir = Path(args.out_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"issue-cert: cannot create out dir: {exc}",
              file=sys.stderr)
        return 2
    if not isinstance(args.cn, str) or not args.cn:
        print("issue-cert: cn is required", file=sys.stderr)
        return 2
    try:
        Path(args.pub).read_bytes()
    except OSError as exc:
        print(f"issue-cert: cannot read pub: {exc}", file=sys.stderr)
        return 2
    ca_key = str(out_dir / "ca.key")
    ca_pem = str(out_dir / "ca.pem")
    token_pub = str(out_dir / "token-pub.pem")
    leaf_pem = str(out_dir / "leaf.pem")
    leaf_der = str(out_dir / "leaf.der")
    steps = [
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-nodes", "-keyout", ca_key,
         "-out", ca_pem, "-subj", "/CN=journey-ca", "-days", "2"],
        ["openssl", "pkey", "-pubin", "-inform", "DER",
         "-in", args.pub, "-out", token_pub],
        ["openssl", "x509", "-new", "-CA", ca_pem, "-CAkey", ca_key,
         "-force_pubkey", token_pub, "-subj", "/CN=" + args.cn,
         "-days", "2", "-out", leaf_pem],
        ["openssl", "x509", "-in", leaf_pem, "-outform", "DER",
         "-out", leaf_der],
    ]
    for step in steps:
        try:
            proc = subprocess.run(step, capture_output=True, text=True,
                                  errors="replace", timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"issue-cert: cannot run {' '.join(step[:2])}: {exc}",
                  file=sys.stderr)
            return 2
        if proc.returncode != 0:
            detail = (((proc.stderr or "").strip() + "\n"
                       + (proc.stdout or "").strip()).strip()[:300]
                       or "openssl step failed")
            print(f"issue-cert: {' '.join(step[:2])} failed: {detail}",
                  file=sys.stderr)
            return 2
    try:
        cert_bytes = Path(leaf_der).read_bytes()
        key_bytes = Path(args.pub).read_bytes()
    except OSError as exc:
        print(f"issue-cert: cannot read outputs: {exc}",
              file=sys.stderr)
        return 2
    return report_spki(cert_bytes, key_bytes)
