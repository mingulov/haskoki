"""Bundle screening, provider configs, run staging."""

import hashlib
import os
import posixpath
import re
import subprocess
import tarfile
import time
from pathlib import Path, PurePosixPath
from evidence import JR_CONFIG, JR_EXIT, JR_FILE, JR_MARKER, JR_MODULE, JR_PIN, JR_REFUSAL_UNREACHED, JR_UNCHANGED, JR_VERIFY, sha256_file


# ------------------------------------------------------------------
# Run: execute the required legs against one installed module.
#
# The driver enforces the installed-only contract and owns the output
# root, then hands off here. Every leg runs as exact argv with a
# timeout and no pipes; each leg writes its record, its combined log
# and its substituted config even when it cannot run. Placeholders in
# argv, cwd and env come from the fixed whitelist; anything else is a
# setup problem for the leg and the checker reports the table shape
# separately. Versions are probed per phase for the clients that
# phase uses. A module-only run writes a partial summary and skips the
# aggregate judgement; a verifier append reuses the stored module
# path, recomputes the time to first verified signature over the
# merged run, then judges.
# ------------------------------------------------------------------

class SetupRefusal(Exception):
    pass


EMPTY_SHA = hashlib.sha256(b"").hexdigest()
DEFAULT_TIMEOUT = 120

FAILURE_BY_RULE = {
    JR_EXIT: "exit",
    JR_MARKER: "marker",
    JR_REFUSAL_UNREACHED: "refusal-unreached",
    JR_VERIFY: "verification",
    JR_UNCHANGED: "unchanged",
    JR_FILE: "file",
    JR_PIN: "pin",
    JR_MODULE: "module",
    JR_CONFIG: "config",
}


def find_src_root():
    return Path(__file__).resolve().parent.parent.parent


def substitute_text(text, mapping):
    """Expand every placeholder in one pass over the raw text.

    A substituted value that itself holds token-shaped text stays
    literal; replacement output is never rescanned.
    """
    def _once(match):
        token = match.group(0)
        return mapping.get(token, token)
    return re.sub(r"@[A-Z_]+@", _once, text)


def substitute_config_template(text, journey_dir, module_path):
    return substitute_text(text, {"@JOURNEY_DIR@": journey_dir,
                                  "@MODULE@": module_path})


def classify_row(row):
    explicit = row.get("classification")
    if explicit in ("independent-client", "independent-verifier",
                    "native-consumer", "setup"):
        return explicit
    client = row.get("client")
    if client == "runner":
        return "setup"
    if client == "native":
        return "native-consumer"
    if row.get("phase") == "verifier":
        return "independent-verifier"
    return "independent-client"


def find_verifies(leg, rows):
    for row in rows:
        if row.get("requires_verification") == leg:
            return row.get("name")
    return None


def hash_run_file(run_dir, rel):
    try:
        return sha256_file(run_dir / rel)
    except OSError:
        return EMPTY_SHA


def probe_client_versions(pin):
    pkg_obs = None
    rt_obs = None
    failed = False
    pkg = pin.get("package")
    if isinstance(pkg, str) and pkg:
        try:
            proc = subprocess.run(
                ["dpkg-query", "-W", "-f=${Version}", pkg],
                capture_output=True, text=True, errors="replace",
                timeout=30)
            out = (proc.stdout or "").strip()
            if proc.returncode == 0 and out:
                pkg_obs = out.splitlines()[0].strip()
                if not pkg_obs:
                    failed = True
            else:
                failed = True
        except (OSError, subprocess.SubprocessError):
            failed = True
    argv = pin.get("runtime_argv")
    if isinstance(argv, list) and argv and all(
            isinstance(a, str) for a in argv):
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True,
                errors="replace", timeout=30)
            combined = ((proc.stdout or "") + "\n"
                        + (proc.stderr or "")).strip()
            if proc.returncode == 0 and combined:
                rt_obs = combined
            else:
                failed = True
        except (OSError, subprocess.SubprocessError):
            failed = True
    return pkg_obs, rt_obs, failed


def config_template_for(store, src_root):
    if not isinstance(store, str) or not store:
        return None
    candidate = (src_root / "tests" / "journeys" / store
                 / f"haskoki-{store}.toml")
    try:
        if candidate.is_file():
            return candidate
    except OSError:
        return None
    return None


def synthesize_config_text(leg):
    return (
        f"# Synthesized journey config for {leg}; no template "
        "matched the store.\n"
        "schema_version = 1\n"
        "\n"
        "[storage]\n"
        "kind = \"memory\"\n"
        "\n"
        "\n"
        "[trace]\n"
        "enabled = false\n"
    )


def probe_setup_note(argv_raw, ctx):
    """Setup note when a referenced probe fails its pinned SHA.

    Returns None when no leg argv references a pinned probe, or when
    every referenced probe matches. A leg references a probe with the
    exact `@SRC@/<path>` element.
    """
    probes = ctx.get("probes")
    if not isinstance(probes, dict) or not probes:
        return None
    src_root = ctx.get("src_root")
    if src_root is None:
        return None
    src_root = Path(src_root)
    for name in sorted(probes):
        entry = probes[name]
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        want = entry.get("sha256")
        if not isinstance(path, str) or not path:
            continue
        if not isinstance(want, str) or not want:
            continue
        marker = "@SRC@/" + path
        if not any(isinstance(item, str) and item == marker
                   for item in argv_raw):
            continue
        try:
            got = sha256_file(src_root / path)
        except OSError:
            got = None
        if got != want:
            return (f"probe provenance mismatch: {name} bytes differ "
                    f"from pin {want[:16]}")
    return None


PROVIDER_CFGS = (
    ("sunpkcs11/sunpkcs11.cfg", "cfg/sunpkcs11.cfg"),
    ("keystore/sunpkcs11-keystore.cfg", "cfg/sunpkcs11-keystore.cfg"),
    ("keystore/sunpkcs11-wrong-slot.cfg",
     "cfg/sunpkcs11-wrong-slot.cfg"),
)


def ensure_provider_cfg(run_dir, ctx):
    """Write the substituted provider cfgs for Java legs.

    The Java probe run template points at cfg/sunpkcs11.cfg under the
    run root, and the KeyStore legs at the two keystore cfgs; the
    bytes come from the committed templates with the module path
    substituted. A missing template (synthetic source roots in
    controls) means nothing to write for that file.
    """
    src_root = ctx.get("src_root")
    if src_root is None:
        return
    for template_rel, out_rel in PROVIDER_CFGS:
        template = (Path(src_root) / "tests" / "journeys"
                    / template_rel)
        try:
            exists = template.is_file()
        except OSError:
            return
        if not exists:
            continue
        try:
            text = template.read_text(encoding="utf-8")
        except OSError as exc:
            raise SetupRefusal(f"provider template unreadable: {exc}")
        text = substitute_text(text, {"@MODULE@": ctx["module_path"]})
        out = run_dir / out_rel
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SetupRefusal(f"cannot create cfg dir: {exc}")
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise SetupRefusal(f"cannot write provider cfg: {exc}")




def _link_target_escapes(name, target, hard):
    """True when a tar link target resolves outside the prefix.

    Symlink targets resolve against the link's own directory;
    hardlink targets name a member from the archive root.
    """
    if PurePosixPath(target).is_absolute():
        return True
    if hard:
        shape = PurePosixPath(posixpath.normpath(target))
    else:
        parent = PurePosixPath(name).parent
        shape = PurePosixPath(posixpath.normpath(
            str(parent / target)))
    return shape.is_absolute() or ".." in shape.parts


LINK_CHAIN_BOUND = 40


def _bundle_link_resolves(name, target, members):
    """True when a symlink resolves through members to a regular file.

    Every hop joins lexically against the link's own directory and
    must name another member inside the prefix; the chain ends only
    at a regular-file member. Dangling, escaping, over-long and
    cyclic chains fail.
    """
    seen = {posixpath.normpath(name)}
    for _ in range(LINK_CHAIN_BOUND):
        if _link_target_escapes(name, target, False):
            return False
        parent = posixpath.dirname(posixpath.normpath(name))
        resolved = posixpath.normpath(posixpath.join(parent, target))
        if resolved in seen:
            return False
        seen.add(resolved)
        follow = members.get(resolved)
        if follow is None:
            return False
        if follow.isreg():
            return True
        if not follow.issym():
            return False
        name, target = resolved, follow.linkname
    return False


def screen_bundle_members(bundle_tar):
    """Refuse unsafe bundle members before anything is extracted.

    Absolute paths, '..' components, device and other special
    members, and links resolving outside the install prefix are
    refused here, never after extraction. A symlink member is
    accepted only when its target resolves through the archive's own
    member set to a regular-file member inside the prefix.
    """
    try:
        handle = tarfile.open(bundle_tar, "r:*")
    except (OSError, tarfile.TarError) as exc:
        raise SetupRefusal(f"bundle unreadable: {exc}")
    with handle:
        members = handle.getmembers()
        table = {}
        for member in members:
            table[posixpath.normpath(member.name)] = member
        for member in members:
            name = member.name
            if PurePosixPath(name).is_absolute():
                raise SetupRefusal(
                    f"bundle member is absolute: {name[:80]}")
            if ".." in PurePosixPath(name).parts:
                raise SetupRefusal(
                    f"bundle member escapes the prefix: {name[:80]}")
            if not (member.isreg() or member.isdir()
                    or member.issym() or member.islnk()):
                raise SetupRefusal(
                    "bundle member is not a regular file, directory "
                    f"or link: {name[:80]}")
            if member.issym():
                if _link_target_escapes(name, member.linkname, False):
                    raise SetupRefusal(
                        "bundle link escapes the prefix: "
                        f"{name[:80]}")
                if not _bundle_link_resolves(name, member.linkname,
                                             table):
                    raise SetupRefusal(
                        "bundle symlink does not resolve to a "
                        f"regular file: {name[:80]}")
            elif member.islnk():
                if _link_target_escapes(name, member.linkname, True):
                    raise SetupRefusal(
                        "bundle link escapes the prefix: "
                        f"{name[:80]}")


def install_bundle(bundle_tar, run_dir):
    try:
        t0_ns = time.time_ns()
    except OSError as exc:
        raise SetupRefusal(f"clock unreadable: {exc}")
    prefix = run_dir / "prefix"
    prefix.mkdir(parents=True, exist_ok=False)
    screen_bundle_members(bundle_tar)
    try:
        proc = subprocess.run(
            ["tar", "xzf", bundle_tar, "--no-same-owner",
             "--no-same-permissions", "-C", str(prefix)],
            capture_output=True, text=True, errors="replace",
            timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SetupRefusal(f"bundle extraction failed: {exc}")
    if proc.returncode != 0:
        detail = ((proc.stderr or "").strip()[:200]
                  or "tar failed")
        raise SetupRefusal(f"bundle extraction failed: {detail}")
    matches = sorted(prefix.glob("haskoki-*/lib/libhaskoki.so"))
    if len(matches) != 1:
        raise SetupRefusal("bundle layout unexpected")
    candidate = matches[0]
    if candidate.is_symlink() or not candidate.is_file():
        raise SetupRefusal("bundle module is not a regular file")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(prefix.resolve())
    except ValueError:
        raise SetupRefusal("bundle module escapes the prefix")
    module_path = str(resolved)
    try:
        bundle_sha = sha256_file(bundle_tar)
    except OSError:
        raise SetupRefusal("bundle file missing")
    leaf = matches[0].parent.parent.name
    if leaf.startswith("haskoki-") and len(leaf) > len("haskoki-"):
        version = leaf[len("haskoki-"):]
    else:
        version = "unknown"
    base = matches[0].parent.parent
    try:
        toolchain_sha = sha256_file(base / "toolchain-record.txt")
    except OSError:
        raise SetupRefusal("not an installed bundle")
    if not (base / "closure" / "review.txt").is_file():
        raise SetupRefusal("not an installed bundle")
    ctl = base / "bin" / "haskoki-ctl"
    if not ctl.is_file() or not os.access(ctl, os.X_OK):
        raise SetupRefusal("not an installed bundle")
    return module_path, bundle_sha, version, toolchain_sha, t0_ns


def module_provenance(module_path, artifact_image):
    real = os.path.realpath(module_path)
    if "dist-newstyle" in Path(real).parts:
        raise SetupRefusal("source-tree build path")
    if not os.path.isfile(real):
        raise SetupRefusal("module file missing")
    lib = os.path.dirname(real)
    base = os.path.dirname(lib)
    try:
        toolchain_sha = sha256_file(
            os.path.join(base, "toolchain-record.txt"))
    except OSError:
        raise SetupRefusal("not an installed bundle")
    if not os.path.isfile(
            os.path.join(base, "closure", "review.txt")):
        raise SetupRefusal("not an installed bundle")
    ctl = os.path.join(base, "bin", "haskoki-ctl")
    if not os.path.isfile(ctl) or not os.access(ctl, os.X_OK):
        raise SetupRefusal("not an installed bundle")
    leaf = os.path.basename(base)
    if leaf.startswith("haskoki-") and len(leaf) > len("haskoki-"):
        version = leaf[len("haskoki-"):]
    else:
        version = "unknown"
    try:
        start_hash = sha256_file(real)
    except OSError:
        raise SetupRefusal("module file missing")
    image_id = artifact_image or None
    kind = "image" if image_id else "bundle"
    artifact = {"kind": kind, "haskoki_version": version,
                "bundle_sha256": None, "image_id": image_id,
                "toolchain_record_sha256": toolchain_sha}
    return real, start_hash, artifact


