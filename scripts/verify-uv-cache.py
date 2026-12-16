#!/usr/bin/env python3
"""Independent uv-cache rehash verifier (Task 2f hermetic lane).

Runs after every lane sync. Fails closed (exit 1 + ``REFUSE``) on any
deviation; the ONLY pass path is every installed dist bound to its
pinned archive. Checks:

1. every installed dist version == the lockfile version EXACTLY
   (git/path/editable deps: check SKIPPED per-source, skip RECORDED).
2. every installed file hash == its INSTALLED RECORD hash
   (post-install self-consistency, catches install-time corruption).
3. archive-to-expanded-content: the verifier RE-FETCHES the pinned
   raw archive by URL+hash (hash-verified fetch; a content cache may
   back it but every hit is re-hashed) and compares installed bytes
   against the archive RECORD under the EXACT installation allowance
   (below). NO other transformation is allowed.
4. consumption coverage is test-qualification (strace legs in
   TestUvCache), not this script.

Selected-wheel mapping: the installed dist's direct_url.json
archive_info.hash (when present) selects the wheel; ELSE every
lockfile-listed wheel for the dist is tried (tag-prefiltered,
conservatively: a wrongly-excluded wheel would false-refuse, a
wrongly-included one only costs a download) and EXACTLY ONE may
content-match (ambiguity refuses unless the matches are
byte-identical for every installed file, in which case selection is
immaterial and all hashes are recorded).

Installation allowance (EXACT -- anything else refuses):
  installed set == archive RECORD set (resolved through schemes:
  purelib/platlib -> site-packages, scripts -> bin with the shebang
  transform, <dist>.dist-info/* in place) PLUS:
  - __pycache__/*.pyc (excluded everywhere),
  - *.dist-info/{INSTALLER (bytes b"uv"), REQUESTED (empty),
    direct_url.json (parsed + asserted), uv_cache.json (direct
    installs only, shape-asserted), uv_build.json (editable only,
    skipped dists)},
  - console-script wrappers in bin/ for entry points DECLARED in the
    archive entry_points.txt (name + module + attr cross-checked,
    shebang == the recorded interpreter),
  - venv-mode shims _virtualenv.py/_virtualenv.pth (exact bytes),
  - top-level *.pth covered by a dist RECORD (verified like any
    member; content normalized in the digest).
  Archived scripts whose first line is EXACTLY b"#!python\\n" install
  with the interpreter path substituted (transform-then-compare);
  ANY other first-line difference refuses.
  Unsupported schemes (<dist>.data/{headers,data}) refuse loudly.

Normalized digest (--print-normalized-digest, only after a PASS):
shebang/wrapper interpreter paths, .pth project/venv paths, and
direct_url file URLs are placeholdered; uv_cache.json timestamps are
dropped; __pycache__ excluded; the RECORD is RECOMPUTED from
normalized paths + normalized bytes (entries sorted) and the digest
covers the CANONICAL form, never installed RECORD bytes.

Usage:
  verify-uv-cache.py --project DIR --env VENV --fetch-dir DIR
      [--lock PATH] [--interpreter PATH] [--print-normalized-digest]
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import platform
import re
import sys
import urllib.request
import zipfile

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover (py<3.11 refuses)
    tomllib = None

REFUSE_PREFIX = "verify-uv-cache: REFUSE"

# Exact bytes of uv 0.12.23's venv shims (re-freeze on uv upgrade).
VIRTUALENV_PY_SHA256 = (
    "cfb3db86aaa53bb62b5ff764970bec2d71c9228590a0ebec57f6ec926cc0bf1a")
VIRTUALENV_PTH_BYTES = b"import _virtualenv"

FOREIGN_INTERPRETERS = ("pp", "ip", "gp", "jy", "pyston")
FOREIGN_PLATFORMS = ("win32", "win_amd64", "win_arm64", "macosx")


class Refuse(Exception):
    """Fail-closed refusal with a frozen reason string."""


def norm_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def b64_nopad(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_record_text(text):
    """RECORD csv -> {path: (hash or None, size or None)}."""
    entries = {}
    reader = csv.reader(text.splitlines())
    for row in reader:
        if not row or not row[0]:
            continue
        if len(row) != 3:
            raise Refuse("malformed RECORD row %r" % (row,))
        entries[row[0]] = (row[1] or None, row[2] or None)
    return entries


def load_lock(path):
    if tomllib is None:
        raise Refuse("tomllib unavailable (need python>=3.11)")
    with open(path, "rb") as handle:
        doc = tomllib.load(handle)
    packages = {}
    for entry in doc.get("package", []):
        name = norm_name(entry["name"])
        source = entry.get("source", {})
        if "registry" in source:
            wheels = []
            for wheel in entry.get("wheels", []):
                wheels.append({"url": wheel["url"],
                               "hash": wheel["hash"]})
            packages[name] = {"name": entry["name"],
                              "version": entry["version"],
                              "kind": "registry", "wheels": wheels,
                              "sdist": entry.get("sdist")}
        elif "editable" in source:
            packages[name] = {"name": entry["name"],
                              "version": entry.get("version"),
                              "kind": "editable",
                              "source": dict(source)}
        else:
            packages[name] = {"name": entry["name"],
                              "version": entry.get("version"),
                              "kind": "other",
                              "source": dict(source)}
    return packages


def parse_wheel_filename(filename):
    """(py_tags, abi_tags, plat_tags) from a .whl basename."""
    if not filename.endswith(".whl"):
        raise Refuse("not a wheel filename %r" % filename)
    parts = filename[:-len(".whl")].split("-")
    if len(parts) < 5:
        raise Refuse("malformed wheel filename %r" % filename)
    return parts[-3].split("."), parts[-2].split("."), \
        parts[-1].split(".")


def wheel_plausible(filename, major, minor):
    """Conservative tag prefilter (may include extras, must include
    the true wheel; foreign interpreter families + win/mac excluded
    -- uv on CPython never installs those)."""
    try:
        pys, abis, plats = parse_wheel_filename(filename)
    except Refuse:
        return False
    for alt in pys:
        for foreign in FOREIGN_INTERPRETERS:
            if alt == foreign or alt.startswith(foreign):
                return False
    for alt in abis:
        for foreign in FOREIGN_INTERPRETERS:
            if alt == foreign or alt.startswith(foreign):
                return False
    for alt in plats:
        lowered = alt.lower()
        for foreign in FOREIGN_PLATFORMS:
            if foreign in lowered:
                return False
    py_ok = {"cp%d%d" % (major, minor), "cp%d" % major,
             "py%d%d" % (major, minor), "py%d" % major, "py2.py3"}
    py_ok.update("cp%d%d" % (major, x) for x in range(minor + 1))
    if not any(alt in py_ok for alt in pys):
        # abi3-style back-compat already covered above; anything else
        # (e.g. a newer cp) cannot run here.
        return False
    return True


def fetch_pinned(url, expected_hex, fetch_dir):
    """Hash-verified fetch into the content cache (hits re-hashed;
    a poisoned hit re-downloads once, then refuses)."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_hex):
        raise Refuse("malformed pinned hash for %s" % url)
    if not (url.startswith("https://") or url.startswith("http://")
            or url.startswith("file://")):
        raise Refuse("refusing non-pinned-scheme fetch %s" % url)
    dest = os.path.join(fetch_dir, expected_hex)
    if os.path.exists(dest):
        if sha256_hex(dest) == expected_hex:
            return dest
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            body = response.read()
    except Exception as exc:
        raise Refuse("fetch failed for %s: %s" % (url, exc))
    if hashlib.sha256(body).hexdigest() != expected_hex:
        raise Refuse("fetched bytes mismatch pinned hash for %s"
                     % url)
    tmp = dest + ".tmp-%d" % os.getpid()
    with open(tmp, "wb") as handle:
        handle.write(body)
    os.replace(tmp, dest)
    return dest


def resolve_recorded(site_packages, prefix, entry):
    """RECORD path -> absolute path (normpath join; venv ../../../bin
    and target bin/ forms both resolve; containment enforced)."""
    if os.path.isabs(entry):
        raise Refuse("absolute RECORD path %r" % entry)
    full = os.path.normpath(os.path.join(site_packages, entry))
    if not (full == prefix or full.startswith(prefix + os.sep)):
        raise Refuse("RECORD path escapes install root %r" % entry)
    return full


def hash_record_entry(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return "sha256=" + b64_nopad(digest.digest())


class Verifier:
    def __init__(self, project, env, fetch_dir, lock_path=None,
                 interpreter=None):
        self.project = os.path.abspath(project)
        self.env_root = os.path.abspath(env)
        self.fetch_dir = os.path.abspath(fetch_dir)
        os.makedirs(self.fetch_dir, exist_ok=True)
        self.lock_path = (os.path.abspath(lock_path) if lock_path
                          else os.path.join(self.project, "uv.lock"))
        if not os.path.isfile(self.lock_path):
            raise Refuse("lockfile missing %s" % self.lock_path)
        self.lock = load_lock(self.lock_path)
        self.lock_digest = sha256_hex(self.lock_path)
        # Env layout: venv (lib/python*/site-packages, exactly one)
        # or --target dir (dist-info at top).
        cands = []
        lib = os.path.join(self.env_root, "lib")
        if os.path.isdir(lib):
            for entry in sorted(os.listdir(lib)):
                site = os.path.join(lib, entry, "site-packages")
                if os.path.isdir(site):
                    cands.append(site)
        if len(cands) == 1:
            self.mode = "venv"
            self.site = cands[0]
            self.prefix = self.env_root
        elif not cands and any(
                name.endswith(".dist-info")
                for name in os.listdir(self.env_root)):
            self.mode = "target"
            self.site = self.env_root
            self.prefix = self.env_root
        else:
            raise Refuse("env layout ambiguous (%d site-packages)"
                         % len(cands))
        self.bin_dir = os.path.join(self.prefix, "bin")
        # Install interpreter: pyvenv.cfg in venv mode, else the
        # explicit --interpreter (target installs declare nothing).
        self.interpreter = None
        cfg = os.path.join(self.env_root, "pyvenv.cfg")
        if self.mode == "venv" and os.path.isfile(cfg):
            for line in open(cfg, encoding="utf-8").read().splitlines():
                if line.startswith("version"):
                    ver = line.partition("=")[2].strip()
                    self.interpreter_version = tuple(
                        int(part) for part in ver.split(".")[:2])
                    break
            else:
                raise Refuse("pyvenv.cfg lacks version")
            for name in ("bin/python", "bin/python3"):
                cand = os.path.join(self.env_root, name)
                if os.path.exists(cand):
                    self.interpreter = cand
                    break
            if self.interpreter is None:
                raise Refuse("venv interpreter missing")
        else:
            if interpreter is None:
                raise Refuse("target env needs --interpreter")
            if not os.path.exists(interpreter):
                raise Refuse("interpreter missing %s" % interpreter)
            self.interpreter = os.path.abspath(interpreter)
            import subprocess
            proc = subprocess.run(
                [self.interpreter, "-c",
                 "import sys; print('%d.%d' % sys.version_info[:2])"],
                capture_output=True, text=True)
            if proc.returncode != 0:
                raise Refuse("interpreter unusable %s" % interpreter)
            major, _, minor = proc.stdout.strip().partition(".")
            self.interpreter_version = (int(major), int(minor))
        self.report = []
        self.verified_files = {}
        self.selected = {}

    # -- installed dists ------------------------------------------------
    def installed_dists(self):
        dists = []
        for name in sorted(os.listdir(self.site)):
            if not name.endswith(".dist-info"):
                continue
            stem = name[:-len(".dist-info")]
            dist_name, _, version = stem.rpartition("-")
            if not dist_name or not version:
                raise Refuse("malformed dist-info name %r" % name)
            dist_dir = os.path.join(self.site, name)
            metadata = os.path.join(dist_dir, "METADATA")
            if not os.path.isfile(metadata):
                raise Refuse("dist %s lacks METADATA" % name)
            meta_version = None
            for line in open(metadata, encoding="utf-8",
                             errors="replace").read().splitlines():
                if line.startswith("Version: "):
                    meta_version = line[len("Version: "):].strip()
                    break
                if not line.strip():
                    break
            if meta_version != version:
                raise Refuse("dist %s METADATA/dirname version skew "
                             "(%r vs %r)" % (name, meta_version,
                                             version))
            dists.append({"dir": dist_dir, "info": name,
                          "name": dist_name,
                          "norm": norm_name(dist_name),
                          "version": version})
        return dists

    # -- check 2: RECORD self-consistency ----------------------------------
    def check_record(self, dist):
        record_path = os.path.join(dist["dir"], "RECORD")
        if not os.path.isfile(record_path):
            raise Refuse("dist %s lacks RECORD" % dist["info"])
        with open(record_path, "r", encoding="utf-8",
                  newline="") as handle:
            entries = parse_record_text(handle.read())
        resolved = {}
        for entry, (wanted_hash, wanted_size) in entries.items():
            full = resolve_recorded(self.site, self.prefix, entry)
            if entry == "%s/RECORD" % dist["info"]:
                if wanted_hash is not None:
                    raise Refuse("dist %s RECORD self-hash present"
                                 % dist["info"])
                resolved[entry] = full
                continue
            if wanted_hash is None:
                raise Refuse("dist %s hashless entry %r"
                             % (dist["info"], entry))
            if not os.path.isfile(full) or os.path.islink(full):
                raise Refuse("dist %s entry missing/not-regular %r"
                             % (dist["info"], entry))
            if hash_record_entry(full) != wanted_hash:
                raise Refuse("dist %s entry hash mismatch %r"
                             % (dist["info"], entry))
            if wanted_size is not None and \
                    str(os.path.getsize(full)) != wanted_size:
                raise Refuse("dist %s entry size mismatch %r"
                             % (dist["info"], entry))
            resolved[entry] = full
        dist["record"] = entries
        dist["resolved"] = resolved
        return resolved

    # -- check 3: archive binding ------------------------------------------
    def candidate_wheels(self, dist, locked):
        direct_path = os.path.join(dist["dir"], "direct_url.json")
        direct_hash = None
        if os.path.isfile(direct_path):
            try:
                direct = json.load(open(direct_path, encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                raise Refuse("dist %s bad direct_url.json (%s)"
                             % (dist["info"], exc))
            if not isinstance(direct, dict) or "url" not in direct:
                raise Refuse("dist %s direct_url.json lacks url"
                             % dist["info"])
            if not isinstance(direct["url"], str) or not (
                    direct["url"].startswith("file://")
                    or direct["url"].startswith("https://")
                    or direct["url"].startswith("http://")):
                raise Refuse("dist %s direct_url.json bad url"
                             % dist["info"])
            if direct.get("dir_info", {}).get("editable"):
                raise Refuse("dist %s registry dist marked editable"
                             % dist["info"])
            info = direct.get("archive_info", {})
            if isinstance(info, dict) and "hash" in info:
                direct_hash = info["hash"]
                if direct_hash.startswith("sha256:"):
                    direct_hash = direct_hash[len("sha256:"):]
        wheels = locked["wheels"]
        if direct_hash is not None:
            for wheel in wheels:
                digest = wheel["hash"]
                if digest.startswith("sha256:"):
                    digest = digest[len("sha256:"):]
                if digest == direct_hash:
                    return [wheel]
            raise Refuse("dist %s direct hash selects no lockfile "
                         "wheel" % dist["info"])
        major, minor = self.interpreter_version
        cands = [wheel for wheel in wheels
                 if wheel_plausible(
                     wheel["url"].rsplit("/", 1)[1], major, minor)]
        if not cands:
            raise Refuse("dist %s has no plausible lockfile wheel"
                         % dist["info"])
        return cands

    def fetch_wheel(self, dist, wheel):
        digest = wheel["hash"]
        if digest.startswith("sha256:"):
            digest = digest[len("sha256:"):]
        try:
            path = fetch_pinned(wheel["url"], digest, self.fetch_dir)
        except Refuse as exc:
            raise Refuse("dist %s %s" % (dist["info"], exc))
        return path, digest

    @staticmethod
    def parse_entry_points(text):
        declared = {}
        section = None
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if section in ("console_scripts", "gui_scripts") and \
                    "=" in line and not line.startswith("#"):
                name, _, target = line.partition("=")
                declared[name.strip()] = target.strip()
        return declared

    def expectation(self, dist, archive_path):
        """Expected installed {abspath: bytes} + wrapper names from
        the archive RECORD (raises _Mismatch, never Refuse, on a
        content difference so selection can try the next wheel)."""
        with zipfile.ZipFile(archive_path) as zf:
            names = set(zf.namelist())
            infos = sorted({member.split("/")[0] for member in names
                            if member.endswith(".dist-info/RECORD")})
            if len(infos) != 1:
                raise _Mismatch("archive dist-info ambiguous")
            archive_info = infos[0]
            record_name = "%s/RECORD" % archive_info
            entries = parse_record_text(
                zf.read(record_name).decode("utf-8"))
            declared = {}
            entry_points_name = "%s/entry_points.txt" % archive_info
            if entry_points_name in names:
                declared = self.parse_entry_points(
                    zf.read(entry_points_name).decode("utf-8"))
            expected = {}
            data_prefix = archive_info[:-len(".dist-info")]
            for arcpath, (want_hash, _size) in entries.items():
                if arcpath == record_name:
                    continue
                if arcpath not in names:
                    raise _Mismatch("archive member missing %r"
                                    % arcpath)
                raw = zf.read(arcpath)
                if want_hash is not None:
                    got = "sha256=" + b64_nopad(
                        hashlib.sha256(raw).digest())
                    if got != want_hash:
                        raise _Mismatch(
                            "archive member hash mismatch %r"
                            % arcpath)
                if arcpath.startswith(archive_info + "/"):
                    # Re-rooted at the INSTALLED info dir (names may
                    # differ by normalization; bytes are compared).
                    expected[os.path.join(
                        self.site, dist["info"],
                        arcpath[len(archive_info) + 1:])] = raw
                elif arcpath.startswith(data_prefix + ".data/"):
                    scheme, _, rest = arcpath[
                        len(data_prefix) + len(".data/"):].partition(
                            "/")
                    if scheme in ("purelib", "platlib"):
                        expected[os.path.join(self.site, rest)] = raw
                    elif scheme == "scripts":
                        installed = os.path.join(self.bin_dir, rest)
                        if raw.startswith(b"#!python\n"):
                            raw = ("#!%s\n" % self.interpreter).encode(
                                "ascii") + raw[len(b"#!python\n"):]
                        expected[installed] = raw
                    else:
                        raise Refuse(
                            "dist %s unsupported scheme %r"
                            % (dist["info"], scheme))
                else:
                    expected[os.path.join(self.site, arcpath)] = raw
        return expected, declared

    def check_dist_content(self, dist, expected, declared):
        """Installed bytes vs the archive expectation under the EXACT
        allowance. Raises _Mismatch (try next wheel) or Refuse (the
        allowance itself is violated -- no other wheel can fix it)."""
        resolved = dist["resolved"]
        record_paths = {path for entry, path in resolved.items()
                        if entry != "%s/RECORD" % dist["info"]}
        expected_paths = set(expected)
        # Installed extras beyond the archive: the EXACT allowance.
        for path in sorted(record_paths - expected_paths):
            rel = os.path.relpath(path, self.site)
            top = rel.split(os.sep)[0]
            if top == dist["info"]:
                leaf = os.path.basename(path)
                body = open(path, "rb").read()
                if leaf == "INSTALLER":
                    if body != b"uv":
                        raise Refuse("dist %s INSTALLER altered"
                                     % dist["info"])
                elif leaf == "REQUESTED":
                    if body != b"":
                        raise Refuse("dist %s REQUESTED altered"
                                     % dist["info"])
                elif leaf == "direct_url.json":
                    try:
                        direct = json.loads(body.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        raise Refuse(
                            "dist %s bad direct_url.json"
                            % dist["info"])
                    if not isinstance(direct, dict) or \
                            "url" not in direct:
                        raise Refuse(
                            "dist %s direct_url.json lacks url"
                            % dist["info"])
                elif leaf == "uv_cache.json":
                    try:
                        cached = json.loads(body.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        raise Refuse(
                            "dist %s bad uv_cache.json"
                            % dist["info"])
                    if not isinstance(cached, dict) or \
                            "timestamp" not in cached:
                        raise Refuse(
                            "dist %s uv_cache.json shape drift"
                            % dist["info"])
                else:
                    raise _Mismatch("dist %s unexpected member %r"
                                    % (dist["info"], rel))
            elif path.startswith(self.bin_dir + os.sep):
                name = os.path.basename(path)
                if name not in declared:
                    raise _Mismatch(
                        "dist %s undeclared wrapper %r"
                        % (dist["info"], name))
                target = declared[name]
                module, _, attr = target.partition(":")
                module = module.strip()
                leaf = attr.strip().split(".")[0]
                body = open(path, "rb").read()
                first, _, _ = body.partition(b"\n")
                if first != ("#!%s" % self.interpreter).encode():
                    raise _Mismatch(
                        "dist %s wrapper %r shebang drift"
                        % (dist["info"], name))
                if ("from %s import" % module).encode() not in body \
                        or leaf.encode() not in body:
                    raise _Mismatch(
                        "dist %s wrapper %r target drift"
                        % (dist["info"], name))
            else:
                raise _Mismatch("dist %s unexpected member %r"
                                % (dist["info"], rel))
        for path in sorted(expected_paths - record_paths):
            raise _Mismatch("dist %s installed member missing %r"
                            % (dist["info"], os.path.relpath(
                                path, self.prefix)))
        for path in sorted(expected_paths & record_paths):
            if open(path, "rb").read() != expected[path]:
                raise _Mismatch("dist %s member bytes differ %r"
                                % (dist["info"], os.path.relpath(
                                    path, self.prefix)))

    def verify_registry_dist(self, dist, locked):
        if not locked["wheels"]:
            raise Refuse("dist %s lockfile lists no wheels"
                         % dist["info"])
        candidates = self.candidate_wheels(dist, locked)
        matches = []
        failures = []
        for wheel in candidates:
            archive, digest = self.fetch_wheel(dist, wheel)
            try:
                expected, declared = self.expectation(dist, archive)
            except _Mismatch as exc:
                failures.append(str(exc))
                continue
            try:
                self.check_dist_content(dist, expected, declared)
            except _Mismatch as exc:
                failures.append(str(exc))
                continue
            matches.append((digest, expected))
        if not matches:
            raise Refuse("dist %s matches no lockfile wheel (%s)"
                         % (dist["info"],
                            "; ".join(failures[:3]) or "no detail"))
        first = matches[0][1]
        if any(exp != first for _, exp in matches[1:]):
            raise Refuse("dist %s ambiguous wheel selection (%d)"
                         % (dist["info"], len(matches)))
        digests = sorted(digest for digest, _ in matches)
        self.selected[dist["norm"]] = digests
        for path in first:
            self.verified_files[path] = first[path]
        for path in dist["resolved"].values():
            if path not in self.verified_files \
                    and os.path.isfile(path):
                self.verified_files[path] = open(path, "rb").read()
        return digests

    # -- stray sweep ------------------------------------------------------
    def sweep_strays(self, dists):
        covered = set()
        for dist in dists:
            covered.update(dist["resolved"].values())
        for base, dirs, files in os.walk(self.site):
            dirs[:] = [entry for entry in dirs
                       if entry != "__pycache__"]
            for name in files:
                full = os.path.join(base, name)
                if full in covered:
                    continue
                if base == self.site and name == "_virtualenv.py":
                    if self.mode != "venv":
                        raise Refuse("target env has venv shim")
                    if sha256_hex(full) != VIRTUALENV_PY_SHA256:
                        raise Refuse("venv shim bytes drifted")
                    self.verified_files[full] = open(
                        full, "rb").read()
                    continue
                if base == self.site and name == "_virtualenv.pth":
                    if self.mode != "venv":
                        raise Refuse("target env has venv shim")
                    if open(full, "rb").read() != VIRTUALENV_PTH_BYTES:
                        raise Refuse("venv shim bytes drifted")
                    self.verified_files[full] = open(
                        full, "rb").read()
                    continue
                if base == self.site and name == ".lock":
                    if self.mode != "target":
                        raise Refuse("venv env has target lockfile")
                    if open(full, "rb").read() != b"":
                        raise Refuse("target lockfile non-empty")
                    self.verified_files[full] = b""
                    continue
                raise Refuse("unattributed installed file %r"
                             % os.path.relpath(full, self.site))

    # -- driver --------------------------------------------------------------
    def run(self):
        dists = self.installed_dists()
        if not dists:
            raise Refuse("env has no installed dists")
        verified = 0
        skipped = 0
        for dist in dists:
            locked = self.lock.get(dist["norm"])
            if locked is None:
                raise Refuse("installed dist %s unpinned in lock"
                             % dist["info"])
            if locked["kind"] != "registry":
                self.report.append("skip %s %s-source"
                                   % (locked["name"], locked["kind"]))
                skipped += 1
                self.check_record(dist)
                for path in dist["resolved"].values():
                    if path.endswith("%s/RECORD" % dist["info"]):
                        continue
                    if os.path.isfile(path):
                        self.verified_files[path] = open(
                            path, "rb").read()
                continue
            if dist["version"] != locked["version"]:
                raise Refuse(
                    "dist %s version %s != lockfile %s"
                    % (dist["info"], dist["version"],
                       locked["version"]))
            self.check_record(dist)
            digests = self.verify_registry_dist(dist, locked)
            for digest in digests:
                self.report.append("ok %s %s wheel %s"
                                   % (locked["name"],
                                      locked["version"], digest))
            verified += 1
        installed_norms = {dist["norm"] for dist in dists}
        for norm, locked in sorted(self.lock.items()):
            if norm not in installed_norms \
                    and locked["kind"] == "registry":
                self.report.append("absent %s %s"
                                   % (locked["name"],
                                      locked["version"]))
        self.sweep_strays(dists)
        return verified, skipped

    # -- normalized digest ----------------------------------------------------
    def normalized_digest(self):
        items = []
        for path in sorted(self.verified_files):
            if "/__pycache__/" in path or \
                    os.path.basename(path).endswith((".pyc", ".pyo")):
                continue
            if os.path.basename(path) == "RECORD":
                # Never the installed RECORD bytes: the canonical
                # items below ARE the recomputed RECORD.
                continue
            if path.startswith(self.site + os.sep):
                logical = "lib/" + os.path.relpath(path, self.site)
            elif path.startswith(self.bin_dir + os.sep):
                logical = "bin/" + os.path.relpath(path,
                                                   self.bin_dir)
            else:
                raise Refuse("digest: file outside site+bin %r"
                             % path)
            body = self.verified_files[path]
            body = body.replace(self.interpreter.encode(),
                                b"<interpreter>")
            body = body.replace(self.env_root.encode(), b"<env>")
            body = body.replace(self.project.encode(), b"<project>")
            leaf = os.path.basename(path)
            if leaf == "direct_url.json":
                try:
                    doc = json.loads(body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    raise Refuse("digest: bad direct_url.json")
                doc["url"] = "<url>"
                body = json.dumps(doc, sort_keys=True).encode()
            elif leaf == "uv_cache.json":
                try:
                    doc = json.loads(body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    raise Refuse("digest: bad uv_cache.json")
                # Volatile mtimes dropped; the rest is deterministic.
                doc["timestamp"] = {}
                doc["directories"] = {}
                body = json.dumps(doc, sort_keys=True).encode()
            items.append("%s,sha256=%s,%d"
                         % (logical, b64_nopad(
                             hashlib.sha256(body).digest()),
                             len(body)))
        canonical = "\n".join(items) + "\n"
        return hashlib.sha256(canonical.encode()).hexdigest()


class _Mismatch(Exception):
    """A single wheel candidate does not explain the install."""


def main(argv):
    parser = argparse.ArgumentParser(prog="verify-uv-cache.py")
    parser.add_argument("--project", required=True)
    parser.add_argument("--env", required=True)
    parser.add_argument("--fetch-dir", required=True)
    parser.add_argument("--lock", default=None)
    parser.add_argument("--interpreter", default=None)
    parser.add_argument("--print-normalized-digest",
                        action="store_true")
    args = parser.parse_args(argv)
    try:
        verifier = Verifier(args.project, args.env,
                            args.fetch_dir, args.lock,
                            args.interpreter)
    except Refuse as exc:
        print("%s %s" % (REFUSE_PREFIX, exc))
        return 1
    print("verify-uv-cache: project %s" % verifier.project)
    print("verify-uv-cache: lock %s" % verifier.lock_digest)
    try:
        verified, skipped = verifier.run()
    except Refuse as exc:
        print("%s %s" % (REFUSE_PREFIX, exc))
        return 1
    for line in verifier.report:
        print(line)
    print("verify-uv-cache: PASS %d verified, %d skipped"
          % (verified, skipped))
    if args.print_normalized_digest:
        try:
            digest = verifier.normalized_digest()
        except Refuse as exc:
            print("%s %s" % (REFUSE_PREFIX, exc))
            return 1
        print("normalized-digest: %s" % digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
