#!/usr/bin/env python3
"""The demo image's two shell scripts, run on the host.

docker/haskoki-shell makes its session token with `haskoki-ctl token new`
and points HASKOKI_CONFIG at it; a stand-in for haskoki-ctl records what it
was asked. docker/haskoki-demo, the entrypoint, runs a first argument that
is a program and still refuses a word that is neither a program nor a
command.

STDLIB ONLY. Run: python3 scripts/test-shell-config.py
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SHELL = REPO / "docker" / "haskoki-shell"
ENTRY = REPO / "docker" / "haskoki-demo"

# token new --dir DIR: what the helper reads back from the real one.
CTL = """#!/bin/sh
[ "$1 $2 $3" = "token new --dir" ] && [ $# -eq 4 ] || exit 9
[ -z "$(ls -A "$4")" ] || exit 9
: > "$4/haskoki.toml"
printf "export HASKOKI_MODULE='/from/token/new.so'\\nexport HASKOKI_CONFIG='%s'\\n" \\
  "$4/haskoki.toml" > "$4/env.sh"
printf "export HASKOKI_USER_PIN='1234'\\n" >> "$4/env.sh"
echo "token made"
"""

PRINT = 'printf "%s\\n" "$HASKOKI_CONFIG" "$HASKOKI_MODULE" "$HASKOKI_USER_PIN" "$PWD"'


def run(script, args, **env):
    full = dict(os.environ, LANG="C.UTF-8", LC_ALL="C.UTF-8")
    for name in ("HASKOKI_CONFIG", "HASKOKI_MODULE", "HASKOKI_USER_PIN"):
        full.pop(name, None)
    full.update(env)
    return subprocess.run(["sh", str(script), *args], env=full, text=True,
                          capture_output=True, cwd=str(REPO))


class ShellTests(unittest.TestCase):
    def session(self, name, **env):
        with tempfile.TemporaryDirectory(prefix="shell-") as tmp:
            out = Path(tmp).resolve() / name
            out.mkdir()
            ctl = Path(tmp) / "haskoki-ctl"
            ctl.write_text(CTL)
            ctl.chmod(0o755)
            path = f"{tmp}:{os.environ['PATH']}"
            result = run(SHELL, ["sh", "-c", PRINT], PATH=path,
                         HASKOKI_DEMO_OUT=str(out), **env)
            self.assertEqual(result.returncode, 0, result.stderr)
            sessions = list(out.glob("session-*"))
            self.assertEqual(len(sessions), 1)
            # The command's output is its own: token new does not talk into it.
            return str(sessions[0]), result.stdout.splitlines()

    def test_token_new_makes_the_session_token(self):
        for name in ("plain", "caf\u00e9 and space"):
            session, lines = self.session(name)
            self.assertEqual(lines, [
                f"{session}/haskoki.toml",
                "/opt/haskoki/current/lib/libhaskoki.so", "1234", session])

    def test_a_module_of_the_caller_is_kept(self):
        _, lines = self.session("plain", HASKOKI_MODULE="/elsewhere/m.so")
        self.assertEqual(lines[1], "/elsewhere/m.so")

    def test_a_config_of_the_caller_makes_no_token(self):
        with tempfile.NamedTemporaryFile() as config:
            session, lines = self.session("plain",
                                          HASKOKI_CONFIG=config.name)
            self.assertEqual(lines[0], config.name)

    def test_entrypoint_runs_a_program(self):
        result = run(ENTRY, ["sh", "-c", 'echo "ran $1"; exit 7', "x", "--help"])
        self.assertEqual((result.returncode, result.stdout),
                         (7, "ran --help\n"), result.stderr)
        result = run(ENTRY, ["/bin/sh", "-c", "echo by-path"])
        self.assertEqual(result.stdout, "by-path\n", result.stderr)

    def test_entrypoint_still_refuses_other_words(self):
        result = run(ENTRY, ["frobnicate"])
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown argument: frobnicate", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
