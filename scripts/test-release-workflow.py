#!/usr/bin/env python3
"""Focused release workflow contract, without a YAML package dependency."""
import ast
from fnmatch import fnmatchcase
from pathlib import Path
import re
import unittest

WORKFLOW = Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml"
QUALIFICATION = WORKFLOW.with_name("qualification.yml")


def section(text, name, indent):
    match = re.search(rf"^{' ' * indent}{re.escape(name)}:\s*\n", text, re.M)
    if not match:
        raise AssertionError(f"missing section: {name}")
    tail = text[match.end():]
    end = re.search(rf"^\S|^ {{1,{indent}}}\S", tail, re.M) if indent else re.search(r"^\S", tail, re.M)
    return tail[:end.start()] if end else tail


def field(text, name, indent):
    match = re.search(rf"^{' ' * indent}{re.escape(name)}: (.+)$", text, re.M)
    if not match:
        raise AssertionError(f"missing field: {name}")
    return match[1]


def triggered(text, event, ref=""):
    """Evaluate the event presence and simple push filters used here."""
    events = section(text, "on", 0)
    if not re.search(rf"^  {re.escape(event)}:", events, re.M):
        return False
    if event != "push":
        return True
    push = section(events, "push", 2)
    filters = dict(re.findall(r"^    (branches|tags): (.+)$", push, re.M))
    if not filters:
        return True
    kind, name = ref.removeprefix("refs/").split("/", 1)
    patterns = ast.literal_eval(filters.get({"heads": "branches", "tags": "tags"}[kind], "[]"))
    return any(fnmatchcase(name, pattern) for pattern in patterns)


def evaluate(expression, event, ref, mode, framework=""):
    expression = expression.removeprefix("${{ ").removesuffix(" }}")
    for name, value in [("github.event.inputs.framework_ref", framework),
                        ("github.event_name", event), ("github.ref", ref), ("inputs.mode", mode)]:
        expression = expression.replace(name, repr(value))
    expression = expression.replace("&&", " and ").replace("||", " or ")
    expression = re.sub(r"!(?!=)", "not ", expression).strip()
    tree = ast.parse(expression, mode="eval")
    allowed = (ast.Expression, ast.BoolOp, ast.UnaryOp, ast.Not, ast.And, ast.Or,
               ast.Compare, ast.Eq, ast.Constant, ast.Call, ast.Name, ast.Load)
    if any(not isinstance(node, allowed) for node in ast.walk(tree)):
        raise AssertionError("unsupported release expression")
    return eval(compile(tree, "workflow-expression", "eval"), {"__builtins__": {}},
                {"startsWith": lambda value, prefix: value.startswith(prefix),
                 "format": lambda pattern, value: pattern.format(value)})


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()
        self.jobs = section(self.text, "jobs", 0)
        self.publish = section(self.jobs, "publish", 2)

    def test_feature_branch_updates_start_one_run_per_workflow(self):
        for workflow in [WORKFLOW, WORKFLOW.with_name("hpc.yml")]:
            text = workflow.read_text()
            with self.subTest(workflow=workflow.name):
                self.assertTrue(triggered(text, "pull_request", "refs/pull/13/merge"))
                self.assertFalse(triggered(text, "push", "refs/heads/demo/v0.3.1.0"),
                                 "a PR update must not also start a branch-push run")

    def test_main_tags_and_manual_validation_remain_available(self):
        for workflow in [WORKFLOW, WORKFLOW.with_name("hpc.yml")]:
            text = workflow.read_text()
            for event, ref in [("push", "refs/heads/main"),
                               ("push", "refs/tags/v0.3.1.0"),
                               ("push", "refs/tags/checkpoint"),
                               ("workflow_dispatch", "refs/heads/demo/v0.3.1.0")]:
                with self.subTest(workflow=workflow.name, event=event, ref=ref):
                    self.assertTrue(triggered(text, event, ref))
        self.assertTrue(triggered(WORKFLOW.with_name("hpc.yml").read_text(), "schedule"))

    def test_build_dispatch_and_normal_ci_cannot_publish_or_cancel_releases(self):
        concurrency = section(self.text, "concurrency", 0)
        for event, ref, mode, want_release in [
            ("push", "refs/heads/main", "", False),
            ("pull_request", "refs/pull/11/merge", "", False),
            ("workflow_dispatch", "refs/heads/main", "build", False),
            ("workflow_dispatch", "refs/tags/v0.3.0.0", "build", False),
            ("workflow_dispatch", "refs/heads/main", "release", True),
            ("push", "refs/tags/v0.3.0.0", "", True),
        ]:
            with self.subTest(event=event, ref=ref, mode=mode):
                self.assertEqual(bool(evaluate(field(self.publish, "if", 4), event, ref, mode)), want_release)
                self.assertEqual(evaluate(field(concurrency, "group", 2), event, ref, mode),
                                 "haskoki-publication" if want_release else f"ci-{ref}")
                self.assertEqual(evaluate(field(concurrency, "cancel-in-progress", 2), event, ref, mode),
                                 not want_release)

    def test_publish_requires_all_existing_gates_and_preflight(self):
        needs = set(ast.literal_eval(re.sub(r"([a-z][a-z0-9-]*)", r"'\1'", field(self.publish, "needs", 4))))
        self.assertTrue({"release-request", "haskell", "bundle", "c-drivers", "pkcs11-fast", "demo-image"} <= needs)
        for job in ["haskell", "c-drivers", "bundle", "fetch-data"]:
            self.assertEqual(field(section(self.jobs, job, 2), "needs", 4), "release-request")

    def needs_of(self, job):
        raw = field(section(self.jobs, job, 2), "needs", 4)
        return ast.literal_eval(re.sub(r"([a-z][a-z0-9-]*)", r"'\1'", raw if raw.startswith("[") else f"[{raw}]"))

    def test_full_job_gates_exactly_the_nine_mandatory_producers(self):
        full = section(self.jobs, "full", 2)
        nine = ["release-request", "haskell", "haskell-usdt", "c-drivers", "bundle",
                "pkcs11-fast", "demo-image-build", "demo-image-shards", "demo-image"]
        self.assertEqual(sorted(self.needs_of("full")), sorted(nine))
        self.assertEqual(field(full, "if", 4), "always()")
        self.assertEqual(field(full, "permissions", 4), "{}")
        self.assertNotIn("uses:", full)
        self.assertNotIn("secrets.", full)
        for route, want in [(("pull_request", "refs/pull/1/merge"), "PR-full"),
                            (("push", "refs/heads/main"), "Main-full"),
                            (("push", "refs/tags/v0.7.0.0"), "Tag-full"),
                            (("workflow_dispatch", "refs/heads/main"), "Dispatch-full")]:
            with self.subTest(route=route):
                self.assertEqual(evaluate(field(full, "name", 4), *route, ""), want)
        self.assertIn("toJSON(needs)", full)
        self.assertIn('result != "success"', full)

    def test_informational_jobs_gate_neither_full_nor_publish(self):
        for job in ["fetch-data", "pkcs11-kat", "pkcs11-kat-merge", "pkcs11-fuzz"]:
            self.assertNotIn(job, self.needs_of("full"))
            self.assertNotIn(job, self.needs_of("publish"))
        self.assertNotIn("full", self.needs_of("full"))

    def test_publish_keeps_old_needs_and_adds_full(self):
        old = {"release-request", "haskell", "haskell-usdt", "bundle", "c-drivers", "pkcs11-fast", "demo-image"}
        self.assertEqual(set(self.needs_of("publish")), old | {"full"})
        self.assertIn("needs.demo-image.outputs.imageid", self.publish)

    def test_release_sha_input_is_optional_and_wired(self):
        dispatch = section(section(self.text, "on", 0), "workflow_dispatch", 2)
        sha = section(section(dispatch, "inputs", 4), "sha", 6)
        self.assertEqual(field(sha, "type", 8), "string")
        self.assertEqual(field(sha, "default", 8), '""')
        self.assertNotIn("required", sha)
        self.assertEqual(field(section(self.text, "env", 0), "RELEASE_SHA", 2), "${{ inputs.sha || '' }}")

    def test_demo_gate_always_runs_and_requires_build_and_all_shards(self):
        build = section(self.jobs, "demo-image-build", 2)
        shards = section(self.jobs, "demo-image-shards", 2)
        gate = section(self.jobs, "demo-image", 2)
        self.assertEqual(field(build, "needs", 4), "bundle")
        self.assertEqual(field(shards, "needs", 4), "demo-image-build")
        self.assertEqual(field(gate, "needs", 4), "[demo-image-build, demo-image-shards]")
        self.assertEqual(field(gate, "if", 4), "${{ always() }}")
        strategy = section(shards, "strategy", 4)
        self.assertEqual(field(strategy, "fail-fast", 6), "false")
        self.assertEqual(field(strategy, "max-parallel", 6), "3")
        self.assertEqual(field(section(strategy, "matrix", 6), "phase", 8),
                         "[contracts, full, compare]")
        self.assertIn("needs.demo-image-build.result", gate)
        self.assertIn("needs.demo-image-shards.result", gate)
        self.assertIn("demo-image-shards.py check-results", gate)
        self.assertIn("demo-image-shards.py gate", gate)
        self.assertLess(gate.index("check-results"), gate.index("actions/download-artifact"))
        self.assertLess(gate.index("demo-image-shards.py gate"), gate.index("cp candidate/demo-image.tar.gz"))
        self.assertNotIn("docker build", shards + gate)
        self.assertNotIn("docker save", shards + gate)
        self.assertIn("sh scripts/test-demo-image.sh build", build)
        self.assertIn('sh scripts/test-demo-image.sh "${{ matrix.phase }}"', shards)
        self.assertIn("demo-image-shards.py verify-archive", shards)
        self.assertLess(shards.index("verify-archive"), shards.index("docker load"))
        for artifact in ["demo-image-tested", "demo-image-runs"]:
            self.assertIn("name: " + artifact, gate)
        for output in ["imageid", "configid", "base_digest", "rust_digest"]:
            self.assertIn(output + ": ${{ steps.gate.outputs." + output + " }}", gate)

    def test_only_publication_job_has_write_permissions(self):
        self.assertEqual(field(section(self.text, "permissions", 0), "contents", 2), "read")
        for job in re.findall(r"(?m)^  ([a-z][a-z0-9-]*):", self.jobs):
            if job != "publish":
                self.assertNotRegex(section(self.jobs, job, 2), r"(?m)^\s+[a-z-]+: write$", "write outside publication")
        permissions = section(self.publish, "permissions", 4)
        self.assertEqual(field(permissions, "actions", 6), "read")
        for name in ["contents", "packages", "attestations", "id-token"]:
            self.assertEqual(field(permissions, name, 6), "write")

    def test_publisher_checks_draft_visibility_before_remote_writes(self):
        preflight = section(self.jobs, "release-request", 2)
        self.assertNotIn("publisher-preflight", preflight)
        steps = re.findall(r"(?ms)^      - name: ([^\n]+)\n(.*?)(?=^      - name:|\Z)", self.publish)
        self.assertIn("publisher-preflight", steps[1][1])
        self.assertNotIn("publisher-preflight", self.publish[:self.publish.index(steps[1][0])])
        for name in ["Create version tag on the checked source (never force)",
                     "Push exact tested version image when absent", "Stage draft release and verify all uploaded files"]:
            self.assertGreater([step[0] for step in steps].index(name), 1)

    def test_immutable_checkpoint_is_saved_and_verified_before_draft_writes(self):
        steps = dict(re.findall(r"(?ms)^      - name: ([^\n]+)\n(.*?)(?=^      - name:|\Z)", self.publish))
        names = list(steps)
        ordered = ["Require an anonymous digest pull and usable demo",
                   "Restore immutable same-run checkpoint when present",
                   "Finalize manifest with pushed digest", "Verify release signature (when signed)",
                   "Prepare original assets for immutable checkpoint",
                   "Save original assets once (same run and source)",
                   "Verify saved checkpoint before any draft writes",
                   "Stage draft release and verify all uploaded files",
                   "Publish latest only after versioned image and draft validation", "Publish verified draft"]
        self.assertEqual([names.index(name) for name in ordered], sorted(names.index(name) for name in ordered))
        saved = steps[ordered[5]]
        self.assertRegex(saved, r"uses: actions/upload-artifact@[0-9a-f]{40}")
        self.assertIn("name: release-assets-${{ github.run_id }}-${{ github.sha }}", saved)
        for setting in ["path: release-checkpoint/", "retention-days: 90", "overwrite: false", "if-no-files-found: error"]:
            self.assertIn(setting, saved)
        self.assertIn('REQUIRE_CHECKPOINT: "1"', steps[ordered[6]])
        self.assertIn("restore-checkpoint", steps[ordered[1]])
        self.assertNotIn("if:", steps[ordered[1]])
        for name in [ordered[2], *ordered[4:7]]:
            self.assertIn("if: env.RESTORED_CHECKPOINT != '1'", steps[name])

    def test_static_gates_wire_qualification_checks(self):
        haskell = section(self.jobs, "haskell", 2)
        match = re.search(r"(?ms)^      - name: Static gates \(build-free\)\n(.*?)(?=^      - name:|\Z)",
                          haskell)
        self.assertIsNotNone(match, "static gates step missing")
        static = match.group(1)
        self.assertIn("check-qualification-wiring", static)
        self.assertIn("python3 scripts/check-qualification-wiring.py --self-test", static)
        self.assertIn("python3 scripts/check-actions-pinned.py .github/workflows/qualification.yml", static)

    def test_qualification_lane_is_build_only_dispatch_or_schedule(self):
        text = QUALIFICATION.read_text()
        names = set(re.findall(r"(?m)^  ([a-z_]+):", section(text, "on", 0)))
        self.assertEqual(names, {"workflow_dispatch", "schedule"})
        schedule = section(section(text, "on", 0), "schedule", 2)
        self.assertTrue(1 <= len(re.findall(r"(?m)^\s*-\s*cron:", schedule)) <= 2)
        self.assertEqual(field(section(text, "permissions", 0), "contents", 2), "read")
        self.assertNotRegex(text, r"(?m):\s*write\b", "write permission in a build-only lane")
        for token in ["docker push", "gh release", "release-request.py", "publisher-preflight",
                      "attest-build-provenance", "packages:", "id-token:", "secrets."]:
            self.assertNotIn(token, text)
        jobs = section(text, "jobs", 0)
        job_names = re.findall(r"(?m)^  ([a-z][a-z0-9-]+):", jobs)
        self.assertTrue({"static-gates", "toolchain", "proxy-pair", "qualify"} <= set(job_names))
        for name in job_names:
            with self.subTest(job=name):
                self.assertNotIn("publish", name)
                self.assertNotIn("release", name)
                block = section(jobs, name, 2)
                self.assertIn("timeout-minutes:", block)
                self.assertIn("actions/upload-artifact@", block)
                self.assertIn("if: always()", block)

    def test_release_uses_qualified_checker_while_builds_can_override_it(self):
        expression = field(section(self.text, "env", 0), "FRAMEWORK_REF", 2)
        self.assertEqual(evaluate(expression, "workflow_dispatch", "refs/heads/main", "release", "topic"), "3d75c264569f195e2b90417dd8b792ffdac012a3")
        self.assertEqual(evaluate(expression, "workflow_dispatch", "refs/heads/main", "build", "topic"), "topic")
        self.assertEqual(evaluate(expression, "push", "refs/tags/v0.3.0.0", "", ""), "3d75c264569f195e2b90417dd8b792ffdac012a3")


if __name__ == "__main__":
    unittest.main(verbosity=2)
