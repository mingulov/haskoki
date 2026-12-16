# fx-checker: fixture checker for Task 2f hermetic-lane tests.

This is NOT the real pkcs11-check. It speaks the lane-facing CLI
subset (`doctor`, `test`) with deterministic outputs so the hermetic
wrapper, uv provisioning, provenance, and selection-comparison legs
run without a real bundle or vector data.
