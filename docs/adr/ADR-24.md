# ADR-24 — No planner/C join register

Status: Accepted

**Decision:** the register of ADR-18, `spec/function-contracts.json`, and
its generator are removed. `docs/coverage.md` says in one sentence that
every function of the C tables is served.

**Rejected:** correcting the register. It called served functions such as
`C_FindObjectsInit` and `C_GenerateKey` unsupported because of the layer
that handles them, and nothing a user sees depended on it.

**Consequence:** the function list comes from `spec/abi-inventory.json`,
which is generated from the header.

**Wrong if:** a function of the tables is refused again; then
`docs/coverage.md` has to name it.
