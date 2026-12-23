# ADR-12 — Process-lifetime RTS, provider-lifetime sessions

Status: Accepted

Source: the upstream Haskell PKCS#11 design archive, decisions-and-risks chapter (imported verbatim; the archive is not kept in git).

**Decision:** do not call `hs_exit` on each finalize; explicitly validate/pin library lifetime.

**Rejected:** treating PKCS#11 finalization as unloading all Haskell infrastructure.

**Consequence:** unsupported hosts/fork modes must be disclosed.

**Extended for 0.7.1:** the private OpenSSL library context and its providers also live until the process ends, and each `C_Initialize` reuses them. Host threads that used the context may exit after `C_Finalize`, and their OpenSSL thread cleanup needs it. Keys, digests and streams are still freed per instance.
