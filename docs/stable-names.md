# What stays stable

Scripts, CI jobs and clients can rely on the names below from 0.9.0.0 on.
Releases after 0.9 update dependencies. New names and new fields may still
come; the ones here are not renamed, removed or given another meaning.

## Stays

- **The module**: PKCS#11 2.40, 3.0, 3.1 and 3.2 through the standard `C_*`
  functions.
- **Settings**: the keys of the [configuration file](configuration.md),
  including what the old ones listed there still do.
- **Control file**: its keys and sections ([live control](live-control.md)).
- **Variables**: `HASKOKI_CONFIG`, `HASKOKI_TRACE`, `HASKOKI_CALLS`, `HASKOKI_CALL_LOG` (read by the module);
  `HASKOKI_MODULE`, `HASKOKI_USER_PIN`, `HASKOKI_SO_PIN` (written by
  `token new`).
- **Places** where the configuration is looked for
  ([configuration](configuration.md)).
- **Commands and options** of `haskoki-ctl` (`haskoki-ctl help`,
  `COMMAND --help`).
- **Exit codes** of `haskoki-ctl`: 0 done, 1 refused, 2 wrong arguments,
  130 interrupted (`store check`, `store migrate`).
- **The token directory** of `token new`: `haskoki.toml`, `token.sqlite`,
  `env.sh`, `token.env`, `haskoki.module`, `openssl.cnf`; the default label and
  PINs, and the labels and IDs of the keys of `--seed-keys`.
- **Fields** of the `--json` outputs and of the trace lines, and the names of
  the USDT probes and their arguments ([usdt.md](usdt.md)).
- **Downloads**: `haskoki-VERSION-linux-x86_64.tar.gz`,
  `haskoki-VERSION-linux-aarch64.tar.gz` and `SHA256SUMS`; in the archive,
  `haskoki-VERSION/bin/haskoki-ctl` and `haskoki-VERSION/lib/libhaskoki.so`.
- **Image**: `ghcr.io/mingulov/haskoki-demo`, the tags `latest`, `vX.Y` and
  `vX.Y.Z.W`, `/opt/haskoki/current` in it, its commands and their exit codes
  (0, 1, 2).
- **The setup action** and its inputs `version` and `labels`
  ([a test token in CI](use-in-ci.md)).
- **Stores**: a store of an older version opens, or `haskoki-ctl store migrate`
  brings it to this one. Its keys stay.

## Does not stay

- Text output for people, and the wording of messages and help. Scripts should
  use `--json` and exit codes.
- The `haskoki_*` and `hsk_*` functions that the module also exports. They are
  its insides.
- The tables and columns inside the store file.
- A store made by a newer version need not open in an older one. The module and
  `haskoki-ctl` say why.

This is a test token: no promise here is about the safety of what you put in
it.
