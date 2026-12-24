# Configuration

Haskoki reads one TOML file, the first of these:

1. the file that `HASKOKI_CONFIG` names;
2. `$XDG_CONFIG_HOME/haskoki/haskoki.toml`, which is
   `~/.config/haskoki/haskoki.toml` when the variable is not set;
3. `/etc/haskoki/haskoki.toml`.

Without any of them it serves one memory token with the defaults below;
`HASKOKI_CONFIG=/dev/null` asks for that token. A file that is there but wrong
is an error, and the next one is not tried. The second and the third are for
programs that do not get your environment, such as an agent or a service: a
link `~/.config/haskoki` to a directory of `haskoki-ctl token new` is enough.
A set-uid program only reads `/etc/haskoki/haskoki.toml`.

The file is read once, at `C_Initialize`; to change a loaded token use [live
control](live-control.md). A relative path in it counts from the directory of
the file, so a directory with the file and the store can be moved or mounted.

| Setting | Default | What it does |
|---|---|---|
| `schema_version` | 1 | Version of this format; only 1 exists. |
| `write_protected` | false | All tokens are write-protected: `CKF_WRITE_PROTECTED`, and changes to token objects, PINs or the token fail with `CKR_TOKEN_WRITE_PROTECTED`. |
| `pin_change_required` | false | After login only `C_SetPIN` works until the user PIN is changed, see [PIN states](live-control.md#limits-and-pin-states). |
| `protected_auth` | false | The tokens have their own PIN pad: `CKF_PROTECTED_AUTHENTICATION_PATH`, and `C_Login` with a NULL PIN succeeds. |
| `pin_tries` | 3 | Wrong PINs in a row before a PIN locks, up to 1000000; 0 never locks. |
| `refuse_example_pins` | false | `C_Initialize` fails instead of writing the example PINs (`1234`, `5678`) into a new SQLite store; `store migrate` refuses them too. |
| `storage.kind` | `"memory"` | `"memory"` is gone when the process ends; `"sqlite"` keeps token objects and PINs in a file. |
| `storage.path` | none | The SQLite file. Required with `"sqlite"`, refused with `"memory"`. Several processes can use one file. |
| `tokens.labels` | `["haskoki-demo"]` | One token per label, slot 0 first: 1 to 16 different ASCII labels of 1 to 32 characters. A SQLite store takes the label when it creates the token; later only `C_InitToken` changes it, and `config check` tells where the two differ. |
| `tokens.so_pins` | `["5678", ...]` | The SO PIN of each token, 4 to 32 ASCII characters. |
| `tokens.user_pins` | `["1234", ...]` | The user PIN of each token. A SQLite store takes the PINs when it creates the token; later changes here do nothing to it. |
| `tokens.token_ids` | `["1", "2", ...]` | Decimal identity of each token, which is also its serial number; the first stays `"1"`. The tokens of a SQLite store cannot be reordered or removed. |
| `limits.slots` | 16 | Most tokens; `C_Initialize` fails with more labels. |
| `limits.sessions` | 1024 | Most open sessions, then `CKR_SESSION_COUNT`. |
| `limits.objects` | 100000 | Most objects, then `CKR_DEVICE_MEMORY`. |
| `control.file` | none | File for [live control](live-control.md). It need not exist. The slots are then removable. |
| `trace.enabled` | false | Append a JSON line for what a return value does not tell: why `C_Initialize` failed, the cause of a `CKR_GENERAL_ERROR`, a mistake in the control file. Each line has the time and the process number. No PIN or key bytes. |
| `trace.path` | `"haskoki-{pid}.jsonl"` | That file. `HASKOKI_TRACE=FILE` turns the trace on and replaces the path. |
| `trace.queue_limit` | 4096 | Most lines kept until they are written, at least 8; more are dropped. |

A complete file, with two tokens that stay:

```toml
schema_version = 1
pin_tries = 10

[storage]
kind = "sqlite"
path = "/var/tmp/haskoki/token.sqlite"

[tokens]
labels = ["app", "backup"]
so_pins = ["12345678", "12345678"]
user_pins = ["1234", "2345"]

[limits]
sessions = 100

[control]
file = "/var/tmp/haskoki/live.toml"

[trace]
enabled = true
path = "/var/tmp/haskoki/trace.jsonl"
```

`haskoki-ctl token new` writes such a file for you, `config init` writes one
with the defaults, and `capabilities --config FILE` shows what it gives. An
unknown name or a wrong value is an error: `C_Initialize` answers
`CKR_GENERAL_ERROR` and prints the reason on stderr, as it does for a store that
does not open. `config check --config FILE` finds the same without a client: it
looks at the file and the store, and starts the module once. The file is UTF-8 and uses a small part of
TOML: sections, strings in `"double"` or `'single'` quotes, integers, booleans,
arrays of strings and comments. An array can go over several lines and end with
a comma. A setting or a section that is there twice is an error.

Not configurable: a template has at most 64 attributes of at most 4 MiB each,
and one call takes at most 16 MiB of input.

## No longer used

Files for 0.7 and 0.8 still load. These settings of theirs do nothing, and
`config check` lists them:

- `profile`, `interfaces`, `seed`
- `storage.busy_timeout_ms`, `storage.exclusive_provider_ownership`,
  `storage.allow_env_seams`
- `engine.kind`, `engine.allow_synthetic_fallback`,
  `engine.private_library_context`
- `limits.buffer_bytes`, `limits.transcript_bytes`,
  `limits.aggregate_payload_bytes`, `limits.attribute_entries`,
  `limits.attribute_depth`, `limits.jobs`, `limits.events`
- `trace.redact_secrets`
- `control.enabled`, `control.test_enabled`, `control.max_request_bytes`,
  `control.response_budget_bytes`
- `fixtures.set`, `fixtures.apply`
- all of `[async]`, `[scenario.async]` and `[sim]`

Two old values keep their effect: `profile = "restricted"` is now
`refuse_example_pins = true`, and `control.test_enabled = true` marks the slots
removable, as `control.file` does. A value that asked for something Haskoki
does not have, such as `trace.redact_secrets = false`, is an error as before.
