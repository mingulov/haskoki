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
| `experimental_mechanisms` | true | Serve the enabled experimental mechanisms (proposed PKCS #11 v3.3, see the [client guide](clients.md#experimental-mechanisms-proposed-for-pkcs-11-v33)). `false` hides them from discovery and refuses them with `CKR_MECHANISM_INVALID`. |
| `usdt` | false | The [USDT probes](usdt.md) fire, for crau-agent, bpftrace or gdb. They are in every build. |
| `pin_change_required` | false | After login only `C_SetPIN` works until the user PIN is changed, see [PIN states](live-control.md#limits-and-pin-states). |
| `protected_auth` | false | The tokens have their own PIN pad: `CKF_PROTECTED_AUTHENTICATION_PATH`, and `C_Login` with a NULL PIN succeeds. |
| `pin_tries` | 3 | Wrong PINs in a row before a PIN locks, up to 1000000; 0 never locks. |
| `refuse_example_pins` | false | `C_Initialize` fails instead of writing the example PINs (`1234`, `5678`) into a new SQLite store; `store migrate` refuses them too. |
| `storage.kind` | `"memory"` | `"memory"` is gone when the process ends; `"sqlite"` keeps token objects and PINs in a file. |
| `storage.path` | none | The SQLite file. Required with `"sqlite"`, refused with `"memory"`. Several processes can use one file. |
| `tokens.labels` | `["haskoki-demo"]` | One token per label, slot 0 first: 1 to 16 different ASCII labels of 1 to 32 characters. The label `""` makes a [blank token](#a-blank-token). A SQLite store takes the label when it creates the token; later only `C_InitToken` changes it, and `config check` tells where the two differ. |
| `tokens.so_pins` | `["5678", ...]` | The SO PIN of each token, 4 to 32 ASCII characters. |
| `tokens.user_pins` | `["1234", ...]` | The user PIN of each token. A SQLite store takes the PINs when it creates the token; later changes here do nothing to it. |
| `tokens.token_ids` | `["1", "2", ...]` | Decimal identity of each token, which is also its serial number; the first stays `"1"`. The tokens of a SQLite store cannot be reordered or removed. |
| `limits.sessions` | 1024 | Most open sessions, then `CKR_SESSION_COUNT`. |
| `limits.objects` | 100000 | Most objects, then `CKR_DEVICE_MEMORY`. |
| `control.file` | none | File for [live control](live-control.md). It need not exist. The slots are then removable. |
| `trace.enabled` | false | Append a JSON line for what a return value does not tell: why `C_Initialize` failed, the cause of a `CKR_GENERAL_ERROR`, a mistake in the control file, and each [rule](live-control.md#did-my-rule-fire) of it that fired. Each line has the time and the process number. No PIN or key bytes. |
| `trace.path` | `"haskoki-{pid}.jsonl"` | That file. `HASKOKI_TRACE=FILE` turns the trace on and replaces the path. |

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
and one call takes at most 16 MiB of input. A SQLite store has at most 4096
objects, whatever `limits.objects` says, 256 KiB in one object and 16 MiB in
all; then a write fails with `CKR_DEVICE_MEMORY`. It keeps 256 detached jobs:
a new one replaces the oldest that are finished.

## A blank token

A client that sets up its own token needs one that nobody has set up yet:

```toml
[tokens]
labels = ["app", ""]     # slot 0 is ready, slot 1 is blank
```

`haskoki-ctl token new --blank 1` writes the same. `so_pins` and `user_pins` can
be left out; if they are there, a blank token has `""` in both.

A blank token has no label, no `CKF_TOKEN_INITIALIZED` and no PINs. The first
`C_InitToken` takes any label that no other token has and any SO PIN of 4 to 32
characters. From then on it is a token like the others: `C_InitPIN` sets the user PIN, and
another `C_InitToken` needs the SO PIN. Until then `C_OpenSession` returns
`CKR_TOKEN_NOT_INITIALIZED`, so there is no login and no object. A SQLite store
keeps what the client did; a token in memory is blank again after each
`C_Initialize`.

`token show` says `blank token` for its slot (`"initialized": false` in JSON),
and `store check` lists it under `blank:`.

## Rules of the control file

The lists `fail`, `report`, `output`, `crash` and `delay_ms` of the
[control file](live-control.md) hold rules:

```toml
fail = ["C_Sign*:3-5:CKR_DEVICE_ERROR", "C_Login:1:0x80000001"]
report = ["C_CreateObject:1:CKR_DEVICE_ERROR"]   # does the work, then says this
output = ["C_Sign:longer:8", "C_Digest:length:0", "C_Encrypt:flip"]
crash = ["C_Decrypt:2"]                          # the process ends here
delay_ms = ["*:20"]
```

- **Function**: a name, the beginning of names with a `*` at the end
  (`C_Sign*`), or `*` alone for all. A `*` never includes `C_Initialize`, so a
  client can still start: write that name in full. `C_Finalize`,
  `C_GetFunctionList`, `C_GetInterface` and `C_GetInterfaceList` always work: a
  `*` does not include them and a rule cannot name them.
- **Calls**: `3` is the third call, `3-` the third and all after it, `3-5` the
  third to the fifth, `*` every call. `output` and `delay_ms` take no number
  and hold for every call.
- **What counts as a call**: each time the client calls a function that the
  rule names, from the moment this version of the file was read, in this
  process. Calls that fail or only ask for a length count too. `C_Sign*:3`
  counts `C_SignInit`, `C_Sign` and the others together.
- **Code**: a name like `CKR_DEVICE_ERROR`, or a number like `0x80000001` for a
  vendor code. `fail` does not take `CKR_OK`, `report` does.
- **Which rule wins**: in one list, the first that fits. Between the lists, the
  delay comes first. Then `crash` wins over `fail`, and `fail` over `report`
  and `output`, which can both change the same call.
- **`output`** changes only a call that succeeds and gives out bytes. A length
  query (NULL buffer) and a buffer that is too small are answered as without
  the rule. Nothing is ever written behind the bytes that the call itself wrote.
- **`report`** replaces whatever the call answered, also for a length query.
  `report = ["C_Initialize:*:CKR_CRYPTOKI_ALREADY_INITIALIZED"]` starts the
  module.

- **In the trace**: each rule that fires writes a [line](live-control.md#did-my-rule-fire).

`mechanisms = ["CKM_RSA_PKCS", "CKM_SHA256"]` is not a rule but the list of what
the token has: every other mechanism is refused with `CKR_MECHANISM_INVALID`.
Neither are `gen_rsa_sizes` and `gen_ec_curves`: the RSA sizes and prime
curves that `CKM_RSA_PKCS_KEY_PAIR_GEN` and `CKM_EC_KEY_PAIR_GEN` may make.

A rule that cannot be meant, such as an unknown function, the calls `5-3` or
`output` for a function that gives out no bytes, is an error, and the file is
ignored.

## No longer used

Files for 0.7 and 0.8 still load. These settings of theirs do nothing, and
`config check` lists them:

- `profile`, `interfaces`, `seed`
- `storage.busy_timeout_ms`, `storage.exclusive_provider_ownership`,
  `storage.allow_env_seams`
- `engine.kind`, `engine.allow_synthetic_fallback`,
  `engine.private_library_context`
- `limits.slots`, `limits.buffer_bytes`, `limits.transcript_bytes`,
  `limits.aggregate_payload_bytes`, `limits.attribute_entries`,
  `limits.attribute_depth`, `limits.jobs`, `limits.events`
- `trace.queue_limit`, `trace.redact_secrets`
- `control.enabled`, `control.test_enabled`, `control.max_request_bytes`,
  `control.response_budget_bytes`
- `fixtures.set`, `fixtures.apply`
- all of `[async]`, `[scenario.async]` and `[sim]`

Two old values keep their effect: `profile = "restricted"` is now
`refuse_example_pins = true`, and `control.test_enabled = true` marks the slots
removable, as `control.file` does. A value that asked for something Haskoki
does not have, such as `trace.redact_secrets = false`, is an error as before.
