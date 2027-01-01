# Live control

Change a loaded token from outside while a client uses it: make calls fail
or wait, close the client's sessions, pull the token, write-protect it, let
it answer wrongly. Use it to test how your client recovers. The client needs no change; only a
small file changes.

Name the file in the configuration. It need not exist yet:

```toml
[control]
file = "/tmp/live.toml"
```

Haskoki looks at the file on every call and reads it when it changed.
Without `control.file` nothing is looked at.

| Setting | Effect |
|---|---|
| `fail = ["C_Sign:3:CKR_DEVICE_ERROR"]` | The third `C_Sign` after the file was read fails. The call does no work and ends the active operation, as any error does: the client starts again with `C_SignInit`. See [good to know](#good-to-know). |
| `report = ["C_CreateObject:1:CKR_DEVICE_ERROR"]` | The call does its work and then answers this code: here the object is there, but the client is told that it failed. `C_Verify:*:CKR_OK` accepts every signature. Over a mechanism that `mechanisms` refuses only the code is answered: the call does no work, and an operation that was active goes on, as after the refusal. |
| `output = ["C_Sign:flip"]` | The call gives out something wrong, see [wrong answers](#wrong-answers). |
| `crash = ["C_Sign:3"]` | The process that loaded the module ends at the third `C_Sign`, with `SIGABRT`. |
| `delay_ms = ["C_Sign:500"]` | Every `C_Sign` starts 500 ms later. Other threads go on. |
| `drop_sessions = 1` | Closes all sessions once. Write another number to do it again, or use `haskoki-ctl live drop-sessions`, which finds a new one each time. |
| `token_present = false` | Pulls the token: sessions are gone, `C_GetTokenInfo` returns `CKR_TOKEN_NOT_PRESENT`, `C_WaitForSlotEvent` reports the slot. `true` puts it back. |
| `max_sessions = 2`, `max_objects = 10` | Replace `limits.sessions` and `limits.objects`. See [limits and PIN states](#limits-and-pin-states). |
| `pin_change_required = true` | The user PIN has to be changed. |
| `protected_auth = true` | The token has its own PIN pad. |
| `write_protected = true` | `CKF_WRITE_PROTECTED`; read/write sessions and every change to token objects, PINs or the token fail with `CKR_TOKEN_WRITE_PROTECTED`. Session objects, login and cryptography work. Also a setting of the configuration file, for a token that is always protected. |
| `attributes = ["CKA_ID:length:300"]` | `C_GetAttributeValue` reports something else, see [wrong answers](#wrong-answers). |
| `mechanisms = ["CKM_RSA_PKCS", "CKM_SHA256"]` | The token has only these: `C_GetMechanismList` gives no others, and every call with another one returns `CKR_MECHANISM_INVALID`. |
| `hide_mechanisms = ["CKM_AES_GCM"]` | Gone from `C_GetMechanismList`, and `C_GetMechanismInfo` returns `CKR_MECHANISM_INVALID`, but it works. |
| `gen_rsa_sizes = ["2048", "3072"]` | Only these RSA sizes generate with `CKM_RSA_PKCS_KEY_PAIR_GEN`; others answer `CKR_KEY_SIZE_RANGE`. See [generation allowlists](#generation-allowlists). |
| `gen_ec_curves = ["P-256", "P-384"]` | Only these curves generate with `CKM_EC_KEY_PAIR_GEN`; others answer `CKR_CURVE_NOT_SUPPORTED`. |

[Rules](configuration.md#rules-of-the-control-file) has the ways to write the
function, the calls and the code, and says which rule wins.

The file has the format of the [configuration](configuration.md): a list can go
over several lines, and a setting that is there twice is a mistake.

The settings hold for all configured tokens. A setting that is left out, or a
file that is removed, goes back to normal.

## One token of several

A table `[slot.N]` takes the same settings for the token in slot N. What it
names replaces the setting above the tables for that slot; the rest still
comes from above. Here slot 0 is broken and slot 1 is normal:

```toml
delay_ms = ["C_Sign:100"]           # both tokens

[slot.0]
attributes = ["CKA_LABEL:missing"]
fail = ["C_Sign:3:CKR_DEVICE_ERROR"]

[slot.1]
delay_ms = []                       # no delay here
```

- `max_sessions` and `max_objects` count for the whole module and are refused
  in a table.
- `C_Initialize`, `C_GetInfo`, `C_GetSlotList` and `C_WaitForSlotEvent` name no
  slot: they follow the settings above the tables only, and a table cannot
  name them; a `*` in a table does not include them. The same holds for a call with an invalid session handle.
- A rule in a table counts the calls to its slot, one above the tables counts
  the calls to all slots.
- A table for a slot that the configuration does not have is a mistake.

## Wrong answers

Some tokens answer wrongly, and a client or a test tool should notice.

| Entry of `attributes` | `C_GetAttributeValue` |
|---|---|
| `CKA_LABEL:missing` | as if the object had no label: length `CK_UNAVAILABLE_INFORMATION` and `CKR_ATTRIBUTE_TYPE_INVALID`; the other attributes are answered |
| `CKA_LABEL:stop` | the same, but the attributes after it in the template are not touched, as Starcos and CardOS cards do |
| `CKA_LABEL:length:300` | 300 bytes, for the length query too: the real value repeated or cut, or `x` if it is empty; 0 gives an empty value, the most is 65536 |
| `CKA_LABEL:value:4142` | these bytes, also for an attribute that the object does not have or does not reveal |

Only the answer changes. Search, use and storage work with the real value. An
attribute that is missing or sensitive stays so with `length`. The attributes
that are templates themselves take only `missing` and `stop`.

A mechanism of `hide_mechanisms` still works when a client uses it: only the
list is wrong, and a test can see whether the client trusts the list. To see
what a client does on a token without RSA-PSS, name the others in `mechanisms`:
what it leaves out is refused by every `C_*Init`, message calls too, and by
generating, wrapping, unwrapping, deriving, encapsulating and decapsulating.
A mechanism inside the parameters of another, such as the hash of OAEP, is not
looked at. A name that Haskoki does not serve stays missing, and an empty list
leaves no mechanism at all.

| Entry of `output` | A `C_Sign` that succeeds and gives data |
|---|---|
| `C_Sign:longer:8` | reports 8 bytes more than it wrote (1 to 1000000), also when that is more than the buffer of the caller |
| `C_Sign:length:0` | reports this length (0 to 1000000): an empty or a short signature |
| `C_Sign:flip` | gives a wrong signature: the lowest bit of its last byte is changed |

Nothing is written behind the data. A call that only asks for the length, or
that fails, such as one with a buffer that is too small, is answered as usual.
`output` takes the functions with one output buffer of bytes and its length,
such as `C_Sign`, `C_Encrypt`, `C_Decrypt`, `C_Digest`, `C_WrapKey` and
`C_GetOperationState`.

Attributes and mechanisms can be written as names or as numbers like `0x3`. If
two rules name the same thing, the first one counts.

## Limits and PIN states

| Setting | What the client sees |
|---|---|
| `limits.sessions` (configuration), `max_sessions` | `CK_TOKEN_INFO` shows it as `ulMaxSessionCount` and `ulMaxRwSessionCount`, beside the open counts. One more `C_OpenSession` returns `CKR_SESSION_COUNT`. The bound is for all tokens together. |
| `limits.objects` (configuration), `max_objects` | Creating, generating, copying, unwrapping or deriving one object too many returns `CKR_DEVICE_MEMORY`. Token and session objects of all tokens count. |
| `pin_tries` (configuration, default 3, 0 = never locks) | After a wrong PIN: `CKF_USER_PIN_COUNT_LOW`. When one more locks: `CKF_USER_PIN_FINAL_TRY`. Then `CKF_USER_PIN_LOCKED` and `CKR_PIN_LOCKED`. The `SO_` flags work the same way. |
| `pin_change_required` | `CKF_USER_PIN_TO_BE_CHANGED`. User login succeeds; creating, copying, generating, deriving, wrapping, unwrapping and every `C_*Init` of an operation return `CKR_PIN_EXPIRED` until `C_SetPIN` succeeds. Writing `true` again after `false` asks again. |
| `protected_auth` | `CKF_PROTECTED_AUTHENTICATION_PATH`. `C_Login` and `C_LoginUser` with a NULL PIN succeed. A PIN that is given is checked as usual. `C_InitToken`, `C_InitPIN` and `C_SetPIN` still need their PINs. |

`pin_change_required`, `protected_auth` and `pin_tries` can stand at the top of
the configuration file; the control file overrides the first two. That a PIN
was changed is remembered by the running process only: after a restart the
configured `pin_change_required` asks again.

Reopening a store judges the object count against the same effective
bound as admission: a store written under `max_objects` stays openable
while the override stands, and `config check` agrees. Lowering the
override below the stored count refuses the reopen without touching
the store; raising the override above the stored count restores
access, and clearing the override restores access only when the
static `limits.objects` covers the stored count.

## Async job pacing

`async_pending_polls` (0 to 1000, default 1, top level or per slot)
says how many valid `C_AsyncComplete` calls of a fresh attached
digest answer `CKR_PENDING` before the job finishes: with 0 the
first Complete delivers, with 3 the fourth does. The submission
itself still returns `CKR_PENDING`. The value is read when the job
is submitted, so changing it mid-run affects only later jobs;
detached and joined jobs keep the budget they were admitted with.
Normal sessions, size queries and short-buffer retries stay
synchronous. Values outside 0 to 1000 are refused wherever the
file is read or edited.

## Generation allowlists

A device usually generates a subset of sizes and curves. `gen_rsa_sizes`
and `gen_ec_curves` name that subset for `CKM_RSA_PKCS_KEY_PAIR_GEN` and
`CKM_EC_KEY_PAIR_GEN` only, for all tokens or per slot like any other
setting: a client that tries P-521 gets `CKR_CURVE_NOT_SUPPORTED` and
chooses P-256 instead.

```toml
gen_rsa_sizes = ["2048", "3072"]
gen_ec_curves = ["P-256", "P-384"]
```

Only choices the module already makes can be listed: even RSA sizes
from 1024 to 4096, and the supported prime curves (`P-256`, `P-384`,
`P-521`, the prime `secp` curves and the `brainpoolP` curves).
Anything else — an unknown name, a binary `sect` curve, an Edwards
or Montgomery curve,
an alias such as `secp256r1` — is a mistake, and the file is ignored.
An empty list is a mistake too: to take a mechanism away, name the
others in `mechanisms` instead.

The lists intersect with everything else: they cannot enable a
mechanism that `mechanisms` refuses, and normal capability checks
still hold. For a listed mechanism `C_GetMechanismInfo` reports the
narrowed minimum and maximum in bits — 256 to 384 above — but a range
cannot encode holes: 2048 to 3072 is reported while 2560 is still
refused. The template itself is checked before either object is made,
so a refused call leaves nothing behind. A malformed template keeps
its usual error; only a well-formed but excluded choice answers
`CKR_KEY_SIZE_RANGE` or `CKR_CURVE_NOT_SUPPORTED`. Keys that are
already there, imports, signatures and every other mechanism,
including the extra-bits EC variant, work as before. Removing the
lists restores normal generation.

## The limits of a real device

[examples/devices](../examples/devices) has three control files, for Google Cloud KMS,
AWS CloudHSM and a YubiKey. Each refuses the functions and mechanisms that the
vendor's own page does not list, and the YubiKey one narrows generation to the
sizes and curves of its page, so you see early what your client will miss there:

```sh
haskoki-ctl token new --dir /tmp/token
cp examples/devices/yubikey.toml /tmp/token/live.toml
```

They were written from the pages, not from the devices. What a control file cannot
do, such as other PIN rules, stands in each file.

## Did my rule fire?

A rule that never fires looks like a client that handles errors well. With the
trace on (`trace.enabled`, or `HASKOKI_TRACE=FILE`) each rule that fires writes
a line at once: the function, the rule as it is in the file, and the number of
the call as the rule counts it.

```sh
jq -r 'select(.disposition == "rule") | .function + ": " + .reason' trace.jsonl
# C_SignFinal: fail C_Sign*:3:CKR_DEVICE_ERROR, call 3
```

Each rule line also names the actual slot (`slot`, null when the call names
none), where the rule stood (`rule_origin`, `global` or `slot`), its list
(`rule_kind`), the selector it matched with (`rule_selector`; the called
function stays in `function`), the call ordinal (`rule_ordinal`), the rule's
position in its list (`rule_index`, from 0; null for a whole-list refusal,
which matched no entry) and the control revision the match
was decided under (`rule_revision`). The match is captured before any delay
runs, so a slow call that finishes after the file changed still reports the
rule that decided it. No payload, PIN, key or buffer bytes are logged.

Start from a fresh trace and assert the intended hit first:

```sh
rm -f trace.jsonl
export HASKOKI_TRACE=trace.jsonl
my-client-test
jq -se '[.[] | select(.disposition == "rule" and .slot == 1)] | length == 1' trace.jsonl
```

An `output` rule has its line only when it changed something, an `attributes`
rule for each attribute that it answered. `mechanisms` writes a line such as
`mechanisms without CKM_ECDSA, call 1` for a mechanism that it refused, not for
a shorter `C_GetMechanismList`. The settings that are not rules, such as
`token_present`, write nothing.

## Example: does my client survive lost sessions?

```sh
. token/env.sh                              # of haskoki-ctl token new --dir token
my-server --pkcs11-module libhaskoki.so &   # signs with a key on the token
curl https://localhost:8443/                # works

haskoki-ctl live drop-sessions
curl https://localhost:8443/                # a good client logs in again
# OpenSSL with pkcs11-provider does not: restart that server.

# A server with OpenSSL signs with C_SignUpdate and C_SignFinal, not C_Sign.
haskoki-ctl live set fail C_SignFinal:1:CKR_DEVICE_ERROR
curl https://localhost:8443/                # one error
curl https://localhost:8443/                # normal service again

haskoki-ctl live clear
```

`set KEY VALUE` changes one setting (separate list entries with commas; an empty
value removes it), `set --slot 1 KEY VALUE` changes it for one token, `drop-sessions` closes the
sessions of the clients each time it runs (with `--slot 1` those on one token),
`show` prints the file, `clear` removes it. Two edits of the same file at once wait
for each other, so both succeed and neither is lost; the lock lives in a
`live.toml.lock` file next to it. If you write the file yourself, write a
new one and rename it over the old one.

## Good to know

- Any new version of the file starts the call counts at zero. Failed calls and
  calls that only ask for a length count too. Each process counts for itself.
- `CKR_BUFFER_TOO_SMALL` and `CKR_PENDING` end nothing, and a failed
  `C_FindObjects` leaves the search open. A failed message call
  (`C_EncryptMessageNext`, ...) ends that message only. A failed combined call
  (`C_DigestEncryptUpdate`, ...) ends the encryption or decryption; the digest,
  signature or verification got no data and goes on.
- A file with a mistake, or one larger than 64 KiB, is ignored: the
  previous state stays, and the [trace](configuration.md) says why.
  `haskoki-ctl live show` says it too, and `live set` refuses to write
  such a file.
- `C_Finalize`, `C_GetFunctionList`, `C_GetInterface` and `C_GetInterfaceList`
  always work and cannot be named. `C_Initialize` takes only `*` as the call.
- While a token is protected, wrong login PINs still count and can lock the
  PIN, but the count is not stored: it is forgotten at `C_Finalize`.
  `C_AsyncGetID` and `C_AsyncJoin` fail on a token kept in SQLite, because
  they store a job record.
- Through pkcs11-proxy-ng it works the same: the daemon loads the module, so
  give the daemon the `HASKOKI_CONFIG` and change the file on its machine.
  Except message calls: after a failed `C_SignMessageNext`
  (`C_VerifyMessageNext`, ...) call `C_SessionCancel` before you start again.
