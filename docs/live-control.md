# Live control

Change a loaded token from outside while a client uses it: make calls fail
or wait, close the client's sessions, pull the token, write-protect it. Use
it to test how your client recovers. The client needs no change; only a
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
| `fail = ["C_Sign:3:CKR_DEVICE_ERROR"]` | The third `C_Sign` after the file was read fails; `*` instead of the number fails every call. The call does nothing: its operation stays active. |
| `delay_ms = ["C_Sign:500"]` | Every `C_Sign` starts 500 ms later. Other threads go on. |
| `drop_sessions = 1` | Closes all sessions once. Write another number to do it again. |
| `token_present = false` | Pulls the token: sessions are gone, `C_GetTokenInfo` returns `CKR_TOKEN_NOT_PRESENT`, `C_WaitForSlotEvent` reports the slot. `true` puts it back. |
| `write_protected = true` | `CKF_WRITE_PROTECTED`; read/write sessions and every change to token objects, PINs or the token fail with `CKR_TOKEN_WRITE_PROTECTED`. Session objects, login and cryptography work. Also a setting of the configuration file, for a token that is always protected. |

The settings hold for all configured tokens. A setting that is left out, or a
file that is removed, goes back to normal.

## Example: does my client survive lost sessions?

```sh
export HASKOKI_CONFIG=/tmp/haskoki.toml     # has [control] file = "/tmp/live.toml"
my-server --pkcs11-module libhaskoki.so &   # signs with a key on the token
curl https://localhost:8443/                # works

haskoki-ctl live --config $HASKOKI_CONFIG set drop_sessions 1
curl https://localhost:8443/                # a good client logs in again

haskoki-ctl live --config $HASKOKI_CONFIG set fail C_Sign:1:CKR_DEVICE_ERROR
curl https://localhost:8443/                # one error, then normal service

haskoki-ctl live --config $HASKOKI_CONFIG clear
```

`set KEY VALUE` changes one setting (separate list entries with commas), `show`
prints the file, `clear` removes it. If you write the file yourself, write a
new one and rename it over the old one.

## Good to know

- Any new version of the file starts the call counts at zero. Failed calls and
  calls that only ask for a length count too. Each process counts for itself.
- A file with a mistake is ignored: the previous state stays, and the
  [trace](config-honesty.md) says why. `haskoki-ctl live show` says it too.
- `C_Finalize`, `C_GetFunctionList`, `C_GetInterface` and `C_GetInterfaceList`
  always work and cannot be named. `C_Initialize` takes only `*`.
- While a token is protected, wrong login PINs still count and can lock the
  PIN, but the count is not stored: it is forgotten at `C_Finalize`.
  `C_AsyncGetID` and `C_AsyncJoin` fail on a token kept in SQLite, because
  they store a job record.
- Through pkcs11-proxy-ng it works the same: the daemon loads the module, so
  give the daemon the `HASKOKI_CONFIG` and change the file on its machine.
