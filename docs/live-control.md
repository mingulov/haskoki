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
| `fail = ["C_Sign:3:CKR_DEVICE_ERROR"]` | The third `C_Sign` after the file was read fails; `*` instead of the number fails every call. The call does no work and ends the active operation, as any error does: the client starts again with `C_SignInit`. See [good to know](#good-to-know). |
| `delay_ms = ["C_Sign:500"]` | Every `C_Sign` starts 500 ms later. Other threads go on. |
| `drop_sessions = 1` | Closes all sessions once. Write another number to do it again. |
| `token_present = false` | Pulls the token: sessions are gone, `C_GetTokenInfo` returns `CKR_TOKEN_NOT_PRESENT`, `C_WaitForSlotEvent` reports the slot. `true` puts it back. |
| `max_sessions = 2`, `max_objects = 10` | Replace `limits.sessions` and `limits.objects`. See [limits and PIN states](#limits-and-pin-states). |
| `pin_change_required = true` | The user PIN has to be changed. |
| `protected_auth = true` | The token has its own PIN pad. |
| `write_protected = true` | `CKF_WRITE_PROTECTED`; read/write sessions and every change to token objects, PINs or the token fail with `CKR_TOKEN_WRITE_PROTECTED`. Session objects, login and cryptography work. Also a setting of the configuration file, for a token that is always protected. |

The settings hold for all configured tokens. A setting that is left out, or a
file that is removed, goes back to normal.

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

## Example: does my client survive lost sessions?

```sh
export HASKOKI_CONFIG=/tmp/haskoki.toml     # has [control] file = "/tmp/live.toml"
my-server --pkcs11-module libhaskoki.so &   # signs with a key on the token
curl https://localhost:8443/                # works

haskoki-ctl live --config $HASKOKI_CONFIG set drop_sessions 1
curl https://localhost:8443/                # a good client logs in again
# OpenSSL with pkcs11-provider does not: restart that server.

# A server with OpenSSL signs with C_SignUpdate and C_SignFinal, not C_Sign.
haskoki-ctl live --config $HASKOKI_CONFIG set fail C_SignFinal:1:CKR_DEVICE_ERROR
curl https://localhost:8443/                # one error
curl https://localhost:8443/                # normal service again

haskoki-ctl live --config $HASKOKI_CONFIG clear
```

`set KEY VALUE` changes one setting (separate list entries with commas), `show`
prints the file, `clear` removes it. If you write the file yourself, write a
new one and rename it over the old one.

## Good to know

- Any new version of the file starts the call counts at zero. Failed calls and
  calls that only ask for a length count too. Each process counts for itself.
- `CKR_BUFFER_TOO_SMALL` and `CKR_PENDING` end nothing, and a failed
  `C_FindObjects` leaves the search open. A failed message call
  (`C_EncryptMessageNext`, ...) ends that message only. A failed combined call
  (`C_DigestEncryptUpdate`, ...) ends the encryption or decryption; the digest,
  signature or verification got no data and goes on.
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
  Except message calls: after a failed `C_SignMessageNext`
  (`C_VerifyMessageNext`, ...) call `C_SessionCancel` before you start again.
