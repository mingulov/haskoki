# Pre-fork servers

A server that forks its workers (nginx and most application servers) can use
Haskoki when it follows one rule:

**A child of a process that called `C_Initialize` cannot use the module**, unless
it calls `exec` first. Its own `C_Initialize` answers `CKR_GENERAL_ERROR`, also
after the parent called `C_Finalize`. Loading the library in the parent is fine.

| Your server | What to do |
| --- | --- |
| Workers call `C_Initialize` themselves | Load `libhaskoki.so` directly. The workers share one SQLite token, see [several processes on one token](operations-notes.md#several-processes-on-one-token). |
| Each worker needs a token of its own | The same, with `[storage] kind = "memory"`. |
| The parent calls `C_Initialize` before it forks | Run Haskoki behind `pkcs11-proxy-ng`, below. |

## When the parent uses the token too

The proxy daemon is the one process that loads Haskoki; the workers load its
client shim. Both are in the demo image under `/opt/haskoki/proxy/`, or come
from [pkcs11-proxy-ng](https://github.com/mingulov/pkcs11-proxy-ng).

`proxy.toml`:

```toml
[backend]
module = "/opt/haskoki/current/lib/libhaskoki.so"

[proxy]
max_contexts = 16          # one for each process that uses the token; the default is 1

[listener.remote]
bind = "127.0.0.1:7512"
auth = "none"              # test use on loopback only
allow_insecure_tcp = true
```

```sh
# The daemon needs the Haskoki configuration; the workers need only the address.
HASKOKI_CONFIG=/path/to/backend.toml pkcs11-proxy-ng proxy.toml &
export PKCS11_PROXY_ENDPOINT=http://127.0.0.1:7512
# The server's PKCS#11 module: /opt/haskoki/proxy/libpkcs11_proxy_ng_shim.so
```

Two workers alive at once both worked, whether the parent had only loaded the
shim, was still initialized, or had called `C_Finalize` before the fork.

## With p11-kit

`p11-kit server` and a `remote:` module entry start one Haskoki process for
each client. Workers that call `C_Initialize` themselves share a SQLite token
this way too.
