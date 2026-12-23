# Pre-fork servers

A server that forks its workers (nginx and most application servers) has to
decide where Haskoki runs. Two rules:

1. **A child of a process that called `C_Initialize` cannot use the module.**
   Its own `C_Initialize` answers `CKR_GENERAL_ERROR`, also after the parent
   called `C_Finalize`. Loading the library in the parent is fine.
2. **One process at a time has a persistent (SQLite) token open.** A second
   worker gets `CKR_GENERAL_ERROR` from `C_Initialize` while the first runs.

So:

| Your server | What to do |
| --- | --- |
| One worker uses the token | Load `libhaskoki.so` directly and call `C_Initialize` in that worker. |
| Workers need no common keys | The same, with `[storage] kind = "memory"`: every worker has a token of its own. |
| Workers share one token | Run Haskoki behind `pkcs11-proxy-ng`, below. |

## One token for all workers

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

## Not a way round it: p11-kit

`p11-kit server` and a `remote:` module entry start one Haskoki process for
each client, so rule 2 still applies: with a SQLite store the second worker
fails (`CKR_DEVICE_ERROR` from `p11-kit-client.so`, no token through
`p11-kit-proxy.so`).
