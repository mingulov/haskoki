# Observing PKCS#11 calls with p11scope

[p11scope](https://github.com/mingulov/p11scope) shows which PKCS#11 calls a
Linux program makes, with mechanisms, latency and errors. It watches with
eBPF, so neither the program nor Haskoki is changed. It needs a 6.6 or newer
kernel and root (or the capabilities its documentation lists); Haskoki and
your client stay ordinary user processes.

Install p11scope as its [README](https://github.com/mingulov/p11scope#install)
says, then check the host with `sudo p11scope doctor`.

## One session

Make a token with keys from the unpacked Haskoki bundle:

```sh
haskoki-0.8.0.0/bin/haskoki-ctl token new --dir /tmp/hsk --seed-keys
. /tmp/hsk/env.sh
printf 'hello' > /tmp/hsk/message.txt
```

Run one signature under observation. `run` starts the program after the probes
are in place, so no call is missed, and under `sudo` the program runs as you
again:

```sh
sudo --preserve-env=HASKOKI_CONFIG p11scope run \
  --module "$HASKOKI_MODULE" -o /tmp/hsk/report.json -- \
  pkcs11-tool --module "$HASKOKI_MODULE" --login --pin 1234 \
    --sign --mechanism ECDSA-SHA256 --id 02 \
    --input-file /tmp/hsk/message.txt --output-file /tmp/hsk/signature.bin
```

The terminal summary lists the functions called, how often, their results and
their times; `report.json` has the full record. To watch a program that is
already running, use `sudo p11scope profile --pid <PID> --duration 60s`.

Read the completeness notes of a capture (`PARTIAL`, gaps) before drawing
conclusions from a missing call. Haskoki in a container is observed from the
host in the same way; through `pkcs11-proxy-ng`, the calls you see in the
daemon do not include the time spent in transport.
