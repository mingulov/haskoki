# The record of calls

Haskoki can write down which PKCS#11 calls it got: as counts, or one line per call. Use it
to see what a client or a test suite really does, or as the truth to check a tracer, a
proxy or a logging shim against.

Two environment variables turn it on. Each names a file that is appended to; several
processes can share it.

```sh
export HASKOKI_CALLS=/tmp/counts.jsonl     # counts, one summary per C_Finalize
export HASKOKI_CALL_LOG=/tmp/calls.jsonl   # one line for each call
```

They are variables and not settings in the configuration file because the record starts
with the first call, before `C_Initialize` reads that file. A set-uid program ignores them.
A file that cannot be opened is reported on stderr and changes no call.

Every function of every interface version is recorded before anything else looks at the
call, so calls that are refused, calls before `C_Initialize` and the discovery functions
(`C_GetInterface`, ...) are in it. PINs, keys and data are never written, only their lengths.

## Counts

The calls up to and including a successful `C_Finalize` are one set. The next call begins
the next set. What a process calls after its last `C_Finalize` is written when it exits.

```json
{"event":"start","pid":4711,"set":1,"t":1798812000000000}
{"event":"end","pid":4711,"set":1,"t":1798812000120000,"why":"finalize","calls":15,"lost":0,
 "counts":[{"fn":"C_DigestInit","rv":0,"mechanism":592,"n":3},{"fn":"C_Digest","rv":145,"n":1}]}
```

(One line in the file.) There is one entry for each function, return code and mechanism.
Codes and mechanisms are the numbers of the PKCS#11 header. Only the calls that take a
`CK_MECHANISM` have one: `C_SignInit` does, `C_Sign` does not. `why` is `finalize` or `exit`.

A `start` without its `end` is a process that [crashed](#when-the-process-crashes), was
killed or left with `_exit()`: the calls of that set are missing. `lost` counts what could not be kept, for example on a full disk.
A fork child has sets of its own.

All calls of all processes, per function:

```sh
jq -rn '[inputs | .counts[]?] | group_by(.fn)[] | "\(map(.n) | add) \(.[0].fn)"' \
  /tmp/counts.jsonl | sort -rn
```

Only the calls that failed:

```sh
jq -c '.counts[]? | select(.rv != 0)' /tmp/counts.jsonl
```

## One line per call

```json
{"event":"call","pid":4711,"set":1,"tid":4711,"in":12,"out":13,"t":1798812000000000,"us":8,
 "fn":"C_Digest","args":[1,"ptr",9,"ptr",32],"rv":0}
```

- `in` and `out`: each process has one counter, from which a call takes a number when it
  begins and another when it ends. Sort by `in` for the order in which the calls came.
  Calls of two threads overlap when their numbers do. A number that is missing belongs to a
  call that did not return.
- `t` and `us`: when the call began, in microseconds since 1970, and how long it took.
- `args`: the arguments in the order of the C prototype. A number is its value. A pointer
  is `null` or `"ptr"`; a mechanism is `{"mechanism":592}`. Where the call puts a length or
  a handle, it is the number that the call gave out.

The lines are in the order in which the calls ended. The log of a large test suite is
large: about 200 bytes for each call.

## When the process crashes

The counts are kept in memory until `C_Finalize` or the exit, so a crash loses those of the
running set; earlier sets are in the file. This is on purpose: to save them at each call
would make every call slower, for a case that should not happen. A crash inside Haskoki is
a bug, please report it.

To look into a crash, use `HASKOKI_CALL_LOG`. Each line is handed to the system when its
call ends, so the calls before the crash are in the file. The call that crashed has no line,
only its number is missing. Nothing is synced to the disk, so a power failure or a crash of
the whole machine can lose the last lines.

## Check another tool against it

Run the client once with both, then compare the counts per function and return code, or the
calls in the order of `in`. The tool must see the same table of functions as the client:
behind a proxy, Haskoki records what the proxy calls, not what the client called.
