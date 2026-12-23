# ADR-25 — Several processes on one store

Status: Accepted. Replaces "with one active writer" in ADR-09.

**Decision:** any number of processes use one SQLite store. Each holds a
shared `flock` on the database file while it has the store open; offline
commands take the exclusive one. A call that changes the token holds
SQLite's write lock (`BEGIN IMMEDIATE`) from its look at the store to its
commit. Every call first asks whether another process committed (four
bytes of the file header) and then takes over the objects, PINs, counters
and labels. "I have sessions on this token" and "I work on this job" are
read locks on single bytes far behind the data (`F_OFD_SETLK`; SQLite
drops the ordinary locks of the process with every transaction).

**Rejected:** a server process, which users would have to start and stop.
Optimistic commits with a retry, which need a second plan in every call.
Rows with process ids for sessions and jobs: a killed process leaves them
behind, and somebody has to find out that it is dead. WAL mode, whose
extra files outlive a crash and which gains nothing for so few writes.

**Consequence:** the lock file with the owner's process id, its takeover
and the test settings around it are gone. Session objects take ids from
a range of their own, so that ids of token objects follow the store. The
file format is unchanged; `object_counter` is a new row in `store_meta`.

**Wrong if:** users need NFS, or many processes write so often that they
wait for each other noticeably.
