# Haskoki 0.10.0.0 release notes (draft)

Every open 0.9 report is answered: restored operations return the right bytes,
canceled jobs cannot deliver, failed calls preserve the required state, and
fixture changes survive reopening by another client.

Client authors get deterministic async polls, attached signing, multi-token
digest recovery, attributable live-rule traces, named seed targets for
failover tests, per-slot generation limits, and a certificate selection
example.

Experimental PKCS#11 3.3 additions ship at a frozen OASIS working pin, outside
the stable interface and coverage: no new function table, no conformance
claim. `CKM_ML_DSA_EXTERNAL_MU` stays supported by its stable number.

```sh
docker run --rm --network none ghcr.io/mingulov/haskoki-demo:v0.10.0.0
```

Stores of 0.9 open without a migration unless the release notes say otherwise
at release time.
