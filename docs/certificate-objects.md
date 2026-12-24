# Certificate objects

Haskoki can store, find, copy, read, and destroy public certificate
objects. This is object storage, not certificate-chain validation.

## Creation and readback

An X.509 object requires `CKA_CERTIFICATE_TYPE`, `CKA_VALUE`, and the
presence of `CKA_SUBJECT`. SUBJECT may be empty. `CKA_VALUE` may be empty only
when `CKA_URL` is given together with `CKA_HASH_OF_SUBJECT_PUBLIC_KEY` and
`CKA_HASH_OF_ISSUER_PUBLIC_KEY`. A WTLS certificate follows the same rules, and
an attribute certificate (`CKC_X_509_ATTR_CERT`) requires `CKA_VALUE` and
`CKA_OWNER`. Other certificate types need only the class and the type.

`CKA_START_DATE` and `CKA_END_DATE`, when supplied, must be eight ASCII
digits, or empty for no date. The token does not check calendar validity or enforce a validity
period. See `checkCertificateDates` in [PlanCerts.hs](../core/Haskoki/Object/PlanCerts.hs).

## Supplied-values metadata position

SUBJECT, ISSUER, SERIAL, public-key info, and hash attributes are opaque
bytes supplied by the caller. Haskoki returns and matches those bytes; it
does not derive them from VALUE, parse DER, or check that they agree with
the certificate. Garbage VALUE and contradictory metadata remain accepted
when the required fields and attribute shapes are present.

[CertificateSpec](../tests/model/CertificateSpec.hs) exercises this policy
in `caseSuppliedOpaque` and `caseNoCoherenceGate`. Applications needing DER
parsing, trust decisions, or chain validation must perform those separately.

`CKA_CHECK_VALUE` is the exception: it is computed from `CKA_VALUE` (the first
three bytes of its SHA-1 hash), and a template with another value is refused with
`CKR_ATTRIBUTE_VALUE_INVALID`.

## Mutation and trust

Copies inherit immutable certificate fields. Copy or set of any
`certImmutable` member returns `CKR_ATTRIBUTE_READ_ONLY` (0.4.0.0
returned `CKR_TEMPLATE_INCONSISTENT` on copy); naming `CKA_TRUSTED` in
a certificate copy template fails even for the security officer and even
for the same value. Setting immutable fields returns
`CKR_ATTRIBUTE_READ_ONLY`, with two TRUSTED exceptions: any login may set
`false`; only the security officer may set `true`. The
`caseCertImmutableMatrix` and `caseTrustedBoundary` tests cover these rules.
The issuer and the serial number of an X.509 certificate can be changed, as the
standard says. A certificate with `CKA_TRUSTED` true cannot be modified at all;
set `CKA_TRUSTED` to false first.

DATA objects have a separate policy: their CLASS and VALUE remain read-only
after creation ([ObjectSpec](../tests/model/ObjectSpec.hs),
`caseSetAttrRatchets`).

A `CKO_TRUST` object requires `CKA_ISSUER` and `CKA_SERIAL_NUMBER`. The seven
`CKA_TRUST_*` attributes take the values `CKT_TRUST_UNKNOWN` (the default),
`CKT_TRUSTED`, `CKT_TRUST_ANCHOR`, `CKT_NOT_TRUSTED` and
`CKT_TRUST_MUST_VERIFY_TRUST`. An object that trusts something also requires
`CKA_HASH_OF_CERTIFICATE` and `CKA_NAME_HASH_ALGORITHM`. NSS keeps its trust
settings in such objects. Haskoki stores them and does not act on them.

The numeric `CKO_VALIDATION` class can use generic attributes, but
`CKA_VALIDATION_*` has no implementation. Unsupported numeric attributes return `CKR_ATTRIBUTE_TYPE_INVALID`, an unavailable length, and
leave the value buffer untouched. `C_GetObjectSize` is routed:
it reports the stored-only canonical size
([ObjectSpec](../tests/model/ObjectSpec.hs),
`caseObjectSizeStoredSum`).
The full typed inventory is in [Attribute.hs](../core/Haskoki/Attribute.hs).

## Linking a certificate to a key

Use the same `CKA_ID` on the certificate and its key objects. Private-key
import uses the key-type components, such as RSA modulus and exponents;
it does not accept a PEM-decoded private DER blob in `CKA_VALUE` as an
alternative import format. [CertificateEngineSpec](../tests/engine/CertificateEngineSpec.hs)
checks ID linkage and a real signature with `caseIdLinkage` and
`caseRealSignature`.

## Persistence and clients

Token objects persist when SQLite storage is configured; session objects
do not. Stored certificate and key bytes are unencrypted. Ambiguous commits
are checked by rereading the stored delta, without reissuing the operation;
an unreadable result retains the storage fault. See the
[commit protocol](operations-notes.md#quarantine-protocol-memory--sqlite-stores).

The [native certificate consumer](../tests/c/consumer_certificates.c)
exercises the C surface. The pinned proxy forwards the qualified lifecycle
subset, including the visibility and restart legs. Two restart assertions
check the proxy's own behavior: a memory-store object outlives the
client's `C_Finalize`, and a pre-restart handle names another object
([proxy issue 27](https://github.com/mingulov/pkcs11-proxy-ng/issues/27)
is the nearest reference).
The [parity driver](../scripts/test-proxy-parity.sh) defines the exact subset,
and [proxy exclusions](dev/proxy-exclusions.md) records the dated re-probes.

## Client journeys

The [supported-client portfolio](client-portfolio.md) carries the
certificate-linked application journey: the
[certlink journey](dev/journey-certlink.md) links this object model to a
key under one `CKA_ID` on the C surface and finishes with a Java
KeyStore plus application-signing leg, while the
[AEAD journey](dev/journey-aead.md) covers the symmetric sealed-data
path. Junction configs live in `tests/journeys/`.
