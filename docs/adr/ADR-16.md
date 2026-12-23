# ADR-16 — DER read-back origin

Status: Accepted (revised for 0.7.1)

**Decision:** `CKA_VALUE` of an asymmetric key reads back as the raw
value its PKCS#11 attribute table defines. The store keeps the DER the
engine loads (PKCS#8, SEC1 or SPKI, assembled in
`core/Haskoki/Der.hs`), and the one read view
(`core/Haskoki/Object/PlanQuery.hs`) converts it for reads, finds and
copies alike. RSA keys, and EC, Edwards and Montgomery public keys,
have no `CKA_VALUE` and report it as absent. All other components are
stored next to the DER and read verbatim.

**Rejected:** storing the raw value and rebuilding DER for each
operation (needs a schema migration and touches every key-loading
path); conversions in individual read paths (reads, finds and copies
would disagree); encoding half-understood structures (foreign curves
refuse `CKR_CURVE_NOT_SUPPORTED`, malformed parts refuse
`CKR_TEMPLATE_INCONSISTENT`).

**Consequence:** objects written by earlier releases read back
correctly without migration. Integers (DSA and DH values) read back
without leading zero octets; EC private values at the byte width of
the group order. `C_GetObjectSize` still counts the stored bytes.
Wrapping still emits the stored DER.

**Wrong if:** a key type appears whose raw value cannot be recovered
from its stored form.
