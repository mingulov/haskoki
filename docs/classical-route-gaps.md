# Classical route gaps

Scope: six families — classical public-key (RSA, ECDSA, DSA, DH),
HKDF, ECDH, EdDSA, SHA3, AEAD. Each section below holds one table
whose rows trace the recipe → registry → driver → backend → tests
chain for every served route, plus one row per named gap (a missing
leg, an untested route, or an ownership split). Every chain cell
cites a file path plus the line where the anchor symbol lives; all
citations were re-opened against the live tree during authoring and
any row whose chain did not resolve was dropped before commit.

Method: tree-grounded review only. No checker source was read; the
evidence base is the recipe tables under `core/Haskoki/Recipe/`,
the registry builders under `core/Haskoki/Registry/`, the driver
dispatch under `src/Haskoki/Engine/Driver/`, the backend entries
under `src/Haskoki/Engine/`, the C parameter classifiers under
`cbits/`, and the pinning suites under `tests/`. Mechanism
dispositions (`tested`, `planned`, `unsupported-with-reason`) are
quoted from `spec/mechanisms.json` by mechanism name.

Chain legend. Recipe owns the canonical codec, parameter validation,
and mechanism table (pure core). Registry builds one behavior
descriptor per recipe row (routes cite acceptance cases). Driver maps
covered (mechanism, params, key) triples to backend specs and runs
effects. Backend executes over the pinned libcrypto or the synthetic
construction. Tests pin each hop: recipe specs pin codec/validation/
mapping, engine specs pin real and synthetic execution, model specs
pin planner admission.

Gap kinds. `missing leg` — no code on that hop (the chain ends).
`refused by design` — the hop exists and refuses with a typed code
(the refusal is pinned). `absent` — the mechanism has no recipe row
and no route (disposition `planned` or `unsupported-with-reason` in
`spec/mechanisms.json`). `ownership split` — the route works but its
hops live in modules owned by different concerns (named so the next
reader does not look for a single owner).

## Classical (RSA, ECDSA, DSA, DH)

Classical here means the public-key primitives outside the split-out
families: RSA (v1.5, PSS, OAEP, X.509, X9.31), ECDSA, DSA, and DH.
ECDH and EdDSA have their own sections below. Multipart sign on
the rows below is served via planner buffering (updates buffer,
the final plans one `FxSign`); the backends expose one-shot
`sign` only, with no streaming leg (see CLASSICAL-2).

| Route | Recipe | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| RSA v1.5 sign/verify | `core/Haskoki/Recipe/RsaPkcs1.hs:74` (`rsaPkcs1Recipes`) | `core/Haskoki/Registry/Tables.hs:283` (`rsaPkcs1Descs`) | `src/Haskoki/Engine/Driver/Rsa.hs:65` (`rsaPkcs1SpecFor`) | `src/Haskoki/Engine/Backend.hs:1024` (`sign`) + `src/Haskoki/Engine/OpenSSL4.hs:375` + `src/Haskoki/Engine/Synthetic.hs:248` | `tests/recipes/RecipeRsaSpec.hs:76` + `tests/engine/OpenSSL/Rsa.hs:242` (`caseRsaKats`) + `tests/engine/SyntheticSpec.hs:1562` (`caseRsaRoundtrip`) | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| RSA PSS sign/verify | `core/Haskoki/Recipe/RsaPss.hs:154` (`rsaPssRecipes`) | `core/Haskoki/Registry/Tables.hs:315` (`rsaPssDescs`) | `src/Haskoki/Engine/Driver/Rsa.hs:85` (`rsaPssSpecFor`) | `sign`/`verify` as above | `tests/recipes/RecipePssSpec.hs:69` + `tests/engine/OpenSSLSpec.hs:52` (`caseRsaPssVectors`) | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| RSA OAEP encrypt/decrypt/wrap | `core/Haskoki/Recipe/RsaOaep.hs:156` (`rsaOaepRecipes`) | `core/Haskoki/Registry/Tables.hs:334` (`rsaOaepDescs`) | `src/Haskoki/Engine/Driver/Rsa.hs:104` (`rsaOaepParamsFor`) + `src/Haskoki/Engine/Driver.hs:614` (`FxCipher` OAEP arm) | `src/Haskoki/Engine/Backend.hs:1034` (`pkeyEncrypt`) + `src/Haskoki/Engine/OpenSSL4.hs:601` + `src/Haskoki/Engine/Synthetic.hs:284` | `tests/recipes/RecipeOaepSpec.hs:66` + `tests/engine/OpenSSLSpec.hs:53` (`caseRsaOaepVectors`) | Served |
| RSA X.509 raw sign/cipher | `core/Haskoki/Recipe/RsaX509.hs:86` (`rsaX509Recipes`) | `core/Haskoki/Registry/Tables.hs:357` (`rsaX509Descs`) | `src/Haskoki/Engine/Driver/Rsa.hs:123` (`rsaX509SigFor`) + `src/Haskoki/Engine/Driver.hs:616` (`FxCipher` X.509 arm) | `pkeyEncrypt`/`pkeyDecrypt` as above + `src/Haskoki/Engine/OpenSSL4.hs:633` | `tests/recipes/RecipeX509Spec.hs:82` + `tests/engine/OpenSSLSpec.hs:55` (`caseRsaX509Vectors`) | Served |
| RSA X9.31 sign/verify | `core/Haskoki/Recipe/RsaX931.hs:90` (`rsaX931Recipes`) | `core/Haskoki/Registry/Tables.hs:779` (`rsaX931Descs`) | `src/Haskoki/Engine/Driver/Rsa.hs:197` (`rsaX931SigFor`) | `sign`/`verify` as above | `tests/recipes/RecipeRsaX931Spec.hs:44` (`spec`) + `tests/engine/OpenSSLSpec.hs:56` (`caseRsaX931Vectors`) | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| ECDSA sign/verify | `core/Haskoki/Recipe/Ecdsa.hs:92` (`ecdsaRecipes`) | `core/Haskoki/Registry/Tables.hs:390` (`ecdsaDescs`) | `src/Haskoki/Engine/Driver/Ecdsa.hs:41` (`ecdsaSpecFor`) | `sign`/`verify` as above | `tests/recipes/RecipeEcdsaSpec.hs:83` + `tests/engine/OpenSSLSpec.hs:60` (`caseEcdsaCurvesVectors`) + `tests/engine/SyntheticSpec.hs:2095` (`caseEcdsaCurves`) | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| DSA sign/verify | `core/Haskoki/Recipe/Dsa.hs:89` (`dsaRecipes`) | `core/Haskoki/Registry/Tables.hs:415` (`dsaDescs`) | `src/Haskoki/Engine/Driver/Dsa.hs:33` (`dsaSpecFor`) | `sign`/`verify` as above | `tests/recipes/RecipeDsaSpec.hs:81` + `tests/engine/OpenSSL/Dsa.hs:177` (`caseDsa`) + `tests/engine/SyntheticSpec.hs:1889` (`caseDsaRoundtrip`) | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| DH derive (PKCS3 + X9.42) | `core/Haskoki/Recipe/Dh.hs:196` (`dhRecipes`) | `core/Haskoki/Registry/Tables.hs:870` (`dhDescs`) | `src/Haskoki/Engine/Driver/Dh.hs:35` (`dhParamsFor`) + `src/Haskoki/Engine/Driver.hs:1008` (`FxDerive` DH arm) | `src/Haskoki/Engine/Backend.hs:1078` (`dhDerive`) + `src/Haskoki/Engine/OpenSSL4.hs:951` + `src/Haskoki/Engine/Synthetic.hs:384` | `tests/recipes/RecipeDhSpec.hs:125` + `tests/engine/OpenSSL/Agreement.hs:340` (`caseDhAgree`) + `tests/engine/SyntheticSpec.hs:2180` (`caseDh`) | Served null-KDF only; see CLASSICAL-3/4 |
| CLASSICAL-1: RSA v1.5 single-part encrypt/decrypt | — | Registry lists sign/verify/wrap/recover only, no encrypt routes (`core/Haskoki/Registry/Tables.hs:283`) | `FxCipher` has OAEP/X.509 arms but no v1.5 arm (`src/Haskoki/Engine/Driver.hs:605`, falls to `otherwise` at `src/Haskoki/Engine/Driver.hs:618`); `runPkcs1` is wrap-only (`src/Haskoki/Engine/Driver/Rsa.hs:224`, called at `src/Haskoki/Engine/Driver.hs:943` + `src/Haskoki/Engine/Driver.hs:959`) | — | — | missing leg |
| CLASSICAL-2: streaming sign at the backend boundary (multipart served via planner buffering) | Buffered route served on plain slots: updates buffer purely and the final plans one `FxSign` over the concatenation (`core/Haskoki/Operation/Signature.hs:3`, `core/Haskoki/Operation/Signature.hs:253`); two-update ECDSA finals pass (`tests/c/consumer_roundtrip.c:1446`) | Registry comments record one-shot sign only, no streaming entry (`core/Haskoki/Registry/Tables.hs:278`, `core/Haskoki/Registry/Tables.hs:312`, `core/Haskoki/Registry/Tables.hs:350`, `core/Haskoki/Registry/Tables.hs:387`, `core/Haskoki/Registry/Tables.hs:412`) | — | Backends expose one-shot `sign` only, no init/update/final leg (`src/Haskoki/Engine/Backend.hs:1024`) | — | missing leg (the streaming backend API; the buffered route is served) |
| CLASSICAL-3: DH non-null KDF selectors | `core/Haskoki/Recipe/Dh.hs:4` (null-KDF only; others name a deferred dimension) | — | Driver maps null-KDF pairs only (`src/Haskoki/Engine/Driver/Dh.hs:35`) | — | Recipe spec pins the refusal (`tests/recipes/RecipeDhSpec.hs:125`) | refused by design (deferred dimension) |
| CLASSICAL-4: X9.42 hybrid + MQV derives | `core/Haskoki/Recipe/Dh.hs:29` (deferred list: no planner shape) | — | — | — | `spec/mechanisms.json:3884` (`CKM_X9_42_DH_HYBRID_DERIVE`) + `spec/mechanisms.json:3912` (`CKM_X9_42_MQV_DERIVE`) both `unsupported-with-reason` | absent |
| CLASSICAL-5: MD2 / RIPEMD128 RSA rows | — | — | — | No MD2 or RIPEMD-128 digest in either pinned provider | `spec/mechanisms.json` (`CKM_MD2_RSA_PKCS`, `CKM_RIPEMD128_RSA_PKCS`) both `planned` with `unsupported-with-reason` real | absent on the real leg; behavior stays `planned` |

## HKDF

HKDF has no Recipe module (there is no `core/Haskoki/Recipe/Hkdf.hs`;
`core/Haskoki/Recipe/Kdf.hs:40` states the HKDF-DATA arm of
`planDerive` serves that mechanism, not the KDF recipe). Ownership is
split across five hops: the C parameter classifier, the Framing codec,
the `planDerive` admission arms, the hand-written registry rows, and
the Driver/Kdf execution over the backend MAC entry. The table below
records that split; the gap rows name what each hop refuses.

| Route | Recipe / Framing | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| HKDF-DERIVE (expand + extract-and-expand) | `core/Haskoki/Operation/Derive/Framing.hs:39` (`hkdfDeriveMech`) + `core/Haskoki/Operation/Derive.hs:222` (`planDerive` DERIVE arm) | `core/Haskoki/Registry/ExplicitTables.hs:314` (`dHkdfDerive`) | `src/Haskoki/Engine/Driver/Kdf.hs:256` (`hkdfParamsFor`) + `src/Haskoki/Engine/Driver.hs:985` (`FxDerive` HKDF arm) | `src/Haskoki/Engine/Backend.hs:1017` (`macSign` HMAC PRF) + `src/Haskoki/Engine/OpenSSL4.hs:307` + `src/Haskoki/Engine/Synthetic.hs:233` | `tests/model/KeyManagement/Part3.hs:787` (`caseHkdfInfoCodec`) + `tests/model/KeyManagementSpec.hs:121` | Served over the SHA-2 PRF class; split ownership (HKDF-1) |
| HKDF-DATA (same KDF, data outputs) | `core/Haskoki/Operation/Derive/Framing.hs:51` (`hkdfDataMech`) + `core/Haskoki/Operation/Derive.hs:199` (`planDerive` DATA arm) | `core/Haskoki/Registry/ExplicitTables.hs:321` (`dHkdfData`) | Same HKDF arm as DERIVE (`src/Haskoki/Engine/Driver.hs:985` covers both; planner owns the output-class difference) | Same `macSign` composition as DERIVE | `tests/model/KeyManagement/Part5.hs:770` (`caseHkdfDataPlans`) + `tests/model/KeyManagement/Part5.hs:832` (`caseRealHkdfDataVector`) | Served; key-class templates deny, data templates take no length default |
| HKDF-KEY-GEN (symmetric keygen) | Sweep row, no KDF codec (served by the keygen planner) | `core/Haskoki/Registry/ExplicitTables.hs:208` (sweep row `CKM_HKDF_KEY_GEN`) | `src/Haskoki/Engine/Driver/KeyGen.hs:108` (`hkdfKeyGenMech` onto `GenSym`) | `src/Haskoki/Engine/Backend.hs:1038` (`generateKey`) | `tests/model/KeyManagement/KeygenSweep.hs:162` (sweep leg) | Served; keygen only, not the KDF |
| HKDF-1: no Recipe module | `core/Haskoki/Recipe/Kdf.hs:40` (HKDF-DATA served by `planDerive`, not by the KDF recipe); `ls core/Haskoki/Recipe/` shows no `Hkdf.hs` | Hand-written rows, no recipe table behind them (`core/Haskoki/Registry/ExplicitTables.hs:1`, module header) | Execution in Driver/Kdf (`src/Haskoki/Engine/Driver/Kdf.hs:269` `hkdfExpand`, `src/Haskoki/Engine/Driver/Kdf.hs:290` `hkdfExtractExpand`) | No dedicated HKDF backend entry; composed over `macSign` (`src/Haskoki/Engine/Driver.hs:985`) | — | ownership split: C classifier + Framing + `planDerive` + ExplicitTables + Driver/Kdf |
| HKDF-2: PRF class is SHA-2 only | Framing decodes any `kdfCodeDigest` PRF (`core/Haskoki/Operation/Derive/Framing.hs:123`) | — | C maps the seven SHA-2 hashes only; SHA-3, MD5, HMAC ids map to 0 and refuse (`cbits/standard_surface.c:2998` `hkdf_prf_code`) | — | — | missing leg (SHA-3 PRF has no route; see also SHA3-3) |
| HKDF-3: salt-as-key | — | — | C classifies salt-as-key unserved (`cbits/standard_surface.c:3019` `hkdf_params_class`) | — | — | missing leg (NULL/DATA salt served) |
| HKDF-4: extract-only | — | Planner refuses extract-only (`core/Haskoki/Operation/Derive.hs:210` DATA arm, `core/Haskoki/Operation/Derive.hs:229` DERIVE arm) + C refuses (`cbits/standard_surface.c:3019`) | Driver takes expand (`0x02`) or extract-and-expand only (`src/Haskoki/Engine/Driver/Kdf.hs:260`) | — | `tests/model/KeyManagement/Part5.hs:748` (`caseHkdfExtractOnlyRefused`) pins the refusal | refused by design (combine extract and expand) |

## ECDH

Two header mechanisms share the agreement parameter shape; only the
null-KDF selector is served. Montgomery bases agree under the plain
mechanism only. Shared data is accepted and ignored under the null
KDF (pinned, not a gap).

| Route | Recipe | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| Plain derive (`CKM_ECDH1_DERIVE`) | `core/Haskoki/Recipe/Ecdh.hs:210` (`ecdhRecipes`, cofactor flag `False`) | `core/Haskoki/Registry/Tables.hs:850` (`ecdhDescs`) | `src/Haskoki/Engine/Driver/Ecdh.hs:38` (`ecdhParamsFor`) + `src/Haskoki/Engine/Driver.hs:1001` (`FxDerive` ECDH arm) + `src/Haskoki/Engine/Driver/Ecdh.hs:57` (`runEcdh`) | `src/Haskoki/Engine/Backend.hs:1067` (`ecdhDerive`) + `src/Haskoki/Engine/OpenSSL4.hs:894` + `src/Haskoki/Engine/Synthetic.hs:372` | `tests/recipes/RecipeEcdhSpec.hs:93` + `tests/engine/OpenSSL/Agreement.hs:56` (`caseEcdhVectors`) + `tests/engine/SyntheticSpec.hs:2147` (`caseEcdh`) | Served null-KDF only |
| Cofactor derive (`CKM_ECDH1_COFACTOR_DERIVE`) | Same table, cofactor flag `True` (`core/Haskoki/Recipe/Ecdh.hs:210`) | Same group (`core/Haskoki/Registry/Tables.hs:850`) | Same arms; spec is `EcdhCofactor` (`src/Haskoki/Engine/Driver/Ecdh.hs:38`) | Same entries; cofactor threaded to libcrypto (`src/Haskoki/Engine/OpenSSL4.hs:894`) | Same suites as plain | Served over prime curves; Montgomery cofactor absent (ECDH-3) |
| ECDH-1: MQV derive | `core/Haskoki/Recipe/Ecdh.hs:36` (deferred list: absent from both pinned providers) | — | — | No MQV key exchange in either pinned provider | `spec/mechanisms.json:25270` (`CKM_ECMQV_DERIVE`) `unsupported-with-reason` | absent |
| ECDH-2: non-null KDF selectors | `core/Haskoki/Recipe/Ecdh.hs:5` (null-KDF only; every other selector names a deferred dimension) | — | Driver guards on the recipe (`src/Haskoki/Engine/Driver/Ecdh.hs:38`); malformed params refuse (`src/Haskoki/Engine/Driver.hs:1003`) | — | Recipe spec pins null-KDF mapping + refusals (`tests/recipes/RecipeEcdhSpec.hs:93`) | refused by design (deferred dimension) |
| ECDH-3: cofactor over Montgomery curves | `core/Haskoki/Recipe/Ecdh.hs:16` (named gap: clamping clears the cofactor; no PKCS#11 definition for the composed op) | — | — | Cofactor over XDH refuses typed (`src/Haskoki/Engine/OpenSSL4.hs:910`) | — | absent (plain Montgomery served; cofactor has no route) |

## EdDSA

One header mechanism with the pure-EdDSA parameter shape; only pure
(flag clear, empty context, or empty params) validates. Served curves
are Ed25519/Ed448.

| Route | Recipe | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| Pure sign/verify (`CKM_EDDSA`) | `core/Haskoki/Recipe/Eddsa.hs:132` (`eddsaRecipes`) | `core/Haskoki/Registry/Tables.hs:438` (`eddsaDescs`) | `src/Haskoki/Engine/Driver/Eddsa.hs:39` (`eddsaSpecFor`; curve hint at `src/Haskoki/Engine/Driver/Eddsa.hs:63`) | `src/Haskoki/Engine/Backend.hs:773` (`SigEdDSA`) + `src/Haskoki/Engine/OpenSSL4.hs:375` (`sign`) + `src/Haskoki/Engine/OpenSSL4.hs:1677` (`eddsaNativeCurve`) + `src/Haskoki/Engine/Synthetic.hs:248` | `tests/recipes/RecipeEddsaSpec.hs:82` + `tests/engine/OpenSSL/Dsa.hs:260` (`caseEddsa`) + `tests/engine/SyntheticSpec.hs:1946` (`caseEddsaRoundtrip`) | Served pure only, one-shot + buffered multipart (no streaming backend leg: EDDSA-3) |
| EDDSA-1: XEdDSA | `core/Haskoki/Recipe/Eddsa.hs:13` (not a recipe: absent from both pinned providers) | — | — | No XEdDSA in either pinned provider signature list | `spec/mechanisms.json:33871` (`CKM_XEDDSA`) `planned` with `unsupported-with-reason` real | absent |
| EDDSA-2: non-pure params (prehash set or non-empty context) | `core/Haskoki/Recipe/Eddsa.hs:8` (only pure validates; others translate and refuse at init) | — | Driver refuses unconditionally (`src/Haskoki/Engine/Driver/Eddsa.hs:71` `eddsaRefusal`) | — | Recipe spec pins pure mapping + init refusal (`tests/recipes/RecipeEddsaSpec.hs:82`) | refused by design |
| EDDSA-3: streaming sign at the backend boundary (multipart served via planner buffering) | Buffered route served on plain slots: updates buffer purely and the final plans one `FxSign` over the concatenation (`core/Haskoki/Operation/Signature.hs:3`, `core/Haskoki/Operation/Signature.hs:253`); two-update ECDSA finals pass (`tests/c/consumer_roundtrip.c:1446`) | Registry records one-shot sign only, no streaming entry (`core/Haskoki/Registry/Tables.hs:435`) | — | Backends expose one-shot `sign` only, no init/update/final leg (`src/Haskoki/Engine/Backend.hs:1024`) | — | missing leg (the streaming backend API; the buffered route is served) |

## SHA3

SHA3 spans four digest rows, eight HMAC rows (plain + general per
width), four keygen sweep rows, and the SHA3 hash-and-sign rows in
the RSA, ECDSA, and DSA recipes. All listed SHA3 routes below are
served on both backends; the gaps are the adjacent deferred digest
rows that bound this family plus the HKDF PRF exclusion.

| Route | Recipe | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| Digest (`CKM_SHA3_224/256/384/512`) | `core/Haskoki/Recipe/Digest.hs:65` (`digestRecipes`; SHA3 rows at `core/Haskoki/Recipe/Digest.hs:77`) | `core/Haskoki/Registry/ExplicitTables.hs:93` (`dSHA3_*`) | `src/Haskoki/Engine/Driver/Digest.hs:33` (`digestAlgFor`) | `src/Haskoki/Engine/Backend.hs:190` (`D_SHA3_*`) + `src/Haskoki/Engine/OpenSSL4.hs:233` (`digestOneShot`) + `src/Haskoki/Engine/Synthetic.hs:200` | `tests/recipes/RecipeDigestSpec.hs:58` (SHA3 pins at `tests/recipes/RecipeDigestSpec.hs:76`) + `tests/engine/OpenSSL/Digest.hs:95` (`caseDigestKats`) + `tests/engine/SyntheticSpec.hs:426` (`caseDigestWidths`) | Served |
| HMAC + HMAC-GENERAL (8 rows) | `core/Haskoki/Recipe/Hmac.hs:119` (`hmacRecipes`; SHA3 stems at `core/Haskoki/Recipe/Hmac.hs:139`) | `core/Haskoki/Registry/Tables.hs:256` (`hmacDescs`; SHA3 baselines at `core/Haskoki/Registry/Tables.hs:244`) | `src/Haskoki/Engine/Driver/Hmac.hs:29` (`hmacSpecFor`) | `src/Haskoki/Engine/Backend.hs:1017` (`macSign`) + `src/Haskoki/Engine/OpenSSL4.hs:307` + `src/Haskoki/Engine/Synthetic.hs:233` | `tests/recipes/RecipeHmacSpec.hs:71` + `tests/engine/OpenSSL/Digest.hs:160` (SHA3 HMAC KAT rows) | Served |
| RSA / ECDSA / DSA SHA3 hash-and-sign | `core/Haskoki/Recipe/RsaPkcs1.hs:84` + `core/Haskoki/Recipe/RsaPss.hs:162` + `core/Haskoki/Recipe/Ecdsa.hs:100` + `core/Haskoki/Recipe/Dsa.hs:97` (SHA3 rows) | `core/Haskoki/Registry/Tables.hs:271` (RSA baselines) + `core/Haskoki/Registry/Tables.hs:380` (ECDSA) + `core/Haskoki/Registry/Tables.hs:405` (DSA) | `src/Haskoki/Engine/Driver/Common.hs:52` (`rsaDigest` SHA3 arms) via the family dispatchers | `sign`/`verify` (`src/Haskoki/Engine/Backend.hs:1024`) | Family recipe specs + `tests/engine/OpenSSL/Rsa.hs:242` + `tests/engine/OpenSSLSpec.hs:60` + `tests/engine/OpenSSL/Dsa.hs:177` | Served one-shot + buffered multipart (no streaming backend leg: CLASSICAL-2) |
| SHA3 keygen sweep (4 rows) | Sweep rows, no digest codec | `core/Haskoki/Registry/ExplicitTables.hs:217` (`CKM_SHA3_*_KEY_GEN` sweep rows) | `src/Haskoki/Engine/Driver/KeyGen.hs:117` (SHA3 rows of `symKeygenLabels`) | `src/Haskoki/Engine/Backend.hs:1038` (`generateKey`) | `tests/model/KeyManagement/KeygenSweep.hs:171` (SHA3-HMAC sweep legs) | Served |
| SHA3-1: SHA-512/t family | `core/Haskoki/Recipe/Digest.hs:21` (deferred: no general-t digest in either pinned provider) | — | — | Default provider exposes full SHA-512 plus fixed 224/256 variants only; no general-t primitive | `spec/mechanisms.json:5880` (`CKM_SHA512_T`) `unsupported-with-reason` | absent (adjacent digest gap) |
| SHA3-2: MD2 / RIPEMD128 / GOST / FASTHASH | `core/Haskoki/Recipe/Digest.hs:23` (deferred list) | — | — | No EVP / provider primitive for any of the four | `spec/mechanisms.json:9892` (`CKM_MD2`) + `spec/mechanisms.json:10554` (`CKM_RIPEMD128`) + `spec/mechanisms.json:29012` (`CKM_GOSTR3411`) + `spec/mechanisms.json:25982` (`CKM_FASTHASH`) | absent (adjacent digest gaps) |
| SHA3-3: HKDF with SHA3 PRF | — | — | C refuses SHA-3 PRFs (`cbits/standard_surface.c:2998` comment names SHA-3 as mapping to 0) | — | — | missing leg (cross-family consumer gap; owner is HKDF-2) |

## AEAD

Three served algorithms: AES-GCM (caller IV, message path via the
classic shape), AES-CCM (single shape, `ulDataLen` enforced, no
message routes), ChaCha20-Poly1305 (fixed tag/nonce, no message
routes). No AEAD row serves wrap/unwrap.

| Route | Recipe | Registry | Driver | Backend | Tests | Gap |
| --- | --- | --- | --- | --- | --- | --- |
| AES-GCM encrypt/decrypt + message | `core/Haskoki/Recipe/Gcm.hs:36` (`gcmRecipes`) | `core/Haskoki/Registry/Tables.hs:955` (`aeadDescs`; GCM message routes at `core/Haskoki/Registry/Tables.hs:961`) | `src/Haskoki/Engine/Driver/Aead.hs:40` (`aeadSpecFor`) + `src/Haskoki/Engine/Driver.hs:608` (`FxCipher` GCM arm) + `src/Haskoki/Engine/Driver.hs:620` (`FxMessageCipher` GCM arm) | `src/Haskoki/Engine/Backend.hs:1030` (`aeadEncrypt`) + `src/Haskoki/Engine/OpenSSL4.hs:590` + `src/Haskoki/Engine/Synthetic.hs:277` | `tests/recipes/RecipeGcmSpec.hs:65` + `tests/engine/OpenSSL/Aead.hs:24` (`caseAeadReal`) + `tests/engine/SyntheticSpec.hs:1708` (`caseAeadRoundtrip`) | Served caller-IV only; see AEAD-1/2 |
| AES-CCM encrypt/decrypt | `core/Haskoki/Recipe/Ccm.hs:36` (`ccmRecipes`) | `core/Haskoki/Registry/Tables.hs:968` (CCM rows: encrypt/decrypt only, no message routes) | `src/Haskoki/Engine/Driver/Aead.hs:40` + `src/Haskoki/Engine/Driver.hs:610` (`FxCipher` CCM arm; no message arm) | Same AEAD entries as GCM + `src/Haskoki/Engine/OpenSSL4.hs:2251` (`aeadRun`) | `tests/recipes/RecipeCcmSpec.hs:70` + `tests/engine/OpenSSL/Aead.hs:84` (`caseAeadCcmReal`) + `tests/engine/SyntheticSpec.hs:1746` (`caseAeadCcmRoundtrip`) | Served; no message routes (AEAD-3) |
| ChaCha20-Poly1305 encrypt/decrypt | `core/Haskoki/Recipe/Chacha20.hs:51` (`chachaRecipes`; AEAD row) | `core/Haskoki/Registry/Tables.hs:977` (AEAD row: encrypt/decrypt only, no message routes) | `src/Haskoki/Engine/Driver/Aead.hs:40` + `src/Haskoki/Engine/Driver.hs:612` (`FxCipher` ChaCha arm; no message arm) | Same AEAD entries as GCM | `tests/recipes/RecipeChacha20Spec.hs:82` + `tests/engine/OpenSSLSpec.hs:92` (`caseChachaPolyReal`) | Served; no message routes (AEAD-3) |
| AEAD-1: provider-generated IV (GCM) | `core/Haskoki/Recipe/Gcm.hs:6` (the generated-IV convention never translates; refused downstream) | — | Caller IV 1..128 bytes only (validated by `gcmParamsValid` via `src/Haskoki/Engine/Driver/Aead.hs:52`) | — | — | missing leg |
| AEAD-2: native message-params shape (GCM) | — | Registry message routes take the classic shape + per-message image (`core/Haskoki/Registry/Tables.hs:961`) | Native `CK_GCM_MESSAGE_PARAMS` images refuse (`core/Haskoki/Operation/Message.hs:228` `checkMsgCipherParams`) | — | — | native shape refused; classic shape served |
| AEAD-3: message routes for CCM / ChaCha20-Poly1305 | — | Registry lists encrypt/decrypt only (`core/Haskoki/Registry/Tables.hs:968`, `core/Haskoki/Registry/Tables.hs:977`) | `FxMessageCipher` has a GCM arm only (`src/Haskoki/Engine/Driver.hs:620`); CCM/ChaCha fall to the guard refusal (`src/Haskoki/Engine/Driver.hs:622`) | — | — | missing legs |
| AEAD-4: wrap/unwrap for any AEAD row | — | Registry lists no wrap routes (`core/Haskoki/Registry/Tables.hs:955`) | `FxWrap`/`FxUnwrap` have no AEAD arms (`src/Haskoki/Engine/Driver.hs:935`, `src/Haskoki/Engine/Driver.hs:951`) | — | `spec/mechanisms.json` notes on `CKM_AES_GCM`: no wrap/unwrap routes; wrapping stays CBC-shaped | missing legs (by construction) |
