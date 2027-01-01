# What the served mechanisms leave out

`docs/coverage.md` lists every mechanism, with the reason where one is not served. It is
made from `spec/mechanisms.json`. This page lists only the parameters and forms that a
served mechanism refuses.

| Mechanism | Not served | Owner of the rule |
|---|---|---|
| `CKM_X9_42_DH_DERIVE` | the hybrid and MQV forms | `Recipe/Dh.hs` |
| `CKM_ECDH1_COFACTOR_DERIVE` | X25519 and X448: clamping already clears the cofactor | `Recipe/Ecdh.hs` |
| `CKM_AES_GCM`, `CKM_AES_CCM` | `C_WrapKey` and `C_UnwrapKey`; the authenticated wrap calls are served | `Registry/Tables.hs` |
| RSA, ECDSA, DSA and EdDSA signatures over the data itself | a stream: the parts are collected and signed at the end | `Operation/Signature.hs` |
