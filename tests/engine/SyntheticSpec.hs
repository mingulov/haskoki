{- | Synthetic backend tests (A2 convergence).

The synthetic test double through the
'CryptoBackend' class interface (not the old record): fixed digest
bytes for a fixed input, explicit open seeds, the capability report,
the not-yet-migrated surface answering Unsupported, and guard order
on a closed backend.
-}
{-# LANGUAGE OverloadedStrings #-}
module SyntheticSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)
import SyntheticTests.Contract
import SyntheticTests.Families
import SyntheticTests.Resources

spec :: TestTree
spec = testGroup "synthetic engine"
  [ testCase "digest fixed bytes through class" caseDigestClass
  , testCase "XOF output at the requested length" caseDigestXof
  , testCase "open seeds and capability report" caseOpenCaps
  , testCase "not-yet-migrated surface answers Unsupported" caseUnsupportedRest
  , testCase "closed backend keeps guard order" caseClosedGuards
  , testCase "multipart digest equals one-shot" caseDigestMultipart
  , testCase "Streamed equals one-shot, all algorithms" caseDigestStreamAll
  , testCase "digest snapshots are versioned and restorable" caseDigestSnapshot
  , testCase "mac roundtrip and tamper detection" caseMac
  , testCase "signatures verify by key identity" caseSign
  , testCase "cipher reversible with explicit length" caseCipher
  , testCase "keygen deterministic on seed and sequence" caseKeygen
  , testCase "key registry lifecycle" caseRegistry
  , testCase "pairs verify across, key snapshots versioned" casePairs
  , testCase "rng streams: same seed plus schedule" caseRng
  , testCase "fixture identities pinned" caseFixtures
  , testCase "capability report is exactly the synthetic set" caseCapsFull
  , testCase "fresh synthetic capabilities hold no thunk" caseSynthCapsEvaluated
  , testCase "forceCaps covers every String and Int field" caseForceCapsCoverage
  , testCase "driver bridge answers over synthetic" caseDriverBridge
  , testCase "Verify backend failure keeps its category" caseVerifyCategory
  , testCase "Verify bad key interprets per function" caseVerifyBadKeyCell
  , testCase "KEM generation and encaps roundtrip" caseKemRoundtrip
  , testCase "Digest widths per algorithm" caseDigestWidths
  , testCase "Multipart final honors the init alg" caseMultipartAlg
  , testCase "Digest snapshot roundtrips the alg" caseSnapshotAlg
  , testCase "HMAC widths per algorithm" caseHmacWidths
  , testCase "HMAC truncation honored and bounded" caseHmacTrunc
  , testCase "Block-cipher specs roundtrip per geometry" caseCipherSpecs
  , testCase "Wrap specs thread the caller IV" caseWrapIv
  , testCase "ECDH wrap compositions roundtrip (opaque)" caseEcdhCompWrap
  , testCase "RSA wrap composition roundtrips (synthetic)" caseRsaCompWrap
  , testCase "pub-from-priv synthetic double" casePubFromPrivSynth
  , testCase "Legacy-cipher specs roundtrip per width" caseLegacyCipherSpecs
  , testCase "RSA v1.5 specs roundtrip per digest" caseRsaRoundtrip
  , testCase "RSA-PSS specs roundtrip per salt" casePssRoundtrip
  , testCase "RSA-OAEP envelopes bind params" caseOaepRoundtrip
  , testCase "RSA-OAEP small moduli keep the libcrypto bound" caseOaepSmallModulus
  , testCase "RSA PKCS#1 v1.5 envelopes roundtrip, never cross-open" casePkcs1Roundtrip
  , testCase "RSA-X.509 k-blocks roundtrip, pad left" caseX509Roundtrip
  , testCase "RSA-X.509 signatures roundtrip per key" caseX509Sign
  , testCase "RSA-X9.31 specs roundtrip per digest" caseX931Roundtrip
  , testCase "Poly1305 tags roundtrip at 16 bytes" casePoly1305Roundtrip
  , testCase "KMAC tags roundtrip at exact lengths" caseKmacRoundtrip
  , testCase "synthetic AEAD seals deterministically" caseAeadRoundtrip
  , testCase "synthetic CCM seals deterministically" caseAeadCcmRoundtrip
  , testCase "ECDSA curves and digests roundtrip" caseEcdsaCurves
  , testCase "DSA digests and raw roundtrip" caseDsaRoundtrip
  , testCase "EdDSA curves roundtrip" caseEddsaRoundtrip
  , testCase "ML-DSA levels roundtrip" caseMldsaRoundtrip
  , testCase "SLH-DSA sets roundtrip" caseSlhdsaRoundtrip
  , testCase "ECDH agreements separate and replay" caseEcdh
  , testCase "DH agreements separate and replay" caseDh
  , testCase "CMAC tags separate and truncate" caseCmac
  , testCase "3DES-MAC tags separate and truncate" caseDes3mac
  , testCase "CBC-MAC tags separate and truncate" caseCbcMac
  , testCase "XCBC-MAC tags separate, 128-only" caseXcbc
  , testCase "GMAC tags separate over synthetic GCM" caseGmac
  , testCase "KDF output separates and truncates" caseKdf
  , testCase "TLS-PRF output separates and truncates" caseTlsPrf
  , testCase "TLS-KDF rows separate and refuse" caseTlsKdf
  , testCase "IKE rows separate and refuse" caseIke
  , testCase "IKEv2 multi-key separates and refuses" caseIke2
  , testCase "IKEv2 resumption separates and refuses" caseIke2Resume
  , testCase "external-mu separates and refuses" caseMuGen
  , testCase "ssh-kdf separates and refuses" caseSshKdf
  , testCase "byte-op rows separate and refuse" caseByteOps
  , testCase "key-material rows separate and refuse" caseKeyMat
  , testCase "PBE rows separate and refuse" casePbe
  , testCase "SSL3 rows separate and refuse" caseSsl3
  , testCase "SP800-108 modes separate, length bound" caseSp800
  , testCase "HOTP codes separate, keygen lengths" caseHotp
  , testCase "Specials refuse explicitly" caseSpecialsRefuse
  , testCase "Random bytes deterministic on seed" caseRandomBytes
  , testCase "seedRandom replays and re-origins" caseSeedRandomReplay
  , testCase "seedRandom bounds: vacuous empty, 1 MiB cap" caseSeedRandomBounds
  ]
