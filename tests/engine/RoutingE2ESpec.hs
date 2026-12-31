{- | A1 routed end-to-end proofs over the real backend.

Acceptance 2: a digest one-shot executes through the FULL chain
Request -> Transition -> planner -> production driver -> real
OpenSSL4 backend -> output planner, asserting FIPS KAT digest bytes
from the commit outputs. Companion cases pin the production
'Driver' mapping per effect (KATs where fixed, round-trips where
randomized) plus the keyed sign\/verify path through
'planCall'\/'finishEffect'.
-}
{-# LANGUAGE OverloadedStrings #-}
module RoutingE2ESpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)
import RoutingTests.Families
import RoutingTests.Shapes

spec :: TestTree
spec = testGroup "Routed end-to-end"
  [ testCase "ACCEPTANCE 2: digest one-shot full chain, KAT bytes" caseDigestE2E
  , testCase "driver: digest KAT + unknown mechanism" caseDriverDigest
  , testCase "driver: hmac sign/verify + key errors" caseDriverHmac
  , testCase "driver: aes KAT + size errors" caseDriverAes
  , testCase "driver: RSA wrap/unwrap roundtrip, modulus-wide" caseDriverRsaWrap
  , testCase "driver: RSA-X.509 wrap/unwrap, trailing key bytes" caseDriverRsaX509Wrap
  , testCase "driver: RSA v1.5 cipher FxCipher/FxMessageCipher" caseDriverPkcsCipher
  , testCase "driver: gcm roundtrip + tamper fails closed" caseDriverGcm
  , testCase "driver: ccm roundtrip + datalen + tamper" caseDriverCcm
  , testCase "driver: ecdsa roundtrip both encodings" caseDriverEcdsa
  , testCase "driver: mldsa pre-hash roundtrip + generic" caseDriverMldsaPrehash
  , testCase "driver: slhdsa pre-hash roundtrip + generic" caseDriverSlhdsaPrehash
  , testCase "driver: ecdh agree + truncate + refuse" caseDriverEcdh
  , testCase "driver: ecdh X9.63 KDF known answers" caseDriverEcdhX963
  , testCase "driver: dh agree + truncate + refuse" caseDriverDh
  , testCase "driver: cmac KATs + truncate + refuse" caseDriverCmac
  , testCase "driver: 3des-mac KATs + truncate + refuse" caseDriverDes3Mac
  , testCase "driver: cbc-mac KATs + truncate + refuse" caseDriverCbcMac
  , testCase "driver: xcbc KATs + refuse" caseDriverXcbc
  , testCase "driver: gmac KATs + refuse" caseDriverGmac
  , testCase "driver: kdf vectors + refuse" caseDriverKdf
  , testCase "driver: sp800-108 vectors + refuse" caseDriverSp800
  , testCase "driver: tls-kdf vectors + refuse" caseDriverTlsKdf
  , testCase "driver: ike vectors + refuse" caseDriverIke
  , testCase "driver: ike2 multi-key vectors + refuse" caseDriverIke2
  , testCase "driver: ssh-kdf vectors + refuse" caseDriverSshKdf
  , testCase "driver: ike2 resumption vectors + refuse" caseDriverIke2Resume
  , testCase "driver: byte-op vectors + refuse" caseDriverByteOps
  , testCase "driver: key-material vectors + refuse" caseDriverKeyMat
  , testCase "driver: pbkd2 keygen vector" caseDriverPbkd2Gen
  , testCase "driver: pbe keygen vectors" caseDriverPbe
  , testCase "driver: ssl3 mac vectors + refuse" caseDriverSsl3Mac
  , testCase "driver: x931 vectors + refuse" caseDriverX931
  , testCase "driver: poly1305 vector + refuse" caseDriverPoly1305
  , testCase "driver: tls-prf vectors + refuse" caseDriverTlsPrf
  , testCase "driver: hotp vectors + refuse" caseDriverHotp
  , testCase "driver: blake2b-512 digest/hmac/general + refuse" caseDriverBlake2b512
  , testCase "driver: blake2b-256 digest/hmac/general + refuse" caseDriverBlake2b256
  , testCase "driver: chacha20 KAT + poly KAT + tamper + refuse" caseDriverChacha
  , testCase "driver: camellia-ctr KAT + stream + refuse" caseDriverCamelliaCtr
  , testCase "driver: legacy KAT + rc2 params + refuse" caseDriverLegacy
  , testCase "driver: encrypt-data goldens + truncate + refuse" caseDriverEncryptData
  , testCase "driver: message cipher/sign/verify" caseDriverMessage
  , testCase "driver: recovery is honestly unsupported" caseDriverRecover
  , testCase "driver: encodeResult mapping" caseEncodeResult
  , testCase "routed hmac sign E2E, tag in commit" caseSignE2E
  , testCase "routed hmac verify E2E, verdict commits" caseVerifyE2E
  , testCase "Multipart digest feeds the backend" caseDigestStreamsFeeds
  , testCase "rejected one-shots leave no backend digest contexts" caseRejectedOneShotsDrainBackend
  , testCase "gcm checked parameters drive the backend vector end to end" caseGcmCheckedVector
  , testCase "gcm traced overwrites fail closed" caseGcmTracedOverwrites
  ]
