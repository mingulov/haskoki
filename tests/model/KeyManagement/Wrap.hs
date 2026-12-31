{- | KeyManagement Wrap: wrap, unwrap and authenticated wrapping.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Wrap
  ( caseWrapRoundtrip
  , caseAesKwWrapRoundtrip
  , caseAesKwpWrapRoundtrip
  , caseAesKwPkcs7WrapRoundtrip
  , caseEcdhCompWrapRoundtrip
  , caseRsaCompWrapRoundtrip
  , caseUnwrapKeyTypeLength
  , caseRsaWrapRoundtrip
  , caseRsaWrapMismatch
  , caseRsaX509Wrap
  , caseRecoverAttrs
  , caseAuthWrapRoundtrip
  , casePadMirror
  , caseRealWrapVector
  , caseRealAuthWrap
  ) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Model
  ( ObjectState (..)
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingWork (..)
  , aesCbcMech
  , ckkAes
  , ckkGenericSecret
  , ckkRsa
  , ckoPublicKey
  , ckoSecretKey
  , ecKeyPairGenMech
  , finishWork
  , keyBytesOf
  , planAuthUnwrapKey
  , planAuthWrapKey
  , planGenerateKeyPair
  , planUnwrapKey
  , planWrapKey
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ReturnCode (..)
  )
import KeyManagement.Fixtures
import KeyManagement.Part2Fixtures

-- ---------------------------------------------------------------------------
-- Part 5: real-backend proofs (implemented capabilities only)
-- ---------------------------------------------------------------------------
import Data.Bits (xor)
import Haskoki.Attribute (encodeValue)
import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Operation.KeyManagement
  ( aesKwMech
  , aesKwPadMech
  , aesKwpMech
  , aesKwp7Mech
  , ecdhAesKwMech
  , ecdhCofAesKwMech
  , ecdhXAesKwMech
  , ckkEc
  , montgomeryKeyPairGenMech
  , genericSecretKeyGenMech
  , keyPairCompatible
  , padPkcs7
  , policyFromObject
  , rsaAesKwMech
  , rsaOaepMech
  , rsaPkcsMech
  , rsaX509Mech
  , unpadPkcs7
  )
import Haskoki.Registry
  ( Operation (..)
  )
import Haskoki.Recipe.RsaOaep (encodeOaepParams)
import Haskoki.Recipe.WrapComp (encodeWrapCompEcdhParams)
import Haskoki.Recipe.WrapCompRsa (encodeWrapCompRsaParams)

-- ---------------------------------------------------------------------------
-- Pre-master keygens (slice 11a, phase 2)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

caseWrapRoundtrip :: IO ()
caseWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  -- Length query first: padded length, no effect planned.
  case planWrapKey m2 st aesCbcMech iv16 wrapH targetH IntentNull of
    KeyImmediate (Immediate c) -> do
      assertEqual "wrap query length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 16))]
        (pcOutputs c)
      assertEqual "query publishes nothing" (StateDelta []) (pcDelta c)
    other -> assertFailure ("wrap query is not an Immediate commit: " ++ show other)
  -- Wrap for real.
  blob <- case planWrapKey m2 st aesCbcMech iv16 wrapH targetH (IntentBuffer 16) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> do
          assertEqual "wrap publishes nothing" (StateDelta []) (pcDelta c)
          case pcOutputs c of
            [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
            o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("wrap plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 16 (BS.length blob)
  assertBool "blob differs from plaintext" (blob /= targetMat)
  -- Unwrap under a fresh template: material back, attributes landed.
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        , (AttrLabel, ValBytes "unwrapped")
        , (AttrEncrypt, ValBool True)
        ]
  case planUnwrapKey defaultRules m2 st aesCbcMech iv16 wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
      assertEqual "label landed"
        (Just (ValBytes "unwrapped")) (Map.lookup AttrLabel (osAttrs ost))
      assertEqual "usage landed" (Just (ValBool True)) (Map.lookup AttrEncrypt (osAttrs ost))
    other -> assertFailure ("unwrap plan is not an effect: " ++ show other)
  -- A minimal template mints explicit import history: protection
  -- defaults (non-sensitive, extractable) plus false origin rows.
  let bareTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        ]
  case planUnwrapKey defaultRules m2 st aesCbcMech iv16 wrapH blob bareTmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "minimal sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (osAttrs ost))
      assertEqual "minimal extractable"
        (Just (ValBool True)) (Map.lookup AttrExtractable (osAttrs ost))
      assertEqual "minimal always-sensitive"
        (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (osAttrs ost))
      assertEqual "minimal never-extractable"
        (Just (ValBool False)) (Map.lookup AttrNeverExtractable (osAttrs ost))
      assertEqual "minimal local"
        (Just (ValBool False)) (Map.lookup AttrLocal (osAttrs ost))
      assertEqual "minimal key-gen mechanism"
        (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (osAttrs ost))
    other -> assertFailure ("bare unwrap plan is not an effect: " ++ show other)

-- | Extractable generic-secret template with caller-chosen length
-- (ragged wrap targets the AES keygen bounds cannot mint).
secretTmplN :: Int -> [(AttributeType, AttributeValue)]
secretTmplN n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool True)
  ]

caseAesKwWrapRoundtrip :: IO ()
caseAesKwWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  -- Length query first: 16 + 8 expansion, no effect planned.
  case planWrapKey m2 st aesKwMech BS.empty wrapH targetH IntentNull of
    KeyImmediate (Immediate c) -> do
      assertEqual "kw query length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 24))]
        (pcOutputs c)
      assertEqual "query publishes nothing" (StateDelta []) (pcDelta c)
    other -> assertFailure ("kw query is not an Immediate commit: " ++ show other)
  -- Short buffer refuses with the predicted length.
  case planWrapKey m2 st aesKwMech BS.empty wrapH targetH (IntentBuffer 23) of
    KeyImmediate (Reject r) -> do
      assertEqual "short buffer code" CKR_BUFFER_TOO_SMALL (rejCode r)
      assertEqual "short buffer length"
        [NativeOutput (RegionBytes "wrapped" (IntentBuffer 23)) (encodeValue (ValULong 24))]
        (rejOutputs r)
    other -> assertFailure ("kw short buffer is not a Reject: " ++ show other)
  -- Non-empty parameters refuse (KW takes empty params like ECB).
  case planWrapKey m2 st aesKwMech iv16 wrapH targetH IntentNull of
    KeyDenied d -> assertEqual "params code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("kw params accepted, got: " ++ show other)
  -- Wrap for real.
  blob <- case planWrapKey m2 st aesKwMech BS.empty wrapH targetH (IntentBuffer 24) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> do
          assertEqual "wrap publishes nothing" (StateDelta []) (pcDelta c)
          case pcOutputs c of
            [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
            o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("kw plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 24 (BS.length blob)
  assertBool "blob differs from plaintext" (blob /= targetMat)
  -- Unwrap under a fresh template: material back.
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        , (AttrLabel, ValBytes "unwrapped-kw")
        ]
  case planUnwrapKey defaultRules m2 st aesKwMech BS.empty wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
    other -> assertFailure ("kw unwrap plan is not an effect: " ++ show other)
  -- An 8-byte target is below the KW floor (generic secret mints
  -- what AES keygen bounds forbid).
  (m4, shortH) <- genKeyWith answer m2 st genericSecretKeyGenMech (secretTmplN 8)
  case planWrapKey m4 st aesKwMech BS.empty wrapH shortH IntentNull of
    KeyDenied d -> assertEqual "floor code" CKR_DATA_LEN_RANGE (kdCode d)
    other -> assertFailure ("short target accepted, got: " ++ show other)
  -- A 16-byte blob cannot be a KW wrap (minimum 24).
  case planUnwrapKey defaultRules m2 st aesKwMech BS.empty wrapH (BS.replicate 16 0) tmpl of
    KeyDenied d -> assertEqual "blob code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("short blob accepted, got: " ++ show other)

caseAesKwpWrapRoundtrip :: IO ()
caseAesKwpWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genKeyWith answer m1 st genericSecretKeyGenMech (secretTmplN 20)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  assertEqual "target length" 20 (BS.length targetMat)
  -- Length query: ceil8(20) + 8 = 32, no effect planned.
  case planWrapKey m2 st aesKwpMech BS.empty wrapH targetH IntentNull of
    KeyImmediate (Immediate c) ->
      assertEqual "kwp query length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 32))]
        (pcOutputs c)
    other -> assertFailure ("kwp query is not an Immediate commit: " ++ show other)
  -- Wrap under the PAD alias, unwrap under KWP: the equation holds
  -- end to end (same RFC 5649 construction).
  blob <- case planWrapKey m2 st aesKwPadMech BS.empty wrapH targetH (IntentBuffer 32) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("pad plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 32 (BS.length blob)
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
  case planUnwrapKey defaultRules m2 st aesKwpMech BS.empty wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
    other -> assertFailure ("kwp unwrap plan is not an effect: " ++ show other)
  -- A 10-byte blob is not KWP framing (multiple of 8, >= 16).
  case planUnwrapKey defaultRules m2 st aesKwpMech BS.empty wrapH (BS.replicate 10 0) tmpl of
    KeyDenied d -> assertEqual "blob code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("ragged blob accepted, got: " ++ show other)

-- | KW-PKCS7 pads the target to the 8-byte quantum (always
-- padding) and wraps with RFC 3394 under the default AIV or a
-- caller 8-byte IV: a 20-byte target queries 32 (24 padded + 8),
-- wraps/unwraps end to end under the same IV, and fails closed
-- (reject, nothing published) under the wrong IV.
caseAesKwPkcs7WrapRoundtrip :: IO ()
caseAesKwPkcs7WrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genKeyWith answer m1 st genericSecretKeyGenMech (secretTmplN 20)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  assertEqual "target length" 20 (BS.length targetMat)
  let iv8 = BS.pack [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]
      queryLen params = case planWrapKey m2 st aesKwp7Mech params wrapH targetH IntentNull of
        KeyImmediate (Immediate c) -> pure (pcOutputs c)
        other -> assertFailure ("pkcs7 query is not an Immediate commit: " ++ show other) >> undefined
  -- Length query: pad 20 -> 24, + 8 wrap = 32 (same under
  -- either IV: the IV is not part of the blob).
  assertEqual "pkcs7 query length default iv"
    [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 32))]
    =<< queryLen BS.empty
  assertEqual "pkcs7 query length caller iv"
    [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 32))]
    =<< queryLen iv8
  -- A 4-byte IV is neither empty nor 8: refused.
  case planWrapKey m2 st aesKwp7Mech (BS.replicate 4 0) wrapH targetH IntentNull of
    KeyDenied d -> assertEqual "iv code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("ragged iv accepted, got: " ++ show other)
  -- Wrap under the caller IV, unwrap under the same IV.
  blob <- case planWrapKey m2 st aesKwp7Mech iv8 wrapH targetH (IntentBuffer 32) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("pkcs7 plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 32 (BS.length blob)
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
  case planUnwrapKey defaultRules m2 st aesKwp7Mech iv8 wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
    other -> assertFailure ("pkcs7 unwrap plan is not an effect: " ++ show other)
  -- Unwrap under the WRONG (empty) IV plans, then the driver
  -- answers AuthFailed and the finish rejects with nothing
  -- published (fail closed, never wrong plaintext).
  case planUnwrapKey defaultRules m2 st aesKwp7Mech BS.empty wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Reject r -> assertEqual "wrong iv publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("wrong-iv unwrap committed, got: " ++ show other)
    other -> assertFailure ("wrong-iv unwrap plan is not an effect: " ++ show other)
  -- A 7-byte target is below the floor (pads to 8 < 16).
  (m4, shortH) <- genKeyWith answer m2 st genericSecretKeyGenMech (secretTmplN 7)
  case planWrapKey m4 st aesKwp7Mech BS.empty wrapH shortH IntentNull of
    KeyDenied d -> assertEqual "floor code" CKR_DATA_LEN_RANGE (kdCode d)
    other -> assertFailure ("short target accepted, got: " ++ show other)
  -- A 16-byte blob is not PKCS7 framing (multiple of 8, >= 24).
  case planUnwrapKey defaultRules m2 st aesKwp7Mech BS.empty wrapH (BS.replicate 16 0) tmpl of
    KeyDenied d -> assertEqual "blob code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("short blob accepted, got: " ++ show other)

caseEcdhCompWrapRoundtrip :: IO ()
caseEcdhCompWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  -- EC recipient pair with the marks (synthetic opaque material:
  -- transport prefix 69, agreement secret 72). Composition wrap
  -- takes the PUBLIC half, unwrap takes the private half.
  let ecPubWrapTmpl = ecPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      ecPrivWrapTmpl = ecPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
  (m1, pubH, privH) <- case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech ecPubWrapTmpl ecPrivWrapTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      pub <- handleOf (pcOutputs c !! 0)
      priv <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', pub, priv)
    other -> assertFailure ("EC keypair plan is not an effect: " ++ show other) >> undefined
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  let params128 = encodeWrapCompEcdhParams 0 BS.empty 128
      queryLen m wh mech ps = case planWrapKey m st mech ps wh targetH IntentNull of
        KeyImmediate (Immediate c) -> pure (pcOutputs c)
        other -> assertFailure ("comp query is not an Immediate commit: " ++ show other) >> undefined
  -- Length query: opaque transport 69 + KWP(16) 24 = 93.
  assertEqual "comp query length"
    [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 93))]
    =<< queryLen m2 pubH ecdhAesKwMech params128
  -- Short buffer answers the length and refuses.
  case planWrapKey m2 st ecdhAesKwMech params128 pubH targetH (IntentBuffer 92) of
    KeyImmediate (Reject r) -> do
      assertEqual "short code" CKR_BUFFER_TOO_SMALL (rejCode r)
      assertEqual "short length"
        [NativeOutput (RegionBytes "wrapped" (IntentBuffer 92)) (encodeValue (ValULong 93))]
        (rejOutputs r)
    other -> assertFailure ("short buffer accepted, got: " ++ show other)
  -- Full wrap: 93 bytes, opaque transport prefix + KWP tail.
  blob <- case planWrapKey m2 st ecdhAesKwMech params128 pubH targetH (IntentBuffer 93) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("comp plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 93 (BS.length blob)
  assertEqual "opaque prefix tag" "HKS1" (BS.take 4 blob)
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        ]
  -- Unwrap roundtrip recovers the target material.
  case planUnwrapKey defaultRules m2 st ecdhAesKwMech params128 privH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      mu <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle mu h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
    other -> assertFailure ("comp unwrap plan is not an effect: " ++ show other)
  -- Tampered KWP tail plans, then the driver answers AuthFailed
  -- and the finish rejects with nothing published (fail closed).
  let (pre, tailB) = BS.splitAt 69 blob
      badTail = BS.pack [BS.index tailB 0 `xor` 0x01] <> BS.drop 1 tailB
  case planUnwrapKey defaultRules m2 st ecdhAesKwMech params128 privH (pre <> badTail) tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Reject r -> assertEqual "tamper publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("tampered unwrap committed, got: " ++ show other)
    other -> assertFailure ("tampered unwrap plan is not an effect: " ++ show other)
  -- Bad parameters: off-set strengths refuse argument-bad
  -- (malformed), unserved KDFs refuse parameter-invalid (the open
  -- KDF enum is a feature refusal, not a malformed struct).
  case planWrapKey m2 st ecdhAesKwMech (encodeWrapCompEcdhParams 1 BS.empty 128) pubH targetH IntentNull of
    KeyDenied d -> assertEqual "kdf code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("non-null kdf accepted, got: " ++ show other)
  case planWrapKey m2 st ecdhAesKwMech (encodeWrapCompEcdhParams 0 BS.empty 512) pubH targetH IntentNull of
    KeyDenied d -> assertEqual "strength code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("off-set strength accepted, got: " ++ show other)
  -- Foreign wrapping keys refuse type-inconsistent: an AES
  -- secret, an RSA public half, and the EC PRIVATE half (wrap
  -- takes the public half; the swapped-roles regression pin).
  (m3, aesH) <- genAesKey answer m2 st wrapKeyTmpl
  case planWrapKey m3 st ecdhAesKwMech params128 aesH targetH IntentNull of
    KeyDenied d -> assertEqual "aes code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("AES wrapping accepted, got: " ++ show other)
  (m4, rsaH) <- plantKey m3 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkRsa)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    ]
    (BS.replicate 32 0x43)
  case planWrapKey m4 st ecdhAesKwMech params128 rsaH targetH IntentNull of
    KeyDenied d -> assertEqual "rsa code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("RSA wrapping accepted, got: " ++ show other)
  case planWrapKey m4 st ecdhAesKwMech params128 privH targetH IntentNull of
    KeyDenied d -> assertEqual "priv-half code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("private-half wrapping accepted, got: " ++ show other)
  case planUnwrapKey defaultRules m4 st ecdhAesKwMech params128 pubH blob tmpl of
    KeyDenied d -> assertEqual "pub-half unwrap code" CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("public-half unwrap accepted, got: " ++ show other)
  -- Row gates: X refuses the EC key, cofactor refuses Montgomery.
  case planWrapKey m2 st ecdhXAesKwMech params128 pubH targetH IntentNull of
    KeyDenied d -> assertEqual "x/ec code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("X over EC accepted, got: " ++ show other)
  (m5, montPubH) <- case planGenerateKeyPair defaultRules m4 st montgomeryKeyPairGenMech
      (xdPubTmpl ++ [(AttrWrap, ValBool True)])
      (xdPrivTmpl ++ [(AttrUnwrap, ValBool True)]) of
    KeyEffect pw fx -> do
      res <- answer m4 fx
      c <- finishCommit m4 st pw res 2
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m4 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("Montgomery keypair plan is not an effect: " ++ show other) >> undefined
  case planWrapKey m5 st ecdhCofAesKwMech params128 montPubH targetH IntentNull of
    KeyDenied d -> assertEqual "cof/mont code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("cofactor over Montgomery accepted, got: " ++ show other)
  -- Plain over Montgomery plans (opaque 69 + KWP 24 = 93).
  assertEqual "plain/mont query length"
    [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 93))]
    =<< queryLen m5 montPubH ecdhAesKwMech params128
  -- Blob framing: short and ragged tails refuse argument-bad.
  case planUnwrapKey defaultRules m2 st ecdhAesKwMech params128 privH (BS.replicate 80 0) tmpl of
    KeyDenied d -> assertEqual "short blob code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("short blob accepted, got: " ++ show other)
  case planUnwrapKey defaultRules m2 st ecdhAesKwMech params128 privH (BS.replicate 69 0 <> BS.replicate 20 0) tmpl of
    KeyDenied d -> assertEqual "ragged code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("ragged tail accepted, got: " ++ show other)
  -- The secret-width rule: a P-192 key (24-byte secret) refuses
  -- AES-256 but serves AES-128 (49 + 24 = 73).
  let p192oid = BS.pack [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01]
  (m6, p192H) <- plantKey m5 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkEc)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    ]
    ("junk" <> p192oid <> "junk")
  case planWrapKey m6 st ecdhAesKwMech (encodeWrapCompEcdhParams 0 BS.empty 256) p192H targetH IntentNull of
    KeyDenied d -> assertEqual "width code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("P-192 x AES-256 accepted, got: " ++ show other)
  case planWrapKey m6 st ecdhAesKwMech params128 p192H targetH IntentNull of
    KeyImmediate (Immediate c) ->
      assertEqual "P-192 x AES-128 length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 73))]
        (pcOutputs c)
    other -> assertFailure ("P-192 x AES-128 refused, got: " ++ show other)

-- | RSA-composition wrap mints a random temp KEK under the
-- recipient PUBLIC key (OAEP head, modulus-wide) plus the
-- KWP-sealed target; unwrap splits the head, opens the KEK
-- with the PRIVATE key, and recovers the target. Off-fit
-- strengths refuse the length range; foreign halves refuse
-- type-inconsistent.
caseRsaCompWrapRoundtrip :: IO ()
caseRsaCompWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let pubT = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      privT = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      params256 = encodeWrapCompRsaParams "SHA256" "SHA256" BS.empty 256
  (m1, pubH, privH) <- genRsaPair answer m0 st pubT privT
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  let queryLen m wh mech ps = case planWrapKey m st mech ps wh targetH IntentNull of
        KeyImmediate (Immediate c) -> pure (pcOutputs c)
        other -> assertFailure ("comp query is not an Immediate commit: " ++ show other) >> undefined
  -- Length query: 2048-bit modulus 256 + KWP(16) 24 = 280.
  assertEqual "comp query length"
    [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 280))]
    =<< queryLen m2 pubH rsaAesKwMech params256
  -- Short buffer answers the length and refuses.
  case planWrapKey m2 st rsaAesKwMech params256 pubH targetH (IntentBuffer 279) of
    KeyImmediate (Reject r) -> do
      assertEqual "short code" CKR_BUFFER_TOO_SMALL (rejCode r)
      assertEqual "short length"
        [NativeOutput (RegionBytes "wrapped" (IntentBuffer 279)) (encodeValue (ValULong 280))]
        (rejOutputs r)
    other -> assertFailure ("short buffer accepted, got: " ++ show other)
  -- Full wrap: 280 bytes, modulus head + KWP tail.
  blob <- case planWrapKey m2 st rsaAesKwMech params256 pubH targetH (IntentBuffer 280) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("comp plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped length" 280 (BS.length blob)
  -- A second wrap mints a FRESH random KEK (heads differ).
  blob2 <- case planWrapKey m2 st rsaAesKwMech params256 pubH targetH (IntentBuffer 280) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("rewrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("rewrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("rewrap plan is not an effect: " ++ show other) >> undefined
  assertBool "fresh KEK per wrap" (BS.take 256 blob2 /= BS.take 256 blob)
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        ]
  -- Unwrap roundtrip recovers the target material.
  case planUnwrapKey defaultRules m2 st rsaAesKwMech params256 privH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      mu <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle mu h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
    other -> assertFailure ("comp unwrap plan is not an effect: " ++ show other)
  -- Tampered head and tampered tail both fail closed (nothing
  -- published).
  let (hd, tl) = BS.splitAt 256 blob
      badHead = BS.pack [BS.index hd 0 `xor` 0x01] <> BS.drop 1 hd
  case planUnwrapKey defaultRules m2 st rsaAesKwMech params256 privH (badHead <> tl) tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Reject r -> assertEqual "head tamper publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("tampered head committed, got: " ++ show other)
    other -> assertFailure ("tampered-head unwrap plan is not an effect: " ++ show other)
  let badTail = BS.pack [BS.index tl 0 `xor` 0x01] <> BS.drop 1 tl
  case planUnwrapKey defaultRules m2 st rsaAesKwMech params256 privH (hd <> badTail) tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Reject r -> assertEqual "tail tamper publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("tampered tail committed, got: " ++ show other)
    other -> assertFailure ("tampered-tail unwrap plan is not an effect: " ++ show other)
  -- Bad parameters refuse argument-bad.
  case planWrapKey m2 st rsaAesKwMech (encodeWrapCompRsaParams "SHA256" "SHA256" BS.empty 512) pubH targetH IntentNull of
    KeyDenied d -> assertEqual "strength code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("off-set strength accepted, got: " ++ show other)
  case planWrapKey m2 st rsaAesKwMech "truncated" pubH targetH IntentNull of
    KeyDenied d -> assertEqual "truncated code" CKR_MECHANISM_PARAM_INVALID (kdCode d)
    other -> assertFailure ("truncated params accepted, got: " ++ show other)
  -- Foreign wrapping halves refuse type-inconsistent: an AES
  -- secret, an EC public half, and the RSA PRIVATE half (wrap
  -- takes the public half).
  (m3, aesH) <- genAesKey answer m2 st wrapKeyTmpl
  case planWrapKey m3 st rsaAesKwMech params256 aesH targetH IntentNull of
    KeyDenied d -> assertEqual "aes code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("AES wrapping accepted, got: " ++ show other)
  (m4, ecH) <- plantKey m3 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkEc)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    ]
    (BS.replicate 32 0x45)
  case planWrapKey m4 st rsaAesKwMech params256 ecH targetH IntentNull of
    KeyDenied d -> assertEqual "ec code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("EC wrapping accepted, got: " ++ show other)
  case planWrapKey m4 st rsaAesKwMech params256 privH targetH IntentNull of
    KeyDenied d -> assertEqual "priv-half code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("private-half wrapping accepted, got: " ++ show other)
  case planUnwrapKey defaultRules m4 st rsaAesKwMech params256 pubH blob tmpl of
    KeyDenied d -> assertEqual "pub-half unwrap code" CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT (kdCode d)
    other -> assertFailure ("public-half unwrap accepted, got: " ++ show other)
  -- Blob framing: short and ragged tails refuse argument-bad.
  case planUnwrapKey defaultRules m2 st rsaAesKwMech params256 privH (BS.replicate 270 0) tmpl of
    KeyDenied d -> assertEqual "short blob code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("short blob accepted, got: " ++ show other)
  case planUnwrapKey defaultRules m2 st rsaAesKwMech params256 privH (BS.replicate 256 0 <> BS.replicate 20 0) tmpl of
    KeyDenied d -> assertEqual "ragged code" CKR_WRAPPED_KEY_LEN_RANGE (kdCode d)
    other -> assertFailure ("ragged tail accepted, got: " ++ show other)
  -- The KEK-fit rule: a 512-bit modulus (64-byte head) refuses
  -- AES-256 under SHA-256 (64 - 64 - 2 < 32) but serves
  -- AES-128 under SHA-1 (64 - 40 - 2 = 22 >= 16; 64 + 24 = 88).
  (m5, shortH) <- plantKey m4 st
    [ (AttrClass, ValULong ckoPublicKey)
    , (AttrKeyType, ValULong ckkRsa)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    , (AttrModulus, ValBytes (BS.pack (0x80 : replicate 63 0x4d)))
    ]
    "opaque-rsa-half"
  case planWrapKey m5 st rsaAesKwMech params256 shortH targetH IntentNull of
    KeyDenied d -> assertEqual "fit code" CKR_DATA_LEN_RANGE (kdCode d)
    other -> assertFailure ("unfit KEK accepted, got: " ++ show other)
  case planWrapKey m5 st rsaAesKwMech (encodeWrapCompRsaParams "SHA_1" "SHA_1" BS.empty 128) shortH targetH IntentNull of
    KeyImmediate (Immediate c) ->
      assertEqual "short-modulus query length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 88))]
        (pcOutputs c)
    other -> assertFailure ("fit KEK refused, got: " ++ show other)

-- | Unwrap commits measure the answered material against the
-- template key type (Tookan section 3.2 key-type confusion: a 16-byte
-- AES blob unwrapped as CKK_DES3 must refuse, never mint a
-- confused key). AES takes 16/24/32 bytes, DES3 takes 24, XTS
-- takes 32/64, and generic secret takes any length.
caseUnwrapKeyTypeLength :: IO ()
caseUnwrapKeyTypeLength = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  (m3, target24H) <- genAesKey answer m2 st (aesTmpl 24)
  Just target24 <- pure (resolveHandle m3 target24H)
  Just target24Mat <- pure (keyBytesOf target24)
  let wrap16Blob = doWrap aesKwMech m3 st answer wrapH targetH 24
  blob16 <- wrap16Blob
  blob32 <- doWrap aesKwMech m3 st answer wrapH target24H 32
  let des3UnwrapTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong (mustKeyTypeId "CKK_DES3"))
        , (AttrToken, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
      xtsTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong (mustKeyTypeId "CKK_AES_XTS"))
        , (AttrToken, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
  -- 16 bytes as DES3 refuses at commit (the confusion leg).
  case planUnwrapKey defaultRules m3 st aesKwMech BS.empty wrapH blob16 des3UnwrapTmpl of
    KeyEffect pw fx -> do
      res <- answer m3 fx
      case finishWork defaultRules m3 st pw res of
        Reject r -> do
          assertEqual "confusion code" CKR_WRAPPED_KEY_LEN_RANGE (rejCode r)
          assertEqual "confusion publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("confused unwrap committed, got: " ++ show other)
    other -> assertFailure ("unwrap plan is not an effect: " ++ show other)
  -- 24 bytes as DES3 commits (the type path itself works).
  case planUnwrapKey defaultRules m3 st aesKwMech BS.empty wrapH blob32 des3UnwrapTmpl of
    KeyEffect pw fx -> do
      res <- answer m3 fx
      c <- finishCommit m3 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m4 <- expectRight (publishDelta m3 (pcDelta c))
      Just ost <- pure (resolveHandle m4 h)
      assertEqual "des3 material" (Just target24Mat) (keyBytesOf ost)
    other -> assertFailure ("unwrap plan is not an effect: " ++ show other)
  -- 32 bytes as XTS commits (double-width data + tweak halves).
  (m5, target32H) <- genAesKey answer m3 st (aesTmpl 32)
  Just target32 <- pure (resolveHandle m5 target32H)
  Just target32Mat <- pure (keyBytesOf target32)
  blob40 <- doWrap aesKwMech m5 st answer wrapH target32H 40
  case planUnwrapKey defaultRules m5 st aesKwMech BS.empty wrapH blob40 xtsTmpl of
    KeyEffect pw fx -> do
      res <- answer m5 fx
      c <- finishCommit m5 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m6 <- expectRight (publishDelta m5 (pcDelta c))
      Just ost <- pure (resolveHandle m6 h)
      assertEqual "xts material" (Just target32Mat) (keyBytesOf ost)
    other -> assertFailure ("unwrap plan is not an effect: " ++ show other)
  -- 12 bytes as XTS refuses (not a double width).
  (m7, target12H) <- genKeyWith answer m5 st genericSecretKeyGenMech (secretTmplN 12)
  blob24 <- doWrap aesKwpMech m7 st answer wrapH target12H 24
  case planUnwrapKey defaultRules m7 st aesKwpMech BS.empty wrapH blob24 xtsTmpl of
    KeyEffect pw fx -> do
      res <- answer m7 fx
      case finishWork defaultRules m7 st pw res of
        Reject r -> do
          assertEqual "xts confusion code" CKR_WRAPPED_KEY_LEN_RANGE (rejCode r)
          assertEqual "xts confusion publishes nothing" (StateDelta []) (rejDelta r)
        other -> assertFailure ("confused unwrap committed, got: " ++ show other)
    other -> assertFailure ("unwrap plan is not an effect: " ++ show other)
  where
    doWrap wmech m st answer wrapH targetH wantLen =
      case planWrapKey m st wmech BS.empty wrapH targetH (IntentBuffer wantLen) of
        KeyEffect pw fx -> do
          res <- answer m fx
          case finishWork defaultRules m st pw res of
            Immediate c -> case pcOutputs c of
              [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
              o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
            other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
        other -> assertFailure ("wrap plan is not an effect: " ++ show other) >> undefined

caseRsaWrapRoundtrip :: IO ()
caseRsaWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let pubT = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      privT = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      oaep = encodeOaepParams "SHA256" "SHA256" BS.empty
      oaepLabel = encodeOaepParams "SHA_1" "SHA_1" "label"
  (m1, pubH, privH) <- genRsaPair answer m0 st pubT privT
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  -- Length queries answer the modulus width and plan no crypto.
  mapM_ (queryOk m2 st pubH targetH) [(rsaPkcsMech, BS.empty), (rsaOaepMech, oaep)]
  -- Both paddings wrap the raw material, modulus-wide like the real
  -- rows. (The real-backend roundtrip is pinned in RoutingE2ESpec
  -- caseDriverRsaWrap.)
  blob15 <- wrapOk m2 st answer rsaPkcsMech BS.empty pubH targetH
  assertEqual "v1.5 synthetic length" 256 (BS.length blob15)
  assertBool "v1.5 blob differs from plaintext" (blob15 /= targetMat)
  blobO <- wrapOk m2 st answer rsaOaepMech oaep pubH targetH
  assertEqual "oaep synthetic length" 256 (BS.length blobO)
  assertBool "padding domains separate" (blob15 /= blobO)
  blobL <- wrapOk m2 st answer rsaOaepMech oaepLabel pubH targetH
  assertBool "labeled row differs" (blobL /= blobO)
  -- The token unwraps the blob it wrapped itself, on both rows: the
  -- planner accepts the wrapped length and the synthetic open
  -- recovers the target material.
  mapM_ (\(mech, params, blob) ->
    case planUnwrapKey defaultRules m2 st mech params privH blob
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkAes)
      , (AttrToken, ValBool False)
      ] of
      KeyEffect _ fx -> do
        res <- answer m2 fx
        case res of
          GotBytes bs -> assertEqual ("own blob unwraps " ++ show mech) targetMat bs
          other -> assertFailure ("own blob unwrap failed: " ++ show other)
      other -> assertFailure ("own blob unwrap plan is not an effect: " ++ show other)
    ) [(rsaPkcsMech, BS.empty, blob15), (rsaOaepMech, oaep, blobO)]
  -- Unwrap plans pair raw pending work with the unwrap effect
  -- (coherent, modulus-wide blob), and the finisher stores the
  -- answer raw (no PKCS#7 framing to strip).
  mapM_ (unwrapPlanOk m2 st privH) [(rsaPkcsMech, BS.empty), (rsaOaepMech, oaep)]
  case planUnwrapKey defaultRules m2 st rsaPkcsMech BS.empty privH
    (BS.replicate 256 0)
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrLabel, ValBytes "unwrapped")
    , (AttrEncrypt, ValBool True)
    ] of
    KeyEffect pw@(PwUnwrapRaw _) fx@(FxUnwrap {}) -> do
      assertBool "raw pair coherent" (keyPairCompatible pw fx)
      c <- finishCommit m2 st pw (GotBytes targetMat) 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
      assertEqual "label landed"
        (Just (ValBytes "unwrapped")) (Map.lookup AttrLabel (osAttrs ost))
      assertEqual "usage landed" (Just (ValBool True)) (Map.lookup AttrEncrypt (osAttrs ost))
    other -> assertFailure ("unwrap plan is not a raw effect: " ++ show other)
  where
    queryOk m st pubH targetH (mech, params) =
      case planWrapKey m st mech params pubH targetH IntentNull of
        KeyImmediate (Immediate c) -> do
          assertEqual ("query length " ++ show mech)
            [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 256))]
            (pcOutputs c)
          assertEqual "query publishes nothing" (StateDelta []) (pcDelta c)
        other -> assertFailure ("wrap query is not an Immediate commit: " ++ show other)
    wrapOk m st answer mech params wrapH targetH =
      case planWrapKey m st mech params wrapH targetH (IntentBuffer 256) of
        KeyEffect pw fx -> do
          res <- answer m fx
          case finishWork defaultRules m st pw res of
            Immediate c -> case pcOutputs c of
              [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
              o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
            other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
        other -> assertFailure ("wrap plan is not an effect: " ++ show other) >> undefined
    unwrapPlanOk m st wrapH (mech, params) =
      case planUnwrapKey defaultRules m st mech params wrapH (BS.replicate 256 0)
        [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)] of
        KeyEffect pw@(PwUnwrapRaw _) fx@(FxUnwrap {}) ->
          assertBool ("raw pair coherent " ++ show mech) (keyPairCompatible pw fx)
        other -> assertFailure ("unwrap plan is not a raw effect: " ++ show other)

caseRsaWrapMismatch :: IO ()
caseRsaWrapMismatch = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  -- Both halves carry both marks, so the wrong-half legs reach
  -- the type gate (usage gates first, mirroring the AES resolver).
  let pubT = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      privT = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
  (m1, pubH, privH) <- genRsaPair answer m0 st pubT privT
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  (m3, aesWrapH) <- genAesKey answer m2 st wrapKeyTmpl
  let denyWrap m mech params wrapH tgtH cap = case planWrapKey m st mech params wrapH tgtH cap of
        KeyDenied (KeyDeny code _) -> pure code
        other -> assertFailure ("wrap must deny, got: " ++ show other) >> undefined
      denyUnwrap m mech params wrapH blob outTmpl =
        case planUnwrapKey defaultRules m st mech params wrapH blob outTmpl of
          KeyDenied (KeyDeny code _) -> pure code
          other -> assertFailure ("unwrap must deny, got: " ++ show other) >> undefined
      tmpl = [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)]
  -- Parameter shapes refuse.
  code1 <- denyWrap m3 rsaPkcsMech "nonempty" pubH targetH (IntentBuffer 256)
  assertEqual "v1.5 params code" CKR_MECHANISM_PARAM_INVALID code1
  code2 <- denyWrap m3 rsaOaepMech "garbage" pubH targetH (IntentBuffer 256)
  assertEqual "oaep params code" CKR_MECHANISM_PARAM_INVALID code2
  -- Wrong halves and foreign key types refuse.
  code3 <- denyWrap m3 rsaPkcsMech BS.empty privH targetH (IntentBuffer 256)
  assertEqual "private-half wrap code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT code3
  code4 <- denyWrap m3 rsaPkcsMech BS.empty aesWrapH targetH (IntentBuffer 256)
  assertEqual "aes-key wrap code" CKR_WRAPPING_KEY_TYPE_INCONSISTENT code4
  code5 <- denyUnwrap m3 rsaPkcsMech BS.empty pubH (BS.replicate 256 0) tmpl
  assertEqual "public-half unwrap code" CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT code5
  -- A key marked non-wrapping cannot wrap (absent flags default
  -- true at keygen, so the refusal needs an explicit false).
  (m4, plainPubH, _) <- genRsaPair answer m3 st
    (rsaPubTmpl ++ [(AttrWrap, ValBool False)]) rsaPrivTmpl
  code6 <- denyWrap m4 rsaPkcsMech BS.empty plainPubH targetH (IntentBuffer 256)
  assertEqual "no-wrap-mark code" CKR_KEY_FUNCTION_NOT_PERMITTED code6
  -- An unextractable target cannot wrap.
  (m5, sealedH) <- genAesKey answer m4 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrValueLen, ValULong 16)
    , (AttrToken, ValBool False)
    , (AttrExtractable, ValBool False)
    ]
  code7 <- denyWrap m5 rsaPkcsMech BS.empty pubH sealedH (IntentBuffer 256)
  assertEqual "unextractable code" CKR_KEY_UNEXTRACTABLE code7
  -- Oversized payloads refuse with the length code (v1.5 bound
  -- k-11 = 245; OAEP-SHA-512 bound k-2*64-2 = 126).
  (m6, bigH) <- genKeyWith answer m5 st genericSecretKeyGenMech
    (genericTmpl 250 ++ [(AttrExtractable, ValBool True)])
  code8 <- denyWrap m6 rsaPkcsMech BS.empty pubH bigH (IntentBuffer 256)
  assertEqual "oversized code" CKR_DATA_LEN_RANGE code8
  let oaep512 = encodeOaepParams "SHA512" "SHA512" BS.empty
  (m7, midH) <- genKeyWith answer m6 st genericSecretKeyGenMech
    (genericTmpl 200 ++ [(AttrExtractable, ValBool True)])
  code9 <- denyWrap m7 rsaOaepMech oaep512 pubH midH (IntentBuffer 256)
  assertEqual "oversized oaep code" CKR_DATA_LEN_RANGE code9
  -- Off-modulus blobs and key-typeless templates refuse.
  code10 <- denyUnwrap m7 rsaPkcsMech BS.empty privH "short" tmpl
  assertEqual "short blob code" CKR_WRAPPED_KEY_LEN_RANGE code10
  code11 <- denyUnwrap m7 rsaPkcsMech BS.empty privH (BS.replicate 256 0)
    [(AttrClass, ValULong ckoSecretKey)]
  assertEqual "typeless template code" CKR_TEMPLATE_INCOMPLETE code11
  -- Short buffers answer the modulus width.
  case planWrapKey m3 st rsaPkcsMech BS.empty pubH targetH (IntentBuffer 255) of
    KeyImmediate (Reject r) -> do
      assertEqual "short code" CKR_BUFFER_TOO_SMALL (rejCode r)
      assertEqual "short length"
        [NativeOutput (RegionBytes "wrapped" (IntentBuffer 255)) (encodeValue (ValULong 256))]
        (rejOutputs r)
    other -> assertFailure ("short buffer must reject, got: " ++ show other)

caseRsaX509Wrap :: IO ()
caseRsaX509Wrap = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let pubT = rsaPubTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
      privT = rsaPrivTmpl ++ [(AttrWrap, ValBool True), (AttrUnwrap, ValBool True)]
  (m1, pubH, privH) <- genRsaPair answer m0 st pubT privT
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 16)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  -- Length queries answer the modulus width and plan no crypto.
  case planWrapKey m2 st rsaX509Mech BS.empty pubH targetH IntentNull of
    KeyImmediate (Immediate c) -> do
      assertEqual "query length"
        [NativeOutput (RegionBytes "wrapped" IntentNull) (encodeValue (ValULong 256))]
        (pcOutputs c)
      assertEqual "query publishes nothing" (StateDelta []) (pcDelta c)
    other -> assertFailure ("wrap query is not an Immediate commit: " ++ show other)
  -- Wrap seals modulus-wide (the synthetic seal pads like the real one).
  blob <- case planWrapKey m2 st rsaX509Mech BS.empty pubH targetH (IntentBuffer 256) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("wrap plan is not an effect: " ++ show other) >> undefined
  assertEqual "wrapped width" 256 (BS.length blob)
  assertBool "blob differs from plaintext" (blob /= targetMat)
  -- Unwrap pairs tail pending work with the unwrap effect, and the
  -- full roundtrip recovers the target material.
  let tmpl16 =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
  case planUnwrapKey defaultRules m2 st rsaX509Mech BS.empty privH blob tmpl16 of
    KeyEffect pw@(PwUnwrapTail _ 256 16) fx@(FxUnwrap {}) -> do
      assertBool "tail pair coherent" (keyPairCompatible pw fx)
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> do
          h <- handleOf (pcOutputs c !! 0)
          m3 <- expectRight (publishDelta m2 (pcDelta c))
          Just ost <- pure (resolveHandle m3 h)
          assertEqual "unwrapped material" (Just targetMat) (keyBytesOf ost)
        other -> assertFailure ("unwrap finish must commit, got: " ++ show other)
    other -> assertFailure ("unwrap plan is not a tail effect: " ++ show other)
  -- Direct finisher pin: the key is the trailing value_len bytes.
  let block = BS.replicate 240 0 <> targetMat
  case planUnwrapKey defaultRules m2 st rsaX509Mech BS.empty privH
    (BS.replicate 256 0) tmpl16 of
    KeyEffect pw@(PwUnwrapTail _ 256 16) _ ->
      case finishWork defaultRules m2 st pw (GotBytes block) of
        Immediate c -> do
          h <- handleOf (pcOutputs c !! 0)
          m3 <- expectRight (publishDelta m2 (pcDelta c))
          Just ost <- pure (resolveHandle m3 h)
          assertEqual "tail material" (Just targetMat) (keyBytesOf ost)
        other -> assertFailure ("tail finish must commit, got: " ++ show other)
    other -> assertFailure ("unwrap plan is not a tail effect: " ++ show other)
  -- Refusals: parameters, lengths, blobs, oversized payloads.
  let denyWrap m mech params wrapH tgtH cap =
        case planWrapKey m st mech params wrapH tgtH cap of
          KeyDenied (KeyDeny code _) -> pure code
          other -> assertFailure ("wrap must deny, got: " ++ show other) >> undefined
      denyUnwrap m mech params wrapH wrapBlob tmpl =
        case planUnwrapKey defaultRules m st mech params wrapH wrapBlob tmpl of
          KeyDenied (KeyDeny code _) -> pure code
          other -> assertFailure ("unwrap must deny, got: " ++ show other) >> undefined
      notmpl = [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)]
  xcode1 <- denyWrap m2 rsaX509Mech "nonempty" pubH targetH (IntentBuffer 256)
  assertEqual "params code" CKR_MECHANISM_PARAM_INVALID xcode1
  xcode2 <- denyUnwrap m2 rsaX509Mech BS.empty privH (BS.replicate 256 0) notmpl
  assertEqual "missing length code" CKR_TEMPLATE_INCOMPLETE xcode2
  xcode3 <- denyUnwrap m2 rsaX509Mech BS.empty privH (BS.replicate 256 0)
    (notmpl ++ [(AttrValueLen, ValULong 300)])
  assertEqual "over-wide length code" CKR_TEMPLATE_INCONSISTENT xcode3
  xcode4 <- denyUnwrap m2 rsaX509Mech BS.empty privH (BS.replicate 256 0)
    (notmpl ++ [(AttrValueLen, ValBool True)])
  assertEqual "malformed length code" CKR_ATTRIBUTE_VALUE_INVALID xcode4
  xcode5 <- denyUnwrap m2 rsaX509Mech BS.empty privH "short" tmpl16
  assertEqual "short blob code" CKR_WRAPPED_KEY_LEN_RANGE xcode5
  -- Zero overhead: the widest generatable secret (255) fits, while
  -- an extractable RSA private half (DER wider than k) refuses.
  (m3, wideH) <- genKeyWith answer m2 st genericSecretKeyGenMech
    (genericTmpl 255 ++ [(AttrExtractable, ValBool True)])
  case planWrapKey m3 st rsaX509Mech BS.empty pubH wideH (IntentBuffer 256) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("255-byte payload must plan, got: " ++ show other)
  (m4, _, bigPrivH) <- genRsaPair answer m3 st rsaPubTmpl
    (filter ((/= AttrExtractable) . fst) rsaPrivTmpl
      ++ [(AttrExtractable, ValBool True)])
  xcode6 <- denyWrap m4 rsaX509Mech BS.empty pubH bigPrivH (IntentBuffer 512)
  assertEqual "oversized code" CKR_DATA_LEN_RANGE xcode6

caseRecoverAttrs :: IO ()
caseRecoverAttrs = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  -- The oracle's sign-recover subset generates with these flags; the
  -- template must accept and store them (C_SignRecover itself stays
  -- stubbed, which the oracle skips cleanly).
  (m1, pubH, privH) <- genRsaPair answer m0 st
    (rsaPubTmpl ++ [(AttrVerifyRecover, ValBool True)])
    (rsaPrivTmpl ++ [(AttrSignRecover, ValBool True)])
  Just pub <- pure (resolveHandle m1 pubH)
  Just priv <- pure (resolveHandle m1 privH)
  assertEqual "verify-recover stored" (Just (ValBool True))
    (Map.lookup AttrVerifyRecover (osAttrs pub))
  assertEqual "sign-recover stored" (Just (ValBool True))
    (Map.lookup AttrSignRecover (osAttrs priv))
  case (policyFromObject pub, policyFromObject priv) of
    (Just (pubPermits, _), Just (privPermits, _)) -> do
      assertBool "pub recover permit" (OpVerifyRecover `elem` pubPermits)
      assertBool "priv recover permit" (OpSignRecover `elem` privPermits)
    other -> assertFailure ("policies must resolve, got: " ++ show other)
  -- A plain RSA pair carries the recover permits too; an explicit
  -- false takes them away.
  (mPlain, pubH1, privH1) <- genRsaPair answer m1 st rsaPubTmpl rsaPrivTmpl
  Just pub1 <- pure (resolveHandle mPlain pubH1)
  Just priv1 <- pure (resolveHandle mPlain privH1)
  assertEqual "default recover permits" (Just True, Just True)
    ( elem OpVerifyRecover . fst <$> policyFromObject pub1
    , elem OpSignRecover . fst <$> policyFromObject priv1 )
  (m2, pubH2, privH2) <- genRsaPair answer mPlain st
    (rsaPubTmpl ++ [(AttrVerifyRecover, ValBool False)])
    (rsaPrivTmpl ++ [(AttrSignRecover, ValBool False)])
  Just pub2 <- pure (resolveHandle m2 pubH2)
  Just priv2 <- pure (resolveHandle m2 privH2)
  case (policyFromObject pub2, policyFromObject priv2) of
    (Just (pubPermits, _), Just (privPermits, _)) -> do
      assertBool "no pub recover permit" (OpVerifyRecover `notElem` pubPermits)
      assertBool "no priv recover permit" (OpSignRecover `notElem` privPermits)
    other -> assertFailure ("policies must resolve, got: " ++ show other)

caseAuthWrapRoundtrip :: IO ()
caseAuthWrapRoundtrip = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 24)
  Just target <- pure (resolveHandle m2 targetH)
  Just targetMat <- pure (keyBytesOf target)
  let aad = "associated-data"
  blob <- case planAuthWrapKey m2 st gcmMech (gcmFrame iv16) wrapH targetH aad (IntentBuffer 64) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("auth-wrap outputs one blob, got: " ++ show o) >> undefined
        other -> assertFailure ("auth-wrap finish must commit, got: " ++ show other) >> undefined
    other -> assertFailure ("auth-wrap plan is not an effect: " ++ show other) >> undefined
  assertEqual "blob is ct plus 16-byte tag" 40 (BS.length blob)
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        , (AttrDecrypt, ValBool True)
        ]
  case planAuthUnwrapKey defaultRules m2 st gcmMech (gcmFrame iv16) wrapH blob aad tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "auth-unwrapped material" (Just targetMat) (keyBytesOf ost)
      assertEqual "usage landed" (Just (ValBool True)) (Map.lookup AttrDecrypt (osAttrs ost))
    other -> assertFailure ("auth-unwrap plan is not an effect: " ++ show other)

casePadMirror :: IO ()
casePadMirror = do
  mapM_ checkPad
    [ ("", Just "\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10")
    , ("a", Just "a\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f")
    , ("0123456789abcde", Just "0123456789abcde\x01")
    , ("0123456789abcdef",
       Just "0123456789abcdef\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10")
    , ("0123456789abcdefg",
       Just "0123456789abcdefg\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f\x0f")
    ]
  mapM_ checkUnpad
    [ ("0123456789abcdef\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10",
       Just "0123456789abcdef")
    , ("short", Nothing)
    , ("", Nothing)
    ]
  where
    checkPad (s, want) = assertEqual ("pad " ++ show s) want (padPkcs7 16 s)
    checkUnpad (s, want) = assertEqual ("unpad " ++ show s) want (unpadPkcs7 16 s)

caseRealWrapVector :: IO ()
caseRealWrapVector = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, wrapH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    , (AttrUnwrap, ValBool True)
    ] spKey
  (m2, targetH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrExtractable, ValBool True)
    ] spP1
  blob <- case planWrapKey m2 st aesCbcMech spIv wrapH targetH (IntentBuffer 32) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("one blob: " ++ show o) >> undefined
        other -> assertFailure ("wrap must commit: " ++ show other) >> undefined
    other -> assertFailure ("wrap must plan: " ++ show other) >> undefined
  -- The padded target's first block is the F.2.5 vector plaintext,
  -- so the blob opens with the F.2.5 ciphertext block.
  assertEqual "SP 800-38A F.2.5 first block" spC1 (BS.take 16 blob)
  let tmpl = [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)]
  case planUnwrapKey defaultRules m2 st aesCbcMech spIv wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "real unwrap recovers" (Just spP1) (keyBytesOf ost)
    other -> assertFailure ("unwrap must plan: " ++ show other)

caseRealAuthWrap :: IO ()
caseRealAuthWrap = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, wrapH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    , (AttrUnwrap, ValBool True)
    ] spKey
  (m2, targetH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrExtractable, ValBool True)
    ] spP1
  let aad = "real-aad"
  blob <- case planAuthWrapKey m2 st gcmMech (gcmFrame spIv) wrapH targetH aad (IntentBuffer 64) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("one blob: " ++ show o) >> undefined
        other -> assertFailure ("wrap must commit: " ++ show other) >> undefined
    other -> assertFailure ("wrap must plan: " ++ show other) >> undefined
  -- AES-GCM of the key with the associated data, the tag behind it
  -- (Python cryptography).
  assertEqual "as another implementation"
    (hex "954eab0d283b03997542e9940aa826498cd7ff5ab692db4900a64165816cd052") blob
  let tmpl = [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)]
  case planAuthUnwrapKey defaultRules m2 st gcmMech (gcmFrame spIv) wrapH blob aad tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m2 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "real auth-unwrap recovers" (Just spP1) (keyBytesOf ost)
    other -> assertFailure ("unwrap must plan: " ++ show other)
