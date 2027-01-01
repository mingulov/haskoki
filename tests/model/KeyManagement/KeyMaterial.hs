{- | KeyManagement KeyMaterial: key-material and byte-op derivation.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.KeyMaterial
  ( caseByteOpsPlans
  , caseProtectedByteOps
  , caseProtectedIkeTrunc
  , caseRealByteOpsVector
  , caseByteOpsProtection
  , caseKeyMatPlans
  , caseKeyMatAbsentBase
  , caseRealKeyMatVector
  ) where

import Control.Monad (foldM)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )
import Haskoki.Attribute
  ( AttributeResult (..)
  , AttributeType (..)
  , AttributeValue (..)
  , PartialReads (..)
  , Shape (..)
  , attributeTypeByName
  , getAttributes
  , shapeOf
  )
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , encodeHkdfInfo
  , hkdfDeriveMech
  , planDerive
  )
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  )
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , aesCbcMech
  , ckkAes
  , ckkChacha20
  , ckkDes3
  , ckkGenericSecret
  , ckkDes
  , ckkRc2
  , ckkRc4
  , ckkPoly1305
  , ckkSha256Hmac
  , ckoSecretKey
  , keyBytesOf
  , planWrapKey
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PreparedCommit (..)
  )
import Haskoki.Recipe.ByteOps (encodeByteOpsParams)
import Haskoki.Recipe.TlsKeyMat (encodeTlsKeyMatParams)
import Haskoki.Recipe.Ike (encodeIkeParams)
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import KeyManagement.Fixtures
import KeyManagement.Part2Fixtures

-- ---------------------------------------------------------------------------
-- Part 5: real-backend proofs (implemented capabilities only)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

caseByteOpsPlans :: IO ()
caseByteOpsPlans = do
  m0 <- seedModel
  st <- getSession m0
  -- Explicitly unsealed fixtures: this case pins the row
  -- shapes (including shortening rows), and sealed inputs
  -- refuse shortening derives.
  (m2, baseH, auxH) <- plantBaseAux m0 st
    [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]
  let auxN = fromIntegral (unExternalHandle auxH)
      kid = secretKid
      kidNoLen =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
      fKey = encodeByteOpsParams auxN 0 BS.empty
      fBD = encodeByteOpsParams 0 0 byteOpsD16
      fXor = encodeByteOpsParams 0 0 (BS.pack [0 .. 31])
      fExt = encodeByteOpsParams 0 0 BS.empty
  -- Each row plans with its frame; concat-key binds fxKey2.
  mapM_ (\(mech, frame, n, needsAux) ->
    case planDerive m2 st mech baseH
        (encodeDeriveParams frame [kid n]) of
      KeyEffect _ (FxDerive _ _ mAux _ _ total) -> do
        assertEqual ("total " ++ show mech) n total
        assertEqual ("aux " ++ show mech) needsAux (mAux /= Nothing)
      other -> assertFailure ("must plan, got: " ++ show other))
    [ (concatKeyMech, fKey, 64, True)
    , (concatDataMech, fBD, 16, False)
    , (dataConcatMech, fBD, 16, False)
    , (xorMech, fXor, 16, False)
    , (extractMech, fExt, 16, False)
    ]
  -- Concat rows default a missing length to the full width.
  case planDerive m2 st concatDataMech baseH
      (encodeDeriveParams fBD [kidNoLen]) of
    KeyEffect _ (FxDerive _ _ _ _ _ total) ->
      assertEqual "natural total" 48 total
    other -> assertFailure ("must default, got: " ++ show other)
  -- A wrong-row frame refuses typed.
  case planDerive m2 st concatKeyMech baseH
      (encodeDeriveParams fBD [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("wrong row must deny, got: " ++ show other)
  -- Output past the natural width refuses typed.
  case planDerive m2 st concatDataMech baseH
      (encodeDeriveParams fBD [kid 49]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "natural code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("over-natural must deny, got: " ++ show other)
  -- XOR over unequal lengths covers the shorter operand
  -- (section 6.43.6): the 16-byte data admits 16, and 17 refuses typed
  -- like every over-natural byte-op request.
  case planDerive m2 st xorMech baseH
      (encodeDeriveParams fBD [kid 16]) of
    KeyEffect _ (FxDerive _ _ _ _ _ total) ->
      assertEqual "xor shorter-operand total" 16 total
    other -> assertFailure ("xor over unequal lengths must plan, got: " ++ show other)
  case planDerive m2 st xorMech baseH
      (encodeDeriveParams fBD [kid 17]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "xor past the shorter length" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("xor past the shorter length must deny, got: " ++ show other)
  -- EXTRACT without a template length refuses typed.
  case planDerive m2 st extractMech baseH
      (encodeDeriveParams fExt [kidNoLen]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "extract code" CKR_TEMPLATE_INCOMPLETE code
    other -> assertFailure ("extract no-len must deny, got: " ++ show other)
  -- EXTRACT past the base end refuses typed.
  case planDerive m2 st extractMech baseH
      (encodeDeriveParams (encodeByteOpsParams 0 248 BS.empty) [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "overrun code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("overrun must deny, got: " ++ show other)
  -- An unknown second handle denies typed.
  case planDerive m2 st concatKeyMech baseH
      (encodeDeriveParams (encodeByteOpsParams 999999 0 BS.empty) [kid 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "aux code" CKR_KEY_HANDLE_INVALID code
    other -> assertFailure ("bad aux must deny, got: " ++ show other)

-- | The protection of a source key changes the flags of the new key and
-- nothing else (PKCS#11 v3.2 section 6.43.3-6.43.7): each request on a
-- protected key gets the answer that an open key gets. Only a cut of less
-- than 8 bytes is refused, because such a key can be guessed.
caseProtectedByteOps :: IO ()
caseProtectedByteOps = do
  m0 <- seedModel
  st <- getSession m0
  let plant prot (m, hs) n = do
        (m', h) <- plantKey m st (protectedBase prot) (BS.replicate n 0x5a)
        pure (m', hs ++ [h])
  (m1, prots) <- foldM (plant True) (m0, []) [32, 16, 32]
  (m2, opens) <- foldM (plant False) (m1, []) [32, 16, 32]
  let auxFrame hs = encodeByteOpsParams (fromIntegral (unExternalHandle (hs !! 2))) 0 BS.empty
      zeros n = encodeByteOpsParams 0 0 (BS.replicate n 0)
      offset n = encodeByteOpsParams 0 n BS.empty
      tmpls = [derivedKid kty len | kty <- kinds, len <- lengths]
        ++ [derivedKid kty (Just n) | kty <- [ckkAes, ckkDes, ckkDes3, ckkChacha20], n <- [1, 7]]
      kinds = [ckkGenericSecret, ckkAes, ckkSha256Hmac, ckkChacha20, ckkPoly1305, ckkDes, ckkDes3, ckkRc2, ckkRc4]
      lengths = Nothing : map Just [8, 16, 24, 32, 33, 48, 64, 65]
      answerOf mech base frame tmpl =
        case planDerive m2 st mech base (encodeDeriveParams frame [tmpl]) of
          KeyEffect _ (FxDerive _ _ _ _ _ total) -> Right total
          KeyDenied (KeyDeny code _) -> Left (Just code)
          _ -> Left Nothing
      same mech protBase protFrame openBase openFrame =
        mapM_ (\tmpl -> assertEqual (show (mech, tmpl))
          (answerOf mech openBase openFrame tmpl)
          (answerOf mech protBase protFrame tmpl)) tmpls
      gives label want mech frame tmpl =
        assertEqual label want (answerOf mech (prots !! 0) frame tmpl)
      generic = derivedKid ckkGenericSecret
  sequence_
    [ same mech (prots !! b) frame (opens !! b) frame
    | (mech, frames) <-
        [ (extractMech, [offset 0, offset 64, offset 1000])
        , (xorMech, map zeros [8, 16, 32, 48])
        , (concatDataMech, map zeros [0, 8, 16])
        , (dataConcatMech, map zeros [0, 8, 16])
        ]
    , frame <- frames
    , b <- [0, 1]
    ]
  -- Either of the two keys of a concatenation can be the protected one.
  sequence_
    [ same concatKeyMech base (auxFrame auxs) (opens !! b) (auxFrame opens)
    | b <- [0, 1]
    , (base, auxs) <- [(prots !! b, prots), (prots !! b, opens), (opens !! b, prots)]
    ]
  -- The answers themselves, so that two equal refusals do not pass.
  sequence_
    [ gives (show (mech, n)) (Left (Just CKR_KEY_SIZE_RANGE)) mech frame (generic (Just n))
    | (mech, frame) <-
        [ (extractMech, offset 0), (xorMech, zeros 32), (concatDataMech, zeros 16)
        , (dataConcatMech, zeros 16), (concatKeyMech, auxFrame prots) ]
    , n <- [1, 7]
    ]
  gives "xor with 1 byte of data" (Left (Just CKR_KEY_SIZE_RANGE)) xorMech (zeros 1) (generic Nothing)
  assertEqual "an open key has no such limit" (Right 1)
    (answerOf extractMech (opens !! 0) (offset 0) (generic (Just 1)))
  gives "extract 8 bytes" (Right 8) extractMech (offset 0) (generic (Just 8))
  gives "extract at an offset" (Right 16) extractMech (offset 64) (generic (Just 16))
  gives "extract all" (Right 32) extractMech (offset 0) (generic (Just 32))
  gives "extract past the end" (Left (Just CKR_KEY_SIZE_RANGE)) extractMech (offset 0) (generic (Just 33))
  gives "xor with short data" (Right 16) xorMech (zeros 16) (generic Nothing)
  gives "xor cut" (Right 8) xorMech (zeros 32) (generic (Just 8))
  gives "concatenation cut" (Right 16) concatDataMech (zeros 16) (generic (Just 16))
  gives "data first, cut" (Right 16) dataConcatMech (zeros 16) (generic (Just 16))
  gives "two keys, cut" (Right 32) concatKeyMech (auxFrame prots) (generic (Just 32))
  gives "a Poly1305 key" (Right 32) xorMech (zeros 32) (derivedKid ckkPoly1305 Nothing)
  gives "a DES3 key" (Right 24) concatDataMech (zeros 16) (derivedKid ckkDes3 Nothing)
  gives "an RC2 key" (Right 48) concatDataMech (zeros 16) (derivedKid ckkRc2 (Just 48))

-- | A generic secret that derives, protected or open.
protectedBase :: Bool -> [(AttributeType, AttributeValue)]
protectedBase prot =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrToken, ValBool False)
  , (AttrDerive, ValBool True)
  , (AttrSensitive, ValBool prot)
  , (AttrExtractable, ValBool (not prot))
  ]

derivedKid :: Word64 -> Maybe Word64 -> [(AttributeType, AttributeValue)]
derivedKid kty len =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong kty)
  , (AttrToken, ValBool False)
  ] ++ [(AttrValueLen, ValULong n) | Just n <- [len]]

-- | IKEv1 extended derive without g^xy and extra data gives the base key
-- cut to length (PKCS#11 v3.2 section 6.64.6). These are bytes of the base
-- key, so the new key keeps its protection as with EXTRACT. Output of the
-- PRF is a new secret and takes the flags of the template.
caseProtectedIkeTrunc :: IO ()
caseProtectedIkeTrunc = do
  m0 <- seedModel
  st <- getSession m0
  (m1, protH) <- plantKey m0 st (protectedBase True) (BS.pack [0 .. 31])
  (m2, openH) <- plantKey m1 st (protectedBase False) (BS.pack [64 .. 95])
  let cut = encodeIkeParams 4 0 0 0 BS.empty BS.empty 0
      prf = encodeIkeParams 4 0 0 0 ikeSeed32 BS.empty 0
      readable = [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]
      kid n flags = derivedKid ckkGenericSecret (Just n) ++ flags
      plan base frame tmpl = planDerive m2 st ikeExtMech base (encodeDeriveParams frame [tmpl])
      makes label total flags got = case got of
        KeyEffect (PwDerive (po : _) _) (FxDerive _ _ _ _ _ n) -> do
          assertEqual (label ++ " length") total n
          assertEqual (label ++ " flags") (map (Just . ValBool) flags)
            (map (`Map.lookup` poAttrs po) [AttrSensitive, AttrExtractable])
        other -> assertFailure (label ++ " must plan, got: " ++ show other)
  makes "cut" 16 [True, False] (plan protH cut (kid 16 []))
  makes "whole" 32 [True, False] (plan protH cut (kid 32 []))
  makes "open base" 16 [False, True] (plan openH cut (kid 16 readable))
  makes "prf output" 32 [False, True] (plan protH prf (kid 32 readable))
  case plan protH cut (kid 16 readable) of
    KeyDenied (KeyDeny code _) -> assertEqual "readable copy" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("a readable copy of the base must deny, got: " ++ show other)

caseRealByteOpsVector :: IO ()
caseRealByteOpsVector = withDeriveBase [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)] $ \auxN derive -> do
  -- Open fixtures, so that the test can read the output bytes.
  let fKey = encodeByteOpsParams auxN 0 BS.empty
      fBD = encodeByteOpsParams 0 0 byteOpsD16
      fXor = encodeByteOpsParams 0 0 (BS.pack (replicate 32 0x0f))
      fExt = encodeByteOpsParams 0 0 BS.empty
      fExt4 = encodeByteOpsParams 0 4 BS.empty
  gotKey <- derive concatKeyMech fKey 64
  assertEqual "concat-key KAT"
    (Just (hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")) gotKey
  gotBD <- derive concatDataMech fBD 48
  assertEqual "concat-data KAT"
    (Just (hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f01010101010101010101010101010101")) gotBD
  gotDB <- derive dataConcatMech fBD 48
  assertEqual "data-concat KAT"
    (Just (hex "01010101010101010101010101010101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")) gotDB
  gotXor <- derive xorMech fXor 32
  assertEqual "xor KAT"
    (Just (hex "0f0e0d0c0b0a090807060504030201001f1e1d1c1b1a19181716151413121110")) gotXor
  gotExt <- derive extractMech fExt 16
  assertEqual "extract KAT"
    (Just (hex "000102030405060708090a0b0c0d0e0f")) gotExt
  gotExt4 <- derive extractMech fExt4 2
  assertEqual "extract sub-byte KAT" (Just (hex "0010")) gotExt4

-- | Byte-operation protection inheritance (PKCS #11 3.2 section 6.43.3-section 6.43.7,
-- finding TS4): a template that explicitly downgrades inherited
-- protection refuses 'CKR_TEMPLATE_INCONSISTENT'; matching and
-- omitted attributes resolve to the sealed flags and retain through
-- finish/publication, with exact output bytes, readback refusal and
-- wrap refusal. Split-flag sources prove the two rules are
-- independent on every row, aux-only and mixed concat-key inputs
-- combine, length boundaries, the history-attribute audit and two
-- unaffected-rule controls (unprotected byte-op inputs, HKDF over a
-- protected base) pin the scope: the byte-operation rules apply to
-- the named mechanisms only. Byte ops need no backend crypto, so
-- the synthetic driver serves the retained chain.
caseByteOpsProtection :: IO ()
caseByteOpsProtection = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let secretAttrs prot =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ] ++ prot
      protFlags = [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)]
      plainFlags = [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]
      sensOnlyFlags = [(AttrSensitive, ValBool True), (AttrExtractable, ValBool True)]
      unextrOnlyFlags = [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)]
      baseMat = BS.pack [0 .. 31]
      auxMat = BS.pack [32 .. 63]
  (m1, protBaseH) <- plantKey m0 st (secretAttrs protFlags) baseMat
  (m2, plainBaseH) <- plantKey m1 st (secretAttrs plainFlags) baseMat
  (m3, protAuxH) <- plantKey m2 st (secretAttrs protFlags) auxMat
  (m4, plainAuxH) <- plantKey m3 st (secretAttrs plainFlags) auxMat
  (m4s, sensOnlyH) <- plantKey m4 st (secretAttrs sensOnlyFlags) baseMat
  (m4u, unextrOnlyH) <- plantKey m4s st (secretAttrs unextrOnlyFlags) baseMat
  (m5, wrapH) <- plantKey m4u st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrWrap, ValBool True)
    ] (BS.pack [64 .. 95])
  let protAuxN = fromIntegral (unExternalHandle protAuxH)
      plainAuxN = fromIntegral (unExternalHandle plainAuxH)
      sensAuxN = fromIntegral (unExternalHandle sensOnlyH)
      unextrAuxN = fromIntegral (unExternalHandle unextrOnlyH)
      kid :: Int -> [(AttributeType, AttributeValue)] -> [(AttributeType, AttributeValue)]
      kid n prot =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ] ++ prot
      kidDown n = kid n plainFlags
      kidMatch n = kid n protFlags
      kidOmit n = kid n []
      kidOmitNoLen =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
      fKeyProtAux = encodeByteOpsParams protAuxN 0 BS.empty
      fKeyPlainAux = encodeByteOpsParams plainAuxN 0 BS.empty
      fKeySensAux = encodeByteOpsParams sensAuxN 0 BS.empty
      fKeyUnextrAux = encodeByteOpsParams unextrAuxN 0 BS.empty
      fBD = encodeByteOpsParams 0 0 byteOpsD16
      fXor = encodeByteOpsParams 0 0 (BS.pack [0 .. 31])
      fExt = encodeByteOpsParams 0 0 BS.empty
      assertSealed tag attrs = do
        assertEqual (tag ++ " sensitive")
          (Just (ValBool True)) (Map.lookup AttrSensitive attrs)
        assertEqual (tag ++ " extractable")
          (Just (ValBool False)) (Map.lookup AttrExtractable attrs)
      pendingSealed tag plan = case plan of
        KeyEffect (PwDerive (po : _) _) _ -> assertSealed tag (poAttrs po)
        other -> assertFailure (tag ++ " must plan sealed, got: " ++ show other)
  -- Every row refuses an explicit downgrade of a protected base.
  mapM_ (\(mech, frame, n) ->
    case planDerive m5 st mech protBaseH
        (encodeDeriveParams frame [kidDown n]) of
      KeyDenied (KeyDeny got _) ->
        assertEqual ("downgrade code " ++ show mech) CKR_TEMPLATE_INCONSISTENT got
      other -> assertFailure ("downgrade must deny, got: " ++ show other))
    [ (concatKeyMech, fKeyPlainAux, 64)
    , (concatDataMech, fBD, 48)
    , (dataConcatMech, fBD, 48)
    , (xorMech, fXor, 32)
    , (extractMech, fExt, 16)
    ]
  -- Aux-only concat-key protection: the protected second input
  -- alone refuses a downgrade and seals an omitted template.
  case planDerive m5 st concatKeyMech plainBaseH
      (encodeDeriveParams fKeyProtAux [kidDown 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "aux-only downgrade code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("aux-only downgrade must deny, got: " ++ show other)
  pendingSealed "aux-only omitted" (planDerive m5 st concatKeyMech plainBaseH
    (encodeDeriveParams fKeyProtAux [kidOmit 64]))
  -- Split-flag sources prove the two rules are independent on every
  -- row: each flag alone refuses its own downgrade, stamps only
  -- itself when omitted (the unrequired flag inherits the
  -- source-effective value), and passes its own matching template
  -- through.
  mapM_ (\(mech, frame, downN, fullN) -> do
    case planDerive m5 st mech sensOnlyH
        (encodeDeriveParams frame [kidDown downN]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("sens-only downgrade " ++ show mech) CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("sens-only downgrade must deny, got: " ++ show other)
    case planDerive m5 st mech sensOnlyH
        (encodeDeriveParams frame [kid fullN sensOnlyFlags]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("sens-only match sensitive " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("sens-only match extractable " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
      other -> assertFailure ("sens-only match must plan, got: " ++ show other)
    case planDerive m5 st mech sensOnlyH
        (encodeDeriveParams frame [kidOmit fullN]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("sens-only omitted sensitive " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("sens-only omitted extractable " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
        assertEqual ("sens-only omitted always " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (poAttrs po))
        assertEqual ("sens-only omitted never " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrNeverExtractable (poAttrs po))
        assertEqual ("sens-only omitted local " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrLocal (poAttrs po))
        assertEqual ("sens-only omitted kgm " ++ show mech)
          (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (poAttrs po))
      other -> assertFailure ("sens-only omitted must plan, got: " ++ show other)
    case planDerive m5 st mech unextrOnlyH
        (encodeDeriveParams frame [kidDown downN]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("unextr-only downgrade " ++ show mech) CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("unextr-only downgrade must deny, got: " ++ show other)
    case planDerive m5 st mech unextrOnlyH
        (encodeDeriveParams frame [kid fullN unextrOnlyFlags]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("unextr-only match sensitive " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("unextr-only match extractable " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrExtractable (poAttrs po))
      other -> assertFailure ("unextr-only match must plan, got: " ++ show other)
    case planDerive m5 st mech unextrOnlyH
        (encodeDeriveParams frame [kidOmit fullN]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("unextr-only omitted sensitive " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("unextr-only omitted extractable " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrExtractable (poAttrs po))
        assertEqual ("unextr-only omitted always " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (poAttrs po))
        assertEqual ("unextr-only omitted never " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrNeverExtractable (poAttrs po))
        assertEqual ("unextr-only omitted local " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrLocal (poAttrs po))
        assertEqual ("unextr-only omitted kgm " ++ show mech)
          (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (poAttrs po))
      other -> assertFailure ("unextr-only omitted must plan, got: " ++ show other))
    [ (concatKeyMech, fKeyPlainAux, 64, 64)
    , (concatDataMech, fBD, 48, 48)
    , (dataConcatMech, fBD, 48, 48)
    , (xorMech, fXor, 32, 32)
    , (extractMech, fExt, 16, 16)
    ]
  -- Mixed inputs combine: a sensitivity-only base plus a
  -- nonextractable-only aux requires both flags, in either
  -- direction.
  case planDerive m5 st concatKeyMech sensOnlyH
      (encodeDeriveParams fKeyUnextrAux [kidDown 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "mixed downgrade code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("mixed downgrade must deny, got: " ++ show other)
  pendingSealed "mixed omitted" (planDerive m5 st concatKeyMech sensOnlyH
    (encodeDeriveParams fKeyUnextrAux [kidOmit 64]))
  pendingSealed "mixed reversed omitted" (planDerive m5 st concatKeyMech unextrOnlyH
    (encodeDeriveParams fKeySensAux [kidOmit 64]))
  -- Matching passes through and omitted stamps (full-width
  -- rows); an omitted length still defaults to the natural
  -- width with the sealed flags.
  pendingSealed "match" (planDerive m5 st concatKeyMech protBaseH
    (encodeDeriveParams fKeyPlainAux [kidMatch 64]))
  pendingSealed "omitted" (planDerive m5 st concatDataMech protBaseH
    (encodeDeriveParams fBD [kidOmit 48]))
  case planDerive m5 st concatDataMech protBaseH
      (encodeDeriveParams fBD [kidOmitNoLen]) of
    KeyEffect (PwDerive (po : _) _) (FxDerive _ _ _ _ _ total) -> do
      assertEqual "natural total" 48 total
      assertSealed "natural omitted" (poAttrs po)
    other -> assertFailure ("natural default must plan, got: " ++ show other)
  pendingSealed "extract" (planDerive m5 st extractMech protBaseH
    (encodeDeriveParams fExt [kidMatch 16]))
  pendingSealed "extract all" (planDerive m5 st extractMech protBaseH
    (encodeDeriveParams fExt [kidOmit 32]))
  case planDerive m5 st extractMech protBaseH
      (encodeDeriveParams fExt [kidMatch 33]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "overrun code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("overrun must deny, got: " ++ show other)
  -- A refused derivation allocates nothing: publishing the
  -- denied plan's own delta leaves the pre-snapshot unchanged. The
  -- size check runs before the code match, so a plan that allocates
  -- fails here rather than below.
  let before = Map.size (mObjects m5)
      deniedPlan = planDerive m5 st extractMech protBaseH
        (encodeDeriveParams fExt [kidDown 16])
  mAfterDeny <- expectRight (publishDelta m5 (denialDelta m5 deniedPlan))
  assertEqual "denied derive allocates nothing" before (Map.size (mObjects mAfterDeny))
  case deniedPlan of
    KeyDenied _ -> pure ()
    other -> assertFailure ("downgrade must deny, got: " ++ show other)
  -- The sealed flags retain through finish/publication with exact
  -- output bytes; readback and wrap then refuse typed.
  (m6, childH) <- case planDerive m5 st concatDataMech protBaseH
      (encodeDeriveParams fBD [kidMatch 48]) of
    KeyEffect pw fx -> do
      res <- answer m5 fx
      c <- finishCommit m5 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m5 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("sealed derive must plan: " ++ show other) >> undefined
  Just child <- pure (resolveHandle m6 childH)
  assertSealed "child" (osAttrs child)
  assertEqual "child bytes" (Just (baseMat <> byteOpsD16)) (keyBytesOf child)
  case getAttributes (osAttrs child) [AttrValue] of
    PartialReads code results -> do
      assertEqual "readback code" CKR_ATTRIBUTE_SENSITIVE code
      assertEqual "readback result" [(AttrValue, ResSensitive)] results
  Just baseOst <- pure (resolveHandle m6 protBaseH)
  case getAttributes (osAttrs baseOst) [AttrValue] of
    PartialReads bcode _ ->
      assertEqual "base stays sealed" CKR_ATTRIBUTE_SENSITIVE bcode
  case planWrapKey m6 st aesCbcMech iv16 wrapH childH IntentNull of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrap code" CKR_KEY_UNEXTRACTABLE code
    other -> assertFailure ("sealed child wrap must deny, got: " ++ show other)
  -- A key with no stored flags wraps as unextractable: the absent
  -- EXTRACTABLE reads as unextractable through the effective view.
  (mFlagless, flaglessH) <- plantKey m6 st
    [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes),
     (AttrToken, ValBool False)] (BS.pack [96..111])
  case planWrapKey mFlagless st aesCbcMech iv16 wrapH flaglessH IntentNull of
    KeyDenied (KeyDeny code _) ->
      assertEqual "flag-less wrap code" CKR_KEY_UNEXTRACTABLE code
    other -> assertFailure ("flag-less wrap must deny, got: " ++ show other)
  -- History attributes are inventoried: the names map and the
  -- mechanism-id shape is unsigned-long. Caller templates carrying
  -- them refuse inconsistent at every creation entry (the derive
  -- leg below proves the lenient choke point; generation proves
  -- the strict one).
  assertEqual "ALWAYS_SENSITIVE mapped"
    (Just AttrAlwaysSensitive) (attributeTypeByName "CKA_ALWAYS_SENSITIVE")
  assertEqual "NEVER_EXTRACTABLE mapped"
    (Just AttrNeverExtractable) (attributeTypeByName "CKA_NEVER_EXTRACTABLE")
  assertEqual "LOCAL mapped"
    (Just AttrLocal) (attributeTypeByName "CKA_LOCAL")
  assertEqual "KEY_GEN_MECHANISM mapped"
    (Just AttrKeyGenMechanism) (attributeTypeByName "CKA_KEY_GEN_MECHANISM")
  assertEqual "KGM shape" ShapeULong (shapeOf AttrKeyGenMechanism)
  -- Unaffected inputs: unprotected byte-op derivations keep the
  -- caller's readable template, and omitted attributes inherit the
  -- source-effective values (inherit-or-default when nothing is
  -- required).
  case planDerive m5 st extractMech plainBaseH
      (encodeDeriveParams fExt [kidDown 16]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "plain template sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "plain template extractable"
        (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
    other -> assertFailure ("plain derive must plan, got: " ++ show other)
  case planDerive m5 st concatKeyMech plainBaseH
      (encodeDeriveParams fKeyPlainAux [kidOmit 64]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "plain omitted sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "plain omitted extractable"
        (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
      assertEqual "plain omitted always-sensitive"
        (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (poAttrs po))
      assertEqual "plain omitted never-extractable"
        (Just (ValBool False)) (Map.lookup AttrNeverExtractable (poAttrs po))
      assertEqual "plain omitted local"
        (Just (ValBool False)) (Map.lookup AttrLocal (poAttrs po))
      assertEqual "plain omitted key-gen mechanism"
        (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (poAttrs po))
    other -> assertFailure ("plain concat-key must plan, got: " ++ show other)
  -- Over a protected base the omitted template stamps sealed: the
  -- inherited protection plus history derived from the sources
  -- (both lack stored history, so it reads false).
  case planDerive m5 st concatKeyMech protBaseH
      (encodeDeriveParams fKeyPlainAux [kidOmit 64]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "protected omitted sensitive"
        (Just (ValBool True)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "protected omitted extractable"
        (Just (ValBool False)) (Map.lookup AttrExtractable (poAttrs po))
      assertEqual "protected omitted always-sensitive"
        (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (poAttrs po))
      assertEqual "protected omitted never-extractable"
        (Just (ValBool False)) (Map.lookup AttrNeverExtractable (poAttrs po))
      assertEqual "protected omitted local"
        (Just (ValBool False)) (Map.lookup AttrLocal (poAttrs po))
      assertEqual "protected omitted key-gen mechanism"
        (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (poAttrs po))
    other -> assertFailure ("protected concat-key must plan, got: " ++ show other)
  -- A base with no protection flags derives unextractable but
  -- non-sensitive: the absent EXTRACTABLE reads as unextractable
  -- through the effective view, the absent SENSITIVE as false.
  -- The full-width concat row carries the derivation (the
  -- flag-less base counts as sealed, so extract refuses it).
  (mAbsBase, absBaseH) <- plantKey m5 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] baseMat
  case planDerive mAbsBase st concatDataMech absBaseH
      (encodeDeriveParams fBD [kidOmit 48]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "absent-base omitted sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "absent-base omitted extractable"
        (Just (ValBool False)) (Map.lookup AttrExtractable (poAttrs po))
      assertEqual "absent-base omitted always-sensitive"
        (Just (ValBool False)) (Map.lookup AttrAlwaysSensitive (poAttrs po))
      assertEqual "absent-base omitted never-extractable"
        (Just (ValBool False)) (Map.lookup AttrNeverExtractable (poAttrs po))
      assertEqual "absent-base omitted local"
        (Just (ValBool False)) (Map.lookup AttrLocal (poAttrs po))
      assertEqual "absent-base omitted key-gen mechanism"
        (Just (ValULong maxBound)) (Map.lookup AttrKeyGenMechanism (poAttrs po))
    other -> assertFailure ("absent-base derive must plan, got: " ++ show other)
  -- A history attribute in the derive template refuses
  -- inconsistent and allocates nothing: publishing the denied
  -- plan's own delta leaves the pre-snapshot unchanged.
  let histBefore = Map.size (mObjects m5)
      histPlan = planDerive m5 st concatKeyMech plainBaseH
        (encodeDeriveParams fKeyPlainAux [kidOmit 64 ++ [(AttrLocal, ValBool True)]])
  mAfterHist <- expectRight (publishDelta m5 (denialDelta m5 histPlan))
  assertEqual "refused history derive allocates nothing" histBefore (Map.size (mObjects mAfterHist))
  case histPlan of
    KeyDenied (KeyDeny code _) ->
      assertEqual "history derive code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("history derive must deny, got: " ++ show other)
  -- Unaffected family: HKDF carries no section 6.43 inheritance rule, so
  -- a readable template over a protected base still plans with the
  -- caller's flags (scoping control against a global rule).
  let hkdfKid = kidDown 32
  case planDerive m5 st hkdfDeriveMech protBaseH
      (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "p1-control") [hkdfKid]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "hkdf template sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "hkdf template extractable"
        (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
    other -> assertFailure ("HKDF control must plan, got: " ++ show other)

caseKeyMatPlans :: IO ()
caseKeyMatPlans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 47])
  let f10 = encodeTlsKeyMatParams 0 0 16 16 keyMatCr keyMatSr
      f12 = encodeTlsKeyMatParams 4 0 16 16 keyMatCr keyMatSr
      f12m = encodeTlsKeyMatParams 4 20 16 16 keyMatCr keyMatSr
  -- Each row plans its key/IV shape with the block total.
  mapM_ (\(mech, frame, lens, ivs, total) ->
    case planDerive m1 st mech baseH
        (encodeDeriveParams frame [keyMatKid]) of
      KeyEffect (PwDeriveIv _ gotLens gotIvs) (FxDerive _ _ _ _ _ gotTotal) -> do
        assertEqual ("lens " ++ show mech) lens gotLens
        assertEqual ("ivs " ++ show mech) ivs gotIvs
        assertEqual ("total " ++ show mech) total gotTotal
      other -> assertFailure ("must plan, got: " ++ show other))
    [ (keyMat10Mech, f10, [16, 16], (16, 16), 64)
    , (keyMat12Mech, f12, [16, 16], (16, 16), 64)
    , (keyMat12Mech, f12m, [20, 20, 16, 16], (16, 16), 104)
    , (keyMatSafeMech, f12, [16, 16], (0, 0), 32)
    ]
  -- A template length other than the write key length refuses.
  case planDerive m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [keyMatKid ++ [(AttrValueLen, ValULong 20)]]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "vlen code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("vlen must deny, got: " ++ show other)
  -- Protection differing from the base refuses (the oracle's
  -- template-conflict leg).
  let conflict =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrSensitive, ValBool True)
        , (AttrExtractable, ValBool True)
        , (AttrToken, ValBool False)
        ]
  case planDerive m1 st keyMat10Mech baseH
      (encodeDeriveParams f10 [conflict]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "conflict code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("conflict must deny, got: " ++ show other)
  -- A wrong-row frame refuses typed.
  case planDerive m1 st keyMat10Mech baseH
      (encodeDeriveParams f12 [keyMatKid]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("wrong row must deny, got: " ++ show other)

-- | Key-material protection over a base with no stored flags: the
-- absent base reads as non-sensitive and unextractable, so a
-- matching false/false template and an omitted template plan,
-- while either flag set true refuses as a conflict.
caseKeyMatAbsentBase :: IO ()
caseKeyMatAbsentBase = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 47])
  let f12 = encodeTlsKeyMatParams 4 0 16 16 keyMatCr keyMatSr
      kid prot =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ] ++ prot
      matchFalse = kid [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)]
      omitted = kid []
      conflictSens = kid [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)]
      conflictExtr = kid [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)]
  case planDerive m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [matchFalse]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("absent-base match must plan, got: " ++ show other)
  case planDerive m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [omitted]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("absent-base omitted must plan, got: " ++ show other)
  case planDerive m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [conflictSens]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "absent-base sens code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("absent-base sens must deny, got: " ++ show other)
  case planDerive m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [conflictExtr]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "absent-base extr code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("absent-base extr must deny, got: " ++ show other)

caseRealKeyMatVector :: IO ()
caseRealKeyMatVector = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 47])
  let derive mech frame nKeys = do
        (m', hs, ivs) <- case planDerive m1 st mech baseH
            (encodeDeriveParams frame [keyMatKid]) of
          KeyEffect pw fx -> do
            res <- answer m1 fx
            c <- finishCommit m1 st pw res nKeys
            let outs = pcOutputs c
            hs <- mapM handleOf [o | o@(NativeOutput (RegionHandle "key") _) <- outs]
            let iv n = case [bs | NativeOutput (RegionBytes m _) bs <- outs, m == n] of
                  [bs] -> bs
                  _ -> BS.empty
            m' <- expectRight (publishDelta m1 (pcDelta c))
            pure (m', hs, (iv "iv-client", iv "iv-server"))
          other -> assertFailure ("derive must plan: " ++ show other) >> undefined
        mats <- mapM (\h -> case resolveHandle m' h of
          Just ost -> pure (keyBytesOf ost)
          Nothing -> assertFailure "derived key must resolve" >> undefined) hs
        pure (mats, ivs)
      f10 = encodeTlsKeyMatParams 0 0 16 16 keyMatCr keyMatSr
      f12m = encodeTlsKeyMatParams 4 20 16 16 keyMatCr keyMatSr
      fSafe = encodeTlsKeyMatParams 4 0 16 0 keyMatCr keyMatSr
  (tls10Keys, (tls10Ivc, tls10Ivs)) <- derive keyMat10Mech f10 2
  assertEqual "tls10 keys"
    [ Just (hex "f3771f99cf91858748dc50ed540edc39")
    , Just (hex "efb06a256dcd4d9ffdf87298f72cf700")
    ] tls10Keys
  assertEqual "tls10 ivc" (hex "f5585f14e9db80e3af1a7ccc2c218d42") tls10Ivc
  assertEqual "tls10 ivs" (hex "b36aa1a7584498f75edaca5bf8f86328") tls10Ivs
  (tls12Keys, (tls12Ivc, tls12Ivs)) <- derive keyMat12Mech f12m 4
  assertEqual "tls12 keys"
    [ Just (hex "fbe0dbb71e9097fcfe644317a16d334fac721a5f")
    , Just (hex "822730468a366a4ef2f2206848092b65ca8b00c3")
    , Just (hex "56742cd5bae70ed8ac35e70945a53033")
    , Just (hex "866a9b3abca98806f6ba1048b7cd53eb")
    ] tls12Keys
  assertEqual "tls12 ivc" (hex "2f2584955a68b87c9d198ce2c55c204f") tls12Ivc
  assertEqual "tls12 ivs" (hex "053dddc6f5ce4f96c242e8bb758cd5fa") tls12Ivs
  (safeKeys, (safeIvc, safeIvs)) <- derive keyMatSafeMech fSafe 2
  assertEqual "safe keys"
    [ Just (hex "fbe0dbb71e9097fcfe644317a16d334f")
    , Just (hex "ac721a5f822730468a366a4ef2f22068")
    ] safeKeys
  assertEqual "safe writes no ivs" (BS.empty, BS.empty) (safeIvc, safeIvs)
