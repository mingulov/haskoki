{- | KeyManagement KeyMaterial: key-material and byte-op derivation.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.KeyMaterial
  ( caseByteOpsPlans
  , caseSealedByteOpsRefuse
  , caseSealedIkeTruncRefuse
  , caseRealByteOpsVector
  , caseByteOpsProtection
  , caseKeyMatPlans
  , caseKeyMatAbsentBase
  , caseRealKeyMatVector
  ) where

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
import Haskoki.Rules (defaultRules)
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
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 31])
  (m2, auxH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [32 .. 63])
  let auxN = fromIntegral (unExternalHandle auxH)
      kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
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
    case planDerive defaultRules m2 st mech baseH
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
  case planDerive defaultRules m2 st concatDataMech baseH
      (encodeDeriveParams fBD [kidNoLen]) of
    KeyEffect _ (FxDerive _ _ _ _ _ total) ->
      assertEqual "natural total" 48 total
    other -> assertFailure ("must default, got: " ++ show other)
  -- A wrong-row frame refuses typed.
  case planDerive defaultRules m2 st concatKeyMech baseH
      (encodeDeriveParams fBD [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_ARGUMENTS_BAD code
    other -> assertFailure ("wrong row must deny, got: " ++ show other)
  -- Output past the natural width refuses typed.
  case planDerive defaultRules m2 st concatDataMech baseH
      (encodeDeriveParams fBD [kid 49]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "natural code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("over-natural must deny, got: " ++ show other)
  -- XOR over unequal lengths covers the shorter operand
  -- (section 6.43.6): the 16-byte data admits 16, and 17 refuses typed
  -- like every over-natural byte-op request.
  case planDerive defaultRules m2 st xorMech baseH
      (encodeDeriveParams fBD [kid 16]) of
    KeyEffect _ (FxDerive _ _ _ _ _ total) ->
      assertEqual "xor shorter-operand total" 16 total
    other -> assertFailure ("xor over unequal lengths must plan, got: " ++ show other)
  case planDerive defaultRules m2 st xorMech baseH
      (encodeDeriveParams fBD [kid 17]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "xor past the shorter length" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("xor past the shorter length must deny, got: " ++ show other)
  -- EXTRACT without a template length refuses typed.
  case planDerive defaultRules m2 st extractMech baseH
      (encodeDeriveParams fExt [kidNoLen]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "extract code" CKR_TEMPLATE_INCOMPLETE code
    other -> assertFailure ("extract no-len must deny, got: " ++ show other)
  -- EXTRACT past the base end refuses typed.
  case planDerive defaultRules m2 st extractMech baseH
      (encodeDeriveParams (encodeByteOpsParams 0 248 BS.empty) [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "overrun code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("overrun must deny, got: " ++ show other)
  -- An unknown second handle denies typed.
  case planDerive defaultRules m2 st concatKeyMech baseH
      (encodeDeriveParams (encodeByteOpsParams 999999 0 BS.empty) [kid 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "aux code" CKR_KEY_HANDLE_INVALID code
    other -> assertFailure ("bad aux must deny, got: " ++ show other)

-- | A sealed byte-op input (sensitive, or unextractable, on the
-- effective view) cannot mint a shorter child: EXTRACT refuses,
-- short-data XOR refuses, a template length below the natural
-- width refuses, and a child key type outside the allow-list
-- refuses even at full width. Full-width allow-listed derives
-- still plan, and unsealed inputs keep every row.
caseSealedByteOpsRefuse :: IO ()
caseSealedByteOpsRefuse = do
  m0 <- seedModel
  st <- getSession m0
  let sealedTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrSensitive, ValBool True)
        , (AttrExtractable, ValBool False)
        ]
      openTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrSensitive, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
  (m1, sealedH) <- plantKey m0 st sealedTmpl (BS.pack [0 .. 31])
  (m2, sealedAuxH) <- plantKey m1 st sealedTmpl (BS.pack [32 .. 63])
  (m3, openH) <- plantKey m2 st openTmpl (BS.pack [64 .. 95])
  (m4, openAuxH) <- plantKey m3 st openTmpl (BS.pack [96 .. 127])
  (m5, sealed16H) <- plantKey m4 st sealedTmpl (BS.pack [0 .. 15])
  (m6, sealed16AuxH) <- plantKey m5 st sealedTmpl (BS.pack [16 .. 31])
  (m7, sealed24H) <- plantKey m6 st sealedTmpl (BS.pack [32 .. 55])
  let sealedAuxN = fromIntegral (unExternalHandle sealedAuxH)
      openAuxN = fromIntegral (unExternalHandle openAuxH)
      sealed16AuxN = fromIntegral (unExternalHandle sealed16AuxH)
      kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      kidNoLen =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
      kidNoType :: Int -> [(AttributeType, AttributeValue)]
      kidNoType n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      fExt = encodeByteOpsParams 0 0 BS.empty
      fExtOff = encodeByteOpsParams 0 64 BS.empty
      fShort = encodeByteOpsParams 0 0 (BS.pack (replicate 16 0))
      fFull = encodeByteOpsParams 0 0 (BS.pack (replicate 32 0))
      fLong = encodeByteOpsParams 0 0 (BS.pack (replicate 48 0))
      fEmpty = encodeByteOpsParams 0 0 BS.empty
      fData8 = encodeByteOpsParams 0 0 (BS.pack (replicate 8 0))
      fFull24 = encodeByteOpsParams 0 0 (BS.pack (replicate 24 0))
      fKeySealed = encodeByteOpsParams sealedAuxN 0 BS.empty
      fKeyOpen = encodeByteOpsParams openAuxN 0 BS.empty
      fKeySealed16 = encodeByteOpsParams sealed16AuxN 0 BS.empty
      kidTyped kty =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong kty)
        , (AttrToken, ValBool False)
        ]
      kidTypedLen :: Word64 -> Int -> [(AttributeType, AttributeValue)]
      kidTypedLen kty n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong kty)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      refuses label code mech base frame tmpl =
        case planDerive defaultRules m7 st mech base (encodeDeriveParams frame [tmpl]) of
          KeyDenied (KeyDeny got _) -> assertEqual label code got
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plans label total mech base frame tmpl =
        case planDerive defaultRules m7 st mech base (encodeDeriveParams frame [tmpl]) of
          KeyEffect _ (FxDerive _ _ _ _ _ got) -> assertEqual label total got
          other -> assertFailure (label ++ " must plan, got: " ++ show other)
  -- EXTRACT on a sealed base refuses, at any offset and length.
  refuses "sealed extract 1 byte" CKR_KEY_FUNCTION_NOT_PERMITTED
    extractMech sealedH fExt (kid 1)
  refuses "sealed extract offset" CKR_KEY_FUNCTION_NOT_PERMITTED
    extractMech sealedH fExtOff (kid 1)
  refuses "sealed extract full width" CKR_KEY_FUNCTION_NOT_PERMITTED
    extractMech sealedH fExt (kid 32)
  refuses "sealed extract no length" CKR_KEY_FUNCTION_NOT_PERMITTED
    extractMech sealedH fExt kidNoLen
  -- Short-data XOR on a sealed base refuses, with or without a length.
  refuses "sealed xor short data" CKR_KEY_FUNCTION_NOT_PERMITTED
    xorMech sealedH fShort (kid 16)
  refuses "sealed xor short data no length" CKR_KEY_FUNCTION_NOT_PERMITTED
    xorMech sealedH fShort kidNoLen
  -- Truncating lengths on sealed inputs refuse inconsistent.
  refuses "sealed xor truncation" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kid 16)
  refuses "sealed concat-data truncation" CKR_TEMPLATE_INCONSISTENT
    concatDataMech sealedH fShort (kid 16)
  refuses "sealed concat-data-base truncation" CKR_TEMPLATE_INCONSISTENT
    dataConcatMech sealedH fShort (kid 16)
  refuses "sealed concat-key truncation" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech sealedH fKeySealed (kid 32)
  refuses "sealed base open aux truncation" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech sealedH fKeyOpen (kid 32)
  refuses "open base sealed aux truncation" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech openH fKeySealed (kid 32)
  -- A fixed-length template key type without CKA_VALUE_LEN fills
  -- in that type's length: below the natural width it refuses the
  -- same way as an explicit short length.
  mapM_ (\(label, mech, frame) ->
    mapM_ (\(tlabel, kty) ->
      refuses (label ++ " " ++ tlabel) CKR_TEMPLATE_INCONSISTENT
        mech sealedH frame (kidTyped kty))
      [ ("DES/8", ckkDes)
      , ("DES3/24", ckkDes3)
      , ("ChaCha20/32", ckkChacha20)
      , ("Poly1305/32", ckkPoly1305)
      ])
    [ ("sealed concat-data typelen", concatDataMech, fShort)
    , ("sealed data-concat typelen", dataConcatMech, fShort)
    , ("sealed concat-key typelen", concatKeyMech, fKeySealed)
    ]
  refuses "sealed xor typelen DES/8" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kidTyped ckkDes)
  refuses "sealed xor typelen DES3/24" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kidTyped ckkDes3)
  -- A DES3 child at the natural width reaches the child-type
  -- gate: a known part of a DES3 key reduces the sealed bytes to
  -- DES-strength search, so it refuses (planned on the base
  -- revision, where DES3 was allow-listed).
  refuses "sealed concat-data DES3/24" CKR_TEMPLATE_INCONSISTENT
    concatDataMech sealed16H fData8 (kidTyped ckkDes3)
  refuses "sealed xor DES3/24" CKR_TEMPLATE_INCONSISTENT
    xorMech sealed24H fFull24 (kidTyped ckkDes3)
  -- A 16+16 concat-key reaches the gate for Poly1305/32: the
  -- floor (32) and the type domain (32) both pass, so only the
  -- gate refuses. The reason names the allow-list, telling the
  -- gate apart from the floor and domain checks sharing the code.
  case planDerive defaultRules m7 st concatKeyMech sealed16H
      (encodeDeriveParams fKeySealed16 [kidTyped ckkPoly1305]) of
    KeyDenied (KeyDeny got reason) -> do
      assertEqual "sealed concat-key Poly1305/32"
        CKR_TEMPLATE_INCONSISTENT got
      assertEqual "sealed concat-key Poly1305/32 reason"
        "sealed byte-op child key type is outside the allow-list"
        reason
    other -> assertFailure
      ("sealed concat-key Poly1305/32 must deny, got: " ++ show other)
  -- A sealed concat-key aux triggers the type-length rule even
  -- when the base is open.
  mapM_ (\(tlabel, kty) ->
    refuses ("open base sealed aux typelen " ++ tlabel) CKR_TEMPLATE_INCONSISTENT
      concatKeyMech openH fKeySealed (kidTyped kty))
    [ ("DES/8", ckkDes)
    , ("DES3/24", ckkDes3)
    , ("ChaCha20/32", ckkChacha20)
    , ("Poly1305/32", ckkPoly1305)
    ]
  -- A full-width child of a leak-prone type refuses even at the
  -- natural width: the child's own mechanism would expose the
  -- sealed bytes (the child-type allow-list gate).
  refuses "sealed xor typelen Poly1305/32" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kidTyped ckkPoly1305)
  refuses "sealed concat-data Poly1305/32" CKR_TEMPLATE_INCONSISTENT
    concatDataMech sealedH fEmpty (kidTyped ckkPoly1305)
  refuses "sealed data-concat Poly1305/32" CKR_TEMPLATE_INCONSISTENT
    dataConcatMech sealedH fEmpty (kidTyped ckkPoly1305)
  refuses "sealed concat-key Poly1305/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech sealedH fKeySealed (kidTypedLen ckkPoly1305 64)
  refuses "open base sealed aux concat-key Poly1305/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech openH fKeySealed (kidTypedLen ckkPoly1305 64)
  refuses "sealed concat-data RC2/48" CKR_TEMPLATE_INCONSISTENT
    concatDataMech sealedH fShort (kidTypedLen ckkRc2 48)
  refuses "sealed concat-data RC4/48" CKR_TEMPLATE_INCONSISTENT
    concatDataMech sealedH fShort (kidTypedLen ckkRc4 48)
  refuses "sealed data-concat RC2/48" CKR_TEMPLATE_INCONSISTENT
    dataConcatMech sealedH fShort (kidTypedLen ckkRc2 48)
  refuses "sealed data-concat RC4/48" CKR_TEMPLATE_INCONSISTENT
    dataConcatMech sealedH fShort (kidTypedLen ckkRc4 48)
  refuses "sealed xor RC2/32" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kidTypedLen ckkRc2 32)
  refuses "sealed xor RC4/32" CKR_TEMPLATE_INCONSISTENT
    xorMech sealedH fFull (kidTypedLen ckkRc4 32)
  refuses "sealed concat-key RC2/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech sealedH fKeySealed (kidTypedLen ckkRc2 64)
  refuses "sealed concat-key RC4/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech sealedH fKeySealed (kidTypedLen ckkRc4 64)
  refuses "open base sealed aux concat-key RC2/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech openH fKeySealed (kidTypedLen ckkRc2 64)
  refuses "open base sealed aux concat-key RC4/64" CKR_TEMPLATE_INCONSISTENT
    concatKeyMech openH fKeySealed (kidTypedLen ckkRc4 64)
  -- An allow-listed type at the natural width still plans.
  plans "sealed xor typelen ChaCha20/32" 32
    xorMech sealedH fFull (kidTyped ckkChacha20)
  plans "sealed xor AES/32" 32
    xorMech sealedH fFull (kidTypedLen ckkAes 32)
  plans "sealed xor HMAC/32" 32
    xorMech sealedH fFull (kidTypedLen ckkSha256Hmac 32)
  -- Full-width derives on sealed inputs still plan.
  plans "sealed concat-data default" 48 concatDataMech sealedH fShort kidNoLen
  plans "sealed concat-data full" 48 concatDataMech sealedH fShort (kid 48)
  plans "sealed data-concat default" 48 dataConcatMech sealedH fShort kidNoLen
  plans "sealed xor default" 32 xorMech sealedH fFull kidNoLen
  plans "sealed xor full" 32 xorMech sealedH fFull (kid 32)
  -- A sealed template without CKA_KEY_TYPE takes the generic
  -- default and still plans.
  plans "sealed xor full no key type" 32
    xorMech sealedH fFull (kidNoType 32)
  plans "sealed xor long data default" 32 xorMech sealedH fLong kidNoLen
  plans "sealed concat-key default" 64 concatKeyMech sealedH fKeySealed kidNoLen
  plans "sealed concat-key full" 64 concatKeyMech sealedH fKeySealed (kid 64)
  -- Unsealed inputs keep every row, including shortening ones.
  plans "open extract 1 byte" 1 extractMech openH fExt (kid 1)
  plans "open xor short data" 16 xorMech openH fShort kidNoLen
  plans "open xor truncation" 16 xorMech openH fFull (kid 16)
  plans "open concat-data truncation" 16 concatDataMech openH fShort (kid 16)
  plans "open concat-key truncation" 32 concatKeyMech openH fKeyOpen (kid 32)
  -- Unsealed controls for the refused types: RC2, RC4, Poly1305
  -- and DES3 byte-op children still plan on the open base.
  plans "open xor typelen Poly1305/32" 32
    xorMech openH fFull (kidTyped ckkPoly1305)
  plans "open xor RC2/32" 32
    xorMech openH fFull (kidTypedLen ckkRc2 32)
  plans "open xor RC4/32" 32
    xorMech openH fFull (kidTypedLen ckkRc4 32)
  plans "open concat-data DES3/24" 24
    concatDataMech openH fData8 (kidTyped ckkDes3)

-- | A sealed base refuses the IKEv1-extended truncation shape (no
-- aux key, empty extra data): the driver would return raw base
-- bytes. The same request with extra data goes through the PRF
-- and still plans, as does the unsealed truncation.
caseSealedIkeTruncRefuse :: IO ()
caseSealedIkeTruncRefuse = do
  m0 <- seedModel
  st <- getSession m0
  let sealedTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrSensitive, ValBool True)
        , (AttrExtractable, ValBool False)
        ]
      openTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrSensitive, ValBool False)
        , (AttrExtractable, ValBool True)
        ]
  (m1, sealedH) <- plantKey m0 st sealedTmpl (BS.pack [0 .. 31])
  (m2, openH) <- plantKey m1 st openTmpl (BS.pack [64 .. 95])
  (m3, sealedHmacH) <- plantKey m2 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkSha256Hmac)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool True)
    , (AttrExtractable, ValBool False)
    ] (BS.pack [128 .. 159])
  let kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      trunc = encodeIkeParams 4 0 0 0 BS.empty BS.empty 0
      withExtra = encodeIkeParams 4 0 0 0 ikeSeed32 BS.empty 0
      refuses label base frame tmpl =
        case planDerive defaultRules m3 st ikeExtMech base (encodeDeriveParams frame [tmpl]) of
          KeyDenied (KeyDeny got _) ->
            assertEqual label CKR_KEY_FUNCTION_NOT_PERMITTED got
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
      plans label total base frame tmpl =
        case planDerive defaultRules m3 st ikeExtMech base (encodeDeriveParams frame [tmpl]) of
          KeyEffect _ (FxDerive _ _ _ _ _ got) -> assertEqual label total got
          other -> assertFailure (label ++ " must plan, got: " ++ show other)
  refuses "sealed ike truncation" sealedH trunc (kid 16)
  refuses "sealed ike truncation full width" sealedH trunc (kid 32)
  refuses "sealed hmac ike truncation" sealedHmacH trunc (kid 16)
  plans "sealed ike with extra data" 32 sealedH withExtra (kid 32)
  plans "open ike truncation" 16 openH trunc (kid 16)

caseRealByteOpsVector :: IO ()
caseRealByteOpsVector = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  -- Explicitly unsealed fixtures: this case pins the
  -- executed output bytes (including shortening rows), and
  -- sealed inputs refuse shortening derives.
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 31])
  (m2, auxH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [32 .. 63])
  let auxN = fromIntegral (unExternalHandle auxH)
      kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      derive mech frame n = do
        (m', [h]) <- case planDerive defaultRules m2 st mech baseH
            (encodeDeriveParams frame [kid n]) of
          KeyEffect pw fx -> do
            res <- answer m2 fx
            c <- finishCommit m2 st pw res 1
            hh <- handleOf (pcOutputs c !! 0)
            m' <- expectRight (publishDelta m2 (pcDelta c))
            pure (m', [hh])
          other -> assertFailure ("derive must plan: " ++ show other) >> undefined
        Just ost <- pure (resolveHandle m' h)
        pure (keyBytesOf ost)
      fKey = encodeByteOpsParams auxN 0 BS.empty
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
  -- Every row refuses an explicit downgrade of a protected base
  -- at the natural width (below it the sealed shortening refusal
  -- would answer first with the same code; the extract row
  -- refuses the sealed base before the template merge, so its
  -- code is the permission refusal).
  mapM_ (\(mech, frame, n, code) ->
    case planDerive defaultRules m5 st mech protBaseH
        (encodeDeriveParams frame [kidDown n]) of
      KeyDenied (KeyDeny got _) ->
        assertEqual ("downgrade code " ++ show mech) code got
      other -> assertFailure ("downgrade must deny, got: " ++ show other))
    [ (concatKeyMech, fKeyPlainAux, 64, CKR_TEMPLATE_INCONSISTENT)
    , (concatDataMech, fBD, 48, CKR_TEMPLATE_INCONSISTENT)
    , (dataConcatMech, fBD, 48, CKR_TEMPLATE_INCONSISTENT)
    , (xorMech, fXor, 32, CKR_TEMPLATE_INCONSISTENT)
    , (extractMech, fExt, 16, CKR_KEY_FUNCTION_NOT_PERMITTED)
    ]
  -- Aux-only concat-key protection: the protected second input
  -- alone refuses a downgrade and seals an omitted template.
  case planDerive defaultRules m5 st concatKeyMech plainBaseH
      (encodeDeriveParams fKeyProtAux [kidDown 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "aux-only downgrade code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("aux-only downgrade must deny, got: " ++ show other)
  pendingSealed "aux-only omitted" (planDerive defaultRules m5 st concatKeyMech plainBaseH
    (encodeDeriveParams fKeyProtAux [kidOmit 64]))
  -- Split-flag sources prove the two rules are independent on every
  -- row: each flag alone refuses its own downgrade, stamps only
  -- itself when omitted (the unrequired flag inherits the
  -- source-effective value), and passes its own matching template
  -- through. Downgrade, match and omitted legs all run at the
  -- natural width (below it the sealed shortening refusal would
  -- answer first with the same code); the extract row refuses
  -- outright on either flag (separate block below).
  mapM_ (\(mech, frame, downN, fullN) -> do
    case planDerive defaultRules m5 st mech sensOnlyH
        (encodeDeriveParams frame [kidDown downN]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("sens-only downgrade " ++ show mech) CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("sens-only downgrade must deny, got: " ++ show other)
    case planDerive defaultRules m5 st mech sensOnlyH
        (encodeDeriveParams frame [kid fullN sensOnlyFlags]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("sens-only match sensitive " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("sens-only match extractable " ++ show mech)
          (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
      other -> assertFailure ("sens-only match must plan, got: " ++ show other)
    case planDerive defaultRules m5 st mech sensOnlyH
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
    case planDerive defaultRules m5 st mech unextrOnlyH
        (encodeDeriveParams frame [kidDown downN]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("unextr-only downgrade " ++ show mech) CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("unextr-only downgrade must deny, got: " ++ show other)
    case planDerive defaultRules m5 st mech unextrOnlyH
        (encodeDeriveParams frame [kid fullN unextrOnlyFlags]) of
      KeyEffect (PwDerive (po : _) _) _ -> do
        assertEqual ("unextr-only match sensitive " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
        assertEqual ("unextr-only match extractable " ++ show mech)
          (Just (ValBool False)) (Map.lookup AttrExtractable (poAttrs po))
      other -> assertFailure ("unextr-only match must plan, got: " ++ show other)
    case planDerive defaultRules m5 st mech unextrOnlyH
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
    ]
  -- Either flag alone seals the base for the extract row:
  -- downgrade, matching and omitted templates all refuse
  -- with the permission code.
  mapM_ (\(tag, base, matchFlags) ->
    mapM_ (\(tmplTag, tmpl) ->
      case planDerive defaultRules m5 st extractMech base
          (encodeDeriveParams fExt [tmpl]) of
        KeyDenied (KeyDeny code _) ->
          assertEqual (tag ++ " extract " ++ tmplTag) CKR_KEY_FUNCTION_NOT_PERMITTED code
        other -> assertFailure (tag ++ " extract must deny, got: " ++ show other))
      [ ("downgrade", kidDown 16)
      , ("match", kid 16 matchFlags)
      , ("omitted", kidOmit 16)
      ])
    [("sens-only", sensOnlyH, sensOnlyFlags), ("unextr-only", unextrOnlyH, unextrOnlyFlags)]
  -- Mixed inputs combine: a sensitivity-only base plus a
  -- nonextractable-only aux requires both flags, in either
  -- direction.
  case planDerive defaultRules m5 st concatKeyMech sensOnlyH
      (encodeDeriveParams fKeyUnextrAux [kidDown 64]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "mixed downgrade code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("mixed downgrade must deny, got: " ++ show other)
  pendingSealed "mixed omitted" (planDerive defaultRules m5 st concatKeyMech sensOnlyH
    (encodeDeriveParams fKeyUnextrAux [kidOmit 64]))
  pendingSealed "mixed reversed omitted" (planDerive defaultRules m5 st concatKeyMech unextrOnlyH
    (encodeDeriveParams fKeySensAux [kidOmit 64]))
  -- Matching passes through and omitted stamps (full-width
  -- rows); an omitted length still defaults to the natural
  -- width with the sealed flags. The extract row refuses the
  -- sealed base at any length.
  pendingSealed "match" (planDerive defaultRules m5 st concatKeyMech protBaseH
    (encodeDeriveParams fKeyPlainAux [kidMatch 64]))
  pendingSealed "omitted" (planDerive defaultRules m5 st concatDataMech protBaseH
    (encodeDeriveParams fBD [kidOmit 48]))
  case planDerive defaultRules m5 st concatDataMech protBaseH
      (encodeDeriveParams fBD [kidOmitNoLen]) of
    KeyEffect (PwDerive (po : _) _) (FxDerive _ _ _ _ _ total) -> do
      assertEqual "natural total" 48 total
      assertSealed "natural omitted" (poAttrs po)
    other -> assertFailure ("natural default must plan, got: " ++ show other)
  case planDerive defaultRules m5 st extractMech protBaseH
      (encodeDeriveParams fExt [kidMatch 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "sealed extract code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("sealed extract must deny, got: " ++ show other)
  -- Boundaries with protection: the sealed base refuses extract
  -- before the window check, so even a past-the-end request
  -- reports the permission refusal.
  case planDerive defaultRules m5 st extractMech protBaseH
      (encodeDeriveParams fExt [kidMatch 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "full-length code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("full-length extract must deny, got: " ++ show other)
  case planDerive defaultRules m5 st extractMech protBaseH
      (encodeDeriveParams fExt [kidMatch 33]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "overrun code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("overrun must deny, got: " ++ show other)
  -- A refused derivation allocates nothing: publishing the
  -- denied plan's own delta leaves the pre-snapshot unchanged. The
  -- size check runs before the code match, so a plan that allocates
  -- fails here rather than below.
  let before = Map.size (mObjects m5)
      deniedPlan = planDerive defaultRules m5 st extractMech protBaseH
        (encodeDeriveParams fExt [kidDown 16])
  mAfterDeny <- expectRight (publishDelta m5 (denialDelta m5 deniedPlan))
  assertEqual "denied derive allocates nothing" before (Map.size (mObjects mAfterDeny))
  case deniedPlan of
    KeyDenied _ -> pure ()
    other -> assertFailure ("downgrade must deny, got: " ++ show other)
  -- The sealed flags retain through finish/publication with exact
  -- output bytes; readback and wrap then refuse typed. The
  -- full-width concat row carries the execution (extract refuses
  -- the sealed base).
  (m6, childH) <- case planDerive defaultRules m5 st concatDataMech protBaseH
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
  case planDerive defaultRules m5 st extractMech plainBaseH
      (encodeDeriveParams fExt [kidDown 16]) of
    KeyEffect (PwDerive (po : _) _) _ -> do
      assertEqual "plain template sensitive"
        (Just (ValBool False)) (Map.lookup AttrSensitive (poAttrs po))
      assertEqual "plain template extractable"
        (Just (ValBool True)) (Map.lookup AttrExtractable (poAttrs po))
    other -> assertFailure ("plain derive must plan, got: " ++ show other)
  case planDerive defaultRules m5 st concatKeyMech plainBaseH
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
  case planDerive defaultRules m5 st concatKeyMech protBaseH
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
  case planDerive defaultRules mAbsBase st concatDataMech absBaseH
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
      histPlan = planDerive defaultRules m5 st concatKeyMech plainBaseH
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
  case planDerive defaultRules m5 st hkdfDeriveMech protBaseH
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
    case planDerive defaultRules m1 st mech baseH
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
  case planDerive defaultRules m1 st keyMat12Mech baseH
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
  case planDerive defaultRules m1 st keyMat10Mech baseH
      (encodeDeriveParams f10 [conflict]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "conflict code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("conflict must deny, got: " ++ show other)
  -- A wrong-row frame refuses typed.
  case planDerive defaultRules m1 st keyMat10Mech baseH
      (encodeDeriveParams f12 [keyMatKid]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_ARGUMENTS_BAD code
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
  case planDerive defaultRules m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [matchFalse]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("absent-base match must plan, got: " ++ show other)
  case planDerive defaultRules m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [omitted]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("absent-base omitted must plan, got: " ++ show other)
  case planDerive defaultRules m1 st keyMat12Mech baseH
      (encodeDeriveParams f12 [conflictSens]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "absent-base sens code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("absent-base sens must deny, got: " ++ show other)
  case planDerive defaultRules m1 st keyMat12Mech baseH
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
        (m', hs, ivs) <- case planDerive defaultRules m1 st mech baseH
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
