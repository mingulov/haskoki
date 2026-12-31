{- | KeyManagement Kdf: generic derivation and the KDF families.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Kdf
  ( caseDeriveDesParity
  , caseDeriveGenericPassthrough
  , caseDeriveKeymatParity
  , caseDeriveDefaultsFalse
  , caseDeriveReadViewUnwrapDerive
  , caseDeriveSingle
  , caseDeriveEcdhWrongKeyType
  , caseDeriveEcdhBadParams
  , caseDeriveKdfBadHandle
  , caseDeriveKdfWrongKeyType
  , casePublishAtomic
  , caseRealHkdfVector
  , caseHkdfShortBaseDenied
  , caseRealHkdfMultiPrf
  , caseHkdfExtractOnly
  , caseEngineHkdfRfc5869
  , caseHkdfDataBase
  , caseHkdfDataPlans
  , caseEncryptDataShortDataRange
  , caseRealHkdfDataVector
  , caseSp800Plans
  , caseRealSp800Vector
  , caseTlsKdfPlans
  , caseRealTlsKdfVector
  , caseIkePlans
  , caseRealIkeVector
  , caseSsl3DerivePlans
  , caseRealSsl3Vector
  , caseSp800MultiPlans
  ) where

import Control.Monad (forM_)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , decodeValue
  )
import Haskoki.Engine.Backend
  ( DigestAlg (..)
  , EngineResult (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Kdf (hkdfExtract, hkdfExtractExpand)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  )
import Haskoki.Object
  ( planFindObjects
  , planGetAttributes
  , resolveHandle
  )
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , encodeHkdfInfo
  , hkdfDataMech
  , hkdfDeriveMech
  , planDerive
  )
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.Kem
  ( KemAlg (..)
  , kemCtLen
  , mlKemMech
  , planKemDecaps
  , planKemEncaps
  )
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , aesCbcMech
  , ckkAes
  , ckkDes3
  , ckkGenericSecret
  , ckkRsa
  , ckkDes
  , ckkHkdf
  , ckoData
  , ckoSecretKey
  , ecKeyPairGenMech
  , finishWork
  , keyBytesOf
  , planGenerateKeyPair
  , planUnwrapKey
  , planWrapKey
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Recipe.Sp800108 (encodeSp800Lens, maxSp800Total)
import Sp800Frame (sp800Frame)
import Haskoki.Recipe.TlsKdf (encodeTlsKdfParams, maxTlsKdfOutput)
import Haskoki.Recipe.Ssl3 (encodeSsl3KeyMatParams, encodeSsl3MasterParams)
import Haskoki.Recipe.Ike (encodeIkeParams, maxIkeOutput)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (ckm_AES_CBC_ENCRYPT_DATA)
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
import Haskoki.Object (effectiveAttrs)
import Haskoki.Operation.KeyManagement
  ( ckkDes2
  , ckkCdmf
  , ckoPrivateKey
  , derivedNeedsParity
  , genericSecretKeyGenMech
  , pendingFromAttrs
  , publishPending
  )
import Haskoki.Recipe.Ecdh (encodeEcdhParams)
import Haskoki.Registry.Generated
  ( ckm_ECDH1_DERIVE
  , ckm_SHA256_KEY_DERIVATION
  )
import KeyManagement.Part3

-- ---------------------------------------------------------------------------
-- Pre-master keygens (slice 11a, phase 2)
-- ---------------------------------------------------------------------------
import KeyManagement.Templates

-- | Derived DES-family material takes FIPS 46-3 odd-parity
-- adjustment at finish, on every derive mechanism (the planner
-- is type-driven, not mechanism-driven): 0x00 (upper seven all
-- zero) sets the low bit, 0xFF (upper seven all one) clears it.
caseDeriveDesParity :: IO ()
caseDeriveDesParity = do
  m0 <- seedModel
  st <- getSession m0
  assertBool "DES needs parity" (derivedNeedsParity desAttrs)
  assertBool "generic skips parity" (not (derivedNeedsParity genericAttrs))
  mapM_ (\(tag, kty, n) ->
    mapM_ (\(vtag, inp, want) -> do
      let po = pendingFromAttrs st (Map.fromList
            [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong kty)
            , (AttrToken, ValBool False)])
      case finishWork defaultRules m0 st (PwDerive [po] [n]) (GotBytes inp) of
        Immediate c -> case [a | DeltaCreateObjectFull _ a _ _ <- opsOf c] of
          [stored] -> assertEqual ("stored " ++ tag ++ " " ++ vtag)
            (Just (ValBytes want)) (Map.lookup AttrValue stored)
          _ -> assertFailure ("arity " ++ tag ++ " " ++ vtag)
        other -> assertFailure ("finish " ++ tag ++ " " ++ vtag ++ ": " ++ show other))
      [ ("zeros", BS.replicate n 0x00, BS.replicate n 0x01)
      , ("ones", BS.replicate n 0xFF, BS.replicate n 0xFE)
      ])
    [ ("DES", ckkDes, 8), ("DES2", ckkDes2, 16)
    , ("DES3", ckkDes3, 24), ("CDMF", ckkCdmf, 8)
    ]
  -- A mixed vector distinguishes real parity adjustment from a
  -- blanket xor (0x02/0x73/0xFE already hold odd parity and stay).
  let mixedIn = BS.pack [0x00, 0x01, 0x02, 0x03, 0x72, 0x73, 0xFE, 0xFF]
      mixedWant = BS.pack [0x01, 0x01, 0x02, 0x02, 0x73, 0x73, 0xFE, 0xFE]
      poDes = pendingFromAttrs st (Map.fromList
        [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkDes)
        , (AttrToken, ValBool False)])
  case finishWork defaultRules m0 st (PwDerive [poDes] [8]) (GotBytes mixedIn) of
    Immediate c -> case [a | DeltaCreateObjectFull _ a _ _ <- opsOf c] of
      [stored] -> assertEqual "stored DES mixed"
        (Just (ValBytes mixedWant)) (Map.lookup AttrValue stored)
      _ -> assertFailure "mixed arity"
    other -> assertFailure ("mixed finish: " ++ show other)
  where
    desAttrs = Map.fromList [(AttrKeyType, ValULong ckkDes)]
    genericAttrs = Map.fromList [(AttrKeyType, ValULong ckkGenericSecret)]
    opsOf c = case pcDelta c of StateDelta ops -> ops

-- | A multi-object derive adjusts only the DES-family slice;
-- the generic slice passes through byte-equal.
caseDeriveGenericPassthrough :: IO ()
caseDeriveGenericPassthrough = do
  m0 <- seedModel
  st <- getSession m0
  let mkPo kty = pendingFromAttrs st (Map.fromList
        [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong kty)
        , (AttrToken, ValBool False)])
      desIn = BS.replicate 8 0x00
      genIn = BS.pack [0 .. 31]
  case finishWork defaultRules m0 st (PwDerive [mkPo ckkDes, mkPo ckkGenericSecret] [8, 32])
       (GotBytes (desIn <> genIn)) of
    Immediate c -> case [a | DeltaCreateObjectFull _ a _ _ <- opsOf c] of
      [dStored, gStored] -> do
        assertEqual "DES slice adjusted"
          (Just (ValBytes (BS.replicate 8 0x01))) (Map.lookup AttrValue dStored)
        assertEqual "generic slice untouched"
          (Just (ValBytes genIn)) (Map.lookup AttrValue gStored)
      _ -> assertFailure "passthrough arity"
    other -> assertFailure ("passthrough finish: " ++ show other)
  where
    opsOf c = case pcDelta c of StateDelta ops -> ops

-- | Key-material derives adjust DES-family key slices; the IV
-- byte outputs pass through untouched (IVs are bytes, never keys).
caseDeriveKeymatParity :: IO ()
caseDeriveKeymatParity = do
  m0 <- seedModel
  st <- getSession m0
  let po = pendingFromAttrs st (Map.fromList
        [(AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkDes)
        , (AttrToken, ValBool False)])
      keyIn = BS.replicate 8 0x00
      ivC = BS.pack [0x10, 0x20, 0x30, 0x40]
      ivS = BS.pack [0x50, 0x60, 0x70, 0x80]
  case finishWork defaultRules m0 st (PwDeriveIv [po] [8] (4, 4))
       (GotBytes (keyIn <> ivC <> ivS)) of
    Immediate c -> do
      case [a | DeltaCreateObjectFull _ a _ _ <- opsOf c] of
        [stored] -> assertEqual "keymat DES slice adjusted"
          (Just (ValBytes (BS.replicate 8 0x01))) (Map.lookup AttrValue stored)
        _ -> assertFailure "keymat arity"
      case pcOutputs c of
        [NativeOutput (RegionHandle "key") _, NativeOutput (RegionBytes "iv-client" _) c',
         NativeOutput (RegionBytes "iv-server" _) s'] -> do
          assertEqual "client IV untouched" ivC c'
          assertEqual "server IV untouched" ivS s'
        o -> assertFailure ("keymat outputs: " ++ show o)
    other -> assertFailure ("keymat finish: " ++ show other)
  where
    opsOf c = case pcDelta c of StateDelta ops -> ops

caseDeriveDefaultsFalse :: IO ()
caseDeriveDefaultsFalse = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  -- A secret key generated without CKA_DERIVE reads CK_FALSE
  -- (the PKCS#11 common key attributes default), in the view and
  -- through the attribute-read plan (visibility + C encoding).
  (m1, secH) <- genAesKey answer m0 st minimalSecret
  assertViewFalse "secret" m1 secH
  assertReadFalse "secret" m1 st secH
  -- An EC pair generated without CKA_DERIVE: both halves false.
  (m2, ecPubH, ecPrivH) <- genEcPair answer m1 st ecPubTmpl ecPrivTmpl
  assertViewFalse "ec-pub" m2 ecPubH
  assertViewFalse "ec-priv" m2 ecPrivH
  assertReadFalse "ec-pub" m2 st ecPubH
  assertReadFalse "ec-priv" m2 st ecPrivH
  -- An RSA pair likewise.
  (m3, rsaPubH, rsaPrivH) <- genRsaPair answer m2 st rsaPubTmpl rsaPrivTmpl
  assertViewFalse "rsa-pub" m3 rsaPubH
  assertViewFalse "rsa-priv" m3 rsaPrivH
  assertReadFalse "rsa-pub" m3 st rsaPubH
  assertReadFalse "rsa-priv" m3 st rsaPrivH
  -- An explicit CKA_DERIVE=TRUE still wins, and the key derives.
  -- HKDF takes a generic-secret base, so the deriving key mints
  -- generic (the AES legs above keep their own type).
  let minimalGeneric =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        ]
  (m4, expH) <- genKeyWith answer m3 st genericSecretKeyGenMech
    (minimalGeneric ++ [(AttrDerive, ValBool True)])
  Just expOst <- pure (resolveHandle m4 expH)
  assertEqual "explicit true stored" (Just (ValBool True))
    (Map.lookup AttrDerive (osAttrs expOst))
  case planDerive defaultRules m4 st hkdfDeriveMech expH
      (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "info") [childTmpl 32]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("explicit-derive base must plan: " ++ show other)
  -- A derive from a key generated without DERIVE refuses with
  -- CKR_KEY_FUNCTION_NOT_PERMITTED (the resolveBase gate).
  case planDerive defaultRules m4 st hkdfDeriveMech secH
      (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "info") [childTmpl 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "default-false code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("default-false base must refuse: " ++ show other)
  -- KEM outputs take the same default: the encaps and decaps
  -- secrets read false.
  (m5, kemPubH, kemPrivH) <- genKemPair answer m4 st
  let ctLen = kemCtLen KemMl768
  (m6, kemSecH, kemCt) <- case planKemEncaps m5 st mlKemMech kemPubH KemMl768 secretTmpl
      (IntentBuffer (fromIntegral ctLen)) of
    KeyEffect pw fx -> do
      res <- answer m5 fx
      c <- finishCommit m5 st pw res 1
      ct <- case pcOutputs c !! 0 of
        NativeOutput (RegionBytes "ciphertext" _) bs -> pure bs
        o -> assertFailure ("kem encaps first output is not the ciphertext: " ++ show o) >> undefined
      h <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m5 (pcDelta c))
      pure (m', h, ct)
    other -> assertFailure ("encaps plan is not an effect: " ++ show other) >> undefined
  assertViewFalse "kem-secret" m6 kemSecH
  assertReadFalse "kem-secret" m6 st kemSecH
  (m7, kemDecH) <- case planKemDecaps m6 st mlKemMech kemPrivH KemMl768 kemCt secretTmpl of
    KeyEffect pw fx -> do
      res <- answer m6 fx
      c <- finishCommit m6 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m6 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("decaps plan is not an effect: " ++ show other) >> undefined
  assertViewFalse "kem-decaps-secret" m7 kemDecH
  assertReadFalse "kem-decaps-secret" m7 st kemDecH
  where
    minimalSecret =
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkAes)
      , (AttrValueLen, ValULong 32)
      , (AttrToken, ValBool False)
      ]
    assertViewFalse tag m h = case resolveHandle m h of
      Nothing -> assertFailure (tag ++ ": handle unpublished") >> undefined
      Just ost -> assertEqual (tag ++ " view false") (Just (ValBool False))
        (Map.lookup AttrDerive (effectiveAttrs (osAttrs ost)))
    assertReadFalse tag m st0 h = case planGetAttributes m st0 h [AttrDerive] of
      Immediate c -> case pcOutputs c of
        [o] -> do
          assertEqual (tag ++ " read code") CKR_OK (pcCode c)
          assertEqual (tag ++ " reads CK_FALSE") (Just (ValBool False))
            (decodeValue AttrDerive (outBytes o))
        _ -> assertFailure (tag ++ ": read outputs arity") >> undefined
      Reject rej -> assertFailure (tag ++ ": read rejected: " ++ show (rejCode rej))
        >> undefined
      Execute _ _ -> assertFailure (tag ++ ": read must not execute") >> undefined
    genEcPair ans m st0 pubT privT =
      case planGenerateKeyPair defaultRules m st0 ecKeyPairGenMech pubT privT of
        KeyEffect pw fx -> do
          res <- ans m fx
          c <- finishCommit m st0 pw res 2
          h1 <- handleOf (pcOutputs c !! 0)
          h2 <- handleOf (pcOutputs c !! 1)
          m' <- expectRight (publishDelta m (pcDelta c))
          pure (m', h1, h2)
        other -> assertFailure ("EC plan is not an effect: " ++ show other) >> undefined

caseDeriveReadViewUnwrapDerive :: IO ()
caseDeriveReadViewUnwrapDerive = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, wrapH) <- genAesKey answer m0 st wrapKeyTmpl
  (m2, targetH) <- genAesKey answer m1 st (aesTmpl 32)
  blob <- case planWrapKey m2 st aesCbcMech iv16 wrapH targetH (IntentBuffer 48) of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      case finishWork defaultRules m2 st pw res of
        Immediate c -> case pcOutputs c of
          [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
          o -> assertFailure ("one blob: " ++ show o) >> undefined
        other -> assertFailure ("wrap must commit: " ++ show other) >> undefined
    other -> assertFailure ("wrap must plan: " ++ show other) >> undefined
  -- An unwrap child without CKA_DERIVE: stored without the
  -- attribute, reads CK_FALSE through the read view.
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        ]
  (m3, unwH) <- case planUnwrapKey defaultRules m2 st aesCbcMech iv16 wrapH blob tmpl of
    KeyEffect pw fx -> do
      res <- answer m2 fx
      c <- finishCommit m2 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m2 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("unwrap must plan: " ++ show other) >> undefined
  assertStoredAbsent "unwrap" m3 unwH
  assertReadsFalse "unwrap" m3 st unwH
  -- A derive child without CKA_DERIVE likewise.
  (m4, baseH) <- deriveBase answer m3 st
  (m5, [dh]) <- runDerive answer m4 st baseH
    (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "derive-readview") [childTmpl 32]) 1
  assertStoredAbsent "derive-child" m5 dh
  assertReadsFalse "derive-child" m5 st dh
  -- Find on false matches both; true matches neither.
  hitsF <- findWith m5 st [(AttrDerive, ValBool False)]
  assertBool "unwrap matches derive-false" (unwH `elem` hitsF)
  assertBool "derive-child matches derive-false" (dh `elem` hitsF)
  hitsT <- findWith m5 st [(AttrDerive, ValBool True)]
  assertBool "unwrap misses derive-true" (unwH `notElem` hitsT)
  assertBool "derive-child misses derive-true" (dh `notElem` hitsT)
  -- Enforcement is unchanged: deriving from the unwrapped key
  -- refuses with CKR_KEY_FUNCTION_NOT_PERMITTED.
  case planDerive defaultRules m5 st hkdfDeriveMech unwH
      (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "no-permit") [childTmpl 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "unwrapped base code" CKR_KEY_FUNCTION_NOT_PERMITTED code
    other -> assertFailure ("unwrapped base must refuse: " ++ show other)
  -- An explicit CKA_DERIVE=TRUE on the unwrap template still
  -- stores true, reads true and derives. HKDF takes a
  -- generic-secret base, so this unwrap mints generic.
  let tmplG =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        ]
  (m6, expH) <- case planUnwrapKey defaultRules m5 st aesCbcMech iv16 wrapH blob
      (tmplG ++ [(AttrDerive, ValBool True)]) of
    KeyEffect pw fx -> do
      res <- answer m5 fx
      c <- finishCommit m5 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m5 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("explicit unwrap must plan: " ++ show other) >> undefined
  Just expOst <- pure (resolveHandle m6 expH)
  assertEqual "explicit true stored" (Just (ValBool True))
    (Map.lookup AttrDerive (osAttrs expOst))
  case planGetAttributes m6 st expH [AttrDerive] of
    Immediate c -> case pcOutputs c of
      [o] -> do
        assertEqual "explicit read code" CKR_OK (pcCode c)
        assertEqual "explicit reads CK_TRUE" (Just (ValBool True))
          (decodeValue AttrDerive (outBytes o))
      _ -> assertFailure "explicit read outputs arity" >> undefined
    Reject rej -> assertFailure ("explicit read rejected: " ++ show (rejCode rej)) >> undefined
    Execute _ _ -> assertFailure "explicit read must not execute" >> undefined
  case planDerive defaultRules m6 st hkdfDeriveMech expH
      (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "permit") [childTmpl 32]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("explicit-derive base must plan: " ++ show other)
  where
    assertStoredAbsent tag m h = case resolveHandle m h of
      Nothing -> assertFailure (tag ++ ": handle unpublished") >> undefined
      Just ost -> assertEqual (tag ++ " stored lacks derive") Nothing
        (Map.lookup AttrDerive (osAttrs ost))
    assertReadsFalse tag m st0 h = case planGetAttributes m st0 h [AttrDerive] of
      Immediate c -> case pcOutputs c of
        [o] -> do
          assertEqual (tag ++ " read code") CKR_OK (pcCode c)
          assertEqual (tag ++ " reads CK_FALSE") (Just (ValBool False))
            (decodeValue AttrDerive (outBytes o))
        _ -> assertFailure (tag ++ ": read outputs arity") >> undefined
      Reject rej -> assertFailure (tag ++ ": read rejected: " ++ show (rejCode rej))
        >> undefined
      Execute _ _ -> assertFailure (tag ++ ": read must not execute") >> undefined
    findWith m st0 q = case planFindObjects defaultRules m st0 q of
      Immediate fc -> mapM handleOf (pcOutputs fc)
      Reject rej -> assertFailure ("find rejected: " ++ show (rejCode rej)) >> undefined
      Execute _ _ -> assertFailure "find must not execute" >> undefined

caseDeriveSingle :: IO ()
caseDeriveSingle = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  let baseTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ]
  (m1, baseH) <- genKeyWith answer m0 st genericSecretKeyGenMech baseTmpl
  let soloTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        , (AttrEncrypt, ValBool True)
        ]
      blob = encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "derive-info") [soloTmpl]
      before = Map.size (mObjects m1)
  mats <- case planDerive defaultRules m1 st hkdfDeriveMech baseH blob of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m2 <- expectRight (publishDelta m1 (pcDelta c))
      assertEqual "one derived object" (before + 1) (Map.size (mObjects m2))
      Just ost <- pure (resolveHandle m2 h)
      assertEqual "usage landed" (Just (ValBool True)) (Map.lookup AttrEncrypt (osAttrs ost))
      case keyBytesOf ost of
        Just mat -> do
          assertEqual "derived length" 32 (BS.length mat)
          pure (mat, m2)
        Nothing -> assertFailure "derived key lacks material" >> undefined
    other -> assertFailure ("derive plan is not an effect: " ++ show other) >> undefined
  -- Deterministic construction: the same derive replays its bytes.
  case planDerive defaultRules m1 st hkdfDeriveMech baseH blob of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m3 <- expectRight (publishDelta m1 (pcDelta c))
      Just ost <- pure (resolveHandle m3 h)
      assertEqual "derive replays" (Just (fst mats)) (keyBytesOf ost)
    other -> assertFailure ("derive plan is not an effect: " ++ show other)

-- | ECDH key-type-before-params ordering (the Init-matrix rule for
-- derive): an RSA base refuses KEY_TYPE_INCONSISTENT whether the
-- agreement parameters are garbage or well-formed.
caseDeriveEcdhWrongKeyType :: IO ()
caseDeriveEcdhWrongKeyType = do
  m0 <- seedModel
  st <- getSession m0
  let rsaAttrs = Map.fromList
        [ (AttrClass, ValULong ckoPrivateKey)
        , (AttrKeyType, ValULong ckkRsa)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrModulus, ValBytes "n")
        , (AttrPublicExponent, ValBytes "e")
        , (AttrPrivateExponent, ValBytes "d")
        , (AttrPrime1, ValBytes "p")
        , (AttrPrime2, ValBytes "q")
        , (AttrExponent1, ValBytes "dp")
        , (AttrExponent2, ValBytes "dq")
        , (AttrCoefficient, ValBytes "qi")
        , (AttrValue, ValBytes "rsa-material-stands-in")
        ]
      tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      mech = MechanismId ckm_ECDH1_DERIVE
  (m1, baseH) <- case publishPending m0 st [pendingFromAttrs st rsaAttrs] of
    Left deny -> assertFailure ("plant must publish: " ++ show deny) >> undefined
    Right (delta, [h]) -> do
      m' <- expectRight (publishDelta m0 delta)
      pure (m', h)
    Right _ -> assertFailure "plant must mint one handle" >> undefined
  let garbage = encodeDeriveParams "not-ecdh-params" [tmpl]
      wellFormed = encodeDeriveParams (encodeEcdhParams 0 BS.empty "peer") [tmpl]
  case planDerive defaultRules m1 st mech baseH garbage of
    KeyDenied (KeyDeny code _) ->
      assertEqual "garbage params, RSA base" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("RSA base must not plan: " ++ show other)
  case planDerive defaultRules m1 st mech baseH wellFormed of
    KeyDenied (KeyDeny code _) ->
      assertEqual "valid params, RSA base" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("RSA base must not plan: " ++ show other)

-- | ECDH parameter shape still enforced: an EC base with malformed
-- agreement parameters refuses CKR_MECHANISM_PARAM_INVALID.
caseDeriveEcdhBadParams :: IO ()
caseDeriveEcdhBadParams = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let privTmpl = ecPrivTmpl ++ [(AttrDerive, ValBool True)]
      tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      mech = MechanismId ckm_ECDH1_DERIVE
  (m1, privH) <- case planGenerateKeyPair defaultRules m0 st ecKeyPairGenMech ecPubTmpl privTmpl of
    KeyEffect pw fx -> do
      res <- answer m0 fx
      c <- finishCommit m0 st pw res 2
      h <- handleOf (pcOutputs c !! 1)
      m' <- expectRight (publishDelta m0 (pcDelta c))
      pure (m', h)
    other -> assertFailure ("EC keypair must plan: " ++ show other) >> undefined
  case planDerive defaultRules m1 st mech privH (encodeDeriveParams "garbage" [tmpl]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "EC base, garbage params" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("garbage params must not plan: " ++ show other)

-- | KDF handle resolution: a destroyed base handle refuses
-- KEY_HANDLE_INVALID (the oracle's null-base leg prefers the
-- key-specific code over OBJECT_HANDLE_INVALID).
caseDeriveKdfBadHandle :: IO ()
caseDeriveKdfBadHandle = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      mech = MechanismId ckm_SHA256_KEY_DERIVATION
  case planDerive defaultRules m0 st mech (ExternalHandle 99999)
      (encodeDeriveParams BS.empty [tmpl]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "destroyed base handle" CKR_KEY_HANDLE_INVALID code
    other -> assertFailure ("destroyed handle must not plan: " ++ show other)

-- | SHA-KDF rows derive from generic-secret bases only: an AES
-- base refuses KEY_TYPE_INCONSISTENT (the oracle's
-- derive-wrong-key-type legs).
caseDeriveKdfWrongKeyType :: IO ()
caseDeriveKdfWrongKeyType = withSynth $ \answer -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, baseH) <- genAesKey answer m0 st (aesTmpl 32 ++ [(AttrDerive, ValBool True)])
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      mech = MechanismId ckm_SHA256_KEY_DERIVATION
  case planDerive defaultRules m1 st mech baseH (encodeDeriveParams BS.empty [tmpl]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "AES base" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("AES base must not plan: " ++ show other)

casePublishAtomic :: IO ()
casePublishAtomic = do
  m0 <- seedModel
  st <- getSession m0
  let goodAttrs = Map.fromList
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValue, ValBytes "0123456789abcdef")
        ]
      badAttrs = Map.delete AttrClass goodAttrs
      good = pendingFromAttrs st goodAttrs
      bad = PendingObject badAttrs (Just sid1) slot0
  case publishPending m0 st [good, bad] of
    Left (KeyDeny code _) -> assertEqual "bad batch code" CKR_TEMPLATE_INCOMPLETE code
    Right _ -> assertFailure "mixed batch must not publish"
  case publishPending m0 st [good, good] of
    Left deny -> assertFailure ("good batch must publish: " ++ show deny)
    Right (StateDelta ops, [h1, h2]) -> do
      assertEqual "two creates plus two binds" 4 (length ops)
      assertBool "handles differ" (h1 /= h2)
      m1 <- expectRight (publishDelta m0 (StateDelta ops))
      assertEqual "two objects" 2 (Map.size (mObjects m1))
    Right _ -> assertFailure "good batch arity"

caseRealHkdfVector :: IO ()
caseRealHkdfVector = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] rfcPrk
  let kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 42)
        , (AttrToken, ValBool False)
        ]
  (m2, [h]) <- case planDerive defaultRules m1 st hkdfDeriveMech baseH (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty rfcInfo) [kid]) of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      pure (m', [hh])
    other -> assertFailure ("derive must plan: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m2 h)
  assertEqual "RFC 5869 A.1 OKM" (Just rfcOkm) (keyBytesOf ost)
  -- The synthetic construction is a different (test-only) MAC, so it
  -- must replay itself rather than the RFC vector.
  withSynth $ \sanswer -> do
    let deriveOnce mm = case planDerive defaultRules mm st hkdfDeriveMech baseH (encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty rfcInfo) [kid]) of
          KeyEffect pw fx -> do
            res <- sanswer mm fx
            c <- finishCommit mm st pw res 1
            hh <- handleOf (pcOutputs c !! 0)
            m' <- expectRight (publishDelta mm (pcDelta c))
            pure (m', hh)
          _ -> assertFailure "derive must plan" >> undefined
    (ms1, hs1) <- deriveOnce m1
    (ms2, hs2) <- deriveOnce m1
    Just os1 <- pure (resolveHandle ms1 hs1)
    Just os2 <- pure (resolveHandle ms2 hs2)
    assertEqual "synthetic derive replays" (keyBytesOf os1) (keyBytesOf os2)

-- | A short secret base refuses in both salted and
-- zero-salt extract profiles (the A.1/A.3 vectors run at the
-- engine level now); the synthetic backend still replays
-- itself on the same extract profile over a hash-long base.
caseHkdfShortBaseDenied :: IO ()
caseHkdfShortBaseDenied = do
  m0 <- seedModel
  st <- getSession m0
  let baseT =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ]
  (m1, shortH) <- plantKey m0 st baseT rfcIkm
  (m2, baseH) <- plantKey m1 st baseT (BS.pack [0 .. 31])
  let kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 42)
        , (AttrToken, ValBool False)
        ]
  forM_ [(rfcSalt, rfcInfo), (BS.empty, BS.empty)] $ \(salt, info) ->
    case planDerive defaultRules m2 st hkdfDeriveMech shortH
        (encodeDeriveParams (encodeHkdfInfo 4 0x03 salt info) [kid]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual "short base" CKR_KEY_SIZE_RANGE code
      other -> assertFailure ("short base must deny: " ++ show other)
  -- Synthetic replays itself on the same extract profile.
  withSynth $ \sanswer -> do
    let once mm = case planDerive defaultRules mm st hkdfDeriveMech baseH
          (encodeDeriveParams (encodeHkdfInfo 4 0x03 rfcSalt rfcInfo) [kid]) of
            KeyEffect pw fx -> do
              res <- sanswer mm fx
              c <- finishCommit mm st pw res 1
              hh <- handleOf (pcOutputs c !! 0)
              m' <- expectRight (publishDelta mm (pcDelta c))
              pure (m', hh)
            _ -> assertFailure "derive must plan" >> undefined
    (ms1, hs1) <- once m2
    (ms2, hs2) <- once m2
    Just os1 <- pure (resolveHandle ms1 hs1)
    Just os2 <- pure (resolveHandle ms2 hs2)
    assertEqual "synthetic extract replays" (keyBytesOf os1) (keyBytesOf os2)

-- | Multi-PRF HKDF over the real backend: hash-long inputs
-- under SHA-1 and SHA-512. RFC 5869 pins SHA-256 only; these
-- references were computed programmatically (a python hmac
-- one-off) and cross-check the PRF threading, not the RFC.
-- A short base refuses under every PRF.
caseRealHkdfMultiPrf :: IO ()
caseRealHkdfMultiPrf = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
      baseT =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ]
      -- References computed programmatically (a python hmac
      -- one-off) over hash-long inputs, confirmed before
      -- embedding; the short-IKM vectors run at the engine
      -- level now.
      sha1Okm = hex "a6cde544f85a20cc7a8abba6d5a79c96128de4b986aa96bbb185d89a44e87e422d6f1b3503f525a30e62"
      sha512Okm = hex "ef1fddfe18362a4e6a0c761d2ead7d6fa3fd5c026aeddde4ad003c132826305379c9aec2fc4fb0e7aa68"
  (m1, shortH) <- plantKey m0 st baseT rfcIkm
  (m2, base20) <- plantKey m1 st baseT (BS.pack [0 .. 19])
  (m3, base64) <- plantKey m2 st baseT (BS.pack [0 .. 63])
  let kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 42)
        , (AttrToken, ValBool False)
        ]
      deriveWith mm prf base = case planDerive defaultRules mm st hkdfDeriveMech base
        (encodeDeriveParams (encodeHkdfInfo prf 0x03 rfcSalt rfcInfo) [kid]) of
          KeyEffect pw fx -> do
            res <- answer mm fx
            c <- finishCommit mm st pw res 1
            hh <- handleOf (pcOutputs c !! 0)
            m' <- expectRight (publishDelta mm (pcDelta c))
            pure (m', hh)
          other -> assertFailure ("derive must plan: " ++ show other) >> undefined
  -- A short base refuses under every PRF, whatever its hash.
  forM_ [2, 6] $ \prf ->
    case planDerive defaultRules m3 st hkdfDeriveMech shortH
        (encodeDeriveParams (encodeHkdfInfo prf 0x03 rfcSalt rfcInfo) [kid]) of
      KeyDenied (KeyDeny code _) ->
        assertEqual "short base" CKR_KEY_SIZE_RANGE code
      other -> assertFailure ("short base must deny: " ++ show other)
  (m4, h1) <- deriveWith m3 2 base20
  Just ost1 <- pure (resolveHandle m4 h1)
  assertEqual "HKDF-SHA-1 OKM" (Just sha1Okm) (keyBytesOf ost1)
  (m5, h2) <- deriveWith m4 6 base64
  Just ost2 <- pure (resolveHandle m5 h2)
  assertEqual "HKDF-SHA-512 OKM" (Just sha512Okm) (keyBytesOf ost2)

caseHkdfExtractOnly :: IO ()
caseHkdfExtractOnly = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let baseT =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ]
      -- A hash-long input key: the planner admits it (the RFC
      -- vectors with short IKM run at the engine level now).
      ikm32 = BS.pack [0 .. 31]
      -- Extract of ikm32 under rfcSalt, confirmed with an
      -- independent Python implementation before embedding.
      prk32 = hex "42d7f93efede2a862db8e2d9dd2d415badb392bccd5d1ab3f976239c3b7a7918"
  (m1, shortH) <- plantKey m0 st baseT rfcIkm
  (m2, baseH) <- plantKey m1 st baseT ikm32
  let kid ty = [ (AttrClass, ValULong ckoSecretKey)
               , (AttrKeyType, ValULong ty)
               , (AttrToken, ValBool False)
               ]
      dat = [ (AttrClass, ValULong ckoData), (AttrToken, ValBool False) ]
      -- The info string plays no part in the extract stage.
      frame t = encodeDeriveParams
        (encodeHkdfInfo 4 0x01 rfcSalt rfcInfo) [t]
      len n = [(AttrValueLen, ValULong n)]
  -- A short secret base is not a hash-long input key.
  case planDerive defaultRules m2 st hkdfDeriveMech shortH
      (frame (kid ckkGenericSecret)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "short secret base" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("short base must deny: " ++ show other)
  forM_ [ (hkdfDeriveMech, kid ckkGenericSecret)
        , (hkdfDeriveMech, kid ckkHkdf)
        , (hkdfDeriveMech, kid ckkGenericSecret ++ len 32)
        , (hkdfDataMech, dat)
        ] $ \(mech, tmpl) ->
    case planDerive defaultRules m2 st mech baseH (frame tmpl) of
      KeyEffect pw fx -> do
        res <- answerReal env m2 fx
        c <- finishCommit m2 st pw res 1
        h <- handleOf (pcOutputs c !! 0)
        m3 <- expectRight (publishDelta m2 (pcDelta c))
        Just ost <- pure (resolveHandle m3 h)
        assertEqual "extract-only PRK" (Just prk32) (keyBytesOf ost)
        assertEqual "length" (Just (ValULong 32))
          (Map.lookup AttrValueLen (osAttrs ost))
      other -> assertFailure ("extract-only must plan: " ++ show other)
  -- The PRK has the length of the hash, no other.
  forM_ [16, 64] $ \n ->
    case planDerive defaultRules m2 st hkdfDeriveMech baseH
        (frame (kid ckkGenericSecret ++ len n)) of
      KeyDenied (KeyDeny code _) ->
        assertEqual "other length" CKR_TEMPLATE_INCONSISTENT code
      other -> assertFailure ("other length must deny: " ++ show other)
  -- Expand past 255 hash lengths.
  forM_ [(hkdfDeriveMech, kid ckkGenericSecret), (hkdfDataMech, dat)] $
    \(mech, tmpl) ->
      case planDerive defaultRules m2 st mech baseH (encodeDeriveParams
            (encodeHkdfInfo 4 0x02 BS.empty rfcInfo) [tmpl ++ len (255 * 32 + 1)]) of
        KeyDenied (KeyDeny code _) ->
          assertEqual "expand ceiling" CKR_KEY_SIZE_RANGE code
        other -> assertFailure ("past the ceiling must deny: " ++ show other)

-- | The KDF math below the planner's hash-long gate: the
-- engine takes input keying material of any length (RFC 5869
-- inputs are short by design) while the surface admits
-- hash-long input keys only (6.62.3).
caseEngineHkdfRfc5869 :: IO ()
caseEngineHkdfRfc5869 = withRealEnv $ \env -> do
  let sha256 = MacHMAC D_SHA256 Nothing
      sha1 = MacHMAC D_SHA1 Nothing
      sha512 = MacHMAC D_SHA512 Nothing
      sha1Okm = hex "d6000ffb5b50bd3970b260017798fb9c8df9ce2e2c16b6cd709cca07dc3cf9cf26d6c6d750d0aaf5ac94"
      sha512Okm = hex "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"
  hkdfExtractExpand env sha256 32 rfcIkm rfcSalt rfcInfo 42
    >>= assertEqual "RFC 5869 A.1 OKM" (EngineOk rfcOkm)
  hkdfExtractExpand env sha256 32 rfcIkm BS.empty BS.empty 42
    >>= assertEqual "RFC 5869 A.3 OKM (zero salt)" (EngineOk rfcOkmZeroSalt)
  hkdfExtract env sha256 32 rfcIkm rfcSalt
    >>= assertEqual "RFC 5869 A.1 PRK" (EngineOk rfcPrk)
  hkdfExtractExpand env sha1 20 rfcIkm rfcSalt rfcInfo 42
    >>= assertEqual "HKDF-SHA-1 OKM" (EngineOk sha1Okm)
  hkdfExtractExpand env sha512 64 rfcIkm rfcSalt rfcInfo 42
    >>= assertEqual "HKDF-SHA-512 OKM" (EngineOk sha512Okm)

-- | The spec's extract-input exception: a data object as long
-- as the hash may supply the input key when extracting with a
-- non-null salt. Expand-only, an empty salt, and a short value
-- refuse.
caseHkdfDataBase :: IO ()
caseHkdfDataBase = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoData)
    , (AttrToken, ValBool False)
    ] (BS.replicate 32 0x0b)
  let kid ty = [ (AttrClass, ValULong ckoSecretKey)
               , (AttrKeyType, ValULong ty)
               , (AttrToken, ValBool False)
               ]
      dat = [ (AttrClass, ValULong ckoData), (AttrToken, ValBool False) ]
      frame mode salt t = encodeDeriveParams
        (encodeHkdfInfo 4 mode salt rfcInfo) [t]
  forM_ [ (hkdfDeriveMech, kid ckkGenericSecret)
        , (hkdfDataMech, dat)
        ] $ \(mech, tmpl) ->
    case planDerive defaultRules m1 st mech baseH (frame 0x01 rfcSalt tmpl) of
      KeyEffect pw fx -> do
        res <- answerReal env m1 fx
        c <- finishCommit m1 st pw res 1
        h <- handleOf (pcOutputs c !! 0)
        m2 <- expectRight (publishDelta m1 (pcDelta c))
        Just ost <- pure (resolveHandle m2 h)
        assertEqual "extracted length" (Just 32)
          (BS.length <$> keyBytesOf ost)
      other -> assertFailure ("data base must plan: " ++ show other)
  -- Expand-only with a data base: no extract stage to feed.
  case planDerive defaultRules m1 st hkdfDeriveMech baseH
      (frame 0x02 rfcSalt (kid ckkGenericSecret)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "expand-only data base" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("expand-only must deny: " ++ show other)
  -- Extract with an empty salt: the exception needs a salt.
  case planDerive defaultRules m1 st hkdfDeriveMech baseH
      (frame 0x01 BS.empty (kid ckkGenericSecret)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "saltless data base" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("saltless must deny: " ++ show other)
  -- A short data value is not a hash-long input key.
  (m9, shortH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoData)
    , (AttrToken, ValBool False)
    ] (BS.replicate 22 0x0b)
  case planDerive defaultRules m9 st hkdfDeriveMech shortH
      (frame 0x01 rfcSalt (kid ckkGenericSecret)) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "short data base" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("short base must deny: " ++ show other)

caseHkdfDataPlans :: IO ()
caseHkdfDataPlans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.replicate 32 0x0b)
  (m2, hkdfH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkHkdf)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.replicate 32 0x0b)
  let frame = encodeHkdfInfo 4 0x03 BS.empty rfcInfo
      dat = [ (AttrClass, ValULong ckoData)
            , (AttrValueLen, ValULong 42)
            , (AttrToken, ValBool False)
            ]
      key = [ (AttrClass, ValULong ckoSecretKey)
            , (AttrKeyType, ValULong ckkGenericSecret)
            , (AttrValueLen, ValULong 42)
            , (AttrToken, ValBool False)
            ]
      noLen = [ (AttrClass, ValULong ckoData)
              , (AttrToken, ValBool False)
              ]
  case planDerive defaultRules m2 st hkdfDataMech baseH
      (encodeDeriveParams frame [dat]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("data output must plan, got: " ++ show other)
  case planDerive defaultRules m2 st hkdfDataMech baseH
      (encodeDeriveParams frame [key]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "key-class code" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("key output must deny, got: " ++ show other)
  -- Base acceptance mirrors HKDF-DERIVE (a hash-long
  -- derive-marked base): only the output class differs.
  case planDerive defaultRules m2 st hkdfDataMech hkdfH
      (encodeDeriveParams frame [dat]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("hkdf base must plan, got: " ++ show other)
  case planDerive defaultRules m2 st hkdfDataMech baseH
      (encodeDeriveParams frame [noLen]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "missing length code" CKR_TEMPLATE_INCOMPLETE code
    other -> assertFailure ("missing length must deny, got: " ++ show other)
  -- A history attribute in a data-output template refuses
  -- read-only, like every other creation entry.
  case planDerive defaultRules m2 st hkdfDataMech baseH
      (encodeDeriveParams frame [dat ++ [(AttrLocal, ValBool True)]]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "history data code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("history data must deny, got: " ++ show other)
  -- A key-usage attribute in a data-output template refuses
  -- inconsistent, like create (#114 follow-up).
  case planDerive defaultRules m2 st hkdfDataMech baseH
      (encodeDeriveParams frame [dat ++ [(AttrSign, ValBool True)]]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "usage data code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("usage data must deny, got: " ++ show other)

-- | ENCRYPT_DATA with data shorter than the requested key refuses
-- DATA_LEN_RANGE: the data is out of range, not the key size.
caseEncryptDataShortDataRange :: IO ()
caseEncryptDataShortDataRange = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.replicate 16 0x2a)
  let frame = BS.replicate 16 0 <> BS.pack [0 .. 15]
      kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        ]
      mech = MechanismId ckm_AES_CBC_ENCRYPT_DATA
  case planDerive defaultRules m1 st mech baseH (encodeDeriveParams frame [kid]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "short-data code" CKR_DATA_LEN_RANGE code
    other -> assertFailure ("short data must refuse, got: " ++ show other)

caseRealHkdfDataVector :: IO ()
caseRealHkdfDataVector = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  -- The A.1 shape, mirrored from caseRealHkdfVector: the base
  -- carries the RFC PRK, expand-only, and the derived 42 bytes
  -- must equal the RFC OKM - the same KDF as HKDF-DERIVE, only
  -- the output class differs.
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] rfcPrk
  let dat =
        [ (AttrClass, ValULong ckoData)
        , (AttrValueLen, ValULong 42)
        , (AttrToken, ValBool False)
        ]
      frame = encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty rfcInfo) [dat]
  (m2, [h]) <- case planDerive defaultRules m1 st hkdfDataMech baseH frame of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      pure (m', [hh])
    other -> assertFailure ("derive must plan: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m2 h)
  assertEqual "RFC 5869 A.1 OKM" (Just rfcOkm) (keyBytesOf ost)
  assertEqual "data class" (Just (ValULong ckoData))
    (Map.lookup AttrClass (osAttrs ost))
  -- The synthetic construction replays itself on the data-output
  -- arm (same determinism bar as the key-output arm).
  withSynth $ \sanswer -> do
    let deriveOnce mm = case planDerive defaultRules mm st hkdfDataMech baseH frame of
          KeyEffect pw fx -> do
            res <- sanswer mm fx
            c <- finishCommit mm st pw res 1
            hh <- handleOf (pcOutputs c !! 0)
            m' <- expectRight (publishDelta mm (pcDelta c))
            pure (m', hh)
          _ -> assertFailure "derive must plan" >> undefined
    (ms1, hs1) <- deriveOnce m1
    (ms2, hs2) <- deriveOnce m1
    Just os1 <- pure (resolveHandle ms1 hs1)
    Just os2 <- pure (resolveHandle ms2 hs2)
    assertEqual "synthetic data derive replays" (keyBytesOf os1) (keyBytesOf os2)

caseSp800Plans :: IO ()
caseSp800Plans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 31])
  let kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong n)
        , (AttrToken, ValBool False)
        ]
      counter = sp800Frame 4 32 32 BS.empty sp800Fixed
      feedback = sp800Frame 4 0 32 (BS.pack [0 .. 15]) sp800Fixed
      dbl = sp800Frame 4 0 32 BS.empty sp800Fixed
  -- All three modes plan with a VALUE_LEN template.
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams counter [kid 16]) of
    KeyEffect _ (FxDerive mech _ _ params info total) -> do
      assertEqual "counter mech" sp800CounterMech mech
      assertEqual "counter params" counter params
      assertEqual "counter info empty" BS.empty info
      assertEqual "counter total" 16 total
    other -> assertFailure ("counter must plan: " ++ show other)
  case planDerive defaultRules m1 st sp800FeedbackMech baseH
      (encodeDeriveParams feedback [kid 16]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("feedback must plan: " ++ show other)
  case planDerive defaultRules m1 st sp800DoubleMech baseH
      (encodeDeriveParams dbl [kid 32]) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("double-pipeline must plan: " ++ show other)
  -- Junk frames refuse typed.
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams "junk" [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "junk code" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("junk must deny, got: " ++ show other)
  -- An IV on a counter frame refuses typed (mode/IV
  -- consistency).
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams feedback [kid 16]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "counter-iv code" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("counter iv must deny, got: " ++ show other)
  -- A missing length stays INCOMPLETE (no natural width).
  let noLen =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrToken, ValBool False)
        ]
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams counter [noLen]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "no-length code" CKR_TEMPLATE_INCOMPLETE code
    other -> assertFailure ("missing length must deny, got: " ++ show other)
  -- Output past the ceiling refuses typed.
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams counter [kid (fromIntegral (maxSp800Total + 1))]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "ceiling code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("over-ceiling must deny, got: " ++ show other)
  -- L must fit its width (320 bits need more than 8).
  let narrow = sp800Frame 4 32 8 BS.empty sp800Fixed
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams narrow [kid 40]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "L-fit code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("L misfit must deny, got: " ++ show other)
  -- Counter mode past 2^r - 1 iterations refuses typed (256
  -- blocks need more than 8 counter bits).
  let short = sp800Frame 4 8 32 BS.empty sp800Fixed
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams short [kid 8192]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "counter-fit code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("counter misfit must deny, got: " ++ show other)

caseRealSp800Vector :: IO ()
caseRealSp800Vector = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  let answer = answerReal env
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 31])
  let kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      frame = sp800Frame 4 32 32 BS.empty sp800Fixed
  (m2, [h]) <- case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams frame [kid]) of
    KeyEffect pw fx -> do
      res <- answer m1 fx
      c <- finishCommit m1 st pw res 1
      hh <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m1 (pcDelta c))
      pure (m', [hh])
    other -> assertFailure ("derive must plan: " ++ show other) >> undefined
  Just ost <- pure (resolveHandle m2 h)
  -- Triple-verified: independent python construction, the
  -- oracle reference, and the provider KBKDF CLI agree.
  assertEqual "SP800-108 counter AES-128 KAT"
    (Just (hex "caff7a6a35ca9b35afcc64fa658d8bc2")) (keyBytesOf ost)

tlsKdfSess32 :: BS.ByteString
tlsKdfSess32 = BS.pack [0 .. 31]

caseTlsKdfPlans :: IO ()
caseTlsKdfPlans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 47])
  let kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      master = encodeTlsKdfParams 0 "master secret" tlsKdfSeed64 BS.empty
      kdf = encodeTlsKdfParams 4 "key expansion" tlsKdfSeed64 BS.empty
  -- Each row plans with its frame.
  mapM_ (\(mech, frame, n) ->
    case planDerive defaultRules m1 st mech baseH
        (encodeDeriveParams frame [kid n]) of
      KeyEffect _ (FxDerive _ _ _ _ _ total) ->
        assertEqual ("total " ++ show mech) n total
      other -> assertFailure ("must plan, got: " ++ show other))
    [ (tlsKdfMasterMech, master, 48)
    , (tlsKdfTls12Mech, encodeTlsKdfParams 4 "master secret" tlsKdfSeed64 BS.empty, 48)
    , (tlsKdfExtMech, encodeTlsKdfParams 4 "extended master secret" tlsKdfSess32 BS.empty, 48)
    , (tlsKdfFreeMech, kdf, 32)
    , (tlsKdfGenMech, encodeTlsKdfParams 0 "key expansion" tlsKdfSeed64 BS.empty, 32)
    ]
  -- A wrong-row frame refuses typed.
  case planDerive defaultRules m1 st tlsKdfMasterMech baseH
      (encodeDeriveParams kdf [kid 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_ARGUMENTS_BAD code
    other -> assertFailure ("wrong row must deny, got: " ++ show other)
  -- A missing length is the length of a master secret.
  let noLen =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        ]
  case planDerive defaultRules m1 st tlsKdfMasterMech baseH
      (encodeDeriveParams master [noLen]) of
    KeyEffect (PwDerive _ lens) _ -> assertEqual "no-length width" [48] lens
    other -> assertFailure ("missing length must plan, got: " ++ show other)
  -- Output past the ceiling refuses typed.
  case planDerive defaultRules m1 st tlsKdfFreeMech baseH
      (encodeDeriveParams kdf [kid (fromIntegral (maxTlsKdfOutput + 1))]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "ceiling code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("over-ceiling must deny, got: " ++ show other)

caseRealTlsKdfVector :: IO ()
caseRealTlsKdfVector = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 47])
  let kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      derive mech frame n = do
        (m', [h]) <- case planDerive defaultRules m1 st mech baseH
            (encodeDeriveParams frame [kid n]) of
          KeyEffect pw fx -> do
            res <- answer m1 fx
            c <- finishCommit m1 st pw res 1
            hh <- handleOf (pcOutputs c !! 0)
            m' <- expectRight (publishDelta m1 (pcDelta c))
            pure (m', [hh])
          other -> assertFailure ("derive must plan: " ++ show other) >> undefined
        Just ost <- pure (resolveHandle m' h)
        pure (keyBytesOf ost)
  gotM10 <- derive tlsKdfMasterMech
    (encodeTlsKdfParams 0 "master secret" tlsKdfSeed64 BS.empty) 48
  assertEqual "TLS master KAT"
    (Just (hex "539391828d1d131678646180c5bda5c9a2eb62382c8cfb9440545cae85c8c205b93e0d22161e06be1189235aefca7570")) gotM10
  gotM12 <- derive tlsKdfTls12Mech
    (encodeTlsKdfParams 4 "master secret" tlsKdfSeed64 BS.empty) 48
  assertEqual "TLS12 master KAT"
    (Just (hex "2b7cccb6d48adb8692df640b9252502fb000fd68fb2dc4b6a8cd67d870492f38e4c5dd509ba7c4863c003c07d23f9a3b")) gotM12
  gotKdf <- derive tlsKdfFreeMech
    (encodeTlsKdfParams 4 "key expansion" tlsKdfSeed64 "context-info") 32
  assertEqual "TLS12 KDF ctx KAT"
    (Just (hex "5c0125c5f281488f681349499f252df0d29934469aabc15136b0a6a78a4b39d7")) gotKdf
  gotExt <- derive tlsKdfExtMech
    (encodeTlsKdfParams 4 "extended master secret" tlsKdfSess32 BS.empty) 48
  assertEqual "extended master KAT"
    (Just (hex "c3d5ea08b472cbb67e205711e5006647e2b8cb5f6b2a20847780122bdb78cf874a37fb5aa6ae0e3ce513256f888efa1b")) gotExt

caseIkePlans :: IO ()
caseIkePlans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 31])
  (m2, auxH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [32 .. 63])
  let auxN = fromIntegral (unExternalHandle auxH)
      kid :: Int -> [(AttributeType, AttributeValue)]
      kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong (fromIntegral n))
        , (AttrToken, ValBool False)
        ]
      fPlus = encodeIkeParams 4 0 0 0 ikeSeed32 BS.empty 0
      fPrf = encodeIkeParams 4 1 0 0 ikeNi ikeNr 0
      fIke1 = encodeIkeParams 4 0 7 auxN ikeNi ikeNr 0
      fExt = encodeIkeParams 4 0 0 auxN ikeSeed32 BS.empty 0
  -- Each row plans with its frame; the two-key rows bind fxKey2.
  mapM_ (\(mech, frame, n, needsAux) ->
    case planDerive defaultRules m2 st mech baseH
        (encodeDeriveParams frame [kid n]) of
      KeyEffect _ (FxDerive _ _ mAux _ _ total) -> do
        assertEqual ("total " ++ show mech) n total
        assertEqual ("aux " ++ show mech) needsAux (mAux /= Nothing)
      other -> assertFailure ("must plan, got: " ++ show other))
    [ (ikePlusMech, fPlus, 32, False)
    , (ikePrfMech, fPrf, 32, False)
    , (ike1Mech, fIke1, 32, True)
    , (ikeExtMech, fExt, 32, True)
    ]
  -- A wrong-row frame refuses typed.
  case planDerive defaultRules m2 st ike1Mech baseH
      (encodeDeriveParams fPlus [kid 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrong-row code" CKR_ARGUMENTS_BAD code
    other -> assertFailure ("wrong row must deny, got: " ++ show other)
  -- The reserved PRF code denies with the spec-exact code.
  case planDerive defaultRules m2 st ikePrfMech baseH
      (encodeDeriveParams (encodeIkeParams 0 1 0 0 ikeNi ikeNr 0) [kid 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "prf code" CKR_MECHANISM_PARAM_INVALID code
    other -> assertFailure ("prf 0 must deny, got: " ++ show other)
  -- An unknown aux handle denies typed.
  case planDerive defaultRules m2 st ike1Mech baseH
      (encodeDeriveParams (encodeIkeParams 4 0 7 999999 ikeNi ikeNr 0) [kid 32]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "aux code" CKR_KEY_HANDLE_INVALID code
    other -> assertFailure ("bad aux must deny, got: " ++ show other)
  -- Output past the ceiling refuses typed.
  case planDerive defaultRules m2 st ikePlusMech baseH
      (encodeDeriveParams fPlus [kid (fromIntegral (maxIkeOutput + 1))]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "ceiling code" CKR_KEY_SIZE_RANGE code
    other -> assertFailure ("over-ceiling must deny, got: " ++ show other)

caseRealIkeVector :: IO ()
caseRealIkeVector = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let answer = answerReal env
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 31])
  (m2, auxH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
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
      fPlus = encodeIkeParams 4 0 0 0 ikeSeed32 BS.empty 0
      fPrfDk = encodeIkeParams 4 1 0 0 ikeNi ikeNr 0
      fPrfK = encodeIkeParams 4 0 0 0 ikeNi ikeNr 0
      fIke1 = encodeIkeParams 4 0 7 auxN ikeNi ikeNr 0
      fExt = encodeIkeParams 4 0 0 auxN ikeSeed32 BS.empty 0
  gotPlus <- derive ikePlusMech fPlus 32
  assertEqual "ike prf+ KAT"
    (Just (hex "e3703ee905295e6c0141c98f382e17e9df07a5d0e7fb5d1d5eb45e117022cbb1")) gotPlus
  gotPrfDk <- derive ikePrfMech fPrfDk 32
  assertEqual "ike prf data-as-key KAT"
    (Just (hex "909be39279fec3ad8b16546a956974ee435bb4acfa8f0c9167f0f019ff977f45")) gotPrfDk
  gotPrfK <- derive ikePrfMech fPrfK 32
  assertEqual "ike prf key order KAT"
    (Just (hex "df53a0de91b1e3a8d1523ea225bbc6814065bbe96203108f45501f20467046fb")) gotPrfK
  gotIke1 <- derive ike1Mech fIke1 32
  assertEqual "ike1 prf KAT"
    (Just (hex "612802ecc378ea82898f416865a51c36ade29e1acfbe2bceb19033c95a702f5a")) gotIke1
  gotExt <- derive ikeExtMech fExt 32
  assertEqual "ike extended KAT"
    (Just (hex "1c81c4b9c9083605362e98bed89e4eef320559270ae273a55ed90710e74e6951")) gotExt

-- | The SSL3 master template: the oracle's shape (48-byte
-- generic secret, protection matching the base).
ssl3MasterKid :: [(AttributeType, AttributeValue)]
ssl3MasterKid =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong 48)
  , (AttrSensitive, ValBool False)
  , (AttrExtractable, ValBool True)
  , (AttrToken, ValBool False)
  , (AttrDerive, ValBool True)
  ]

caseSsl3DerivePlans :: IO ()
caseSsl3DerivePlans = do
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
  let fm = encodeSsl3MasterParams ssl3Cr ssl3Sr
      fk = encodeSsl3KeyMatParams 16 16 16 ssl3Cr ssl3Sr
  -- Master rows plan the fixed 48-byte output.
  mapM_ (\mech ->
    case planDerive defaultRules m1 st mech baseH
        (encodeDeriveParams fm [ssl3MasterKid]) of
      KeyEffect (PwDerive _ [48]) (FxDerive _ _ _ _ _ 48) -> pure ()
      other -> assertFailure ("master must plan, got: " ++ show other))
    [ssl3MasterMech, ssl3MasterDhMech]
  -- The keymat row plans its key/IV shape with the block total.
  case planDerive defaultRules m1 st ssl3KeyMatMech baseH
      (encodeDeriveParams fk [keyMatKid]) of
    KeyEffect (PwDeriveIv _ [16, 16, 16, 16] (16, 16)) (FxDerive _ _ _ _ _ 96) ->
      pure ()
    other -> assertFailure ("keymat must plan, got: " ++ show other)
  -- A non-generic base refuses (the key-type gate outranks shape).
  (m2, aesH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 15])
  case planDerive defaultRules m2 st ssl3MasterMech aesH
      (encodeDeriveParams fm [ssl3MasterKid]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "base code" CKR_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("AES base must deny, got: " ++ show other)
  -- A template length other than the write key length refuses.
  case planDerive defaultRules m1 st ssl3KeyMatMech baseH
      (encodeDeriveParams fk [keyMatKid ++ [(AttrValueLen, ValULong 20)]]) of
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
  case planDerive defaultRules m1 st ssl3KeyMatMech baseH
      (encodeDeriveParams fk [conflict]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "conflict code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("conflict must deny, got: " ++ show other)
  -- A malformed frame refuses typed.
  case planDerive defaultRules m1 st ssl3MasterMech baseH
      (encodeDeriveParams (BS.take 10 fm) [ssl3MasterKid]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "shape code" CKR_ARGUMENTS_BAD code
    other -> assertFailure ("bad shape must deny, got: " ++ show other)

caseRealSsl3Vector :: IO ()
caseRealSsl3Vector = withRealEnv $ \env -> do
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
    ] (BS.pack [3, 0] <> BS.pack [2 .. 47])
  (m2, dhH) <- plantKey m1 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (BS.pack [0 .. 31])
  let fm = encodeSsl3MasterParams ssl3Cr ssl3Sr
      deriveOne mech base tmpl = do
        (_m', mat) <- case planDerive defaultRules m2 st mech base
            (encodeDeriveParams fm [tmpl]) of
          KeyEffect pw fx -> do
            res <- answer m2 fx
            c <- finishCommit m2 st pw res 1
            let outs = pcOutputs c
            hs <- mapM handleOf [o | o@(NativeOutput (RegionHandle "key") _) <- outs]
            m' <- expectRight (publishDelta m2 (pcDelta c))
            mats <- mapM (\h -> case resolveHandle m' h of
              Just ost -> pure (keyBytesOf ost)
              Nothing -> assertFailure "derived key must resolve" >> undefined) hs
            pure (m', mats)
          other -> assertFailure ("derive must plan: " ++ show other) >> undefined
        pure mat
  [master48] <- deriveOne ssl3MasterMech baseH ssl3MasterKid
  assertEqual "master48"
    (Just (hex "faf3f20343e53bd6b6d81b3642a2f78a64e1b5837aace5b9ce41e8e14ff1140d3908bac02e5afe34652644a90dbb5f59"))
    master48
  [masterDh] <- deriveOne ssl3MasterDhMech dhH ssl3MasterKid
  assertEqual "masterDH32"
    (Just (hex "159ce46fa901e70e79d351599fd24cdc5e98c7db7921972aa8c67151657aa89232e3b01d3fb09584bfd678b52b31e302"))
    masterDh
  (m3, msH) <- plantKey m2 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrExtractable, ValBool True)
    ] (hex "faf3f20343e53bd6b6d81b3642a2f78a64e1b5837aace5b9ce41e8e14ff1140d3908bac02e5afe34652644a90dbb5f59")
  let fk = encodeSsl3KeyMatParams 16 16 16 ssl3Cr ssl3Sr
  (mats, (ivc, ivs)) <- case planDerive defaultRules m3 st ssl3KeyMatMech msH
      (encodeDeriveParams fk [keyMatKid]) of
    KeyEffect pw fx -> do
      res <- answer m3 fx
      c <- finishCommit m3 st pw res 4
      let outs = pcOutputs c
      hs <- mapM handleOf [o | o@(NativeOutput (RegionHandle "key") _) <- outs]
      let iv n = case [bs | NativeOutput (RegionBytes m _) bs <- outs, m == n] of
            [bs] -> bs
            _ -> BS.empty
      m' <- expectRight (publishDelta m3 (pcDelta c))
      mats <- mapM (\h -> case resolveHandle m' h of
        Just ost -> pure (keyBytesOf ost)
        Nothing -> assertFailure "derived key must resolve" >> undefined) hs
      pure (mats, (iv "iv-client", iv "iv-server"))
    other -> assertFailure ("keymat must plan: " ++ show other) >> undefined
  assertEqual "keymat keys"
    [ Just (hex "698e3265825326fdf57444e2b1e45064")
    , Just (hex "cceb1267b84f81e14a1ce6c2d9696031")
    , Just (hex "f9efaf9d8e27955f638bda4d0df1d6ab")
    , Just (hex "0eca6dccabd29fdff201da989870bcea")
    ] mats
  assertEqual "keymat ivc" (hex "083ea2e07385c9580f7cf01db35d0a20") ivc
  assertEqual "keymat ivs" (hex "e601719a5c2a088bd3478436d42fe569") ivs

caseSp800MultiPlans :: IO ()
caseSp800MultiPlans = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [0 .. 31])
  let kid n =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong n)
        , (AttrToken, ValBool False)
        ]
      counter = sp800Frame 4 32 32 BS.empty sp800Fixed
  -- Primary plus one additional template plans two keys
  -- with the summed total and both lengths (every key starts a
  -- new PRF output).
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams counter [kid 16, kid 16]) of
    KeyEffect (PwDerive _ lens) (FxDerive mech _ _ _ info total) -> do
      assertEqual "mech" sp800CounterMech mech
      assertEqual "lens" [16, 16] lens
      assertEqual "effect lens" (encodeSp800Lens [16, 16]) info
      assertEqual "total" 32 total
    other -> assertFailure ("multi must plan: " ++ show other)
  -- Over the fan-out the frame refuses typed.
  case planDerive defaultRules m1 st sp800CounterMech baseH
      (encodeDeriveParams counter (replicate 17 (kid 16))) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "fanout code" CKR_ARGUMENTS_BAD code
    other -> assertFailure ("fanout must deny, got: " ++ show other)
