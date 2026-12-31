{- | Routing dialogue shapes and core primitive drivers.
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeFamilies #-}
module RoutingTests.Shapes
  ( caseDigestStreamsFeeds
  , caseRejectedOneShotsDrainBackend
  , caseDigestE2E
  , caseDriverDigest
  , caseDriverHmac
  , caseDriverBlake2b512
  , caseDriverBlake2b256
  , caseDriverChacha
  , caseDriverGcm
  , caseDriverCcm
  , caseDriverAes
  , caseDriverCamelliaCtr
  , caseDriverLegacy
  , caseDriverEncryptData
  , caseDriverMessage
  , caseDriverRecover
  , caseEncodeResult
  , caseSignE2E
  , caseVerifyE2E
  , caseGcmCheckedVector
  , caseGcmTracedOverwrites
  , caseDriverEcdhX963
  , caseDriverRsaWrap
  , caseDriverRsaX509Wrap
  , caseDriverPkcsCipher
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Data.List (nub)
import qualified Data.Map.Strict as Map
import Data.Word (Word8)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr (Ptr, castPtr)
import Foreign.Storable (pokeByteOff, sizeOf)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import HexBytes (hex)
import EngineVectors (aes256Ct, aes256Iv, aes256Key, aes256Pt, hmacKey1, hmacMsg1, hmacOut1, sha256Abc)
import OpenSSL.Fixtures (tamperLast)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Bytes (u64be)
import Haskoki.CallWork (callWorkEffect, checkedCallWork)
import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , ResourceSaveability (..)
  , UnsaveableReason (..)
  )
import Haskoki.Engine.Driver (KeyResolver, drainReleases, encodeResult, runEffect)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  , addToken
  , emptyModel
  , lookupSession
  )
import Haskoki.Operation
  ( CipherDir (..)
  , CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  , activeSlots
  )
import Haskoki.Operation.Codec (decodeInitInput, encodeInitInput, encodeVerifyInput)
import Haskoki.Outcome
  ( EffectRequest (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  )
import qualified Haskoki.Outcome as O
import Haskoki.Recipe.Ccm (encodeCcmParams)
import Haskoki.Recipe.Chacha20 (encodeChachaPolyParams, encodeChachaStreamParams)
import Haskoki.Recipe.Cipher (encodeCtrParams, encodeRc2CbcParams)
import Haskoki.Recipe.Ecdh (encodeEcdhParams)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.RsaOaep (encodeOaepParams)
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (finishEffect, planCall, publishDelta)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.Engine.Synthetic (Synthetic)
import Haskoki.FFI.NativeParams (gcmNativeSize, normalizeMechParams)
import RoutingTests.Fixtures

-- ---------------------------------------------------------------------------
-- Vectors
-- ---------------------------------------------------------------------------

chachaRfcKey, chachaPolyRfcKey :: ByteString
chachaRfcKey = hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
chachaPolyRfcKey = hex "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"

chachaSunscreen :: ByteString
chachaSunscreen =
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

chachaMech, chachaPolyMech :: MechanismId
chachaMech = MechanismId 0x1226
chachaPolyMech = MechanismId 0x4021

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

aesCbcMech :: MechanismId
aesCbcMech = MechanismId 0x1082

aesGcmMech :: MechanismId
aesGcmMech = MechanismId 0x1087

aesCcmMech :: MechanismId
aesCcmMech = MechanismId 0x1088

-- ---------------------------------------------------------------------------
-- Fixtures
-- ---------------------------------------------------------------------------

hmacOid, aesOid :: ObjectId
hmacOid = ObjectId 21
aesOid = ObjectId 22

chachaOid, chachaPolyOid :: ObjectId
chachaOid = ObjectId 23
chachaPolyOid = ObjectId 24

hmacHandle, aesHandle :: ExternalHandle
hmacHandle = ExternalHandle 201
aesHandle = ExternalHandle 202

chachaHandle, chachaPolyHandle :: ExternalHandle
chachaHandle = ExternalHandle 203
chachaPolyHandle = ExternalHandle 204

resolver :: KeyResolver
resolver oid
  | oid == hmacOid = Just (KeyBytes hmacKey1)
  | oid == aesOid = Just (KeyBytes aes256Key)
  | oid == chachaOid = Just (KeyBytes chachaRfcKey)
  | oid == chachaPolyOid = Just (KeyBytes chachaPolyRfcKey)
  | otherwise = Nothing

mkObject :: ObjectId -> ObjectState
mkObject oid = ObjectState
  { osId = oid
  , osRevision = Revision 1
  , osAttrs = Map.fromList [(AttrClass, ValULong 4), (AttrPrivate, ValBool False)]
  , osOwner = Nothing
  , osSlot = SlotId 0
  }

seedKeys :: Model -> Model
seedKeys m = m
  { mObjects = Map.fromList
      [ (hmacOid, mkObject hmacOid), (aesOid, mkObject aesOid)
      , (chachaOid, mkObject chachaOid), (chachaPolyOid, mkObject chachaPolyOid)
      ]
  , mHandles = Map.fromList
      [ (hmacHandle, HandleBinding hmacOid)
      , (aesHandle, HandleBinding aesOid)
      , (chachaHandle, HandleBinding chachaOid)
      , (chachaPolyHandle, HandleBinding chachaPolyOid)
      ]
  }

mkRequest :: FunctionId -> Maybe SessionId -> Request
mkRequest fid mSid = Request
  { reqVersion = Pkcs11_3_2
  , reqFunction = fid
  , reqSession = mSid
  , reqHandle = Nothing
  , reqInput = BS.empty
  , reqRegions = []
  }

openModel :: IO (SessionId, Model)
openModel = do
  let m0 = seedKeys (addToken emptyModel (SlotId 0))
      req = (mkRequest F_OpenSession Nothing) { reqInput = "slot=0,rw" }
  case planCall defaultRules m0 req of
    Immediate pc -> case publishDelta m0 (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m1 -> pure (SessionId 1, m1)
    other -> assertFailure ("open failed: " ++ show other)

runCommit :: Model -> Request -> IO Model
runCommit model req = case planCall defaultRules model req of
  Immediate pc -> case publishDelta model (pcDelta pc) of
    Left fault -> assertFailure ("delta fault: " ++ show fault)
    Right m' -> pure m'
  Reject rej -> assertFailure ("expected commit: " ++ show (rejCode rej))
  Execute _ _ -> assertFailure "expected commit, got Execute"

commitBytes :: PreparedCommit -> IO ByteString
commitBytes pc = case pcOutputs pc of
  [NativeOutput _ bs] -> pure bs
  outs -> assertFailure ("expected one output, got: " ++ show outs)

-- ---------------------------------------------------------------------------
-- Feed-counting Synthetic wrapper
-- ---------------------------------------------------------------------------

-- | Feed-counting wrapper over Synthetic: every method delegates
-- except 'digestUpdate', which counts calls. Identified by type
-- only (no values); the instance dispatches on 'BackendEnv'.
data Counting

instance CryptoBackend Counting where
  data BackendEnv Counting = CountingEnv !(BackendEnv Synthetic) !(IORef Int)

  backendName _ = "counting-synthetic"

  openBackend seed = do
    eBe <- openBackend seed :: IO (EngineResult (BackendEnv Synthetic))
    case eBe of
      EngineFail err -> pure (EngineFail err)
      EngineOk be -> do
        ref <- newIORef 0
        pure (EngineOk (CountingEnv be ref))

  closeBackend (CountingEnv be _) = closeBackend be
  queryCapabilities (CountingEnv be _) = queryCapabilities be
  digestOneShot (CountingEnv be _) alg msg = digestOneShot be alg msg
  digestInit (CountingEnv be _) alg = digestInit be alg
  digestUpdate (CountingEnv be ref) rid msg = do
    atomicModifyIORef' ref (\n -> (n + 1, ()))
    digestUpdate be rid msg
  digestFinal (CountingEnv be _) rid = digestFinal be rid
  digestXof (CountingEnv be _) alg msg n = digestXof be alg msg n
  macSign (CountingEnv be _) sp key msg = macSign be sp key msg
  macVerify (CountingEnv be _) sp key msg tag = macVerify be sp key msg tag
  hmacInit (CountingEnv be _) sp key = hmacInit be sp key
  hmacUpdate (CountingEnv be _) rid msg = hmacUpdate be rid msg
  hmacFinal (CountingEnv be _) rid = hmacFinal be rid
  hmacVerify (CountingEnv be _) rid tag = hmacVerify be rid tag
  sign (CountingEnv be _) sp key msg = sign be sp key msg
  verify (CountingEnv be _) sp key msg sig = verify be sp key msg sig
  cipherEncrypt (CountingEnv be _) sp key iv input =
    cipherEncrypt be sp key iv input
  cipherDecrypt (CountingEnv be _) sp key iv input =
    cipherDecrypt be sp key iv input
  aeadEncrypt (CountingEnv be _) sp key x y z =
    aeadEncrypt be sp key x y z
  aeadDecrypt (CountingEnv be _) sp key w x y z =
    aeadDecrypt be sp key w x y z
  pkeyEncrypt (CountingEnv be _) params key input =
    pkeyEncrypt be params key input
  pkeyDecrypt (CountingEnv be _) params key input =
    pkeyDecrypt be params key input
  generateKey (CountingEnv be _) sp = generateKey be sp
  randomBytes (CountingEnv be _) n = randomBytes be n
  seedRandom (CountingEnv be _) seed = seedRandom be seed
  importKey (CountingEnv be _) mat = importKey be mat
  exportKey (CountingEnv be _) ref = exportKey be ref
  destroyKey (CountingEnv be _) ref = destroyKey be ref
  kemEncapsulate (CountingEnv be _) sp key = kemEncapsulate be sp key
  kemDecapsulate (CountingEnv be _) sp key ct = kemDecapsulate be sp key ct
  ecdhDerive (CountingEnv be _) sp priv peer = ecdhDerive be sp priv peer
  dhDerive (CountingEnv be _) sp priv peer = dhDerive be sp priv peer
  pubFromPriv (CountingEnv be _) priv = pubFromPriv be priv
  checkKey (CountingEnv be _) half der = checkKey be half der
  snapshotResource (CountingEnv be _) rid = snapshotResource be rid
  restoreResource (CountingEnv be _) bs = restoreResource be bs
  releaseResource (CountingEnv be _) rid = releaseResource be rid
  resourceSaveability (CountingEnv be _) rid = resourceSaveability be rid

-- | Open the counting wrapper on the synthetic decimal seed.
openCounting :: IO (BackendEnv Counting)
openCounting = do
  eBe <- openBackend "0" :: IO (EngineResult (BackendEnv Counting))
  case eBe of
    EngineOk be -> pure be
    EngineFail err ->
      assertFailure ("counting open failed: " ++ show err) >> undefined

-- | Digest feeds observed so far.
feedCount :: BackendEnv Counting -> IO Int
feedCount (CountingEnv _ ref) = readIORef ref

-- ---------------------------------------------------------------------------
-- Cases
-- ---------------------------------------------------------------------------

-- | Drive a digest init through the counting backend; returns the
-- committed model and the allocated stream resource.
runCountingInit
  :: BackendEnv Counting -> Model -> Request -> IO (Model, EngineResourceId)
runCountingInit be model req = case planCall defaultRules model req of
  Execute res (EffectCrypto (FxDigestInit _)) -> do
    crypto <- runEffect be resolver (FxDigestInit sha256Mech)
    case finishEffect defaultRules model res (encodeResult crypto) of
      Left rej -> assertFailure ("init rejected: " ++ show (rejCode rej))
      Right pc -> case publishDelta model (pcDelta pc) of
        Left fault -> assertFailure ("init fault: " ++ show fault)
        Right m' -> case encodeResult crypto of
          O.EngineOkResource rid -> pure (m', rid)
          other -> assertFailure ("alloc answered: " ++ show other)
  other -> assertFailure ("expected Execute alloc, got: " ++ show other)

-- | Multipart digest feeds the backend once per update
-- through the production driver, finishes byte-identical to the
-- one-shot, and drains its stream.
caseDigestStreamsFeeds :: IO ()
caseDigestStreamsFeeds = do
  be <- openCounting
  (sid, m0) <- openModel
  let iReq = (mkRequest F_DigestInit (Just sid))
        { reqInput = encodeInitInput sha256Mech [] False BS.empty }
  (m1, rid) <- runCountingInit be m0 iReq
  let feed m part = do
        let uReq = (mkRequest F_DigestUpdate (Just sid)) { reqInput = part }
        case planCall defaultRules m uReq of
          Execute res (EffectCrypto fx@(FxDigestFeed rid' part')) -> do
            assertEqual "feed names the stream" rid rid'
            assertEqual "feed carries the part" part part'
            crypto <- runEffect be resolver fx
            case finishEffect defaultRules m res (encodeResult crypto) of
              Left rej ->
                assertFailure ("feed rejected: " ++ show (rejCode rej))
              Right pc -> case publishDelta m (pcDelta pc) of
                Left fault -> assertFailure ("feed fault: " ++ show fault)
                Right m' -> pure m'
          other -> assertFailure ("expected Execute feed, got: " ++ show other)
  m2 <- feed m1 "hello, "
  m3 <- feed m2 "world"
  n <- feedCount be
  assertEqual "two backend feeds observed" 2 n
  -- The final consumes the stream and matches the one-shot bytes.
  let fReq = (mkRequest F_DigestFinal (Just sid))
        { reqRegions = [RegionBytes "digest" (IntentBuffer 64)] }
  multi <- case planCall defaultRules m3 fReq of
    Execute res (EffectCrypto fx@(FxDigestConsume rid')) -> do
      assertEqual "consume names the stream" rid rid'
      crypto <- runEffect be resolver fx
      case finishEffect defaultRules m3 res (encodeResult crypto) of
        Left rej -> assertFailure ("final rejected: " ++ show (rejCode rej))
        Right pc -> do
          assertEqual "final carries the stream release"
            [ReleaseEngineResource rid] (pcReleases pc)
          drainReleases be (pcReleases pc)
          case pcOutputs pc of
            [NativeOutput _ out] -> pure out
            other -> assertFailure ("expected one output, got: " ++ show other)
    other -> assertFailure ("expected Execute final, got: " ++ show other)
  gone <- resourceSaveability be rid
  assertEqual "stream drained" (ResourceUnsaveable (UnsaveableGone rid)) gone
  eOne <- digestOneShot be D_SHA256 "hello, world"
  case eOne of
    EngineOk one -> assertEqual "streamed == one-shot" one multi
    EngineFail err -> assertFailure ("one-shot failed: " ++ show err)
  closeBackend be

-- | #107 follow-up: repeated Init/Update/rejected-one-shot rounds
-- must not orphan backend digest contexts. Each rejection carries
-- the stream release; after draining, every stream is gone.
caseRejectedOneShotsDrainBackend :: IO ()
caseRejectedOneShotsDrainBackend = do
  eBe <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  be <- case eBe of
    EngineOk b -> pure b
    EngineFail err -> assertFailure ("open failed: " ++ show err) >> undefined
  (sid, m0) <- openModel
  let rounds = 20
      go m 0 rids = pure (m, rids)
      go m n rids = do
        (m', rid) <- roundFails be sid m
        go m' (n - 1) (rid : rids)
  (_, rids) <- go m0 rounds []
  assertEqual "twenty streams created" rounds (length rids)
  mapM_ (assertGone be) rids
  closeBackend be
  where
    assertGone be rid = do
      gone <- resourceSaveability be rid
      assertEqual "stream drained" (ResourceUnsaveable (UnsaveableGone rid)) gone
    roundFails be sid m = do
      let iReq = (mkRequest F_DigestInit (Just sid))
            { reqInput = encodeInitInput sha256Mech [] False BS.empty }
      (m1, rid) <- case planCall defaultRules m iReq of
        Execute res (EffectCrypto (FxDigestInit _)) -> do
          crypto <- runEffect be resolver (FxDigestInit sha256Mech)
          case finishEffect defaultRules m res (encodeResult crypto) of
            Left rej -> assertFailure ("init rejected: " ++ show (rejCode rej))
            Right pc -> case publishDelta m (pcDelta pc) of
              Left fault -> assertFailure ("init fault: " ++ show fault)
              Right m' -> case encodeResult crypto of
                O.EngineOkResource r -> pure (m', r)
                other -> assertFailure ("alloc answered: " ++ show other)
        other -> assertFailure ("expected Execute alloc, got: " ++ show other)
      let uReq = (mkRequest F_DigestUpdate (Just sid)) { reqInput = "abc" }
      m2 <- case planCall defaultRules m1 uReq of
        Execute res (EffectCrypto (FxDigestFeed rid' _)) -> do
          assertEqual "feed names the stream" rid rid'
          crypto <- runEffect be resolver (FxDigestFeed rid "abc")
          case finishEffect defaultRules m1 res (encodeResult crypto) of
            Left rej ->
              assertFailure ("feed rejected: " ++ show (rejCode rej))
            Right pc -> case publishDelta m1 (pcDelta pc) of
              Left fault -> assertFailure ("feed fault: " ++ show fault)
              Right m' -> pure m'
        other -> assertFailure ("expected Execute feed, got: " ++ show other)
      let oReq = (mkRequest F_Digest (Just sid))
            { reqInput = "xyz"
            , reqRegions = [RegionBytes "digest" (IntentBuffer 32)]
            }
      m3 <- case planCall defaultRules m2 oReq of
        Reject rej -> do
          assertEqual "one-shot refused" CKR_OPERATION_ACTIVE (rejCode rej)
          assertEqual "rejection carries the stream release"
            [ReleaseEngineResource rid] (rejReleases rej)
          drainReleases be (rejReleases rej)
          case publishDelta m2 (rejDelta rej) of
            Left fault -> assertFailure ("reject fault: " ++ show fault)
            Right m' -> pure m'
        other -> assertFailure ("expected Reject, got: " ++ show other)
      pure (m3, rid)

caseDigestE2E :: IO ()
caseDigestE2E = withBackend $ \env -> do
  (sid, m0) <- openModel
  let iReq = (mkRequest F_DigestInit (Just sid))
        { reqInput = encodeInitInput sha256Mech [] False BS.empty }
  m1 <- case planCall defaultRules m0 iReq of
    Execute res (EffectCrypto fx@(FxDigestInit _)) -> do
      crypto <- runEffect env resolver fx
      case finishEffect defaultRules m0 res (encodeResult crypto) of
        Left rej -> assertFailure ("init rejected: " ++ show (rejCode rej))
        Right pc -> case publishDelta m0 (pcDelta pc) of
          Left fault -> assertFailure ("init fault: " ++ show fault)
          Right m' -> pure m'
    other -> assertFailure ("expected Execute alloc, got: " ++ show other)
  let req = (mkRequest F_Digest (Just sid))
        { reqInput = "abc"
        , reqRegions = [RegionBytes "digest" (IntentBuffer 64)]
        }
  (res, m2) <- case planCall defaultRules m1 req of
    Execute r _ -> pure (r, m1)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  crypto <- runEffect env resolver (FxDigest sha256Mech "abc")
  _ <- expectBytes crypto
  case finishEffect defaultRules m2 res (encodeResult crypto) of
    Left rej -> assertFailure ("finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      assertEqual "commit code" CKR_OK (pcCode pc)
      out <- commitBytes pc
      assertEqual "FIPS 180-4 digest of abc" sha256Abc out
      drainReleases env (pcReleases pc)
      case publishDelta m2 (pcDelta pc) of
        Left fault -> assertFailure ("commit fault: " ++ show fault)
        Right m3 -> case lookupSession m3 sid of
          Nothing -> assertFailure "session vanished"
          Just st -> assertEqual "slot freed" [] (activeSlots (ssOps st))

caseDriverDigest :: IO ()
caseDriverDigest = withBackend $ \env -> do
  out <- runEffect env resolver (FxDigest sha256Mech "abc") >>= expectBytes
  assertEqual "sha256 abc" sha256Abc out
  bad <- runEffect env resolver (FxDigest (MechanismId 0x999) "abc")
  case bad of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)

caseDriverHmac :: IO ()
caseDriverHmac = withBackend $ \env -> do
  tag <- runEffect env resolver (FxSign hmacMech (Just hmacOid) BS.empty hmacMsg1)
    >>= expectBytes
  assertEqual "RFC 4231 case 1" hmacOut1 tag
  good <- runEffect env resolver
    (FxVerify hmacMech (Just hmacOid) BS.empty hmacMsg1 tag)
  assertEqual "valid verifies" (GotValid True) good
  bad <- runEffect env resolver
    (FxVerify hmacMech (Just hmacOid) BS.empty hmacMsg1 (BS.map (255 -) tag))
  assertEqual "tampered rejects" (GotValid False) bad
  nokey <- runEffect env resolver (FxSign hmacMech Nothing BS.empty hmacMsg1)
  case nokey of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey, got: " ++ show other)
  ghost <- runEffect env resolver
    (FxSign hmacMech (Just (ObjectId 404)) BS.empty hmacMsg1)
  case ghost of
    GotCryptoError (CryptoBadKey _ _) -> pure ()
    other -> assertFailure ("expected BadKey, got: " ++ show other)

-- | BLAKE2B-512 through the driver over real EVP BLAKE2b512:
-- digest KAT, HMAC KAT (CLI-TC1), GENERAL truncation, verify
-- verdicts, and a typed over-width refusal.
caseDriverBlake2b512 :: IO ()
caseDriverBlake2b512 = withBackend $ \env -> do
  let b2Mech = MechanismId 0x401b
      b2Hmac = MechanismId 0x401c
      b2Gen = MechanismId 0x401d
      kat = hex "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
      hkat = hex "358a6a184924894fc34bee5680eedf57d84a37bb38832f288e3b27dc63a98cc8c91e76da476b508bc6b2d408a248857452906e4a20b48c6b4b55d2df0fe1dd24"
  out <- runEffect env resolver (FxDigest b2Mech "abc") >>= expectBytes
  assertEqual "blake2b-512 abc" kat out
  tag <- runEffect env resolver (FxSign b2Hmac (Just hmacOid) BS.empty hmacMsg1)
    >>= expectBytes
  assertEqual "blake2b hmac TC1" hkat tag
  good <- runEffect env resolver
    (FxVerify b2Hmac (Just hmacOid) BS.empty hmacMsg1 tag)
  assertEqual "valid verifies" (GotValid True) good
  g32 <- runEffect env resolver (FxSign b2Gen (Just hmacOid)
    (encodeMacGeneral 32) hmacMsg1) >>= expectBytes
  assertEqual "general truncation" (BS.take 32 hkat) g32
  over <- runEffect env resolver (FxSign b2Gen (Just hmacOid)
    (encodeMacGeneral 65) hmacMsg1)
  case over of
    GotCryptoError (CryptoMechParamInvalid _ _) -> pure ()
    other -> assertFailure ("expected MechParamInvalid, got: " ++ show other)

-- | BLAKE2B-256 through the driver over the sized EVP path:
-- digest KAT, HMAC KAT (hashlib TC1), GENERAL truncation, verify
-- verdicts, and a typed over-width refusal.
caseDriverBlake2b256 :: IO ()
caseDriverBlake2b256 = withBackend $ \env -> do
  let b2Mech = MechanismId 0x4011
      b2Hmac = MechanismId 0x4012
      b2Gen = MechanismId 0x4013
      kat = hex "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
      hkat = hex "b6996ecae165cdb17a02becfbf442b5dee41c5075ded9a5763185cd68bd261d0"
  out <- runEffect env resolver (FxDigest b2Mech "abc") >>= expectBytes
  assertEqual "blake2b-256 abc" kat out
  tag <- runEffect env resolver (FxSign b2Hmac (Just hmacOid) BS.empty hmacMsg1)
    >>= expectBytes
  assertEqual "blake2b hmac TC1" hkat tag
  good <- runEffect env resolver
    (FxVerify b2Hmac (Just hmacOid) BS.empty hmacMsg1 tag)
  assertEqual "valid verifies" (GotValid True) good
  g12 <- runEffect env resolver (FxSign b2Gen (Just hmacOid)
    (encodeMacGeneral 12) hmacMsg1) >>= expectBytes
  assertEqual "general truncation" (BS.take 12 hkat) g12
  over <- runEffect env resolver (FxSign b2Gen (Just hmacOid)
    (encodeMacGeneral 33) hmacMsg1)
  case over of
    GotCryptoError (CryptoMechParamInvalid _ _) -> pure ()
    other -> assertFailure ("expected MechParamInvalid, got: " ++ show other)

-- | Both ChaCha20 rows through the driver over the real backend:
-- the RFC 8439 2.4.2 stream KAT (counter in the parameter image),
-- the RFC 8439 2.8.2 AEAD KAT (nonce/AAD in the parameter image),
-- tag tamper failing closed, and recipe refusals (never
-- Unsupported) for off-spec parameter images.
caseDriverChacha :: IO ()
caseDriverChacha = withBackend $ \env -> do
  let nonce = hex "000000000000004a00000000"
      pt = chachaSunscreen
      streamCt = hex $ concat
        [ "6e2e359a2568f98041ba0728dd0d6981"
        , "e97e7aec1d4360c20a27afccfd9fae0b"
        , "f91b65c5524733ab8f593dabcd62b357"
        , "1639d624e65152ab8f530c359f0861d8"
        , "07ca0dbf500d6a6156a38e088a22b65e"
        , "52bc514d16ccf806818ce91ab7793736"
        , "5af90bbf74a35be6b40b8eedf2785e42"
        , "874d"
        ]
  got <- runEffect env resolver (FxCipher DirEncrypt chachaMech
    (Just chachaOid) (encodeChachaStreamParams 1 nonce) pt)
    >>= expectBytes
  assertEqual "stream rfc 2.4.2 ct" streamCt got
  back <- runEffect env resolver (FxCipher DirDecrypt chachaMech
    (Just chachaOid) (encodeChachaStreamParams 1 nonce) got)
    >>= expectBytes
  assertEqual "stream roundtrip" pt back
  got0 <- runEffect env resolver (FxCipher DirEncrypt chachaMech
    (Just chachaOid) (encodeChachaStreamParams 0 nonce) pt)
    >>= expectBytes
  assertBool "counters differentiate" (got0 /= got)
  badStream <- runEffect env resolver (FxCipher DirEncrypt chachaMech
    (Just chachaOid) BS.empty pt)
  case badStream of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- The AEAD row: RFC 8439 2.8.2 key/nonce/AAD through the
  -- parameter image; ciphertext plus the 16-byte tag in one answer.
  let pnonce = hex "070000004041424344454647"
      paad = hex "50515253c0c1c2c3c4c5c6c7"
      pparams = encodeChachaPolyParams pnonce paad 16
      polyCt = hex $ concat
        [ "d31a8d34648e60db7b86afbc53ef7ec2"
        , "a4aded51296e08fea9e2b5a736ee62d6"
        , "3dbea45e8ca9671282fafb69da92728b"
        , "1a71de0a9e060b2905d6a5b67ecd3b36"
        , "92ddbd7f2d778b8c9803aee328091b58"
        , "fab324e4fad675945585808b4831d7bc"
        , "3ff4def08e4b7a9de576d26586cec64b"
        , "6116"
        ]
      polyTag = hex "1ae10b594f09e26a7e902ecbd0600691"
  sealed <- runEffect env resolver (FxCipher DirEncrypt chachaPolyMech
    (Just chachaPolyOid) pparams pt)
    >>= expectBytes
  assertEqual "poly ct+tag" (polyCt <> polyTag) sealed
  opened <- runEffect env resolver (FxCipher DirDecrypt chachaPolyMech
    (Just chachaPolyOid) pparams sealed)
    >>= expectBytes
  assertEqual "poly roundtrip" pt opened
  tampered <- runEffect env resolver (FxCipher DirDecrypt chachaPolyMech
    (Just chachaPolyOid) pparams (polyCt <> BS.pack [0] <> BS.drop 1 polyTag))
  case tampered of
    GotCryptoError (CryptoAuthFailed _) -> pure ()
    other -> assertFailure ("expected AuthFailed, got: " ++ show other)
  badPoly <- runEffect env resolver (FxCipher DirEncrypt chachaPolyMech
    (Just chachaPolyOid) (encodeChachaPolyParams pnonce paad 8) pt)
  case badPoly of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

caseDriverGcm :: IO ()
caseDriverGcm = withBackend $ \env -> do
  -- Canonical gcm-params/1 image: tagLen || ivLen || iv || aad.
  let params = u64be 16 <> u64be 12 <> "0123456789ab" <> "AD"
  out <- runEffect env resolver
      (FxCipher DirEncrypt aesGcmMech (Just aesOid) params "hello!")
    >>= expectBytes
  -- Ciphertext plus the 16-byte tag in one answer.
  assertEqual "ct+tag length" (6 + 16) (BS.length out)
  let (ct, tag) = BS.splitAt 6 out
  pt <- runEffect env resolver
      (FxCipher DirDecrypt aesGcmMech (Just aesOid) params out)
    >>= expectBytes
  assertEqual "decrypt recovers" "hello!" pt
  -- Tag tamper fails closed (never a wrong plaintext).
  tampered <- runEffect env resolver
    (FxCipher DirDecrypt aesGcmMech (Just aesOid) params (ct <> BS.pack [0] <> BS.drop 1 tag))
  case tampered of
    GotCryptoError (CryptoAuthFailed _) -> pure ()
    other -> assertFailure ("expected AuthFailed, got: " ++ show other)

caseDriverCcm :: IO ()
caseDriverCcm = withBackend $ \env -> do
  -- Canonical ccm-params/1 image via the recipe encoder.
  let nonce = "0123456789ab"
      params d = encodeCcmParams nonce "AD" 16 d
  out <- runEffect env resolver
      (FxCipher DirEncrypt aesCcmMech (Just aesOid) (params 6) "hello!")
    >>= expectBytes
  -- Ciphertext plus the 16-byte tag in one answer.
  assertEqual "ct+tag length" (6 + 16) (BS.length out)
  pt <- runEffect env resolver
      (FxCipher DirDecrypt aesCcmMech (Just aesOid) (params 6) out)
    >>= expectBytes
  assertEqual "decrypt recovers" "hello!" pt
  -- ulDataLen mismatch is a recipe refusal (CryptoFailed, never Unsupported).
  bad <- runEffect env resolver
      (FxCipher DirEncrypt aesCcmMech (Just aesOid) (params 5) "hello!")
  case bad of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- Tag tamper fails closed (never a wrong plaintext).
  let (ct, tag) = BS.splitAt 6 out
  tampered <- runEffect env resolver
    (FxCipher DirDecrypt aesCcmMech (Just aesOid) (params 6) (ct <> BS.pack [0] <> BS.drop 1 tag))
  case tampered of
    GotCryptoError (CryptoAuthFailed _) -> pure ()
    other -> assertFailure ("expected AuthFailed, got: " ++ show other)

caseDriverAes :: IO ()
caseDriverAes = withBackend $ \env -> do
  ct <- runEffect env resolver
      (FxCipher DirEncrypt aesCbcMech (Just aesOid) aes256Iv aes256Pt)
    >>= expectBytes
  assertEqual "SP 800-38A F.2.5" aes256Ct ct
  pt <- runEffect env resolver
      (FxCipher DirDecrypt aesCbcMech (Just aesOid) aes256Iv ct)
    >>= expectBytes
  assertEqual "decrypt recovers" aes256Pt pt
  -- A 16-byte key is AES-128, not a bad key (it
  -- encrypts and decrypts through the recipe mapping); a 15-byte
  -- key is a recipe refusal (CryptoFailed, never Unsupported).
  let shortKey oid
        | oid == aesOid = Just (KeyBytes (BS.take 16 aes256Key))
        | otherwise = Nothing
  ct16 <- runEffect env shortKey
    (FxCipher DirEncrypt aesCbcMech (Just aesOid) aes256Iv aes256Pt)
    >>= expectBytes
  pt16 <- runEffect env shortKey
    (FxCipher DirDecrypt aesCbcMech (Just aesOid) aes256Iv ct16)
    >>= expectBytes
  assertEqual "aes-128 roundtrip" aes256Pt pt16
  let badLenKey oid
        | oid == aesOid = Just (KeyBytes (BS.take 15 aes256Key))
        | otherwise = Nothing
  badKey <- runEffect env badLenKey
    (FxCipher DirEncrypt aesCbcMech (Just aesOid) aes256Iv aes256Pt)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badIv <- runEffect env resolver
    (FxCipher DirEncrypt aesCbcMech (Just aesOid) "short" aes256Pt)
  case badIv of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

camCtrMech :: MechanismId
camCtrMech = MechanismId 0x558

-- RFC 5528 TV#1/#4/#7 (single-block Camellia-CTR at 128/192/256;
-- counter block drives the 16-byte IV directly).
camCtr128Key, camCtr128Icb, camCtrPt, camCtr128Ct :: ByteString
camCtr128Key = hex "ae6852f8121067cc4bf7a5765577f39e"
camCtr128Icb = hex "00000030000000000000000000000001"
camCtrPt = hex "53696e676c6520626c6f636b206d7367"
camCtr128Ct = hex "d09dc29a8214619a20877c76db1f0b3f"

camCtr192Key, camCtr192Icb, camCtr192Ct :: ByteString
camCtr192Key = hex "16af5b145fc9f579c175f93e3bfb0eed863d06ccfdb78515"
camCtr192Icb = hex "0000004836733c147d6d93cb00000001"
camCtr192Ct = hex "2379399e8a8d2b2b16702fc78b9e9696"

camCtr256Key, camCtr256Icb, camCtr256Ct :: ByteString
camCtr256Key = hex "776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104"
camCtr256Icb = hex "00000060db5672c97aa8f0b200000001"
camCtr256Ct = hex "3401f9c8247effcebd6994714c1bbb11"

caseDriverCamelliaCtr :: IO ()
caseDriverCamelliaCtr = withBackend $ \env -> do
  let c128 = ObjectId 81
      c192 = ObjectId 82
      c256 = ObjectId 83
      res oid
        | oid == c128 = Just (KeyBytes camCtr128Key)
        | oid == c192 = Just (KeyBytes camCtr192Key)
        | oid == c256 = Just (KeyBytes camCtr256Key)
        | otherwise = Nothing
      enc oid icb pt =
        runEffect env res (FxCipher DirEncrypt camCtrMech (Just oid)
          (encodeCtrParams 128 icb) pt) >>= expectBytes
      dec oid icb ct =
        runEffect env res (FxCipher DirDecrypt camCtrMech (Just oid)
          (encodeCtrParams 128 icb) ct) >>= expectBytes
  ct128 <- enc c128 camCtr128Icb camCtrPt
  assertEqual "rfc5528 tv1" camCtr128Ct ct128
  ct192 <- enc c192 camCtr192Icb camCtrPt
  assertEqual "rfc5528 tv4" camCtr192Ct ct192
  ct256 <- enc c256 camCtr256Icb camCtrPt
  assertEqual "rfc5528 tv7" camCtr256Ct ct256
  pt128 <- dec c128 camCtr128Icb ct128
  assertEqual "decrypt recovers" camCtrPt pt128
  -- CTR streams unaligned input.
  ragged <- enc c128 camCtr128Icb "twenty bytes exactly!!"
  assertEqual "stream length" 22 (BS.length ragged)
  back <- dec c128 camCtr128Icb ragged
  assertEqual "stream roundtrip" "twenty bytes exactly!!" back
  -- Refusals: off-width images and bad key lengths fail closed.
  badWidth <- runEffect env res (FxCipher DirEncrypt camCtrMech (Just c128)
    (encodeCtrParams 129 camCtr128Icb) camCtrPt)
  case badWidth of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  let badLenKey oid
        | oid == c128 = Just (KeyBytes (BS.take 15 camCtr128Key))
        | otherwise = Nothing
  badKey <- runEffect env badLenKey (FxCipher DirEncrypt camCtrMech (Just c128)
    (encodeCtrParams 128 camCtr128Icb) camCtrPt)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- Legacy driver routing: DES-CBC through the raw-IV path and
-- RC2-CBC through the canonical-image path (oracle KATs), plus
-- RC2 parameter refusals. IDs at core/Haskoki/Registry/Generated.
desCbcMech, rc2CbcMech :: MechanismId
desCbcMech = MechanismId 0x122
rc2CbcMech = MechanismId 0x102

drvDesKey, drvDesIv, drvDesPt, drvDesCt :: ByteString
drvDesKey = hex "540b316b5cd417e5"
drvDesIv = hex "0552d668d3319583"
drvDesPt = hex "c687007ed5972de9e31b5aa7745368b9"
drvDesCt = hex "ccfec8fe28d5828eb8fce5dbd0029d7f"

drvRc2Key, drvRc2Iv, drvRc2Pt, drvRc2Ct :: ByteString
drvRc2Key = hex "000102030405060708090a0b0c0d0e0f"
drvRc2Iv = hex "0102030405060708"
drvRc2Pt = hex "0123456789abcdeffedcba9876543210"
drvRc2Ct = hex "5dc06db7afa1896aa2c26c096309b4bf"

caseDriverLegacy :: IO ()
caseDriverLegacy = withBackend $ \env -> do
  let dOid = ObjectId 84
      rOid = ObjectId 85
      res oid
        | oid == dOid = Just (KeyBytes drvDesKey)
        | oid == rOid = Just (KeyBytes drvRc2Key)
        | otherwise = Nothing
  ct <- runEffect env res
      (FxCipher DirEncrypt desCbcMech (Just dOid) drvDesIv drvDesPt)
    >>= expectBytes
  assertEqual "des-cbc oracle kat" drvDesCt ct
  pt <- runEffect env res
      (FxCipher DirDecrypt desCbcMech (Just dOid) drvDesIv ct)
    >>= expectBytes
  assertEqual "des-cbc decrypt recovers" drvDesPt pt
  let rc2Params = encodeRc2CbcParams 128 drvRc2Iv
  ct2 <- runEffect env res
      (FxCipher DirEncrypt rc2CbcMech (Just rOid) rc2Params drvRc2Pt)
    >>= expectBytes
  assertEqual "rc2-cbc oracle kat" drvRc2Ct ct2
  pt2 <- runEffect env res
      (FxCipher DirDecrypt rc2CbcMech (Just rOid) rc2Params ct2)
    >>= expectBytes
  assertEqual "rc2-cbc decrypt recovers" drvRc2Pt pt2
  -- RC2 parameter refusals fail closed at the recipe: zero
  -- effective bits and mistimed images never reach the backend.
  badBits <- runEffect env res (FxCipher DirEncrypt rc2CbcMech (Just rOid)
    (encodeRc2CbcParams 0 drvRc2Iv) drvRc2Pt)
  case badBits of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badShape <- runEffect env res (FxCipher DirEncrypt rc2CbcMech (Just rOid)
    "short" drvRc2Pt)
  case badShape of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  -- A 7-byte DES key is a recipe refusal, never Unsupported.
  let badLenKey oid
        | oid == dOid = Just (KeyBytes (BS.take 7 drvDesKey))
        | otherwise = Nothing
  badKey <- runEffect env badLenKey (FxCipher DirEncrypt desCbcMech (Just dOid)
    drvDesIv drvDesPt)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

-- Encrypt-data derive mechs (header ids at spec/vendor/pkcs11.h).
aesCbcEdMech, aesEcbEdMech :: MechanismId
aesCbcEdMech = MechanismId 0x1105
aesEcbEdMech = MechanismId 0x1104

ariaCbcEdMech, ariaEcbEdMech :: MechanismId
ariaCbcEdMech = MechanismId 0x567
ariaEcbEdMech = MechanismId 0x566

camCbcEdMech, camEcbEdMech :: MechanismId
camCbcEdMech = MechanismId 0x557
camEcbEdMech = MechanismId 0x556

d3CbcEdMech, d3EcbEdMech :: MechanismId
d3CbcEdMech = MechanismId 0x1103
d3EcbEdMech = MechanismId 0x1102

desCbcEdMech, desEcbEdMech, seedCbcEdMech, seedEcbEdMech :: MechanismId
desCbcEdMech = MechanismId 0x1101
desEcbEdMech = MechanismId 0x1100
seedCbcEdMech = MechanismId 0x657
seedEcbEdMech = MechanismId 0x656

-- Shared fixtures: 128-bit key/IV plus two distinct data blocks
-- (CBC chaining and ECB confusion both visible); 3DES takes a
-- 24-byte three-key key, 8-byte IV, two 8-byte blocks. Goldens are
-- python-cryptography output, decrypt-verified under the pinned
-- OpenSSL 4.0.2 CLI (AES-ECB block one is NIST F.1.1; ARIA-CBC
-- block one repeats the committed ARIA fixture).
edKey128, edIv16, edData32 :: ByteString
edKey128 = hex "000102030405060708090a0b0c0d0e0f"
edIv16 = hex "000102030405060708090a0b0c0d0e0f"
edData32 = hex "00112233445566778899aabbccddeeff" <> hex "ffeeddccbbaa99887766554433221100"

edKey24, edIv8, edData16 :: ByteString
edKey24 = hex "0123456789abcdeff0e1d2c3b4a596870123456789abcdef"
edIv8 = hex "0001020304050607"
edData16 = hex "00112233445566778899aabbccddeeff"

-- Legacy encrypt-data goldens are pinned-oracle vectors
-- (mechanism_vectors/des_ecb.json, des_cbc.json, seed_ecb.json,
-- seed_cbc.json; DES-CBC reuses the drvDes fixtures above).
edDesEcbKey, edDesEcbData, edDesEcbCt :: ByteString
edDesEcbKey = hex "ae7a5bff9a66ccd4"
edDesEcbData = hex "6614a40c7202bad03f5b8b962d7c6435"
edDesEcbCt = hex "795b284fe8a856259daa3e683e85cf12"

edSeedCbcKey, edSeedCbcIv, edSeedCbcData, edSeedCbcCt :: ByteString
edSeedCbcKey = hex "428347c5863bd4348f1e9e2fec808513"
edSeedCbcIv = hex "8622f0291038b9f34217732a92697c8e"
edSeedCbcData = hex "ae96f55be2bf3caeef848dda2e200a84"
edSeedCbcCt = hex "abe7139abb5ef24d59602b356726fb85"

edSeedEcbKey, edSeedEcbData, edSeedEcbCt :: ByteString
edSeedEcbKey = hex "630097850757e0a64b1d385a7c30a5f7"
edSeedEcbData = hex "9406e50d3ae6de268202d2754f45e9d1"
edSeedEcbCt = hex "f353f89ce52d7929a1df5e2a37fdbf5b"

caseDriverEncryptData :: IO ()
caseDriverEncryptData = withBackend $ \env -> do
  let kAes = ObjectId 91
      kAria = ObjectId 92
      kCam = ObjectId 93
      kD3 = ObjectId 94
      kDesCbc = ObjectId 95
      kDesEcb = ObjectId 96
      kSeedCbc = ObjectId 97
      kSeedEcb = ObjectId 98
      res oid
        | oid == kAes = Just (KeyBytes edKey128)
        | oid == kAria = Just (KeyBytes edKey128)
        | oid == kCam = Just (KeyBytes edKey128)
        | oid == kD3 = Just (KeyBytes edKey24)
        | oid == kDesCbc = Just (KeyBytes drvDesKey)
        | oid == kDesEcb = Just (KeyBytes edDesEcbKey)
        | oid == kSeedCbc = Just (KeyBytes edSeedCbcKey)
        | oid == kSeedEcb = Just (KeyBytes edSeedEcbKey)
        | otherwise = Nothing
      derive oid mech params outLen =
        runEffect env res (FxDerive mech (Just oid) Nothing params BS.empty outLen)
          >>= expectBytes
      cbc = edIv16 <> edData32
      d3cbc = edIv8 <> edData16
  full <- derive kAes aesCbcEdMech cbc 32
  assertEqual "aes-cbc full" (hex "76d0627da1d290436e21a4af7fca94b730cdf5479769414250df6cf5d3fcae8e") full
  trunc <- derive kAes aesCbcEdMech cbc 16
  assertEqual "truncation prefix" (BS.take 16 full) trunc
  ecb <- derive kAes aesEcbEdMech edData32 32
  assertEqual "aes-ecb full" (hex "69c4e0d86a7b0430d8cdb78070b4c55a1b872378795f4ffd772855fc87ca964d") ecb
  ariaCbc <- derive kAria ariaCbcEdMech cbc 32
  assertEqual "aria-cbc full" (hex "d87ae512c018266fcd74ddf801efabf92b8636eb88dd8d019510238ff02804d7") ariaCbc
  ariaEcb <- derive kAria ariaEcbEdMech edData32 32
  assertEqual "aria-ecb full" (hex "d718fbd6ab644c739da95f3be6451778385de1969edfa82817cb70d63530f634") ariaEcb
  camCbc <- derive kCam camCbcEdMech cbc 32
  assertEqual "camellia-cbc full" (hex "94887caa8b90cd132d9aa972db3e52bbd31bfa4ec4d6392631742a8ad4cf91a6") camCbc
  camEcb <- derive kCam camEcbEdMech edData32 32
  assertEqual "camellia-ecb full" (hex "77cf412067af8270613529149919546f460efad46fc3bf49c3b66d8bff668492") camEcb
  d3cbcCt <- derive kD3 d3CbcEdMech d3cbc 16
  assertEqual "des3-cbc full" (hex "a78cd104d767ee1a17dfe53c25fb97d3") d3cbcCt
  d3ecb <- derive kD3 d3EcbEdMech edData16 16
  assertEqual "des3-ecb full" (hex "534c0b5cdcb62ea80cfcfab978042851") d3ecb
  desCbc <- derive kDesCbc desCbcEdMech (drvDesIv <> drvDesPt) 16
  assertEqual "des-cbc full" drvDesCt desCbc
  desTrunc <- derive kDesCbc desCbcEdMech (drvDesIv <> drvDesPt) 8
  assertEqual "des-cbc truncation prefix" (BS.take 8 drvDesCt) desTrunc
  desEcb <- derive kDesEcb desEcbEdMech edDesEcbData 16
  assertEqual "des-ecb full" edDesEcbCt desEcb
  seedCbc <- derive kSeedCbc seedCbcEdMech (edSeedCbcIv <> edSeedCbcData) 16
  assertEqual "seed-cbc full" edSeedCbcCt seedCbc
  seedEcb <- derive kSeedEcb seedEcbEdMech edSeedEcbData 16
  assertEqual "seed-ecb full" edSeedEcbCt seedEcb
  -- Refusals: ragged frames and bad key lengths fail closed.
  ragged <- runEffect env res
    (FxDerive aesCbcEdMech (Just kAes) Nothing (edIv16 <> BS.replicate 20 0) BS.empty 16)
  case ragged of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  let badLenKey oid
        | oid == kAes = Just (KeyBytes (BS.take 15 edKey128))
        | otherwise = Nothing
  badKey <- runEffect env badLenKey
    (FxDerive aesCbcEdMech (Just kAes) Nothing cbc BS.empty 32)
  case badKey of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

caseDriverMessage :: IO ()
caseDriverMessage = withBackend $ \env -> do
  ct <- runEffect env resolver
      (FxMessageCipher DirEncrypt aesCbcMech (Just aesOid) aes256Iv BS.empty aes256Pt)
    >>= expectBytes
  assertEqual "message cipher KAT" aes256Ct ct
  aad <- runEffect env resolver
    (FxMessageCipher DirEncrypt aesCbcMech (Just aesOid) aes256Iv "aad" aes256Pt)
  case aad of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  tag <- runEffect env resolver
      (FxMessageSign hmacMech (Just hmacOid) BS.empty hmacMsg1)
    >>= expectBytes
  assertEqual "message hmac" hmacOut1 tag
  vGood <- runEffect env resolver
    (FxMessageVerify hmacMech (Just hmacOid) BS.empty hmacMsg1 tag)
  assertEqual "message verify" (GotValid True) vGood

caseDriverRecover :: IO ()
caseDriverRecover = withBackend $ \env -> do
  r1 <- runEffect env resolver
    (FxSignRecover hmacMech (Just hmacOid) BS.empty "x" 4)
  case r1 of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  r2 <- runEffect env resolver
    (FxVerifyRecover hmacMech (Just hmacOid) BS.empty "x" 4)
  case r2 of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)

caseEncodeResult :: IO ()
caseEncodeResult = do
  assertEqual "bytes" (O.EngineOkBytes "b")
    (encodeResult (GotBytes "b"))
  assertEqual "verdict" (O.EngineOkValid False)
    (encodeResult (GotValid False))
  case encodeResult (GotCryptoError (CryptoUnsupported "driver" "u")) of
    O.EngineFail (O.BackendUnsupported _ _) -> pure ()
    other -> assertFailure ("expected fail: " ++ show other)
  case encodeResult (GotCryptoError (CryptoBadKey "driver" "k")) of
    O.EngineFail (O.BackendBadKey _ _) -> pure ()
    other -> assertFailure ("expected fail: " ++ show other)
  case encodeResult (GotCryptoError (CryptoFailed "f")) of
    O.EngineFail (O.BackendNative {}) -> pure ()
    other -> assertFailure ("expected fail: " ++ show other)

caseSignE2E :: IO ()
caseSignE2E = withBackend $ \env -> do
  (sid, m0) <- openModel
  let iReq = (mkRequest F_SignInit (Just sid))
        { reqHandle = Just hmacHandle
        , reqInput = encodeInitInput hmacMech [OpSign] False BS.empty
        }
  m1 <- runCommit m0 iReq
  let req = (mkRequest F_Sign (Just sid))
        { reqInput = hmacMsg1
        , reqRegions = [RegionBytes "tag" (IntentBuffer 64)]
        }
  (res, fx) <- case planCall defaultRules m1 req of
    Execute r (O.EffectCrypto e) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  crypto <- runEffect env resolver fx
  case finishEffect defaultRules m1 res (encodeResult crypto) of
    Left rej -> assertFailure ("finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      out <- commitBytes pc
      assertEqual "RFC 4231 tag in commit" hmacOut1 out

caseVerifyE2E :: IO ()
caseVerifyE2E = withBackend $ \env -> do
  (sid, m0) <- openModel
  let iReq = (mkRequest F_VerifyInit (Just sid))
        { reqHandle = Just hmacHandle
        , reqInput = encodeInitInput hmacMech [OpVerify] False BS.empty
        }
  m1 <- runCommit m0 iReq
  let vReq tag = (mkRequest F_Verify (Just sid))
        { reqInput = encodeVerifyInput hmacMsg1 tag
        , reqRegions = [RegionBytes "verify" (IntentBuffer 0)]
        }
  (res, fx) <- case planCall defaultRules m1 (vReq hmacOut1) of
    Execute r (O.EffectCrypto e) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  crypto <- runEffect env resolver fx
  m1b <- case finishEffect defaultRules m1 res (encodeResult crypto) of
    Left rej -> assertFailure ("finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      assertEqual "valid commits OK" CKR_OK (pcCode pc)
      case publishDelta m1 (pcDelta pc) of
        Left fault -> assertFailure ("commit fault: " ++ show fault)
        Right m' -> pure m'
  m2 <- runCommit m1b iReq
  (res2, fx2) <- case planCall defaultRules m2 (vReq (BS.map (255 -) hmacOut1)) of
    Execute r (O.EffectCrypto e) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  crypto2 <- runEffect env resolver fx2
  case finishEffect defaultRules m2 res2 (encodeResult crypto2) of
    Left rej -> assertFailure ("finish rejected: " ++ show (rejCode rej))
    Right pc -> assertEqual "mismatch commits INVALID" CKR_SIGNATURE_INVALID (pcCode pc)

caseGcmCheckedVector :: IO ()
caseGcmCheckedVector = withBackend $ \env -> do
  -- Pinned triple (the caseAeadReal root, Python-cryptography AESGCM):
  -- key 00..0f, nonce 00..0b, aad "aad-data", pt "Hello GCM world!".
  let key128 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f")
      nonce = hex "000102030405060708090a0b"
      aad = "aad-data" :: ByteString
      pt = "Hello GCM world!" :: ByteString
      wantCt = hex "db09cba2093bb01706f216e544cf1429"
      wantTag = hex "39f0385041afdfd3a2d5a8e8ed69a2e6"
      -- Hand-derived gcm-params/1 image (Recipe/Gcm.hs layout):
      -- tagLen u64be 16, ivLen u64be 12, iv, aad.
      wantParams =
        BS.pack [0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 12]
          <> nonce <> aad
      resolver128 oid
        | oid == aesOid = Just key128
        | otherwise = resolver oid
      w = sizeOf (undefined :: CULong)
      pw = sizeOf (undefined :: Ptr Word8)
  -- Stage 1: native CK_GCM_PARAMS image -> canonical params.
  gotParams <- BS.useAsCStringLen nonce $ \(ivp, ivlen) ->
    BS.useAsCStringLen aad $ \(aadp, aadlen) ->
      allocaBytes gcmNativeSize $ \p -> do
        pokeByteOff p 0 (castPtr ivp)
        pokeByteOff p pw (CULong (fromIntegral ivlen))
        pokeByteOff p (pw + w) (CULong (fromIntegral (ivlen * 8)))
        pokeByteOff p (pw + 2 * w) (castPtr aadp)
        pokeByteOff p (2 * pw + 2 * w) (CULong (fromIntegral aadlen))
        pokeByteOff p (2 * pw + 3 * w) (CULong 128)
        raw <- BS.packCStringLen (castPtr p, gcmNativeSize)
        normalizeMechParams aesGcmMech p (fromIntegral gcmNativeSize) raw
  assertEqual "native chase yields the pinned canonical image"
    wantParams gotParams
  -- Stage 2: init frame roundtrip around the checked params.
  let frame = encodeInitInput aesGcmMech [OpEncrypt, OpDecrypt] False gotParams
  assertEqual "frame decodes to the pinned triple"
    (Just (aesGcmMech, [OpEncrypt, OpDecrypt], False, gotParams))
    (decodeInitInput frame)
  -- Stage 3: real init + one-shot through the planner.
  (sid, m0) <- openModel
  let iReq = (mkRequest F_EncryptInit (Just sid))
        { reqHandle = Just aesHandle, reqInput = frame }
  m1 <- runCommit m0 iReq
  let eReq = (mkRequest F_Encrypt (Just sid))
        { reqInput = pt, reqRegions = [RegionBytes "ct" (IntentBuffer 64)] }
  (res, eff) <- case planCall defaultRules m1 eReq of
    Execute r e@(O.EffectCrypto _) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  -- Stage 4: the planned triple checks; the checked value drives
  -- stage 5.
  cw <- case checkedCallWork sid res eff of
    Right c -> pure c
    Left mm -> assertFailure ("traced triple must check: " ++ show mm)
  -- Stage 5: the real backend seals the pinned vector.
  sealed <- case callWorkEffect cw of
    O.EffectCrypto fx -> runEffect env resolver128 fx >>= expectBytes
  assertEqual "traced seal equals the independent vector"
    (wantCt <> wantTag) sealed
  -- Stage 6: finish + commit carry the sealed bytes.
  case finishEffect defaultRules m1 res (encodeResult (GotBytes sealed)) of
    Left rej -> assertFailure ("finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      out <- commitBytes pc
      assertEqual "commit carries the seal" (wantCt <> wantTag) out
  -- Stage 7: the decrypt leg reopens to the plaintext on a fresh model.
  (sid2, mD0) <- openModel
  let diReq = (mkRequest F_DecryptInit (Just sid2))
        { reqHandle = Just aesHandle, reqInput = frame }
  mD1 <- runCommit mD0 diReq
  let dReq = (mkRequest F_Decrypt (Just sid2))
        { reqInput = sealed
        , reqRegions = [RegionBytes "pt" (IntentBuffer 64)]
        }
  (dres, deff) <- case planCall defaultRules mD1 dReq of
    Execute r e@(O.EffectCrypto _) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  cwD <- case checkedCallWork sid2 dres deff of
    Right c -> pure c
    Left mm -> assertFailure ("decrypt triple must check: " ++ show mm)
  opened <- case callWorkEffect cwD of
    O.EffectCrypto dfx -> runEffect env resolver128 dfx >>= expectBytes
  assertEqual "traced open recovers the plaintext" pt opened

caseGcmTracedOverwrites :: IO ()
caseGcmTracedOverwrites = withBackend $ \env -> do
  let key128 = KeyBytes (hex "000102030405060708090a0b0c0d0e0f")
      nonce = hex "000102030405060708090a0b"
      aad = "aad-data" :: ByteString
      pt = "Hello GCM world!" :: ByteString
      wantFull = hex "db09cba2093bb01706f216e544cf1429"
        <> hex "39f0385041afdfd3a2d5a8e8ed69a2e6"
      base =
        BS.pack [0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 12]
          <> nonce <> aad
      -- Byte surgery on the pinned image: tagLen 0-7, ivLen 8-15,
      -- iv 16-27, aad 28-35.
      pokeByte i v bs = BS.take i bs <> BS.singleton v <> BS.drop (i + 1) bs
      ivOverwrite = pokeByte 16 0xFF base
      tag8 = pokeByte 7 8 base
      aadOverwrite = pokeByte 28 0x58 base
      resolver128 oid
        | oid == aesOid = Just key128
        | otherwise = resolver oid
      resolver192 oid
        | oid == aesOid =
            Just (KeyBytes (hex "000102030405060708090a0b0c0d0e0f1011121314151617"))
        | otherwise = resolver oid
      sealWith keyRes params = do
        (s, m0) <- openModel
        let frame = encodeInitInput aesGcmMech [OpEncrypt, OpDecrypt] False params
            iReq = (mkRequest F_EncryptInit (Just s))
              { reqHandle = Just aesHandle, reqInput = frame }
        m1 <- runCommit m0 iReq
        let eReq = (mkRequest F_Encrypt (Just s))
              { reqInput = pt
              , reqRegions = [RegionBytes "ct" (IntentBuffer 64)]
              }
        (r, e@(O.EffectCrypto f)) <- case planCall defaultRules m1 eReq of
          Execute r e@(O.EffectCrypto _) -> pure (r, e)
          other -> assertFailure ("expected Execute, got: " ++ show other)
        case checkedCallWork s r e of
          Right _ -> pure ()
          Left mm -> assertFailure ("mutant triple must check: " ++ show mm)
        runEffect env keyRes f >>= expectBytes
  -- Live control: the unmutated chain seals the vector.
  sealBase <- sealWith resolver128 base
  assertEqual "unmutated seal is the vector" wantFull sealBase
  -- Each overwritten input diverges from the pinned seal.
  sealIv <- sealWith resolver128 ivOverwrite
  assertBool "overwritten IV changes the seal" (sealIv /= wantFull)
  sealTag8 <- sealWith resolver128 tag8
  assertEqual "tag-8 seal length" (16 + 8) (BS.length sealTag8)
  assertBool "overwritten tag width changes the seal" (sealTag8 /= wantFull)
  sealAad <- sealWith resolver128 aadOverwrite
  assertBool "overwritten AAD changes the seal" (sealAad /= wantFull)
  seal192 <- sealWith resolver192 base
  assertBool "key width selects the mode" (seal192 /= wantFull)
  -- Direction: a decrypt plan over the encrypt frame fails
  -- authentication, proving the planner's direction flows from
  -- F_DecryptInit rather than the backend alone.
  (sD, mD0) <- openModel
  let frameD = encodeInitInput aesGcmMech [OpEncrypt, OpDecrypt] False base
      diReqD = (mkRequest F_DecryptInit (Just sD))
        { reqHandle = Just aesHandle, reqInput = frameD }
  mD1 <- runCommit mD0 diReqD
  let dReqD = (mkRequest F_Decrypt (Just sD))
        { reqInput = pt
        , reqRegions = [RegionBytes "pt" (IntentBuffer 64)]
        }
  (rD, eD@(O.EffectCrypto fD)) <- case planCall defaultRules mD1 dReqD of
    Execute r e@(O.EffectCrypto _) -> pure (r, e)
    other -> assertFailure ("expected Execute, got: " ++ show other)
  case checkedCallWork sD rD eD of
    Right _ -> pure ()
    Left mm -> assertFailure ("direction-flip triple must check: " ++ show mm)
  decFail <- runEffect env resolver128 fD
  case decFail of
    GotCryptoError (CryptoAuthFailed _) -> pure ()
    other -> assertFailure
      ("decrypt of plaintext must fail auth, got: " ++ show other)
  -- Anti-vacuity battery: five distinct seals prove four independent
  -- flows plus the vector; any coincidence is a failing diagnostic.
  let seals = [sealBase, sealIv, sealTag8, sealAad, seal192]
  assertEqual "all five seals differ" 5 (length (nub seals))

-- | ECDH with the X9.63 KDF, known answers from Python
-- @cryptography@ (@X963KDF@ over the P-256 agreement of two fixed
-- scalars). The selector is the @CKD_*@ value.
caseDriverEcdhX963 :: IO ()
caseDriverEcdhX963 = withBackend $ \env -> do
  let oid = ObjectId 45
      res o
        | o == oid = Just (KeyDer (hex "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104201111111111111111111111111111111111111111111111111111111111111111a144034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794"))
        | otherwise = Nothing
      peer = hex "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285"
  mapM_
    (\(kdf, n, info, expected) -> do
      got <- runEffect env res
        (FxDerive ecdhMech (Just oid) Nothing (encodeEcdhParams kdf info peer) BS.empty n)
        >>= expectBytes
      assertEqual ("X9.63 KDF " ++ show kdf) (hex expected) got)
    x963Vectors
  where
    x963Vectors :: [(Int, Int, ByteString, String)]
    x963Vectors =
      [ (2, 24, "",
          "1688d0ba0db505a385be496d886f006d7551de6d714bfbda")
      , (6, 48, "shared info",
          "f88f0306297ceafb491fd8dd58a9807a89da0d8a141e2a4849772574c63e65585c46b12eb6e4f1f6b882c21ba1ad990e")
      , (8, 100, "s",
          "c69c29c640e83d88a4bdb6365a8b4cf4daa14b499ee6b082ac6777820cb629cd40a2cc1de753dc5f9fcc2ab2e1dc37249ba9384aa06b281cb16ba50efae2d5d78553d3937370fdf2cc7e83fb73c50f45ada8dc13841a373335a2725c7d0e47af2ab2c70b")
      , (10, 40, "s",
          "d81f7be384de68fbf53203d433a416c27b2e8dd79b8c0c354d34019e38c4e4e3e1dd3496a1950242")
      , (5, 32, "x",
          "a886998b7232036756f59d4fa99d3aebfe9b33ac29524dd4ec0992bc213b33b4")
      , (7, 16, "",
          "588555f059e35e242bcd1dcaa72f0aca")
      , (11, 33, "",
          "29d13f20c3a2742b923be75ad727dd03b81db0c1c65677c6152045407054d5cfc4")
      , (12, 33, "",
          "f4c12242c9407b10ad58fe3ee20e8e4b018361a3d2924c65cff712f354c4a63a86")
      , (13, 33, "",
          "e1247e1be5012afd23a06f50ed6ff2c107108bdf2caaf1082f2a07455750608aaf")
      ]

rsaPkcsWrapMech, rsaOaepWrapMech, rsaX509WrapMech, sha256RsaMech :: MechanismId
rsaPkcsWrapMech = MechanismId 0x1
rsaOaepWrapMech = MechanismId 0x9
rsaX509WrapMech = MechanismId 0x3
sha256RsaMech = MechanismId 0x40

caseDriverRsaWrap :: IO ()
caseDriverRsaWrap = withBackend $ \env -> do
  gen <- generateKey env (GenRSA 2048 65537)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let pubOid = ObjectId 41
      privOid = ObjectId 42
      res oid
        | oid == pubOid = Just pub
        | oid == privOid = Just priv
        | otherwise = Nothing
      oaep = encodeOaepParams "SHA256" "SHA256" BS.empty
      target = "wrap-target-16byte"
  -- v1.5: modulus-wide, randomized, reversible.
  c1 <- runEffect env res
      (FxWrap rsaPkcsWrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertEqual "v1.5 modulus-wide" 256 (BS.length c1)
  c2 <- runEffect env res
      (FxWrap rsaPkcsWrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertBool "v1.5 randomized" (c1 /= c2)
  p1 <- runEffect env res
      (FxUnwrap rsaPkcsWrapMech (Just privOid) BS.empty c1)
    >>= expectBytes
  assertEqual "v1.5 reversible" target p1
  -- OAEP: likewise.
  o1 <- runEffect env res
      (FxWrap rsaOaepWrapMech (Just pubOid) oaep target)
    >>= expectBytes
  assertEqual "oaep modulus-wide" 256 (BS.length o1)
  o2 <- runEffect env res
      (FxWrap rsaOaepWrapMech (Just pubOid) oaep target)
    >>= expectBytes
  assertBool "oaep randomized" (o1 /= o2)
  po <- runEffect env res
      (FxUnwrap rsaOaepWrapMech (Just privOid) oaep o1)
    >>= expectBytes
  assertEqual "oaep reversible" target po
  assertBool "padding domains separate" (c1 /= o1)
  -- Tampering fails closed with a verdict, never a wrong plaintext.
  -- The tamper byte is guaranteed to differ (a literal "X" equals
  -- the ciphertext tail with probability 1/256, unwrapping
  -- successfully and flaking the verdict).
  let tamperB = if BS.last o1 == 0x58 then 0x59 else 0x58
  tampered <- runEffect env res
    (FxUnwrap rsaOaepWrapMech (Just privOid) oaep (BS.init o1 <> BS.singleton tamperB))
  case tampered of
    GotCryptoError (CryptoAuthFailed _) -> pure ()
    other -> assertFailure ("expected AuthFailed, got: " ++ show other)
  -- v1.5 takes no parameters; the digest v1.5 rows never wrap.
  badParams <- runEffect env res
    (FxWrap rsaPkcsWrapMech (Just pubOid) "nope" target)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  digestRow <- runEffect env res
    (FxWrap sha256RsaMech (Just pubOid) BS.empty target)
  case digestRow of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)

caseDriverRsaX509Wrap :: IO ()
caseDriverRsaX509Wrap = withBackend $ \env -> do
  gen <- generateKey env (GenRSA 2048 65537)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let pubOid = ObjectId 41
      privOid = ObjectId 42
      res oid
        | oid == pubOid = Just pub
        | oid == privOid = Just priv
        | otherwise = Nothing
      target = "wrap-target-16byte"
  -- X.509: modulus-wide, deterministic, and the decrypted block
  -- carries the key in its trailing bytes (the planner slices).
  c1 <- runEffect env res
      (FxWrap rsaX509WrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertEqual "x509 modulus-wide" 256 (BS.length c1)
  c2 <- runEffect env res
      (FxWrap rsaX509WrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertEqual "x509 deterministic" c1 c2
  p1 <- runEffect env res
      (FxUnwrap rsaX509WrapMech (Just privOid) BS.empty c1)
    >>= expectBytes
  assertEqual "x509 block-wide" 256 (BS.length p1)
  let tailOf = BS.drop (256 - BS.length target)
  assertEqual "x509 trailing key bytes" target (tailOf p1)
  -- Tampering garbles instead of failing: raw RSA has no verdict.
  g1 <- runEffect env res
      (FxUnwrap rsaX509WrapMech (Just privOid) BS.empty (tamperLast c1))
    >>= expectBytes
  assertBool "x509 tamper garbles" (tailOf g1 /= target)
  -- X.509 takes no parameters.
  badParams <- runEffect env res
    (FxWrap rsaX509WrapMech (Just pubOid) "nope" target)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)

caseDriverPkcsCipher :: IO ()
caseDriverPkcsCipher = withBackend $ \env -> do
  gen <- generateKey env (GenRSA 2048 65537)
  (priv, pub) <- case gen of
    EngineOk (p, Just q) -> pure (p, q)
    other -> assertFailure ("keygen failed: " ++ show other)
  let pubOid = ObjectId 41
      privOid = ObjectId 42
      res oid
        | oid == pubOid = Just pub
        | oid == privOid = Just priv
        | otherwise = Nothing
      target = "cipher-target-bytes"
  -- FxCipher: modulus-wide, randomized, reversible.
  c1 <- runEffect env res
      (FxCipher DirEncrypt rsaPkcsWrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertEqual "v1.5 cipher modulus-wide" 256 (BS.length c1)
  c2 <- runEffect env res
      (FxCipher DirEncrypt rsaPkcsWrapMech (Just pubOid) BS.empty target)
    >>= expectBytes
  assertBool "v1.5 cipher randomized" (c1 /= c2)
  p1 <- runEffect env res
      (FxCipher DirDecrypt rsaPkcsWrapMech (Just privOid) BS.empty c1)
    >>= expectBytes
  assertEqual "v1.5 cipher reversible" target p1
  -- FxMessageCipher: likewise with empty AAD.
  m1 <- runEffect env res
      (FxMessageCipher DirEncrypt rsaPkcsWrapMech (Just pubOid) BS.empty BS.empty target)
    >>= expectBytes
  assertEqual "v1.5 message modulus-wide" 256 (BS.length m1)
  mp <- runEffect env res
      (FxMessageCipher DirDecrypt rsaPkcsWrapMech (Just privOid) BS.empty BS.empty m1)
    >>= expectBytes
  assertEqual "v1.5 message reversible" target mp
  -- v1.5 cipher takes no parameters and no AAD; the digest v1.5
  -- rows never serve cipher.
  badParams <- runEffect env res
    (FxCipher DirEncrypt rsaPkcsWrapMech (Just pubOid) "nope" target)
  case badParams of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("expected Failed, got: " ++ show other)
  badAad <- runEffect env res
    (FxMessageCipher DirEncrypt rsaPkcsWrapMech (Just pubOid) BS.empty "aad" target)
  case badAad of
    GotCryptoError (CryptoUnsupported "driver" "non-AEAD backend takes no AAD") -> pure ()
    other -> assertFailure ("expected AAD refusal, got: " ++ show other)
  digestRow <- runEffect env res
    (FxCipher DirEncrypt sha256RsaMech (Just pubOid) BS.empty target)
  case digestRow of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)
  digestMsg <- runEffect env res
    (FxMessageCipher DirEncrypt sha256RsaMech (Just pubOid) BS.empty BS.empty target)
  case digestMsg of
    GotCryptoError (CryptoUnsupported _ _) -> pure ()
    other -> assertFailure ("expected Unsupported, got: " ++ show other)

