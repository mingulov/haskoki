{- | Key wrapping in CBC against the real backend: CKM_AES_CBC pads
with zeros (PKCS#11 v3.2 6.10.5), the CBC_PAD mechanisms with PKCS#7
(6.10.6).
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.WrapCbc
  ( caseCbcSecretRoundTrips
  , caseCbcValueLength
  , caseCbcPrivateRoundTrips
  , caseCbcPadSecretRoundTrips
  , caseCbcPadKeyType
  , caseCbcPadPrivateRoundTrips
  , caseCbcUnwrapRefusesValue
  , caseCbcUnwrapRefusesBadDates
  , caseWrapIgnoresQuota
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Foldable (for_)
import Data.Word (Word64)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Backend
import Haskoki.Engine.Driver.Cipher (runCipher)
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.Model (Model, SessionState)
import Haskoki.Object (resolveHandle)
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Operation.KeyManagement
import Haskoki.Operation.State (CipherDir (..))
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (Rules (..), defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types (ExternalHandle, ReturnCode (..))

import KeyManagement.Fixtures

data Ctx = Ctx
  { cEnv :: BackendEnv OpenSSL4
  , cModel :: Model
  , cSt :: SessionState
  , cKek :: ExternalHandle
  }

-- | A wrapping mechanism with its block width and wrapping key.
data Row = Row
  { rMech :: MechanismId
  , rBlock :: Int
  , rKek :: ByteString
  }

aesCbc :: Row
aesCbc = Row aesCbcMech 16 spKey

iv :: Row -> ByteString
iv r = BS.pack (map fromIntegral [1 .. rBlock r])

withKek :: Word64 -> Row -> (Ctx -> IO a) -> IO a
withKek kekType r action = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, kek) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong kekType)
    , (AttrToken, ValBool False), (AttrWrap, ValBool True), (AttrUnwrap, ValBool True)
    ] (rKek r)
  action (Ctx env m1 st kek)

material :: Int -> ByteString
material n = BS.pack [ fromIntegral (i * 7 + 1) | i <- [1 .. n] ]

plantSecret :: Ctx -> ByteString -> IO (Model, ExternalHandle)
plantSecret c = plantKey (cModel c) (cSt c)
  [ (AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrToken, ValBool False), (AttrExtractable, ValBool True)
  ]

wrapPlan :: Ctx -> Row -> Model -> ExternalHandle -> OutputIntent -> KeyPlan
wrapPlan c r m target = planWrapKey m (cSt c) (rMech r) (iv r) (cKek c) target

wrap :: Ctx -> Row -> Model -> ExternalHandle -> IO ByteString
wrap c r m target = case wrapPlan c r m target (IntentBuffer 4096) of
  KeyEffect pw fx -> do
    res <- answerReal (cEnv c) m fx
    case finishWork defaultRules m (cSt c) pw res of
      Immediate cm -> case pcOutputs cm of
        [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
        o -> assertFailure ("one blob: " ++ show o) >> undefined
      other -> assertFailure ("wrap must commit: " ++ show other) >> undefined
  other -> assertFailure ("wrap must plan: " ++ show other) >> undefined

-- | The backend alone: what another implementation that pads for
-- itself produces and reads.
raw :: Ctx -> Row -> MechanismId -> CipherDir -> ByteString -> IO ByteString
raw c r mech dir bytes = do
  res <- runCipher (cEnv c) dir mech (KeyBytes (rKek r)) (iv r) bytes
  case res of
    GotBytes bs -> pure bs
    other -> assertFailure ("backend: " ++ show other) >> undefined

unwrap :: Ctx -> Row -> Model -> ByteString -> [(AttributeType, AttributeValue)]
  -> IO (Either ReturnCode (Model, ExternalHandle))
unwrap c r m blob tmpl =
  case planUnwrapKey defaultRules m (cSt c) (rMech r) (iv r) (cKek c) blob tmpl of
    KeyEffect pw fx -> do
      res <- answerReal (cEnv c) m fx
      case finishWork defaultRules m (cSt c) pw res of
        Immediate cm -> do
          h <- handleOf (pcOutputs cm !! 0)
          m' <- expectRight (publishDelta m (pcDelta cm))
          pure (Right (m', h))
        Reject rej -> pure (Left (rejCode rej))
        other -> assertFailure ("unwrap finish: " ++ show other) >> undefined
    KeyDenied (KeyDeny code _) -> pure (Left code)
    other -> assertFailure ("unwrap plan: " ++ show other) >> undefined

valueOf :: Either ReturnCode (Model, ExternalHandle) -> Either ReturnCode (Maybe ByteString)
valueOf = fmap (\(m, h) -> resolveHandle m h >>= keyBytesOf)

secretT :: Word64 -> Maybe Int -> [(AttributeType, AttributeValue)]
secretT kty len =
  [ (AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong kty)
  , (AttrToken, ValBool False) ]
  ++ [ (AttrValueLen, ValULong (fromIntegral n)) | Just n <- [len] ]

zeroPadded :: Int -> ByteString -> ByteString
zeroPadded b bs = bs <> BS.replicate ((b - BS.length bs `mod` b) `mod` b) 0

-- | Wrapping publishes no objects, so the completion-time
-- capacity recheck must not refuse it when the store is already
-- over a later-lowered quota.
caseWrapIgnoresQuota :: IO ()
caseWrapIgnoresQuota = withKek ckkAes aesCbc $ \c -> do
  (m, t) <- plantSecret c (material 16)
  case wrapPlan c aesCbc m t (IntentBuffer 4096) of
    KeyEffect pw fx -> do
      res <- answerReal (cEnv c) m fx
      case finishWork (defaultRules { rulesMaxObjects = 1 }) m (cSt c) pw res of
        Immediate cm -> case pcOutputs cm of
          [NativeOutput (RegionBytes "wrapped" _) _] -> pure ()
          o -> assertFailure ("one blob: " ++ show o)
        other -> assertFailure ("wrap must commit over quota: " ++ show other)
    other -> assertFailure ("wrap must plan: " ++ show other)

caseCbcSecretRoundTrips :: IO ()
caseCbcSecretRoundTrips = withKek ckkAes aesCbc $ \c ->
  for_ [1 .. 48] $ \n -> do
    let label = show n ++ " bytes"
        padded = zeroPadded 16 (material n)
    (m, t) <- plantSecret c (material n)
    case wrapPlan c aesCbc m t IntentNull of
      KeyImmediate (Immediate cm) ->
        assertEqual (label ++ " query")
          [BS.pack [0, 0, 0, 0, 0, 0, 0, fromIntegral (BS.length padded)]]
          [ bs | NativeOutput _ bs <- pcOutputs cm ]
      other -> assertFailure (label ++ " query: " ++ show other)
    blob <- wrap c aesCbc m t
    same <- raw c aesCbc aesCbcMech DirEncrypt padded
    assertEqual (label ++ " zero padding") same blob
    cut <- unwrap c aesCbc m blob (secretT ckkGenericSecret (Just n))
    assertEqual (label ++ " cut") (Right (Just (material n))) (valueOf cut)
    full <- unwrap c aesCbc m blob (secretT ckkGenericSecret Nothing)
    assertEqual (label ++ " no length") (Left CKR_TEMPLATE_INCOMPLETE) (valueOf full)

-- | The template length selects the key; it cannot cut a whole
-- block or more, and the key type must be able to have it.
caseCbcValueLength :: IO ()
caseCbcValueLength = withKek ckkAes aesCbc $ \c -> do
  blob <- raw c aesCbc aesCbcMech DirEncrypt (material 32)
  let at kty len = valueOf <$> unwrap c aesCbc (cModel c) blob (secretT kty len)
  for_ [17 .. 32] $ \n -> do
    r <- at ckkGenericSecret (Just n)
    assertEqual ("length " ++ show n) (Right (Just (material n))) r
  for_ [1, 16, 33, 48] $ \n -> do
    r <- at ckkGenericSecret (Just n)
    assertEqual ("length " ++ show n) (Left CKR_WRAPPED_KEY_LEN_RANGE) r
  -- Without a length the zero padding does not say where the key
  -- ends: only a type with one possible length answers.
  aes <- at ckkAes Nothing
  assertEqual "AES-24 or AES-32" (Left CKR_TEMPLATE_INCOMPLETE) aes
  generic <- at ckkGenericSecret Nothing
  assertEqual "free length" (Left CKR_TEMPLATE_INCOMPLETE) generic
  hotp <- at ckkHotp Nothing
  assertEqual "ranged length" (Left CKR_TEMPLATE_INCOMPLETE) hotp
  chacha32 <- at ckkChacha20 Nothing
  assertEqual "ChaCha20 takes its 32" (Right (Just (material 32))) chacha32
  for_ [(16, ckkAes, Right (Just (material 16))), (48, ckkAes, Left CKR_WRAPPED_KEY_LEN_RANGE),
        (48, ckkChacha20, Left CKR_WRAPPED_KEY_LEN_RANGE)] $ \(n, kty, want) -> do
    other <- raw c aesCbc aesCbcMech DirEncrypt (material n)
    r <- valueOf <$> unwrap c aesCbc (cModel c) other (secretT kty Nothing)
    assertEqual (show n ++ " bytes, no length") want r
  des3 <- at ckkDes3 Nothing
  assertEqual "DES3 takes its 24" (Right (Just (material 24))) des3
  des <- at ckkDes Nothing
  assertEqual "DES cannot be cut from 32" (Left CKR_WRAPPED_KEY_LEN_RANGE) des
  chacha <- at ckkChacha20 (Just 31)
  assertEqual "ChaCha20 has no length 31" (Left CKR_WRAPPED_KEY_LEN_RANGE) chacha

-- | Table 13 footnote 6: CKA_VALUE MUST NOT ride an unwrap
-- template; a precise template that carries it fails without
-- creating an object.
caseCbcUnwrapRefusesValue :: IO ()
caseCbcUnwrapRefusesValue = withKek ckkAes aesCbc $ \c -> do
  blob <- raw c aesCbc aesCbcMech DirEncrypt (material 16)
  let tmpl = secretT ckkGenericSecret (Just 16)
        ++ [(AttrValue, ValBytes (BS.replicate 16 0))]
  r <- valueOf <$> unwrap c aesCbc (cModel c) blob tmpl
  assertEqual "value refused" (Left CKR_TEMPLATE_INCONSISTENT) r

-- | Unwrapped keys obey the key-date rule like generated ones
-- (#109 follow-up): malformed START_DATE/END_DATE refuse with
-- VALUE_INVALID and plan no effect.
caseCbcUnwrapRefusesBadDates :: IO ()
caseCbcUnwrapRefusesBadDates = withKek ckkAes aesCbc $ \c -> do
  blob <- raw c aesCbc aesCbcMech DirEncrypt (material 16)
  let deny label date =
        case planUnwrapKey defaultRules (cModel c) (cSt c) (rMech aesCbc)
               (iv aesCbc) (cKek c) blob (secretT ckkGenericSecret (Just 16) ++ [date]) of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_ATTRIBUTE_VALUE_INVALID code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
  deny "short start date" (AttrStartDate, ValBytes "2025013")
  deny "non-digit end date" (AttrEndDate, ValBytes "2025-01-3")

privateT :: Word64 -> [(AttributeType, AttributeValue)]
privateT kty =
  [ (AttrClass, ValULong ckoPrivateKey), (AttrKeyType, ValULong kty)
  , (AttrToken, ValBool False), (AttrPrivate, ValBool False)
  , (AttrExtractable, ValBool True) ]

-- | A generated private key, extractable.
generated :: Ctx -> MechanismId -> Word64 -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle)
generated c mech kty extra = do
  let pub = [ (AttrClass, ValULong ckoPublicKey), (AttrKeyType, ValULong kty)
            , (AttrToken, ValBool False) ] ++ extra
      m = cModel c
  case planGenerateKeyPair defaultRules m (cSt c) mech pub (privateT kty ++ extra) of
    KeyEffect pw fx -> do
      res <- answerReal (cEnv c) m fx
      cm <- finishCommit m (cSt c) pw res 2
      priv <- handleOf (pcOutputs cm !! 1)
      m' <- expectRight (publishDelta m (pcDelta cm))
      pure (m', priv)
    other -> assertFailure ("keypair plan: " ++ show other) >> undefined

-- | Private keys wrap as their PKCS#8 encoding and come back whole.
privateRoundTrips :: Row -> Ctx -> IO ()
privateRoundTrips r c =
  for_ [("EC", ckkEc, ecKeyPairGenMech, [(AttrEcParams, ValBytes "P-256")])
       , ("RSA", ckkRsa, rsaKeyPairGenMech, [(AttrModulusBits, ValULong 2048)])] $
    \(label, kty, gen, extra) -> do
      (m, priv) <- generated c gen kty extra
      blob <- wrap c r m priv
      assertBool (label ++ " whole blocks") (BS.length blob `mod` rBlock r == 0)
      back <- unwrap c r m blob (privateT kty)
      case back of
        Left code -> assertFailure (label ++ " unwrap: " ++ show code)
        Right (m', h) -> do
          again <- wrap c r m' h
          assertEqual (label ++ " same key") blob again

caseCbcPrivateRoundTrips :: IO ()
caseCbcPrivateRoundTrips = withKek ckkAes aesCbc (privateRoundTrips aesCbc)

-- | The CBC_PAD mechanisms that wrap, each with its backend CBC row,
-- block width, wrapping key type and a key.
padRows :: [(String, Row, MechanismId, Word64)]
padRows =
  [ row "AES" ckm_AES_CBC_PAD ckm_AES_CBC 16 0x1f 32
  , row "DES3" ckm_DES3_CBC_PAD ckm_DES3_CBC 8 0x15 24
  , row "Camellia" ckm_CAMELLIA_CBC_PAD ckm_CAMELLIA_CBC 16 0x25 32
  , row "ARIA" ckm_ARIA_CBC_PAD ckm_ARIA_CBC 16 0x26 32
  , row "SEED" ckm_SEED_CBC_PAD ckm_SEED_CBC 16 0x2f 16
  , row "Blowfish" ckm_BLOWFISH_CBC_PAD ckm_BLOWFISH_CBC 8 0x20 16
  ]
  where
    row name pad plain block kty n =
      (name, Row (MechanismId pad) block (BS.take n spKey), MechanismId plain, kty)

pkcs7 :: Int -> ByteString -> ByteString
pkcs7 b bs = bs <> BS.replicate n (fromIntegral n)
  where n = b - BS.length bs `mod` b

caseCbcPadSecretRoundTrips :: IO ()
caseCbcPadSecretRoundTrips =
  for_ padRows $ \(name, r, plain, kty) -> withKek kty r $ \c ->
    for_ [1 .. 2 * rBlock r + 1] $ \n -> do
      let label = name ++ " " ++ show n ++ " bytes"
      (m, t) <- plantSecret c (material n)
      blob <- wrap c r m t
      same <- raw c r plain DirEncrypt (pkcs7 (rBlock r) (material n))
      assertEqual (label ++ " PKCS#7") same blob
      back <- unwrap c r m blob (secretT ckkGenericSecret Nothing)
      assertEqual (label ++ " back") (Right (Just (material n))) (valueOf back)
      bad <- raw c r plain DirEncrypt (BS.replicate (rBlock r * 2) 0)
      refused <- unwrap c r m bad (secretT ckkGenericSecret Nothing)
      assertEqual (label ++ " no padding") (Left CKR_WRAPPED_KEY_INVALID) (valueOf refused)

-- | The wrapping key has to be of the mechanism's cipher.
caseCbcPadKeyType :: IO ()
caseCbcPadKeyType = withKek ckkAes aesCbc $ \c -> do
  (m, t) <- plantSecret c (material 16)
  let des3 = Row (MechanismId ckm_DES3_CBC_PAD) 8 BS.empty
  case wrapPlan c des3 m t IntentNull of
    KeyDenied (KeyDeny code _) ->
      assertEqual "wrap" CKR_WRAPPING_KEY_TYPE_INCONSISTENT code
    other -> assertFailure ("an AES key in a DES3 mechanism: " ++ show other)
  back <- unwrap c des3 m (material 16) (secretT ckkGenericSecret Nothing)
  assertEqual "unwrap" (Left CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT) (valueOf back)

caseCbcPadPrivateRoundTrips :: IO ()
caseCbcPadPrivateRoundTrips =
  for_ padRows $ \(_, r, _, kty) -> withKek kty r (privateRoundTrips r)
