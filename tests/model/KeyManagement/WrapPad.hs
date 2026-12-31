{- | CKM_AES_KEY_WRAP for keys of any length (PKCS#11 v3.2 6.16.3),
against the real backend.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.WrapPad
  ( caseKwSecretRoundTrips
  , caseKwValueLength
  , caseKwPrivateRoundTrips
  , caseKwPrivateTrailing
  , caseKwInitialValue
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
import Haskoki.Recipe.Cipher (cipherParamsValid, cipherRecipeFor)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types (ExternalHandle, ReturnCode (..))

import KeyManagement.Fixtures

data Ctx = Ctx
  { cEnv :: BackendEnv OpenSSL4
  , cModel :: Model
  , cSt :: SessionState
  , cKek :: ExternalHandle
  }

withKek :: (Ctx -> IO a) -> IO a
withKek action = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  (m1, kek) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkAes)
    , (AttrToken, ValBool False), (AttrWrap, ValBool True), (AttrUnwrap, ValBool True)
    ] spKey
  action (Ctx env m1 st kek)

material :: Int -> ByteString
material n = BS.pack [ fromIntegral (i * 7 + 1) | i <- [1 .. n] ]

plantSecret :: Ctx -> ByteString -> IO (Model, ExternalHandle)
plantSecret c = plantKey (cModel c) (cSt c)
  [ (AttrClass, ValULong ckoSecretKey), (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrToken, ValBool False), (AttrExtractable, ValBool True)
  ]

wrapPlan :: Ctx -> Model -> ExternalHandle -> OutputIntent -> KeyPlan
wrapPlan c m target = planWrapKey m (cSt c) aesKwMech BS.empty (cKek c) target

wrap :: Ctx -> Model -> ExternalHandle -> IO ByteString
wrap c m target = case wrapPlan c m target (IntentBuffer 4096) of
  KeyEffect pw fx -> do
    res <- answerReal (cEnv c) m fx
    case finishWork defaultRules m (cSt c) pw res of
      Immediate cm -> case pcOutputs cm of
        [NativeOutput (RegionBytes "wrapped" _) bs] -> pure bs
        o -> assertFailure ("one blob: " ++ show o) >> undefined
      other -> assertFailure ("wrap must commit: " ++ show other) >> undefined
  other -> assertFailure ("wrap must plan: " ++ show other) >> undefined

-- | AES key wrap by the backend alone: what another implementation
-- that pads for itself produces.
foreignWrap :: Ctx -> ByteString -> IO ByteString
foreignWrap c plain = do
  r <- runCipher (cEnv c) DirEncrypt aesKwMech (KeyBytes spKey) BS.empty plain
  case r of
    GotBytes bs -> pure bs
    other -> assertFailure ("backend wrap: " ++ show other) >> undefined

unwrap :: Ctx -> Model -> ByteString -> [(AttributeType, AttributeValue)]
  -> IO (Either ReturnCode (Model, ExternalHandle))
unwrap c m blob tmpl =
  case planUnwrapKey defaultRules m (cSt c) aesKwMech BS.empty (cKek c) blob tmpl of
    KeyEffect pw fx -> do
      res <- answerReal (cEnv c) m fx
      case finishWork defaultRules m (cSt c) pw res of
        Immediate cm -> do
          h <- handleOf (pcOutputs cm !! 0)
          m' <- expectRight (publishDelta m (pcDelta cm))
          pure (Right (m', h))
        Reject r -> pure (Left (rejCode r))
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

paddedLen :: Int -> Int
paddedLen n = ((n + 7) `div` 8) * 8

-- | 9 to 40 bytes round-trip; 1 to 8 bytes would need more padding
-- than the unwrap side may cut (SP 800-38F KW takes two semiblocks
-- or more).
caseKwSecretRoundTrips :: IO ()
caseKwSecretRoundTrips = withKek $ \c -> do
  for_ [1 .. 8] $ \n -> do
    (m, t) <- plantSecret c (material n)
    case wrapPlan c m t IntentNull of
      KeyDenied (KeyDeny code _) ->
        assertEqual ("refused " ++ show n) CKR_DATA_LEN_RANGE code
      other -> assertFailure (show n ++ " bytes must refuse: " ++ show other)
  for_ [9 .. 40] $ \n -> do
    let label = show n ++ " bytes"
        outLen = paddedLen n + 8
    (m, t) <- plantSecret c (material n)
    case wrapPlan c m t IntentNull of
      KeyImmediate (Immediate cm) ->
        assertEqual (label ++ " query") [outLen] (lengths (pcOutputs cm))
      other -> assertFailure (label ++ " query: " ++ show other)
    case wrapPlan c m t (IntentBuffer (fromIntegral outLen - 1)) of
      KeyImmediate (Reject r) -> do
        assertEqual (label ++ " short") CKR_BUFFER_TOO_SMALL (rejCode r)
        assertEqual (label ++ " short len") [outLen] (lengths (rejOutputs r))
      other -> assertFailure (label ++ " short: " ++ show other)
    blob <- wrap c m t
    assertEqual (label ++ " blob length") outLen (BS.length blob)
    same <- foreignWrap c (material n <> BS.replicate (paddedLen n - n) 0)
    assertEqual (label ++ " zero padding") same blob
    cut <- unwrap c m blob (secretT ckkGenericSecret (Just n))
    assertEqual (label ++ " cut") (Right (Just (material n))) (valueOf cut)
    full <- unwrap c m blob (secretT ckkGenericSecret Nothing)
    assertEqual (label ++ " uncut")
      (Right (Just (material n <> BS.replicate (paddedLen n - n) 0))) (valueOf full)
  where
    lengths outs =
      [ fromIntegral (BS.foldl' (\a b -> a * 256 + toInteger b) 0 bs) :: Int
      | NativeOutput _ bs <- outs ]

caseKwValueLength :: IO ()
caseKwValueLength = withKek $ \c -> do
  blob <- foreignWrap c (material 32)
  let at kty len = valueOf <$> unwrap c (cModel c) blob (secretT kty len)
  for_ [25 .. 32] $ \n -> do
    r <- at ckkGenericSecret (Just n)
    assertEqual ("length " ++ show n) (Right (Just (material n))) r
  for_ [1, 24, 33, 40] $ \n -> do
    r <- at ckkGenericSecret (Just n)
    assertEqual ("length " ++ show n) (Left CKR_WRAPPED_KEY_LEN_RANGE) r
  blob16 <- foreignWrap c (material 16)
  for_ [(ckkChacha20, blob, 31), (ckkAria, blob, 29), (ckkCamellia, blob, 29), (ckkSeed, blob16, 9)] $
    \(kty, wrapped, n) -> do
      r <- valueOf <$> unwrap c (cModel c) wrapped (secretT kty (Just n))
      assertEqual ("key type " ++ show kty ++ " has no length " ++ show n)
        (Left CKR_WRAPPED_KEY_LEN_RANGE) r
  aes <- at ckkAes Nothing
  assertEqual "AES without a length takes all" (Right (Just (material 32))) aes
  chacha <- at ckkChacha20 Nothing
  assertEqual "ChaCha20" (Right (Just (material 32))) chacha
  des <- at ckkDes Nothing
  assertEqual "DES cannot be cut from 32" (Left CKR_WRAPPED_KEY_LEN_RANGE) des
  des3 <- at ckkDes3 Nothing
  assertEqual "DES3 cannot be cut from 32" (Left CKR_WRAPPED_KEY_LEN_RANGE) des3

privateT :: Word64 -> [(AttributeType, AttributeValue)]
privateT kty =
  [ (AttrClass, ValULong ckoPrivateKey), (AttrKeyType, ValULong kty)
  , (AttrToken, ValBool False), (AttrPrivate, ValBool False)
  , (AttrExtractable, ValBool True) ]

-- | A generated private key, extractable.
generated :: Ctx -> MechanismId -> Word64 -> [(AttributeType, AttributeValue)]
  -> [(AttributeType, AttributeValue)] -> IO (Model, ExternalHandle)
generated c mech kty pubExtra privExtra = do
  let pub = [ (AttrClass, ValULong ckoPublicKey), (AttrKeyType, ValULong kty)
            , (AttrToken, ValBool False) ] ++ pubExtra
      m = cModel c
  case planGenerateKeyPair defaultRules m (cSt c) mech pub (privateT kty ++ privExtra) of
    KeyEffect pw fx -> do
      res <- answerReal (cEnv c) m fx
      cm <- finishCommit m (cSt c) pw res 2
      priv <- handleOf (pcOutputs cm !! 1)
      m' <- expectRight (publishDelta m (pcDelta cm))
      pure (m', priv)
    other -> assertFailure ("keypair plan: " ++ show other) >> undefined

ecPair, rsaPair :: Ctx -> IO (Model, ExternalHandle)
ecPair c = generated c ecKeyPairGenMech ckkEc
  [(AttrEcParams, ValBytes "P-256")] [(AttrEcParams, ValBytes "P-256")]
rsaPair c = generated c rsaKeyPairGenMech ckkRsa
  [(AttrModulusBits, ValULong 2048)] [(AttrModulusBits, ValULong 2048)]

-- | The wrapped plaintext of a private key: the PKCS#8 encoding
-- with zero padding.
openBlob :: Ctx -> ByteString -> IO ByteString
openBlob c blob = do
  r <- runCipher (cEnv c) DirDecrypt aesKwMech (KeyBytes spKey) BS.empty blob
  case r of
    GotBytes bs -> pure bs
    other -> assertFailure ("backend unwrap: " ++ show other) >> undefined

-- | The length of one DER element with a long-form length.
derSize :: ByteString -> Int
derSize bs = case BS.unpack (BS.take 4 bs) of
  [_, 0x81, a, _] -> 3 + fromIntegral a
  [_, 0x82, a, b] -> 4 + fromIntegral a * 256 + fromIntegral b
  _ : a : _ -> 2 + fromIntegral a
  _ -> 0

caseKwPrivateRoundTrips :: IO ()
caseKwPrivateRoundTrips = withKek $ \c ->
  for_ [("EC", ckkEc, ecPair), ("RSA", ckkRsa, rsaPair)] $ \(label, kty, pair) -> do
    (m, priv) <- pair c
    blob <- wrap c m priv
    plain <- openBlob c blob
    let der = BS.take (derSize plain) plain
    assertEqual (label ++ " padded to 8") (paddedLen (BS.length der) + 8) (BS.length blob)
    assertBool (label ++ " zero padding") (BS.all (== 0) (BS.drop (BS.length der) plain))
    back <- unwrap c m blob (privateT kty)
    case back of
      Left code -> assertFailure (label ++ " unwrap: " ++ show code)
      Right (m', h) -> do
        again <- wrap c m' h
        assertEqual (label ++ " same key") blob again

-- | Up to seven zero bytes after the encoding are padding; anything
-- else is an error.
caseKwPrivateTrailing :: IO ()
caseKwPrivateTrailing = withKek $ \c -> do
  (m, priv) <- ecPair c
  plain <- wrap c m priv >>= openBlob c
  let der = BS.take (derSize plain) plain
      pad = paddedLen (BS.length der) - BS.length der
      try tail' = do
        blob <- foreignWrap c (der <> tail')
        fmap (const ()) <$> unwrap c m blob (privateT ckkEc)
  assertBool "the P-256 encoding needs padding" (pad > 0)
  good <- try (BS.replicate pad 0)
  assertEqual "foreign padding" (Right ()) good
  nonZero <- try (BS.replicate (pad - 1) 0 <> "\x01")
  assertEqual "a non-zero byte" (Left CKR_WRAPPED_KEY_INVALID) nonZero
  long <- try (BS.replicate (pad + 8) 0)
  assertEqual "eight bytes too many" (Left CKR_WRAPPED_KEY_INVALID) long

-- | The optional parameter is the initial value (PKCS#11 v3.2
-- 6.16.2): 8 bytes for KW, 4 for KWP and the PAD name.
caseKwInitialValue :: IO ()
caseKwInitialValue = withKek $ \c ->
  for_ [ ("KW", aesKwMech, 8, BS.replicate 8 0xA6, 16)
       , ("KWP", aesKwpMech, 4, "\xA6\x59\x59\xA6", 13)
       , ("PAD", aesKwPadMech, 4, "\xA6\x59\x59\xA6", 13)
       ] $ \(label, mech, width, standard, len) -> do
    (m, t) <- plantSecret c (material len)
    let plan iv = planWrapKey m (cSt c) mech iv (cKek c) t (IntentBuffer 64)
        out iv = case plan iv of
          KeyEffect pw fx -> do
            res <- answerReal (cEnv c) m fx
            case finishWork defaultRules m (cSt c) pw res of
              Immediate cm | [NativeOutput _ bs] <- pcOutputs cm -> pure bs
              unfinished -> assertFailure (label ++ ": " ++ show unfinished) >> undefined
          unplanned -> assertFailure (label ++ " plan: " ++ show unplanned) >> undefined
        backendWith iv = runCipher (cEnv c) DirEncrypt mech (KeyBytes spKey) iv (material len)
        other = BS.replicate width 0x01
        back iv blob = case planUnwrapKey defaultRules m (cSt c) mech iv (cKek c) blob
                              (secretT ckkGenericSecret (Just len)) of
          KeyEffect pw fx -> do
            res <- answerReal (cEnv c) m fx
            pure $ case finishWork defaultRules m (cSt c) pw res of
              Immediate _ -> CKR_OK
              Reject r -> rejCode r
              _ -> CKR_GENERAL_ERROR
          KeyDenied (KeyDeny code _) -> pure code
          unexpected -> assertFailure (show unexpected) >> undefined
    plain <- out BS.empty
    given <- out standard
    assertEqual (label ++ " the default value given") plain given
    own <- out other
    assertBool (label ++ " another value") (own /= plain)
    GotBytes reference <- backendWith other
    assertEqual (label ++ " as OpenSSL") reference own
    for_ [(other, own), (standard, plain)] $ \(iv, blob) ->
      back iv blob >>= assertEqual (label ++ " unwrap") CKR_OK
    back BS.empty own >>= assertEqual (label ++ " other value") CKR_WRAPPED_KEY_INVALID
    for_ [1, width - 1, width + 1, 12] $ \n -> do
      case plan (BS.replicate n 0xA6) of
        KeyDenied (KeyDeny code _) ->
          assertEqual (label ++ " wrap length " ++ show n) CKR_MECHANISM_PARAM_INVALID code
        unexpected -> assertFailure (show unexpected)
      back (BS.replicate n 0xA6) plain
        >>= assertEqual (label ++ " unwrap length " ++ show n) CKR_MECHANISM_PARAM_INVALID
    Just recipe <- pure (cipherRecipeFor mech)
    assertEqual (label ++ " C_EncryptInit takes it") [True, True, False]
      (map (cipherParamsValid recipe) [BS.empty, other, BS.replicate (width + 1) 0])
