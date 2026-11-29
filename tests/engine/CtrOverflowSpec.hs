{- | CTR counter-maximum driver refusal.

The driver refuses cipher input that would run the CTR counter past
its maximum with the bad-param cell ('CryptoBadParam', served as
@CKR_DATA_LEN_RANGE@ on encrypt legs and
@CKR_ENCRYPTED_DATA_LEN_RANGE@ on decrypt legs via 'badParamCode'),
never a wrapped keystream. The maximum counter value itself stays
usable; malformed images keep the recipe refusal.
-}
{-# LANGUAGE OverloadedStrings #-}
module CtrOverflowSpec (spec) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver (KeyResolver, runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.State (CipherDir (..))
import Haskoki.Recipe.Cipher (encodeCtrParams)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Types (ObjectId (..))

spec :: TestTree
spec = testGroup "ctr counter maximum"
  [ testCase "encrypt past max refuses bad-param" caseEncryptRefuses
  , testCase "decrypt past max refuses bad-param" caseDecryptRefuses
  , testCase "maximum value itself encrypts" caseMaxFits
  , testCase "ordinary counter block unaffected" caseZeroFits
  , testCase "non-CTR mechanism unaffected" caseCbcFits
  , testCase "malformed image keeps the recipe refusal" caseMalformed
  ]

aesCtr :: MechanismId
aesCtr = MechanismId (mustGeneratedId "CKM_AES_CTR")

aesCbc :: MechanismId
aesCbc = MechanismId (mustGeneratedId "CKM_AES_CBC")

testKey :: KeyMaterial
testKey = KeyBytes (BS.replicate 16 0x2a)

keyOid :: ObjectId
keyOid = ObjectId 101

resolve :: KeyResolver
resolve oid
  | oid == keyOid = Just testKey
  | otherwise = Nothing

-- | Cipher leg through the public driver entry: 'FxCipher' reaches
-- the same 'runCipher' implementation the family module owns.
runLeg :: BackendEnv OpenSSL4 -> CipherDir -> MechanismId -> ByteString -> ByteString -> IO CryptoResult
runLeg env dir mech params input =
  runEffect env resolve (FxCipher dir mech (Just keyOid) params input)

imgMax :: ByteString
imgMax = encodeCtrParams 128 (BS.replicate 16 0xff)

imgZero :: ByteString
imgZero = encodeCtrParams 128 (BS.replicate 16 0)

withOssl :: (BackendEnv OpenSSL4 -> IO ()) -> IO ()
withOssl action = do
  r <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk env -> action env >> closeBackend env

expectBadParam :: String -> IO CryptoResult -> IO ()
expectBadParam ctx run = do
  res <- run
  case res of
    GotCryptoError (CryptoBadParam _ _) -> pure ()
    other -> assertFailure (ctx ++ ": expected CryptoBadParam, got " ++ show other)

expectBytes :: String -> Int -> IO CryptoResult -> IO ByteString
expectBytes ctx n run = do
  res <- run
  case res of
    GotBytes b -> do
      assertEqual (ctx ++ ": length") n (BS.length b)
      pure b
    other -> do
      _ <- assertFailure (ctx ++ ": expected bytes, got " ++ show other)
      pure BS.empty

caseEncryptRefuses :: IO ()
caseEncryptRefuses = withOssl $ \env ->
  expectBadParam "encrypt 32B at max" $
    runLeg env DirEncrypt aesCtr imgMax (BS.replicate 32 0x11)

caseDecryptRefuses :: IO ()
caseDecryptRefuses = withOssl $ \env ->
  expectBadParam "decrypt 32B at max" $
    runLeg env DirDecrypt aesCtr imgMax (BS.replicate 32 0x11)

caseMaxFits :: IO ()
caseMaxFits = withOssl $ \env -> do
  ct <- expectBytes "encrypt 16B at max" 16 $
    runLeg env DirEncrypt aesCtr imgMax (BS.replicate 16 0x11)
  _ <- expectBytes "decrypt 16B at max" 16 $
    runLeg env DirDecrypt aesCtr imgMax ct
  pure ()

caseZeroFits :: IO ()
caseZeroFits = withOssl $ \env -> do
  ct <- expectBytes "encrypt 32B at zero" 32 $
    runLeg env DirEncrypt aesCtr imgZero (BS.replicate 32 0x11)
  pt <- expectBytes "decrypt 32B at zero" 32 $
    runLeg env DirDecrypt aesCtr imgZero ct
  assertEqual "ctr roundtrips" (BS.replicate 32 0x11) pt

caseCbcFits :: IO ()
caseCbcFits = withOssl $ \env -> do
  _ <- expectBytes "cbc encrypt 16B" 16 $
    runLeg env DirEncrypt aesCbc (BS.replicate 16 0xcc) (BS.replicate 16 0x11)
  pure ()

caseMalformed :: IO ()
caseMalformed = withOssl $ \env -> do
  res <- runLeg env DirEncrypt aesCtr "not-an-image" (BS.replicate 32 0x11)
  case res of
    GotCryptoError (CryptoFailed _) -> pure ()
    other -> assertFailure ("malformed: expected CryptoFailed, got " ++ show other)
