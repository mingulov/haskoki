{- | Synthetic test fixtures: backend openers, expect flavors, pinned keys.
-}
{-# LANGUAGE OverloadedStrings #-}
module SyntheticTests.Fixtures
  ( withSynth
  , expectOk
  , expectUnsupported
  , expectBadParam
  , expectResourceGone
  , expectAuthFailed
  , hexBytes
  , key32
  , otherKey32
  , hmacFull
  , ecdsaDer
  , openSynth
  , expectBadKey
  , des3Key24
  , des3Key24b
  , des3Key16
  , roundtripSigOn
  ) where

import Data.Bits (complement, popCount, xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Exception (SomeException, evaluate, fromException, try)
import Data.IORef (newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import qualified Data.Text as T
import Numeric (showHex)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import LazyWalk (TrackerFired (..), lazyClosures, trackedInt, trackedTail)

import CapsBattery (assertCapsCommon, assertCapsSyntheticExtras)
import HexBytes (hex)
import OpenSSL.Fixtures (tamperLast)
import SweepBounds (sweepLabelBounds)
import Haskoki.Der (coveredCurveNames, mldsaPublicDer, spkiPoint)
import Haskoki.Engine.Backend
  ( AeadSpec (..)
  , BackendCaps (..)
  , BackendEnv
  , BackendError (..)
  , CipherCaps (..)
  , CipherSpec (..)
  , cipherIvLen
  , cipherKeyLens
  , CryptoBackend (..)
  , DigestAlg (..)
  , DigestCaps (..)
  , EcdhSpec (..)
  , DhSpec (..)
  , EcSpec (..)
  , EngineResult (..)
  , forceCaps
  , KdfCaps (..)
  , KemCaps (..)
  , KemSpec (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , KeyRef (..)
  , MacCaps (..)
  , MacSpec (..)
  , OaepParams (..)
  , PqcKemAlg (..)
  , PssParams (..)
  , RsaCipherParams (..)
  , PqcSigAlg (..)
  , SigCaps (..)
  , SigSpec (..)
  , slhdsaSets
  , generateRandomMaxBytes
  , seedRandomMaxBytes
  )
import Haskoki.Engine.Driver (encodeResult, runEffect)
import Haskoki.Engine.Synthetic
  ( FixtureMaterial (..)
  , synthCapsBuild
  , OpNumber (..)
  , Seed (..)
  , Synthetic (..)
  , deriveStream
  , fixtureKey
  , fixtureKeyPair
  , nextBytes
  , synthDigestLength
  , synthEcdhWidth
  , synthDhWidth
  , synthKeyContextVersion
  , synthMacLength
  , synthSigLength
  )
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoError (..), CryptoResult (..), cryptoCode)
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashOutLen)
import Haskoki.Operation.KeyManagement
  (GenArgs (..), decodeKeyPair, encodeGenArgs, hotpKeyGenMech)
import Haskoki.Operation.State (CipherDir (..))
import qualified Haskoki.Outcome as O
import Haskoki.Recipe.Gcm (encodeGcmParams)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.Kdf (encodePbkd2Params)
import Haskoki.Recipe.Pbe (encodePbeParams)
import Haskoki.Recipe.Ssl3 (encodeSsl3KeyMatParams, encodeSsl3MasterParams)
import Haskoki.Recipe.Sp800108 (maxSp800Total)
import Sp800Frame (sp800Frame)
import Haskoki.Recipe.ByteOps (encodeByteOpsParams)
import Haskoki.Recipe.TlsKeyMat (encodeTlsKeyMatParams)
import Haskoki.Recipe.WrapComp (encodeWrapCompEcdhParams)
import Haskoki.Recipe.WrapCompRsa (encodeWrapCompRsaParams)
import Haskoki.Recipe.Ike (encodeIkeParams, maxIkeOutput)
import Haskoki.Recipe.Ike2 (encodeIke2MultiParams, encodeIke2ResumeParams)
import Haskoki.Recipe.MuGen (encodeMuParams)
import Haskoki.Recipe.SshKdf (encodeSshKdfParams)
import Haskoki.Recipe.TlsKdf (encodeTlsKdfParams, maxTlsKdfOutput)
import Haskoki.Recipe.TlsPrf (encodeTlsPrfParams)
import Haskoki.Recipe.Otp (encodeHotpParams)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (FunctionId (..))
import Haskoki.Types (EngineResourceId (..), ObjectId (..), ReturnCode (..))

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

withSynth :: String -> (BackendEnv Synthetic -> IO ()) -> IO ()
withSynth seed action = do
  r <- openBackend seed :: IO (EngineResult (BackendEnv Synthetic))
  case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk env -> action env >> closeBackend env

expectOk :: Show a => String -> EngineResult a -> IO a
expectOk label r = case r of
  EngineOk a -> pure a
  EngineFail err -> assertFailure (label ++ ": expected EngineOk, got " ++ show err)

expectUnsupported :: String -> EngineResult a -> IO ()
expectUnsupported label r = case r of
  EngineFail (BackendUnsupported _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected BackendUnsupported, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected BackendUnsupported, got EngineOk")

expectBadParam :: String -> EngineResult a -> IO ()
expectBadParam label r = case r of
  EngineFail (BackendBadParam _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected BackendBadParam, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected BackendBadParam, got EngineOk")

expectResourceGone :: String -> EngineResult a -> IO ()
expectResourceGone label r = case r of
  EngineFail (BackendResourceGone _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected BackendResourceGone, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected BackendResourceGone, got EngineOk")

expectAuthFailed :: String -> EngineResult a -> IO ()
expectAuthFailed label r = case r of
  EngineFail (BackendAuthFailed _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected BackendAuthFailed, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected BackendAuthFailed, got EngineOk")

hexBytes :: ByteString -> String
hexBytes bs = concatMap byte (BS.unpack bs)
  where
    byte b = let s = showHex b "" in replicate (2 - length s) '0' ++ s

key32 :: KeyMaterial
key32 = KeyBytes "0123456789abcdef0123456789abcdef"

otherKey32 :: KeyMaterial
otherKey32 = KeyBytes (hex "ffeeddbbcc9988776655443322110042446688aaccee1133557799bbddff1971")

hmacFull :: MacSpec
hmacFull = MacHMAC D_SHA256 Nothing

ecdsaDer :: SigSpec
ecdsaDer = SigECDSA (EcSpec "P-256" "DER") (Just D_SHA256)

-- ---------------------------------------------------------------------------
-- Part 5 cases: key generation + registry + pairs
-- ---------------------------------------------------------------------------

openSynth :: String -> IO (BackendEnv Synthetic)
openSynth seed = do
  r <- openBackend seed :: IO (EngineResult (BackendEnv Synthetic))
  case r of
    EngineFail err -> assertFailure ("open " ++ show seed ++ " failed: " ++ show err)
    EngineOk e -> pure e

expectBadKey :: Show a => String -> EngineResult a -> IO ()
expectBadKey label r = case r of
  EngineFail (BackendBadKey _ _) -> pure ()
  other -> assertFailure (label ++ ": expected BadKey, got " ++ show other)

des3Key24 :: KeyMaterial
des3Key24 = KeyBytes "0123456789abcdef01234567"

des3Key24b :: KeyMaterial
des3Key24b = KeyBytes "0123456789abcdef01234566"

des3Key16 :: KeyMaterial
des3Key16 = KeyBytes "0123456789abcdef"

-- ---------------------------------------------------------------------------
-- The RSA v1.5 spec set
-- | Signature roundtrip over the caller's message bytes: sign,
-- length-pin, verify, tamper/wrong-key refuse. Returns the test
-- signature for determinism checks.
roundtripSigOn :: BackendEnv Synthetic -> ByteString -> SigSpec -> IO ByteString
roundtripSigOn env msg sspec = do
  let label = show sspec
  sig <- expectOk ("sign " ++ label) =<< sign env sspec key32 msg
  assertEqual ("sig length " ++ label) synthSigLength (BS.length sig)
  expectOk ("verify " ++ label) =<< verify env sspec key32 msg sig
  expectAuthFailed ("tampered " ++ label) =<<
    verify env sspec key32 msg (BS.map complement sig)
  expectAuthFailed ("wrong key " ++ label) =<<
    verify env sspec otherKey32 msg sig
  pure sig
