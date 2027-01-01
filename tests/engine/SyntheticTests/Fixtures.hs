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

import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Numeric (showHex)
import Test.Tasty.HUnit (assertEqual, assertFailure)

import HexBytes (hex)
import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EcSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  , SigSpec (..)
  )
import Haskoki.Engine.Synthetic
  ( Synthetic (..)
  , synthSigLength
  )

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
  EngineFail (CryptoUnsupported _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected CryptoUnsupported, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected CryptoUnsupported, got EngineOk")

expectBadParam :: String -> EngineResult a -> IO ()
expectBadParam label r = case r of
  EngineFail (CryptoBadParam _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected CryptoBadParam, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected CryptoBadParam, got EngineOk")

expectResourceGone :: String -> EngineResult a -> IO ()
expectResourceGone label r = case r of
  EngineFail (CryptoResourceGone _ _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected CryptoResourceGone, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected CryptoResourceGone, got EngineOk")

expectAuthFailed :: String -> EngineResult a -> IO ()
expectAuthFailed label r = case r of
  EngineFail (CryptoAuthFailed _) -> pure ()
  EngineFail e -> assertFailure (label ++ ": expected CryptoAuthFailed, got " ++ show e)
  EngineOk _ -> assertFailure (label ++ ": expected CryptoAuthFailed, got EngineOk")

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
  EngineFail (CryptoBadKey _ _) -> pure ()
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
