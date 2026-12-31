{- | OpenSSL capability and guard cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module OpenSSL.Caps
  ( caseCaps
  , caseCapsEvaluated
  , caseCapsNotes
  , caseGuardBeforeNative
  , caseStaticCapsEvaluated
  , caseUnsupported
  ) where

import Control.Exception (evaluate)
import qualified Data.ByteString as BS
import Data.List (isPrefixOf)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import LazyWalk (lazyClosures)
import CapsBattery (assertCapsCommon)
import Haskoki.Engine.Backend
  ( BackendCaps (..)
  , BackendEnv
  , BackendError (..)
  , CipherSpec (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  , OaepParams (..)
  , PqcKemAlg (..)
  , RsaCipherParams (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..), ossl4StaticCapsBuild)
import OpenSSL.Fixtures

caseUnsupported :: IO ()
caseUnsupported = withBackend $ \env -> do
  -- Fixed-length digests are supported; XOF stays out.
  expectUnsupported "shake128 digest" =<< digestOneShot env D_SHAKE128 "abc"
  expectUnsupported "shake256 digest" =<< digestOneShot env D_SHAKE256 "abc"
  -- The 23-spec CBC/CTR/ECB set is supported (see
  -- caseCipherKats, which pins the CTR stream specs too).
  expectUnsupported "cmac" =<< macSign env (MacCMAC C_AES256_CBC) (KeyBytes hmacKey1) hmacMsg1
  -- In-range truncation is supported (see caseHmacGeneral);
  -- out-of-range lengths and XOFs stay out.
  expectUnsupported "zero-length hmac" =<< macSign env (MacHMAC D_SHA256 (Just 0)) (KeyBytes hmacKey1) hmacMsg1
  expectUnsupported "over-width hmac" =<< macSign env (MacHMAC D_SHA256 (Just 33)) (KeyBytes hmacKey1) hmacMsg1
  expectUnsupported "shake hmac" =<< macSign env (MacHMAC D_SHAKE128 Nothing) (KeyBytes hmacKey1) hmacMsg1
  -- OAEP is supported (see caseRsaOaepVectors); XOF
  -- hashes stay out.
  expectUnsupported "rsa oaep xof" =<< pkeyEncrypt env (mkOaep D_SHAKE128) (KeyDer ecPubDer) "x"
  -- ML-KEM is served (see caseMlkem); a foreign key under it
  -- refuses typed, never unsupported, never silent.
  expectBadKey "ml-kem encaps cross-key" =<< kemEncapsulate env (mkKem ML_KEM_768) (KeyDer ecPubDer)

caseGuardBeforeNative :: IO ()
caseGuardBeforeNative = do
  -- On a closed backend the capability guard still answers Unsupported
  -- (not a native crash): the check precedes any native call. Every
  -- cipher spec is served, so the cipher leg pins the closed check
  -- instead: a supported cipher answers InvalidState, never a crash.
  r <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  env <- case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk e -> pure e
  closeBackend env
  expectUnsupported "unsupported on closed backend" =<< digestOneShot env D_SHAKE128 "abc"
  closed <- cipherEncrypt env C_AES128_CTR (KeyBytes aes128Key) aes256Iv aes256Pt
  case closed of
    EngineFail (BackendInvalidState _ _) -> pure ()
    other -> assertFailure ("expected InvalidState, got: " ++ show other)

-- | Regression for the whole-process model-test stall: GHC's RTS
-- (seen on 9.10.3, 9.12.4 and 9.14.1; a GHC #26324 variant) can
-- orphan a string-literal CAF black hole when two threads
-- dup-evaluate the same lazily black-holed thunk, deadlocking every
-- thread that needs it. Concurrent opens used to evaluate the
-- capability tables' shared thunks in parallel (and concurrent
-- capability readers could too), so the report must reach callers
-- with no thunk left in it.
caseCapsEvaluated :: IO ()
caseCapsEvaluated = withBackend $ \env -> do
  caps <- evaluate =<< queryCapabilities env
  lz <- lazyClosures caps
  assertBool ("published capability report holds " ++ show (length lz)
              ++ " lazy closures, e.g. " ++ show (take 5 lz)) (null lz)

-- | The open-independent capability table publishes only normal
-- form: no thunk of it is ever shared between threads (GHC #27272).
-- The test builds a fresh copy through the builder, so it does not
-- depend on whichever open already forced the shared table.
caseStaticCapsEvaluated :: IO ()
caseStaticCapsEvaluated = do
  caps <- evaluate (ossl4StaticCapsBuild ())
  lz <- lazyClosures caps
  assertBool ("static capability table holds " ++ show (length lz)
              ++ " lazy closures after WHNF, e.g. " ++ show (take 5 lz)) (null lz)

-- | The published notes keep their content: the provider note
-- carries the open's property query, and a cipher note is present.
caseCapsNotes :: IO ()
caseCapsNotes = withBackend $ \env -> do
  caps <- queryCapabilities env
  case Map.lookup "provider" (bcParamNotes caps) of
    Just note -> assertBool ("provider note: " ++ note)
      ("default+legacy; propquery " `isPrefixOf` note)
    Nothing -> assertFailure "no provider note"
  assertEqual "cipher note"
    (Just "no padding; key 32 bytes, iv 16 bytes, input block-aligned")
    (Map.lookup "AES-256-CBC" (bcParamNotes caps))

caseCaps :: IO ()
caseCaps = withBackend $ \env -> do
  caps <- queryCapabilities env
  assertEqual "backend name" "openssl4" (bcName caps)
  assertBool "the backend reports libcrypto's version" (not (null (bcVersion caps)))
  -- The RSA v1.5 names join the signature set (probe-narrowed
  -- over the same probed digests as the digest set, so all 11 land).
  assertCapsCommon caps

mkOaep :: DigestAlg -> RsaCipherParams
mkOaep d = RsaOaep (OaepParams { oaepHash = d, oaepMgf = d, oaepLabel = BS.empty })
