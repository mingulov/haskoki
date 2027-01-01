{- | OwnershipTests NativeLifetime: native ownership transfers.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}
module OwnershipTests.NativeLifetime
  ( caseGatedCopyFaultSync
  , caseGatedCopyParkKill
  , caseGatedPairBetweenFault
  , caseGatedFinalFaultSync
  , caseGatedFinalParkKill
  , caseGatedAdoptionAllocFail
  , caseGatedAdoptionLoadFault
  , caseGatedAdoptionParkKill
  , caseGatedInitAllocFail
  , caseGatedDigestAllocFail
  , caseGatedNormalZero
  , caseGatedLive300
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Concurrent
  ( readMVar
  )
import Control.Exception
  ( AsyncException (..)
  , IOException
  , SomeException
  , fromException
  , try
  )
import Control.Monad
  ( replicateM
  )
import Data.List (isInfixOf)
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import qualified Haskoki.Engine.Backend as B
import Haskoki.Engine.OpenSSL4
  ( OpenSSL4 (..)
  , digestFinalGated
  , digestInitGated
  , digestOneShotGated
  , digestXofGated
  , generateKeyECGated
  , openBackendGated
  )
import OwnershipTests.Fixtures

isCopyFault :: SomeException -> Bool
isCopyFault e = case fromException e :: Maybe IOException of
  Just ioe -> "hsk_ossl4_test_copy_fault" `isInfixOf` show ioe
  Nothing -> False

assertCopyFault :: Either SomeException a -> IO ()
assertCopyFault (Right _) =
  assertFailure "expected the injected copy fault, the op succeeded"
assertCopyFault (Left e) = case fromException e :: Maybe AsyncException of
  Just ThreadKilled ->
    assertFailure ("expected the sync copy fault, got ThreadKilled: " ++ show e)
  _ -> assertBool ("expected the copy-fault marker, got: " ++ show e)
    (isCopyFault e)

-- | Sync fault before the output copy: the primary exception is the
-- injected fault (not cancellation) and the native buffer is freed.
caseGatedCopyFaultSync :: IO ()
caseGatedCopyFaultSync = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 1
  r <- try (digestOneShotGated g env B.D_SHA256 "hello")
    :: IO (Either SomeException (B.EngineResult ByteString))
  assertCopyFault r
  assertOutstandingZero g

-- | Async kill issued at the copy checkpoint: the parked safe call
-- cannot be killed out from under the gate mutex, so the forked
-- killer's 'killThread' blocks until the release lets the call
-- return - cancellation is preserved and the registered buffer is
-- freed exactly once, before delivery.
caseGatedCopyParkKill :: IO ()
caseGatedCopyParkKill = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 2
  withKillWorker g (digestOneShotGated g env B.D_SHA256 "hello") $ \done fire -> do
    awaitParked g
    fire
    c_gateRelease g 0
    r <- readMVar done
      :: IO (Either SomeException (B.EngineResult ByteString))
    assertThreadKilled r
    assertOutstandingZero g

-- | Sync fault between the pair copies: cleanup for BOTH halves was
-- registered before either copy, so both are freed.
caseGatedPairBetweenFault :: IO ()
caseGatedPairBetweenFault = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmCheckpoint g 3
  r <- try (generateKeyECGated g env
      (B.EcSpec { B.ecCurve = "P-256", B.ecEncoding = "DER" }))
    :: IO (Either SomeException
        (B.EngineResult (B.KeyMaterial, Maybe B.KeyMaterial)))
  assertCopyFault r
  assertOutstandingZero g

-- | Sync fault after the final's C consumption: post-call cleanup
-- owns only the output buffer (no second handle free), and the
-- primary exception is the injected fault.
caseGatedFinalFaultSync :: IO ()
caseGatedFinalFaultSync = withGate $ \g -> withRealBackend $ \env -> do
  rid <- expectGatedOk "gated init" =<< digestInitGated g env B.D_SHA256
  expectGatedOk "update" =<< B.digestUpdate env rid "hello"
  c_gateArmCheckpoint g 1
  r <- try (digestFinalGated g env rid)
    :: IO (Either SomeException (B.EngineResult ByteString))
  assertCopyFault r
  assertOutstandingZero g
  assertDigestCountersClean

-- | Async kill issued at the final's copy checkpoint: cancellation
-- preserved, output freed, handle consumed exactly once.
caseGatedFinalParkKill :: IO ()
caseGatedFinalParkKill = withGate $ \g -> withRealBackend $ \env -> do
  rid <- expectGatedOk "gated init" =<< digestInitGated g env B.D_SHA256
  expectGatedOk "update" =<< B.digestUpdate env rid "hello"
  c_gateArmCheckpoint g 2
  withKillWorker g (digestFinalGated g env rid) $ \done fire -> do
    awaitParked g
    fire
    c_gateRelease g 0
    r <- readMVar done
      :: IO (Either SomeException (B.EngineResult ByteString))
    assertThreadKilled r
    assertOutstandingZero g
    assertDigestCountersClean

-- | Alloc fault at env construction: the open fails typed (nothing
-- adopted, nothing to free) and the one-shot arm is spent, so a
-- second open succeeds on the healthy backend.
caseGatedAdoptionAllocFail :: IO ()
caseGatedAdoptionAllocFail = withGate $ \g -> do
  c_gateArmAllocFail g
  r <- openBackendGated g "provider=default"
    :: IO (B.EngineResult (B.BackendEnv OpenSSL4))
  case r of
    B.EngineFail _ -> pure ()
    B.EngineOk env ->
      B.closeBackend env >> assertFailure "adoption alloc-fail still opened"
  assertOutstandingZero g
  assertEnvCountersClean
  r2 <- openBackendGated g "provider=default"
    :: IO (B.EngineResult (B.BackendEnv OpenSSL4))
  case r2 of
    B.EngineOk env2 -> B.closeBackend env2
    B.EngineFail err ->
      assertFailure ("second open must succeed: " ++ show err)

-- | Sync checkpoint fault at the pre-adoption provider load: the
-- live env is freed on the failure path (never adopted), the open
-- fails typed, and no env strands.
caseGatedAdoptionLoadFault :: IO ()
caseGatedAdoptionLoadFault = withGate $ \g -> do
  c_gateArmCheckpoint g 1
  r <- openBackendGated g "provider=default"
    :: IO (B.EngineResult (B.BackendEnv OpenSSL4))
  case r of
    B.EngineFail _ -> pure ()
    B.EngineOk env ->
      B.closeBackend env >> assertFailure "load-faulted open still opened"
  assertOutstandingZero g
  assertEnvCountersClean

-- | Async kill issued at the pre-adoption load checkpoint: the
-- forked killer's 'killThread' blocks until the fault-verdict
-- release lets the load return - deterministically 'ThreadKilled'
-- (early delivery unwinds via the pre-adoption 'onException',
-- late delivery lands after the masked failure cleanup) with the
-- live env freed exactly once either way.
caseGatedAdoptionParkKill :: IO ()
caseGatedAdoptionParkKill = withGate $ \g -> do
  c_gateArmCheckpoint g 2
  withKillWorker g (openBackendGated g "provider=default") $ \done fire -> do
    awaitParked g
    fire
    c_gateRelease g 1
    r <- readMVar done
      :: IO (Either SomeException (B.EngineResult (B.BackendEnv OpenSSL4)))
    assertThreadKilled r
    assertOutstandingZero g
    assertEnvCountersClean

-- | Alloc fault at digest init: typed failure, nothing registered.
caseGatedInitAllocFail :: IO ()
caseGatedInitAllocFail = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmAllocFail g
  r <- digestInitGated g env B.D_SHA256
  case r of
    B.EngineFail _ -> pure ()
    B.EngineOk rid -> B.releaseResource env rid
      >> assertFailure "init alloc-fail still allocated"
  assertOutstandingZero g

-- | Alloc fault at the one-shot output: the shim answers NOMEM and
-- the backend reports it typed.
caseGatedDigestAllocFail :: IO ()
caseGatedDigestAllocFail = withGate $ \g -> withRealBackend $ \env -> do
  c_gateArmAllocFail g
  r <- digestOneShotGated g env B.D_SHA256 "hello"
  case r of
    B.EngineFail (B.BackendNative _ code _) ->
      assertEqual "NOMEM code" (-4) code
    _ -> assertFailure ("expected a NOMEM native failure, got " ++ show r)
  assertOutstandingZero g

-- | Characterization: unarmed gated paths match production bytes
-- (plain, sized, XOF, multipart, pair) and leave zero outstanding.
-- The gate observes without perturbing; the sized/XOF legs compare
-- against production either way (served or refused alike).
caseGatedNormalZero :: IO ()
caseGatedNormalZero = withGate $ \g -> withRealBackend $ \env -> do
  prod <- expectGatedOk "prod digest" =<< B.digestOneShot env B.D_SHA256 "abc"
  gated <- expectGatedOk "gated digest"
    =<< digestOneShotGated g env B.D_SHA256 "abc"
  assertEqual "gated matches production" prod gated
  assertEqual "sha256 abc (FIPS 180-4)" sha256abc gated
  prodSized <- B.digestOneShot env B.D_BLAKE2B256 "abc"
  gatedSized <- digestOneShotGated g env B.D_BLAKE2B256 "abc"
  assertEqual "gated sized matches production" prodSized gatedSized
  prodXof <- B.digestXof env B.D_SHAKE128 "abc" 32
  gatedXof <- digestXofGated g env B.D_SHAKE128 "abc" 32
  assertEqual "gated xof matches production" prodXof gatedXof
  rid <- expectGatedOk "gated init" =<< digestInitGated g env B.D_SHA256
  expectGatedOk "update" =<< B.digestUpdate env rid "abc"
  fin <- expectGatedOk "gated final" =<< digestFinalGated g env rid
  assertEqual "multipart equals one-shot" gated fin
  kg <- generateKeyECGated g env
    (B.EcSpec { B.ecCurve = "P-256", B.ecEncoding = "DER" })
  case kg of
    B.EngineOk (B.KeyDer priv, Just (B.KeyDer pub)) -> do
      assertBool "priv half non-empty" (not (BS.null priv))
      assertBool "pub half non-empty" (not (BS.null pub))
    _ -> assertFailure ("EC keygen shape: " ++ show kg)
  assertOutstandingZero g
  assertDigestCountersClean

caseGatedLive300 :: IO ()
caseGatedLive300 = withGate $ \g -> withRealBackend $ \env -> do
  rids <- replicateM 300 (expectGatedOk "gated init" =<< digestInitGated g env B.D_SHA256)
  live <- c_gateDigestOutstanding g
  assertEqual "all 300 attributed to the gate" 300 live
  mapM_ (\rid -> expectGatedOk "update" =<< B.digestUpdate env rid "abc") rids
  finals <- mapM (\rid -> expectGatedOk "gated final" =<< digestFinalGated g env rid) rids
  assertBool "every final is SHA-256(abc)" (all (== sha256abc) finals)
  assertOutstandingZero g
  assertDigestCountersClean
