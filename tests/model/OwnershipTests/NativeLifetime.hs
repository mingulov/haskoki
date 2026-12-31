{- | OwnershipTests NativeLifetime: native transfers and handles.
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
  , caseHandleKeyCodec
  , caseHandleRetireThenUse
  , caseHandleResolveThenClose
  , caseHandleResolveRetire
  , caseHandleAdmissionStorm
  , caseHandleKillStorm
  , caseHandleCloseRace
  , caseHandleForeignStale
  , caseHandleSaltStable
  , caseTableSaltExact
  , caseTableSaltBound
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Concurrent
  ( forkFinally
  , forkIO
  , killThread
  , newEmptyMVar
  , putMVar
  , readMVar
  , takeMVar
  )
import Control.Exception
  ( AsyncException (..)
  , IOException
  , SomeException
  , fromException
  , throwIO
  , try
  )
import Control.Monad
  ( replicateM
  , replicateM_
  )
import Data.IORef
  ( atomicModifyIORef'
  , newIORef
  , readIORef
  )
import Data.List (isInfixOf)
import qualified Data.Set as Set
import Foreign.Ptr
  ( nullPtr
  , wordPtrToPtr
  )
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  )
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import OwnershipCounters (assertZero)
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
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , JobHandle
  , allocJobHandle
  , asyncCloseCtx
  , asyncLiveHandles
  , decodeJobHandle
  , encodeJobHandle
  , freeJobHandle
  , resolveJobHandle
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( CancelOutcome (..)
  , asyncTableId
  , asyncTableSalt
  , cancelJob
  , enableAsyncSession
  , newAsyncTable
  , startFixtureJob
  , tableSaltFor
  , tableStats
  , tryNewAsyncTable
  )
import Haskoki.Runtime.Lifecycle (newEnv)
import Haskoki.Types
  ( JobId (..)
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

-- | A worker-level async context: private job table, default rules,
-- production OpenSSL backend, empty live set, no detach state. Reads
-- no environment (unlike `haskokiAsyncOpen`), so these probes stay
-- race-free under the suite's parallel runner.
mkM3Ctx :: IO AsyncCtx
mkM3Ctx = do
  mTable <- tryNewAsyncTable 8
  table <- case mTable of
    Just t -> pure t
    Nothing -> assertFailure "table allocator refused"
  env <- newEnv defaultRules
  enableAsyncSession table sid1
  eBe <- B.openBackend "provider=default"
    :: IO (B.EngineResult (B.BackendEnv OpenSSL4))
  be <- case eBe of
    B.EngineOk b -> pure b
    B.EngineFail err -> assertFailure ("openssl open failed: " ++ show err)
  live <- newIORef Set.empty
  pure (AsyncCtx env be sid1 table live Nothing)

-- | The worker half of a cancel entry: resolve, then cancel and
-- retire. Mirrors `haskokiAsyncCancel` without the export boundary.
cancelMimic :: AsyncCtx -> StablePtr JobHandle -> IO ()
cancelMimic ctx h = do
  m <- resolveJobHandle ctx h
  case m of
    Nothing -> pure ()
    Just j -> do
      _ <- cancelJob (acTable ctx) j
      freeJobHandle ctx h

-- | Key codec contract: NULL decodes to nothing; small ids
-- roundtrip (including 0 and the 32-bit maximum); distinct salts
-- distinguish identical job ids; ids past the 32-bit codec expose
-- only their low 32 bits (the submission entries refuse those ids
-- before admission - see 'jobIdExhausted' - so truncation is
-- unreachable for admitted handles).
caseHandleKeyCodec :: IO ()
caseHandleKeyCodec = do
  let nullHandle = castPtrToStablePtr nullPtr :: StablePtr JobHandle
  assertEqual "null decodes nothing" Nothing (decodeJobHandle nullHandle)
  assertEqual "roundtrip zero"
    (Just (JobId 0)) (decodeJobHandle (encodeJobHandle 1 (JobId 0)))
  assertEqual "roundtrip max32"
    (Just (JobId 0xFFFFFFFF))
    (decodeJobHandle (encodeJobHandle 1 (JobId 0xFFFFFFFF)))
  assertBool "salts distinguish"
    (castStablePtrToPtr (encodeJobHandle 1 (JobId 0))
      /= castStablePtrToPtr (encodeJobHandle 3 (JobId 0)))
  assertEqual "high bits truncated"
    (Just (JobId 0))
    (decodeJobHandle (encodeJobHandle 1 (JobId 0x100000000)))

-- | Deterministic lookup-window reproduction (no threads): resolve
-- a live handle, retire it (the racing terminal path), then act on
-- the owned id exactly as an entry would after its own
-- resolution. Every post-retirement step is typed - the id is a
-- pure value, not a loan, so there is no freed-pointer access.
caseHandleRetireThenUse :: IO ()
caseHandleRetireThenUse = do
  ctx <- mkM3Ctx
  Right j0 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  h <- allocJobHandle ctx j0
  m <- resolveJobHandle ctx h
  assertEqual "live resolves" (Just j0) m
  freeJobHandle ctx h
  mStale <- resolveJobHandle ctx h
  assertEqual "retired resolves stale" Nothing mStale
  out <- cancelJob (acTable ctx) j0
  assertEqual "owned id still cancels" CancelOk out
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "no live handles" nLive
  asyncCloseCtx ctx

-- | Deterministic close-window reproduction (no threads): resolve
-- a live handle, close the context around it, then resolve again
-- and act on the previously owned id. The drain retires and
-- cancels; the owned id reports its terminal state typed.
caseHandleResolveThenClose :: IO ()
caseHandleResolveThenClose = do
  ctx <- mkM3Ctx
  Right j0 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  h <- allocJobHandle ctx j0
  m <- resolveJobHandle ctx h
  assertEqual "live resolves" (Just j0) m
  asyncCloseCtx ctx
  mStale <- resolveJobHandle ctx h
  assertEqual "closed resolves stale" Nothing mStale
  out <- cancelJob (acTable ctx) j0
  case out of
    CancelAlready _ -> pure ()
    other -> assertFailure ("expected CancelAlready, got " ++ show other)
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "no live handles" nLive

-- | Resolution racing retirement: four workers resolve one handle
-- while the owner cycles retirement and re-admission around them
-- (entered rendezvous first, then no further gates, so the
-- owner's registry operations genuinely overlap in-flight
-- resolutions under any fair schedule). Every outcome is typed -
-- the job id or stale - however the operations interleave. A
-- dereference-based resolver fails here (check-then-deref vs
-- freeing retire); the key lookup cannot dangle by construction.
caseHandleResolveRetire :: IO ()
caseHandleResolveRetire = do
  ctx <- mkM3Ctx
  Right j0 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  h <- allocJobHandle ctx j0
  entered <- replicateM 4 newEmptyMVar
  dones <- replicateM 4 newEmptyMVar
  let checkResolve = do
        m <- resolveJobHandle ctx h
        assertBool "resolve typed" (m == Just j0 || m == Nothing)
      worker enter done = forkIO $ do
        r <- try $ do
          putMVar enter ()
          replicateM_ 500 checkResolve
        putMVar done (r :: Either SomeException ())
  mapM_ (uncurry worker) (zip entered dones)
  mapM_ takeMVar entered
  replicateM_ 50 (freeJobHandle ctx h >> allocJobHandle ctx j0)
  freeJobHandle ctx h
  donesOut <- mapM takeMVar dones
  mapM_ assertWorkerOk donesOut
  mFinal <- resolveJobHandle ctx h
  assertEqual "retired handle stale" Nothing mFinal
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "no live handles" nLive
  asyncCloseCtx ctx

-- | Admission storm: four workers admit\/resolve\/retire their own
-- jobs 200 times each over the shared live set. Every admitted
-- handle resolves immediately; the set drains to zero.
caseHandleAdmissionStorm :: IO ()
caseHandleAdmissionStorm = do
  ctx <- mkM3Ctx
  Right ja <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right jb <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right jc <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right jd <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  dones <- replicateM 4 newEmptyMVar
  let worker jid done = forkIO $ do
        r <- try $ replicateM_ 200 $ do
          h <- allocJobHandle ctx jid
          m <- resolveJobHandle ctx h
          assertEqual "admitted handle resolves" (Just jid) m
          freeJobHandle ctx h
        putMVar done (r :: Either SomeException ())
  mapM_ (uncurry worker) (zip [ja, jb, jc, jd] dones)
  donesOut <- mapM takeMVar dones
  mapM_ assertWorkerOk donesOut
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "storm drains to zero" nLive
  asyncCloseCtx ctx

-- | Kill storm over admission: two workers admit\/resolve\/retire in
-- a loop while the owner fires 64 kills at them (entered
-- rendezvous first, so the victims are provably inside the loop
-- when the storm starts). Per-iteration 'try' catches mid-iteration
-- kills and continues, rethrowing anything else so assertion
-- failures stay loud; a kill between iterations aborts that worker
-- early (tolerated 'ThreadKilled'). Every recorded handle either
-- retired or still resolves to its own job - never to a wrong
-- job - and close drains everything to zero, including handles
-- orphaned between admission and recording (an expected kill
-- outcome, not corruption). Scheduling may strand kills after a
-- fast worker finishes, so assertions are prefix-tolerant; the
-- mask placement itself is review-verified.
caseHandleKillStorm :: IO ()
caseHandleKillStorm = do
  ctx <- mkM3Ctx
  Right ja <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right jb <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  recorded <- newIORef ([] :: [StablePtr JobHandle])
  entered <- replicateM 2 newEmptyMVar
  dones <- replicateM 2 newEmptyMVar
  let iter jid = do
        h <- allocJobHandle ctx jid
        atomicModifyIORef' recorded (\hs -> (h : hs, ()))
        m <- resolveJobHandle ctx h
        assertEqual "admitted handle resolves" (Just jid) m
        freeJobHandle ctx h
      -- forkFinally reports under its own mask, so no kill can
      -- land between the work finishing and the report: 'done' is
      -- always filled exactly once.
      spawn jid enter done = forkFinally
        (putMVar enter () >> replicateM_ 100 (catchIter (iter jid)))
        (putMVar done)
      catchIter body = do
        r <- try body :: IO (Either SomeException ())
        case r of
          Right () -> pure ()
          Left e -> case fromException e of
            Just ThreadKilled -> pure ()
            _ -> throwIO e
  tids <- mapM (\(jid, enter, done) -> spawn jid enter done)
    (zip3 [ja, jb] entered dones)
  mapM_ takeMVar entered
  mapM_ killThread (concat (replicate 32 tids))
  results <- mapM takeMVar dones
  mapM_ checkWorker results
  hs <- readIORef recorded
  mapM_ (checkRecorded ctx ja jb) hs
  asyncCloseCtx ctx
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "close drains storm" nLive
  -- The storm never cancels jobs (handles only), so retired jobs
  -- may still be pending: cancel them explicitly before the census.
  _ <- cancelJob (acTable ctx) ja
  _ <- cancelJob (acTable ctx) jb
  (liveJobs, _, _) <- tableStats (acTable ctx)
  assertEqual "storm jobs cancel clean" 0 liveJobs
  where
    checkWorker (Right ()) = pure ()
    checkWorker (Left e) = case fromException e of
      Just ThreadKilled -> pure ()
      _ -> assertFailure ("worker failed: " ++ show e)
    checkRecorded c first second h = do
      m <- resolveJobHandle c h
      assertBool "recorded handle resolves to its own job or stale"
        (m == Just first || m == Just second || m == Nothing)

-- | Close-drain racing in-flight cancel\/resolve: four workers mimic
-- the cancel entry over four admitted handles while the owner
-- closes around them (entered rendezvous first, then no further
-- gates, so the drain genuinely overlaps in-flight worker
-- operations under any fair schedule). The no-inversion pin: the
-- registry path takes no locks and every job operation runs after
-- its resolution, so nothing here can wedge - termination under
-- the timeout guard IS the assertion, plus a zero census (no live
-- handles, no live jobs) afterwards. Workers never touch the
-- backend, so closing it mid-storm is safe for them.
caseHandleCloseRace :: IO ()
caseHandleCloseRace = do
  ctx <- mkM3Ctx
  Right j0 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right j1 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right j2 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  Right j3 <- startFixtureJob (acTable ctx) (signRequest sid1 1000000)
  handles <- mapM (allocJobHandle ctx) [j0, j1, j2, j3]
  entered <- replicateM 4 newEmptyMVar
  dones <- replicateM 4 newEmptyMVar
  let worker h enter done = forkIO $ do
        r <- try $ do
          putMVar enter ()
          replicateM_ 200 (cancelMimic ctx h)
        putMVar done (r :: Either SomeException ())
  mapM_ (\(h, enter, done) -> worker h enter done)
    (zip3 handles entered dones)
  mapM_ takeMVar entered
  asyncCloseCtx ctx
  donesOut <- mapM takeMVar dones
  mapM_ assertWorkerOk donesOut
  nLive <- asyncLiveHandles ctx
  assertZero "live_handles" "no live handles" nLive
  (liveJobs, _, _) <- tableStats (acTable ctx)
  assertZero "live_jobs" "no live jobs" liveJobs

-- | Per-context authority: a handle admitted on one context stays
-- stale on another, while staying live on its own; bogus and null
-- tokens stay stale everywhere without touching anything. Both
-- contexts admit their own first job, so both tables hold the same
-- numeric job id under distinct exact salts: each handle must
-- resolve only on its own context, and the two admitted tokens
-- must differ despite the equal job ids (equal tokens here would
-- alias one context's job onto the other).
caseHandleForeignStale :: IO ()
caseHandleForeignStale = do
  ctxA <- mkM3Ctx
  ctxB <- mkM3Ctx
  assertBool "table identities distinct"
    (asyncTableId (acTable ctxA) /= asyncTableId (acTable ctxB))
  Right jA <- startFixtureJob (acTable ctxA) (signRequest sid1 1000000)
  Right jB <- startFixtureJob (acTable ctxB) (signRequest sid1 1000000)
  assertEqual "same numeric job id" jA jB
  hA <- allocJobHandle ctxA jA
  hB <- allocJobHandle ctxB jB
  assertBool "equal job ids admit distinct tokens"
    (castStablePtrToPtr hA /= castStablePtrToPtr hB)
  mAB <- resolveJobHandle ctxB hA
  assertEqual "A-handle stale on B" Nothing mAB
  mBA <- resolveJobHandle ctxA hB
  assertEqual "B-handle stale on A" Nothing mBA
  mA <- resolveJobHandle ctxA hA
  assertEqual "own handle live on A" (Just jA) mA
  mB <- resolveJobHandle ctxB hB
  assertEqual "own handle live on B" (Just jB) mB
  let bogus = castPtrToStablePtr (wordPtrToPtr 0xDEAD) :: StablePtr JobHandle
  mBogus <- resolveJobHandle ctxA bogus
  assertEqual "bogus handle stale" Nothing mBogus
  mNull <- resolveJobHandle ctxA (castPtrToStablePtr nullPtr)
  assertEqual "null handle stale" Nothing mNull
  nA <- asyncLiveHandles ctxA
  nB <- asyncLiveHandles ctxB
  assertEqual "A owns one handle" 1 nA
  assertEqual "B owns one handle" 1 nB
  asyncCloseCtx ctxA
  asyncCloseCtx ctxB

-- | Salt stability pin: re-admitting one job on one table yields
-- the identical token (the salt is stable per table), while a
-- second table admitting the same numeric job id yields a distinct
-- token by its distinct exact salt. Same-context resolution stays
-- live after re-admission.
caseHandleSaltStable :: IO ()
caseHandleSaltStable = do
  ctxA <- mkM3Ctx
  ctxB <- mkM3Ctx
  Right jA <- startFixtureJob (acTable ctxA) (signRequest sid1 1000000)
  Right jB <- startFixtureJob (acTable ctxB) (signRequest sid1 1000000)
  assertEqual "same numeric job id" jA jB
  hA1 <- allocJobHandle ctxA jA
  freeJobHandle ctxA hA1
  hA2 <- allocJobHandle ctxA jA
  assertEqual "re-admission is token-identical"
    (castStablePtrToPtr hA1) (castStablePtrToPtr hA2)
  hB <- allocJobHandle ctxB jB
  assertBool "second context admits a distinct token"
    (castStablePtrToPtr hB /= castStablePtrToPtr hA2)
  mA <- resolveJobHandle ctxA hA2
  assertEqual "own handle live on A" (Just jA) mA
  mB <- resolveJobHandle ctxB hB
  assertEqual "own handle live on B" (Just jB) mB
  mAB <- resolveJobHandle ctxB hA2
  assertEqual "A-handle stale on B" Nothing mAB
  asyncCloseCtx ctxA
  asyncCloseCtx ctxB

-- | Exact per-table salts: distinct tables carry distinct nonzero
-- salts, each stable for its table's life.
caseTableSaltExact :: IO ()
caseTableSaltExact = do
  t1 <- newAsyncTable 8
  t2 <- newAsyncTable 8
  let s1 = asyncTableSalt t1
      s2 = asyncTableSalt t2
  assertBool "salts nonzero" (s1 /= 0 && s2 /= 0)
  assertBool "distinct tables, distinct salts" (s1 /= s2)
  assertEqual "salt stable" s1 (asyncTableSalt t1)
  many <- mapM (const (newAsyncTable 8)) [1 .. 128 :: Int]
  let salts = map asyncTableSalt many
  assertBool "128 fresh tables, all salts nonzero" (0 `notElem` salts)
  assertEqual "128 fresh tables, 128 salts" 128 (Set.size (Set.fromList salts))

-- | Salt-mint boundary: the n-th table (0-based) salts n+1, so the
-- first table salts 1 (never zero) and the last admissible index
-- salts the 32-bit maximum; past 2^32-1 tables the mint refuses
-- ('Nothing') instead of wrapping or reusing a salt.
caseTableSaltBound :: IO ()
caseTableSaltBound = do
  assertEqual "first table salts 1" (Just 1) (tableSaltFor 0)
  assertEqual "second table salts 2" (Just 2) (tableSaltFor 1)
  assertEqual "last index salts maxBound" (Just maxBound) (tableSaltFor 0xFFFFFFFE)
  assertEqual "past 2^32-1 tables refuses" Nothing (tableSaltFor 0xFFFFFFFF)
  assertEqual "far past refuses" Nothing (tableSaltFor 0x100000000)
  assertEqual "negative refuses" Nothing (tableSaltFor (-1))

-- ---------------------------------------------------------------------------
-- Attachment-claim ownership
-- ---------------------------------------------------------------------------
