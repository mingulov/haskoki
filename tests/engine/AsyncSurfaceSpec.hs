{-# LANGUAGE OverloadedStrings #-}
{- | The async surface of a Standard instance over the real backend:
which calls start a job, how a job completes, and what ends it.
-}
module AsyncSurfaceSpec (spec) where

import Control.Concurrent (MVar)
import Control.Exception (bracket, finally)
import Control.Monad (forM, forM_, replicateM, when)
import qualified Data.ByteString as BS
import Data.Either (isRight)
import Data.IORef (newIORef, readIORef, modifyIORef', writeIORef)
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust, isNothing)
import Data.Word (Word8)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( castStablePtrToPtr
  , deRefStablePtr
  )
import Foreign.Storable (peek, poke, peekByteOff, pokeByteOff)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import AsyncContexts
import AsyncFixtures
import OwnershipCounters (assertZero, counted)
import EngineVectors (sha256Abc)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (digestExport)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , completeAsync
  , detachAsync
  , pollAsync
  )
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdAsyncBinding (..)
  , StdInstance (..)
  , StdStore (..)
  , haskokiStdClose
  , haskokiStdAsyncComplete
  , haskokiStdAsyncGetId
  , haskokiStdAsyncJoin
  , haskokiStdSessionCancel
  , haskokiStdTerminateSlot
  , haskokiStdCloseAllSessions
  , haskokiStdCloseSession
  , haskokiStdDigest
  , haskokiStdDigestFinal
  , haskokiStdDigestInit
  , haskokiStdDigestKey
  , haskokiStdDigestUpdate
  , haskokiStdFindInit
  , haskokiStdGetSessionInfoWithAsync
  , haskokiStdOpenSessionWithAsync
  , openStdInstance
  , openStdInstanceWith
  , stdAcquisition
  )
import Haskoki.Model (Model (..), SessionState (..), lookupSession)
import Haskoki.Operation
  ( DigestStream (..)
  , SlotKind (..)
  , OpAuth (..)
  , activeDigest
  , commonOf
  , insertOp
  , lookupSingle
  , mkActiveDigest
  , mkSlotCommon
  , streamOf
  )
import qualified Haskoki.Outcome as O
import Haskoki.Output (maxOutputBytes)
import Haskoki.Registry (MechanismId (..), Operation (OpDigest))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Recipe.Digest (DigestRecipe (..), digestRecipeFor, digestRecipes)
import Haskoki.Runtime.Async
  ( JobFunction (..)
  , JobView (..)
  , deliveredCount
  , inspectJob
  , sessionJobs
  , isAsyncSession
  , tableStats
  , asyncTableId
  )
import Haskoki.Runtime.Detached
  ( detachSlot
  , detachToken
  , noDetachEffect
  , sameDetachCtx
  )
import Haskoki.Runtime.Storage (JobRecord (..), Store (..), StoreError (..))
import Haskoki.Runtime.Lifecycle
  ( invalidateSession
  , publish
  , sameEnv
  , snapshotModel
  )
import Haskoki.Types
  ( ReturnCode (..)
  , SlotId (..)
  , TokenId (..)
  )

spec :: MVar () -> TestTree
spec envLock = testGroup "Async surface"
  [ testCase "caseAsyncBorrowedOwnership" (counted "m3-async-engine" "caseasyncborrowedownership" (caseAsyncBorrowedOwnership envLock))
  , testCase "caseAsyncAdmissionWidths" (counted "m3-async-engine" "caseasyncadmissionwidths" (caseAsyncAdmissionWidths envLock))
  , testCase "caseAsyncPublicCompletion" (counted "m3-async-engine" "caseasyncpubliccompletion" (caseAsyncPublicCompletion envLock))
  , testCase "caseAsyncEpochSurface" (counted "m3-async-engine" "caseasyncepochsurface" (caseAsyncEpochSurface envLock))
  , testCase "caseAsyncCleanupSurface" (counted "m3-async-engine" "caseasynccleanupsurface" (caseAsyncCleanupSurface envLock))
  , testCase "close retires the session find cursor" (counted "m3-async-engine" "close-retires-the-session-find-cursor" (caseCloseRetiresFindCursor envLock))
  , testCase "a refused digest call releases its live context" (caseRefusalReleasesDigest envLock)
  ]

-- ---------------------------------------------------------------------------
-- The session contexts of an instance and Digest-only admission. These
-- cases catch private ownership, per-session tables, accidental synchronous
-- starts, and jobs orphaned when publishing their binding fails.
-- ---------------------------------------------------------------------------

caseAsyncBorrowedOwnership :: MVar () -> IO ()
caseAsyncBorrowedOwnership envLock = do
  cfg <- stdAsyncConfig envLock "borrowed-memory" False
  backend <- withStdAsync cfg $ \ctx inst -> do
    assertBool "memory retains no store" (isNothing (siStore inst))
    assertBool "memory retains no detach contexts" (Map.null (siDetach inst))
    a <- openStdAsyncSession ctx 0 True
    b <- openStdAsyncSession ctx 0 True
    ordinary <- openStdAsyncSession ctx 0 False
    assertEqual "actual distinct model session ids" [1, 2, 3] [a, b, ordinary]
    ca <- stdAsyncView inst a
    cb <- stdAsyncView inst b
    co <- stdAsyncView inst ordinary
    forM_ [(a, ca, True), (b, cb, True), (ordinary, co, False)] $ \(h, c, enabled) -> do
      assertEqual "view uses actual session" (stdSessionId h) (acSession c)
      assertBool "borrowed environment" (sameEnv (siEnv inst) (acEnv c))
      -- BackendEnv is a small data-family wrapper that GHC may rebox. Prove
      -- shared native state: feed its Standard-created resource via the view,
      -- then consume that same resource through Standard's backend.
      initStdDigest ctx h
      model <- snapshotModel (siEnv inst)
      st <- maybe (assertFailure "missing backend-proof session") pure (lookupSession model (acSession c))
      op <- maybe (assertFailure "missing backend-proof digest") pure (lookupSingle (ssOps st) SlotDigest)
      stream <- maybe (assertFailure "missing native digest resource") pure (streamOf (commonOf op))
      digestUpdate (acBackend c) (dsResource stream) "abc" >>= assertEqual "borrowed native resource" (EngineOk ())
      allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
        poke pLen 32
        haskokiStdDigestFinal ctx h pOut pLen >>= assertEqual "consume shared backend resource" rvOK
        readBytes pOut 32 >>= assertEqual "shared backend resource KAT" sha256Abc
      assertEqual "one instance table" (asyncTableId (siAsyncTable inst)) (asyncTableId (acTable c))
      assertBool "memory view cannot detach" (isNothing (acDetach c))
      isAsyncSession (siAsyncTable inst) (acSession c) >>= assertEqual "explicit async only" enabled
      alloca $ \pSlot -> alloca $ \pRO -> alloca $ \pLogin -> alloca $ \pErr -> alloca $ \pAsync -> do
        haskokiStdGetSessionInfoWithAsync ctx h pSlot pRO pLogin pErr pAsync
          >>= assertEqual "session-info ABI" rvOK
        peek pAsync >>= assertEqual "private async scalar" (if enabled then 1 else 0)
    assertBool "separate handle sets" (acLive ca /= acLive cb && acLive ca /= acLive co)
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      forM_ [a, b] $ \h -> do
        initStdDigest ctx h
        poke pLen 32
        stdDigestCall ctx h pOut pLen >>= assertEqual "memory attached start" rvPending
      liveCount ca >>= assertEqual "a owns one handle" 1
      liveCount cb >>= assertEqual "b owns one handle" 1
      va <- stdAsyncView inst a
      binding <- stdDigestBinding inst a
      detachAsync va JobDigest (sabJob binding) noDetachEffect
        >>= assertEqual "memory no-store error" (Left rvStateUnsaveable)
      haskokiStdCloseSession ctx a >>= assertEqual "close one borrowed view" rvOK
      liveCount ca >>= assertZero "live_handles" "closed view drained"
      liveCount cb >>= assertEqual "other view remains live" 1
      completeStdBorrowed inst b pOut 32
      readBytes pOut 32 >>= assertEqual "backend still usable after view close" sha256Abc
      haskokiStdCloseAllSessions ctx 0 >>= assertEqual "close all borrowed views" rvOK
    assertStdEmpty inst
    assertEqual "all views freed from registry" 0 . Map.size =<< readIORef (siAsyncViews inst)
    assertEqual "all model sessions closed" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)
    pure (siBackend inst)
  -- This uses the backend's guarded operation, never a raw freed pointer.
  randomBytes backend 1 >>= \case
    EngineFail _ -> pure ()
    EngineOk _ -> assertFailure "instance close did not shut its backend"

  sqlCfg <- stdAsyncConfig envLock "borrowed-sqlite" True
  loads <- newIORef (0 :: Int)
  closes <- newIORef (0 :: Int)
  let countedAcq = stdAcquisition { saOpenStore = \env config -> do
        result <- saOpenStore stdAcquisition env config
        pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
          { storeLoadJobs = modifyIORef' loads (+ 1) >> storeLoadJobs (stdStore ss)
          , storeClose = modifyIORef' closes (+ 1) >> storeClose (stdStore ss)
          } })) result }
  bracket (openStdInstanceWith countedAcq sqlCfg) haskokiStdClose $ \ctx -> do
    assertBool "SQLite Standard opened" (castStablePtrToPtr ctx /= nullPtr)
    inst <- deRefStablePtr ctx
    ss <- maybe (assertFailure "missing owned store") pure (siStore inst)
    dc <- maybe (assertFailure "missing home detach context") pure
      (Map.lookup (TokenId 1) (siDetach inst))
    dc2 <- maybe (assertFailure "missing second detach context") pure
      (Map.lookup (TokenId 2) (siDetach inst))
    readIORef loads >>= assertEqual "openDetached once per seated token" 2
    assertEqual "home token" (stdToken ss) (detachToken dc)
    assertEqual "home slot" (SlotId 0) (detachSlot dc)
    assertEqual "second token" (TokenId 2) (detachToken dc2)
    assertEqual "second slot" (SlotId 1) (detachSlot dc2)
    home <- openStdAsyncSession ctx 0 True
    other <- openStdAsyncSession ctx 1 True
    ch <- stdAsyncView inst home
    co <- stdAsyncView inst other
    dh <- maybe (assertFailure "home view has no detach context") pure (acDetach ch)
    assertBool "home borrows instance detach context" (sameDetachCtx dc dh)
    do2 <- maybe (assertFailure "other view has no detach context") pure (acDetach co)
    assertBool "other slot borrows its token context" (sameDetachCtx dc2 do2)
    readIORef loads >>= assertEqual "views do not reopen detach contexts" 2
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      initStdDigest ctx other
      poke pLen 32
      stdDigestCall ctx other pOut pLen >>= assertEqual "other-slot attached start" rvPending
      completeStdBorrowed inst other pOut 32
      readBytes pOut 32 >>= assertEqual "other-slot attached KAT" sha256Abc
      initStdDigest ctx other
      poke pLen 32
      stdDigestCall ctx other pOut pLen >>= assertEqual "other-slot second start" rvPending
      vo <- stdAsyncView inst other
      bindingO <- stdDigestBinding inst other
      detachAsync vo JobDigest (sabJob bindingO) noDetachEffect
        >>= assertBool "other detaches" . isRight
      storeLoadJobs (stdStore ss) >>= \case
        Left err -> assertFailure (show err)
        Right jobs -> assertBool "other detach stamped token 2"
          (any (\r -> jrToken r == TokenId 2) jobs)
      initStdDigest ctx home
      poke pLen 32
      stdDigestCall ctx home pOut pLen >>= assertEqual "home-slot start" rvPending
      vh <- stdAsyncView inst home
      binding <- stdDigestBinding inst home
      detachAsync vh JobDigest (sabJob binding) noDetachEffect
        >>= assertBool "home detaches" . isRight
      storeLoadJobs (stdStore ss) >>= \case
        Left err -> assertFailure (show err)
        Right jobs -> assertBool "detached record is in Standard's owned store" (not (null jobs))
      haskokiStdCloseAllSessions ctx 1 >>= assertEqual "close other slot" rvOK
      assertEqual "home view retained" [stdSessionId home] . Map.keys =<< readIORef (siAsyncViews inst)
    readIORef closes >>= assertEqual "borrowed close never closes store" 0
  readIORef closes >>= assertEqual "instance closes store once" 1
  withStdAsync sqlCfg $ \_ _ -> pure () -- writer lease was released

  -- Finalize must drain pending handles and free views even if retirement of
  -- the borrowed detached table throws. Keep the caller allocation alive until
  -- the owned instance has closed, and inspect only Haskell values afterwards.
  forM_ [False, True] $ \throws -> do
    finalCfg <- stdAsyncConfig envLock (if throws then "finalize-throw" else "finalize") True
    retiring <- newIORef False
    finalCloses <- newIORef (0 :: Int)
    let acquisition = stdAcquisition { saOpenStore = \env config -> do
          result <- saOpenStore stdAcquisition env config
          pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
            { storeLoadJobs = do
                failNow <- readIORef retiring
                when (throws && failNow) (ioError (userError "retirement injection"))
                storeLoadJobs (stdStore ss)
            , storeClose = modifyIORef' finalCloses (+ 1) >> storeClose (stdStore ss)
            } })) result }
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      (inst, views) <- bracket (openStdInstanceWith acquisition finalCfg)
        (\ctx -> writeIORef retiring True >> haskokiStdClose ctx) $ \ctx -> do
          assertBool "finalize fixture opened" (castStablePtrToPtr ctx /= nullPtr)
          inst <- deRefStablePtr ctx
          hs <- replicateM 2 (openStdAsyncSession ctx 0 True)
          forM_ hs $ \h -> do
            initStdDigest ctx h
            stdDigestCall ctx h pOut pLen >>= assertEqual "pending at finalize" rvPending
          views <- mapM (stdAsyncView inst) hs
          pure (inst, views)
      assertStdEmpty inst
      forM_ views $ \view -> liveCount view >>= assertZero "live_handles" "finalize frees pending handles"
      assertEqual "finalize frees every borrowed view" 0 . Map.size =<< readIORef (siAsyncViews inst)
      tableStats (siAsyncTable inst) >>= assertEqual "finalize cancels both jobs" (0, 2, 2)
      readIORef finalCloses >>= assertEqual "finalize closes writer once" 1
      randomBytes (siBackend inst) 1 >>= \case
        EngineFail _ -> pure ()
        EngineOk _ -> assertFailure "finalize left the shared backend live"
      assertCanaryBuf "finalize revokes without delivery" pOut 32
      peek pLen >>= assertEqual "finalize never retains length pointer" 32
    withStdAsync finalCfg $ \_ _ -> pure ()

  -- Fail inside openDetached after both store and backend were acquired.
  -- The injected actions live on test-local store records, not a public API.
  forM_ [False, True] $ \throws -> do
    failedCfg <- stdAsyncConfig envLock (if throws then "detach-throw" else "detach-deny") True
    storeCloses <- newIORef (0 :: Int)
    backendCloses <- newIORef (0 :: Int)
    acquiredBackend <- newIORef Nothing
    let failing = stdAcquisition
          { saOpenStore = \env config -> do
              result <- saOpenStore stdAcquisition env config
              pure $ fmap (fmap (\ss -> ss { stdStore = (stdStore ss)
                { storeLoadJobs = if throws then ioError (userError "detached allocation injection")
                    else pure (Left (StoreIO "detached allocation injection")) } })) result
          , saOpenBackend = do
              result <- saOpenBackend stdAcquisition
              case result of
                EngineOk be -> writeIORef acquiredBackend (Just be)
                EngineFail _ -> pure ()
              pure result
          , saCloseBackend = \be -> modifyIORef' backendCloses (+ 1) >> saCloseBackend stdAcquisition be
          , saCloseStore = \ss -> modifyIORef' storeCloses (+ 1) >> saCloseStore stdAcquisition ss
          }
    failed <- openStdInstanceWith failing failedCfg
    assertBool "failed detached allocation returns no instance/view" (castStablePtrToPtr failed == nullPtr)
    readIORef storeCloses >>= assertEqual "failed allocation closes writer once" 1
    readIORef backendCloses >>= assertEqual "failed allocation closes backend once" 1
    readIORef acquiredBackend >>= \case
      Nothing -> assertFailure "backend was not acquired before injection"
      Just be -> randomBytes be 1 >>= \case
        EngineFail _ -> pure ()
        EngineOk _ -> assertFailure "failed allocation leaked live backend"
    withStdAsync failedCfg $ \_ inst -> do
      assertEqual "fresh instance has no leaked views" 0 . Map.size =<< readIORef (siAsyncViews inst)
      assertEqual "fresh instance has no session admission" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)

  withStdAsync cfg $ \ctx inst -> do
    -- A bottom in the destination map throws when the new view is installed.
    -- Restore it for inspection and the enclosing instance's normal close.
    writeIORef (siAsyncViews inst) (error "view installation injection")
    alloca (\pH -> do
      poke pH 0xA5
      haskokiStdOpenSessionWithAsync ctx 0 0 1 pH >>= assertEqual "view install failure fenced" rvGeneral
      peek pH >>= assertEqual "failed view never publishes caller handle" 0xA5)
      `finally` writeIORef (siAsyncViews inst) Map.empty
    assertEqual "failed view leaves no admitted session" 0 . Map.size . mSessions =<< snapshotModel (siEnv inst)
    assertStdEmpty inst
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h -- shared backend survives failed view installation

caseAsyncAdmissionWidths :: MVar () -> IO ()
caseAsyncAdmissionWidths envLock = do
  cfg <- stdAsyncConfig envLock "admission" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    allocaBytes 3 $ \pIn -> allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pIn [97, 98, 99]
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      haskokiStdDigest ctx h pIn 3 pOut pLen >>= assertEqual "fresh full-buffer admission" rvPending
      pokeArray pIn [120, 120, 120]
      assertCanaryBuf "start does not write output" pOut 32
      peek pLen >>= assertEqual "start does not write length" 32
      binding <- stdDigestBinding inst h
      assertEqual "bound caller output" pOut (sabOutput binding)
      assertEqual "bound capacity" 32 (sabCapacity binding)
      completeStdBorrowed inst h pOut 32
      readBytes pOut 32 >>= assertEqual "input copied before caller mutation" sha256Abc
      peek pLen >>= assertEqual "length pointer never retained" 32
    haskokiStdCloseSession ctx h >>= assertEqual "retire completed worker binding" rvOK
    assertStdEmpty inst

  -- Widths come from the canonical recipe list; no adapter-local numeric table.
  -- Every recipe must execute, and width-1 must stay on the short/recall path.
  forM_ digestRecipes $ \recipe -> withStdAsync cfg $ \ctx inst -> do
    let mid = MechanismId (mustGeneratedId (drName recipe))
        width = drOutLen recipe
    assertEqual "canonical recipe lookup" (Just recipe) (digestRecipeFor mid)
    h <- openStdAsyncSession ctx 0 True
    let initRecipe = haskokiStdDigestInit ctx h (fromIntegral (unMechanismId mid)) nullPtr 0
          >>= assertEqual ("init " ++ show (drName recipe)) rvOK
    initRecipe
    allocaBytes width $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate width 0xA5)
      poke pLen (fromIntegral (width - 1))
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe short" rvShort
      peek pLen >>= assertEqual "recipe short need" (fromIntegral width)
      assertCanaryBuf "recipe short output untouched" pOut width
      assertStdEmpty inst
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe recall stays synchronous" rvOK
      expected <- readBytes pOut width
      assertStdEmpty inst
      initRecipe
      poke pLen (fromIntegral width)
      pokeArray pOut (replicate width 0xA5)
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe full start" rvPending
      binding <- stdDigestBinding inst h
      assertEqual "recipe admitted capacity" (fromIntegral width) (sabCapacity binding)
      assertCanaryBuf "recipe start output untouched" pOut width
      completeStdBorrowed inst h pOut width
      readBytes pOut width >>= assertEqual "async agrees with real synchronous digest" expected

  forM_ [32, maxOutputBytes, maxOutputBytes + 1, maxBound] $ \cap ->
    withStdAsync cfg $ \ctx inst -> do
      h <- openStdAsyncSession ctx 0 True
      initStdDigest ctx h
      allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
        -- Capacity metadata only: no huge allocation and no completion write.
        poke pLen (CULong cap)
        stdDigestCall ctx h pOut pLen >>= assertEqual "bounded capacity starts" rvPending
        binding <- stdDigestBinding inst h
        assertEqual "effective capacity" (min cap 16777216) (sabCapacity binding)
        peek pLen >>= assertEqual "capacity word unchanged" (CULong cap)
        haskokiStdCloseSession ctx h >>= assertEqual "cancel metadata-only start" rvOK
      assertStdEmpty inst

  forM_ [Nothing, Just 0, Just 31] $ \capacity -> withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen (maybe 0xA5 id capacity)
      stdDigestCall ctx h (maybe nullPtr (const pOut) capacity) pLen
        >>= assertEqual "query/zero/short dialogue" (maybe rvOK (const rvShort) capacity)
      peek pLen >>= assertEqual "SHA-256 need" 32
      assertCanaryBuf "query/short canary" pOut 32
      tableStats (siAsyncTable inst) >>= assertEqual "query/short allocate no ids" (0, 0, 0)
      assertStdEmpty inst
      stdDigestCall ctx h pOut pLen >>= assertEqual "staged recall synchronous" rvOK
      readBytes pOut 32 >>= assertEqual "staged KAT" sha256Abc
      tableStats (siAsyncTable inst) >>= assertEqual "recall allocates no ids" (0, 0, 0)
      assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    initStdDigest ctx h
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "ordinary synchronous digest" rvOK
      readBytes pOut 32 >>= assertEqual "ordinary KAT" sha256Abc
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    -- A real planner refusal after multipart input must not become a job.
    BS.useAsCStringLen "a" $ \(p, n) ->
      haskokiStdDigestUpdate ctx h (castPtr p) (fromIntegral n) >>= assertEqual "multipart feed" rvOK
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "planner refusal preserved" (CULong 0x90)
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    m <- snapshotModel (siEnv inst)
    st <- maybe (assertFailure "missing session") pure (lookupSession m (stdSessionId h))
    let absent = MechanismId 0xFFFFFFFF
        ops = insertOp (mkActiveDigest (mkSlotCommon absent OpDigest Nothing BS.empty AuthNone)) (ssOps st)
    assertEqual "injected recipe is absent" Nothing (digestRecipeFor absent)
    publish (siEnv inst) (O.StateDelta [O.DeltaSetSessionOps (stdSessionId h) ops])
      >>= assertEqual "install recipe-miss fixture" (Right ())
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "recipe miss uses synchronous unsupported effect" (CULong 0x70)
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    first <- openStdAsyncSession ctx 0 True
    middle <- replicateM 7 (openStdAsyncSession ctx 0 True)
    ninth <- openStdAsyncSession ctx 0 True
    let sessions = first : middle ++ [ninth]
    forM_ sessions (initStdDigest ctx)
    allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      forM_ (take 8 sessions) $ \h -> do
        poke pLen 32
        stdDigestCall ctx h pOut pLen >>= assertEqual "first eight starts" rvPending
      tableStats (siAsyncTable inst) >>= assertEqual "shared table capacity eight" (8, 0, 8)
      assertEqual "eight exact bindings" 8 . Map.size =<< readIORef (siAsyncBindings inst)
      live <- forM sessions $ \h -> stdAsyncView inst h >>= liveCount
      assertEqual "separate live-handle sets" (replicate 8 1 ++ [0]) live
      poke pLen 32
      stdDigestCall ctx ninth pOut pLen >>= assertEqual "ninth start refused" rvHostMem
      tableStats (siAsyncTable inst) >>= assertEqual "refusal allocates nothing" (8, 0, 8)
      assertEqual "refusal leaves eight bindings" 8 . Map.size =<< readIORef (siAsyncBindings inst)
      haskokiStdCloseSession ctx first >>= assertEqual "close cancels one job" rvOK
      stdDigestCall ctx ninth pOut pLen >>= assertEqual "retry after cancellation" rvPending
      tableStats (siAsyncTable inst) >>= assertEqual "capacity reused" (8, 1, 9)
      haskokiStdCloseAllSessions ctx 0 >>= assertEqual "drain full table" rvOK
    assertStdEmpty inst

  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 True
    initStdDigest ctx h
    writeIORef (siAsyncBindings inst) (error "binding installation injection")
    (allocaBytes 32 $ \pOut -> alloca $ \pLen -> do
      pokeArray pOut (replicate 32 0xA5)
      poke pLen 32
      stdDigestCall ctx h pOut pLen >>= assertEqual "binding failure fenced" rvGeneral
      assertCanaryBuf "failed binding never writes output" pOut 32
      peek pLen >>= assertEqual "failed binding never writes length" 32)
      `finally` writeIORef (siAsyncBindings inst) Map.empty
    tableStats (siAsyncTable inst) >>= assertEqual "allocated job canceled before unwind" (0, 1, 1)
    assertStdEmpty inst

-- Public completion transactions. All ordering is logical; no scheduler sleeps.
caseAsyncPublicCompletion :: MVar () -> IO ()
caseAsyncPublicCompletion envLock = do
  cfg <- stdAsyncConfig envLock "public-complete" False
  -- Every byte starts canary; independently try all-canary, null/zero, and
  -- a different valid allocation as the incoming (ignored) destination.
  forM_ [0 :: Int, 1, 2] $ \shape -> withStdAsync cfg $ \ctx inst ->
    allocaBytes 64 $ \bound -> allocaBytes 64 $ \other -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 64 0xa5)
      pokeArray other (replicate 64 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      when (shape == 1) $ do
        pokeByteOff result 8 (nullPtr :: Ptr Word8)
        pokeByteOff result 16 (0 :: CULong)
      when (shape == 2) $ do
        pokeByteOff result 8 other
        pokeByteOff result 16 (64 :: CULong)
      before <- peekArray 40 (castPtr result :: Ptr Word8)
      startPublicDigest ctx h bound 64
      c <- stdAsyncView inst h
      binding <- stdDigestBinding inst h
      alloca $ \pId -> do
        poke pId 0xa5a5a5a5a5a5a5a5
        expectAsync "public no-store" CKR_STATE_UNSAVEABLE (haskokiStdAsyncGetId ctx h name pId)
        peek pId >>= assertEqual "worker refusal zeros scalar" 0
        liveCount c >>= assertEqual "no-store keeps job" 1
      expectAsync "first Complete" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "all 40 pending bytes" before
      assertCanaryBuf "pending bound allocation" bound 64
      expectAsync "second Complete" CKR_OK (haskokiStdAsyncComplete ctx h name result)
      readBytes bound 32 >>= assertEqual "public SHA-256 abc" sha256Abc
      assertCanaryBuf "only result extent written" (bound `plusPtr` 32) 32
      assertCanaryBuf "incoming destination never used" other 64
      peekByteOff result 8 >>= assertEqual "public bound pointer" bound
      forM_ [(0, 0), (16, 32), (24, 0), (32, 0)] $ \(offset, value) ->
        readField result offset >>= assertEqual "public version/length/objects" value
      assertNoBinding inst h
      liveCount c >>= assertZero "live_handles" "private handle freed"
      deliveredCount (siAsyncTable inst) >>= assertEqual "delivered once" 1
      after <- peekArray 40 (castPtr result :: Ptr Word8)
      expectAsync "repeat Complete" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx h name result)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "repeat preserves struct" after
      view <- stdAsyncView inst h
      expectAsync "ended job" CKR_ARGUMENTS_BAD (pollAsync view JobDigest (sabJob binding))

  -- Both worker-owned release and a terminal refusal with a still-live handle.
  forM_ [False, True] $ \liveError -> withStdAsync cfg $ \ctx inst ->
    allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      c <- stdAsyncView inst h
      let sid = stdSessionId h
      if liveError
        -- File the digest job under the sign selector: the job refuses
        -- the wrong function while it is live.
        then modifyIORef' (siAsyncBindings inst) $
          Map.mapKeys (\_ -> (sid, JobSign)) . Map.map (\b -> b { sabFunction = JobSign })
        else do
          invalidateSession (siEnv inst) (stdSessionId h)
          expectAsync "countdown before stale drive" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      expectAsync "terminal worker refusal" (if liveError then CKR_ARGUMENTS_BAD else CKR_GENERAL_ERROR) $
        withAsyncName (if liveError then "C_Sign" else "C_Digest") $ \selector ->
          haskokiStdAsyncComplete ctx h selector result
      peekByteOff result 8 >>= assertEqual "error returns bound address" bound
      forM_ [0, 16, 24, 32] $ \offset ->
        readField result offset >>= assertEqual "error leaves other fields" 0xa5a5a5a5a5a5a5a5
      assertCanaryBuf "error payload unchanged" bound 32
      liveCount c >>= assertZero "live_handles" "error reconciles/cancels handle"
      assertEqual "no binding left" 0 . Map.size =<< readIORef (siAsyncBindings inst)
      tableStats (siAsyncTable inst) >>= assertEqual "error tombstone" (0, 1, 1)

  -- Deliberately corrupt only the adapter's private sink capacity. Ordinary
  -- admitted widths above must never reach this defensive short branch.
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      modifyIORef' (siAsyncBindings inst) (Map.adjust (\b -> b { sabCapacity = 31 }) (stdSessionId h, JobDigest))
      expectAsync "short fixture first poll" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      expectAsync "private sink short" CKR_BUFFER_TOO_SMALL (haskokiStdAsyncComplete ctx h name result)
      peekByteOff result 8 >>= assertEqual "short pointer" bound
      readField result 16 >>= assertEqual "short need" 32
      forM_ [0, 24, 32] $ \offset ->
        readField result offset >>= assertEqual "short leaves unrelated fields" 0xa5a5a5a5a5a5a5a5
      assertCanaryBuf "short payload" bound 32
      stdDigestBinding inst h >>= assertEqual "no capacity enlargement" 31 . sabCapacity
      c <- stdAsyncView inst h
      liveCount c >>= assertEqual "short retains handle" 1
      deliveredCount (siAsyncTable inst) >>= assertEqual "short not delivered" 0

caseAsyncEpochSurface :: MVar () -> IO ()
caseAsyncEpochSurface envLock = do
  cfg <- stdAsyncConfig envLock "epochs" False
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    withAsyncName "C_Digest" $ \name -> withAsyncName "C_Sign" $ \signName ->
     withAsyncName "C_GenerateKey" $ \genName -> do
      h <- openStdAsyncSession ctx 0 True
      free <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      ids <- sessionJobs (siAsyncTable inst) (stdSessionId h)
      jid <- case ids of [j] -> pure j; _ -> assertFailure "expected fresh single job"
      let epoch n ticks = inspectJob (siAsyncTable inst) jid >>= assertEqual "epoch/ticks" (Just (JobView n ticks))
      epoch 0 (Just 2)
      tableStats (siAsyncTable inst) >>= assertEqual "initial table" (1, 0, 1)
      alloca $ \pId -> do
        poke pId 0xa5a5a5a5a5a5a5a5
        forM_ [(h, signName), (h, genName), (free, name)] $ \(s, selector) -> do
          expectAsync "different exact binding Complete" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx s selector result)
          expectAsync "different exact binding GetID" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncGetId ctx s selector pId)
        peek pId >>= assertEqual "missing binding id sentinel" 0xa5a5a5a5a5a5a5a5
      epoch 0 (Just 2)
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "refusals preserve whole struct" (replicate 40 0xa5)
      expectAsync "public countdown" CKR_PENDING (haskokiStdAsyncComplete ctx h name result)
      epoch 0 (Just 1)
      view <- stdAsyncView inst h
      binding <- stdDigestBinding inst h
      expectAsync "private ready barrier" CKR_OK (pollAsync view JobDigest (sabJob binding))
      epoch 1 Nothing
      -- Preserve the original proof API's query/short dialogues and pin their
      -- state effects without rewriting the retained private tests.
      forM_ [(nullPtr, 0, JobDigest, CKR_OK), (bound, 31, JobDigest, CKR_BUFFER_TOO_SMALL),
             (bound, 32, JobSign, CKR_ARGUMENTS_BAD)] $ \(out, cap, fn, code) -> do
        pokeByteOff result 8 out
        pokeByteOff result 16 (cap :: CULong)
        expectAsync "private refusal/query" code (completeAsync view fn (sabJob binding) result)
        epoch 1 Nothing
        deliveredCount (siAsyncTable inst) >>= assertEqual "refusal delivery count" 0
        assertCanaryBuf "private refusal bytes" bound 32
      expectAsync "public delivery" CKR_OK (haskokiStdAsyncComplete ctx h name result)
      epoch 2 Nothing
      deliveredCount (siAsyncTable inst) >>= assertEqual "one delivery" 1
      tableStats (siAsyncTable inst) >>= assertEqual "delivered tombstone" (0, 1, 1)
      readBytes bound 32 >>= assertEqual "epoch fixture KAT" sha256Abc
      expectAsync "cancel after delivery" CKR_OK (haskokiStdSessionCancel ctx h 0x7f40)
      epoch 2 Nothing
      readBytes bound 32 >>= assertEqual "cancel cannot undo delivery" sha256Abc
      deliveredCount (siAsyncTable inst) >>= assertEqual "cancel cannot deliver twice" 1
      expectAsync "no-store Join independent of bindings" CKR_GENERAL_ERROR (haskokiStdAsyncJoin ctx free name 1 bound 32)

caseAsyncCleanupSurface :: MVar () -> IO ()
caseAsyncCleanupSurface envLock = do
  cfg <- stdAsyncConfig envLock "cleanup" False
  withStdAsync cfg $ \ctx inst -> allocaBytes 32 $ \bound -> allocaBytes 40 $ \result ->
    alloca $ \pLen -> withAsyncName "C_Digest" $ \name -> do
      h <- openStdAsyncSession ctx 0 True
      pokeArray bound (replicate 32 0xa5)
      pokeArray (castPtr result) (replicate 40 (0xa5 :: Word8))
      startPublicDigest ctx h bound 32
      binding <- stdDigestBinding inst h
      poke pLen 32
      forM_
        [ stdDigestCall ctx h bound pLen
        , stdDigestCall ctx h nullPtr pLen
        , haskokiStdDigestInit ctx h 0x250 nullPtr 0
        , haskokiStdDigestUpdate ctx h nullPtr 0
        , haskokiStdDigestFinal ctx h bound pLen
        , haskokiStdDigestFinal ctx h nullPtr pLen
        ] $ expectAsync "occupied Digest slot" CKR_OPERATION_ACTIVE
      after <- stdDigestBinding inst h
      assertBool "occupied calls preserve the exact job" (sabJob binding == sabJob after)
      tableStats (siAsyncTable inst) >>= assertEqual "no replacement" (1, 0, 1)
      -- The existing planner is lenient on unknown mask bits, treating them
      -- as unselected. Preserve that policy and pin that these invalid-only
      -- masks, unrelated selectors, and invalid sessions do not retire jobs.
      forM_ [0, 0x100000000, 0x800, 0x40, 1, 0x80000000] $ \flags ->
        expectAsync "unselected cancel" CKR_OK (haskokiStdSessionCancel ctx h flags)
      expectAsync "invalid cancel session" CKR_SESSION_HANDLE_INVALID (haskokiStdSessionCancel ctx 999999 0)
      tableStats (siAsyncTable inst) >>= assertEqual "unselected masks preserve job" (1, 0, 1)
      ids <- sessionJobs (siAsyncTable inst) (stdSessionId h)
      jid <- case ids of [j] -> pure j; _ -> assertFailure "expected one pending job"
      expectAsync "selected Digest cancel" CKR_OK (haskokiStdSessionCancel ctx h 0x400)
      inspectJob (siAsyncTable inst) jid >>= assertEqual "pending cancel epoch 0 to 1" (Just (JobView 1 Nothing))
      assertStdEmpty inst
      expectAsync "cancel wins" CKR_OPERATION_NOT_INITIALIZED (haskokiStdAsyncComplete ctx h name result)
      assertCanaryBuf "cancel writes no bytes" bound 32
      peekArray 40 (castPtr result :: Ptr Word8) >>= assertEqual "cancel-first result untouched" (replicate 40 0xa5)
      forM_ [0 :: Int, 1, 2, 3] $ \mode -> do
        startPublicDigest ctx h bound 32
        case mode of
          0 -> expectAsync "cancel-all" CKR_OK (haskokiStdSessionCancel ctx h 0x7f40)
          1 -> expectAsync "classic bad input" CKR_ARGUMENTS_BAD (haskokiStdDigest ctx h nullPtr 1 bound pLen)
          2 -> expectAsync "classic bad length output" CKR_ARGUMENTS_BAD (stdDigestCall ctx h bound nullPtr)
          _ -> expectAsync "C refusal termination hook" CKR_OK (haskokiStdTerminateSlot ctx h 0)
        assertStdEmpty inst
        expectAsync "terminated operation" CKR_OPERATION_NOT_INITIALIZED (haskokiStdDigestFinal ctx h bound pLen)
        assertCanaryBuf "termination writes nothing" bound 32

  -- Close selection and finalization across sessions and slots.
  allocaBytes 32 $ \bound -> do
    pokeArray bound (replicate 32 0xa5)
    (inst, remaining) <- bracket (openStdInstance cfg) haskokiStdClose $ \ctx -> do
      inst <- deRefStablePtr ctx
      a <- openStdAsyncSession ctx 0 True
      b <- openStdAsyncSession ctx 0 True
      c <- openStdAsyncSession ctx 1 True
      forM_ [a,b,c] $ \h -> startPublicDigest ctx h bound 32
      views <- mapM (stdAsyncView inst) [a,b,c]
      expectAsync "close one" CKR_OK (haskokiStdCloseSession ctx a)
      mapM liveCount views >>= assertEqual "close only its session" [0,1,1]
      expectAsync "close slot zero" CKR_OK (haskokiStdCloseAllSessions ctx 0)
      mapM liveCount views >>= assertEqual "close only its slot" [0,0,1]
      assertEqual "other-slot binding remains" [(stdSessionId c, JobDigest)] . Map.keys =<< readIORef (siAsyncBindings inst)
      pure (inst, views)
    mapM liveCount remaining >>= assertEqual "finalize cancels remaining attachments" [0,0,0]
    assertStdEmpty inst
    tableStats (siAsyncTable inst) >>= assertEqual "three canceled tombstones" (0,3,3)
    assertCanaryBuf "close/finalize writes nothing" bound 32

-- | CloseSession retires the session's find cursor: after FindInit
-- the session id keys siFind, and after close it no longer does.
-- A fresh session id could never collide anyway (ids only
-- increase), so only this map lookup proves the retirement - the
-- consumer's fresh-session leg merely shows a new id starts
-- cursorless.
caseCloseRetiresFindCursor :: MVar () -> IO ()
caseCloseRetiresFindCursor envLock = do
  cfg <- stdAsyncConfig envLock "close-retires-cursor" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    let sid = stdSessionId h
    BS.useAsCStringLen (BS.replicate 8 0) $ \(frame, n) ->
      haskokiStdFindInit ctx h (castPtr frame) (fromIntegral n)
        >>= assertEqual "find cursor opens" rvOK
    before <- readIORef (siFind inst)
    assertBool "cursor present before close" (Map.member sid before)
    haskokiStdCloseSession ctx h >>= assertEqual "close ok" rvOK
    after <- readIORef (siFind inst)
    assertEqual "close retires the cursor" Nothing (Map.lookup sid after)

-- | Every refusal that ends a digest, wherever it is decided, frees the
-- backend context with it.
caseRefusalReleasesDigest :: MVar () -> IO ()
caseRefusalReleasesDigest envLock = do
  cfg <- stdAsyncConfig envLock "refused-digest-release" False
  withStdAsync cfg $ \ctx inst -> do
    h <- openStdAsyncSession ctx 0 False
    let live = do
          m <- snapshotModel (siEnv inst)
          st <- maybe (assertFailure "missing session") pure
            (lookupSession m (stdSessionId h))
          maybe (assertFailure "no live stream") (pure . dsResource)
            (lookupSingle (ssOps st) SlotDigest >>= activeDigest >>= streamOf)
        refusal label call = do
          initStdDigest ctx h
          rid <- live
          before <- digestExport (siBackend inst) rid
          assertBool (label ++ ": context live") (isJust before)
          rv <- call
          assertBool (label ++ ": refused") (rv /= rvOK)
          after <- digestExport (siBackend inst) rid
          assertEqual (label ++ ": context released") Nothing after
    refusal "C guard" (haskokiStdTerminateSlot ctx h 0 >> pure (CULong 7))
    refusal "null data" (haskokiStdDigestUpdate ctx h nullPtr 5)
    refusal "bad key" (haskokiStdDigestKey ctx h 0x7777)
