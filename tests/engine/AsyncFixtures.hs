{-# LANGUAGE OverloadedStrings #-}
-- | Shared fixtures of the async specs: a CK_ASYNC_DATA struct over
-- canary bytes, return codes, and instances with an async session.
module AsyncFixtures where

import Control.Concurrent (MVar, takeMVar)
import Control.Exception (bracket)
import Control.Monad (forM_, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (readIORef)
import qualified Data.Map.Strict as Map
import Data.Maybe (isNothing)
import Data.Word (Word64, Word8)
import EnvLock (withEnvLock)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( StablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  )
import Foreign.Storable (peek, poke, peekByteOff, pokeByteOff)
import System.Directory (createDirectoryIfMissing, removePathForcibly)
import System.Timeout (timeout)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import AsyncContexts
import OwnershipCounters (assertZero)
import Haskoki.FFI.Guards (rvOf)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , completeAsync
  , pollAsync
  )
import Haskoki.FFI.Standard
  ( StdAsyncBinding (..)
  , StdInstance (..)
  , haskokiStdClose
  , haskokiStdDigest
  , haskokiStdDigestInit
  , haskokiStdOpenSession
  , haskokiStdOpenSessionWithAsync
  , lookupStdAsyncBinding
  , openStdInstance
  )
import Haskoki.Runtime.Async
  ( JobFunction (..)
  , tableStats
  )
import Haskoki.Runtime.Config (Config, resolveFrom)
import Haskoki.Types
  ( ReturnCode (..)
  , SessionId (..)
  )

-- Pinned CK_RV values.
rvOK, rvBad, rvShort, rvPending, rvHostMem, rvGeneral, rvActive, rvStateUnsaveable :: CULong
rvOK = CULong 0x0
rvGeneral = CULong 0x05
rvStateUnsaveable = CULong 0x180
rvBad = CULong 0x07
rvHostMem = CULong 0x02
rvShort = CULong 0x150
rvPending = CULong 0x204
rvActive = CULong 0x90

-- CK_ASYNC_DATA field offsets, pinned by tests/c/layout_320.c.
offVersion, offValueLen, offObject, offObject2 :: Int
offVersion = 0
offValueLen = 16
offObject = 24
offObject2 = 32

offValue :: Int
offValue = 8

structSize :: Int
structSize = 40

-- | No-wedge join for race workers: a lock inversion would hang the
-- take, so the 10s backstop fails loudly instead of wedging the suite.
joinBounded :: String -> MVar a -> IO a
joinBounded name mv = do
  r <- timeout 10000000 (takeMVar mv)
  case r of
    Nothing -> assertFailure ("wedged (>10s): " ++ name)
    Just v -> pure v

-- | A canary CK_ASYNC_DATA struct over a canary value buffer.
withStruct :: Int -> ((Ptr AsyncData, Ptr Word8) -> IO a) -> IO a
withStruct cap action =
  allocaBytes structSize $ \(pS :: Ptr AsyncData) ->
    allocaBytes cap $ \(pV :: Ptr Word8) -> do
      pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
      pokeArray pV (replicate cap (0xA5 :: Word8))
      pokeByteOff (castPtr pS :: Ptr Word8) offValue pV
      poke (castPtr pS `plusPtr` offValueLen :: Ptr CULong) (CULong (fromIntegral cap))
      action (pS, pV)

readField :: Ptr AsyncData -> Int -> IO CULong
readField pS off = peekByteOff pS off

readBytes :: Ptr Word8 -> Int -> IO ByteString
readBytes pV n = BS.packCStringLen (castPtr pV, n)

assertCanaryStruct :: String -> Ptr AsyncData -> IO ()
assertCanaryStruct msg pS = do
  raw <- peekArray structSize (castPtr pS :: Ptr Word8)
  -- The pValue (8..16) and ulValue (16..24) fields were set up by
  -- withStruct; mask them out, then everything else must be canary.
  let masked = take offValue raw ++ replicate 8 0xA5 ++ drop (offValue + 8) raw
      wipeLen = take offValueLen masked ++ replicate 8 0xA5 ++ drop (offValueLen + 8) masked
  assertEqual msg (replicate structSize 0xA5) wipeLen

assertCanaryBuf :: String -> Ptr Word8 -> Int -> IO ()
assertCanaryBuf msg pV n = do
  raw <- peekArray n pV
  assertEqual msg (replicate n 0xA5) raw

stdAsyncConfig :: MVar () -> String -> Bool -> IO Config
stdAsyncConfig envLock tag sqlite = withEnvLock envLock $ do
  let dir = "dist-release-evidence/async-routing/task-3/fixtures"
      path = dir ++ "/" ++ tag ++ ".toml"
  createDirectoryIfMissing True dir
  -- A store left by an earlier run may carry an older schema, which
  -- the open now refuses: each configuration starts from a fresh file.
  when sqlite $ mapM_ (\suffix -> removePathForcibly (dir ++ "/" ++ tag ++ ".db" ++ suffix)) ["", "-journal"]
  writeFile path $ unlines $
    [ "schema_version = 1"
    , "[tokens]"
    , "labels = [\"haskoki-demo\", \"other-token\"]"
    , "so_pins = [\"5678\", \"6789\"]"
    , "user_pins = [\"1234\", \"2345\"]"
    ] ++ if sqlite then
      [ "[storage]"
      , "kind = \"sqlite\""
      , "path = \"" ++ tag ++ ".db\""
      ] else []
  resolved <- resolveFrom (Just path) Nothing
  either (assertFailure . show) pure resolved

withStdAsync :: Config -> (StablePtr StdInstance -> StdInstance -> IO a) -> IO a
withStdAsync cfg action = bracket (openStdInstance cfg) haskokiStdClose $ \ctx -> do
  assertBool "Standard opened" (castStablePtrToPtr ctx /= nullPtr)
  deRefStablePtr ctx >>= action ctx

openStdAsyncSession :: StablePtr StdInstance -> CULong -> Bool -> IO CULong
openStdAsyncSession ctx slot async = alloca $ \pH -> do
  poke pH 0xA5
  rv <- if async then haskokiStdOpenSessionWithAsync ctx slot 0 1 pH
        else haskokiStdOpenSession ctx slot 0 pH
  assertEqual "open Standard session" rvOK rv
  peek pH

stdSessionId :: CULong -> SessionId
stdSessionId (CULong h) = SessionId (fromIntegral h)

stdAsyncView :: StdInstance -> CULong -> IO AsyncCtx
stdAsyncView inst h = do
  views <- readIORef (siAsyncViews inst)
  maybe (assertFailure "missing view") pure (Map.lookup (stdSessionId h) views)

stdDigestBinding :: StdInstance -> CULong -> IO StdAsyncBinding
stdDigestBinding inst h = do
  bindings <- readIORef (siAsyncBindings inst)
  maybe (assertFailure "missing Digest binding") pure $
    lookupStdAsyncBinding (stdSessionId h) JobDigest bindings

assertStdEmpty :: StdInstance -> IO ()
assertStdEmpty inst = do
  (live, _, _) <- tableStats (siAsyncTable inst)
  assertZero "live_jobs" "zero live jobs" live
  assertEqual "zero bindings" 0 . Map.size =<< readIORef (siAsyncBindings inst)
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.elems views) $ \view ->
    liveCount view >>= assertZero "live_handles" "zero live jobs of a view"

stdDigestCall :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
stdDigestCall ctx h pOut pLen = BS.useAsCStringLen "abc" $ \(pIn, nIn) ->
  haskokiStdDigest ctx h (castPtr pIn) (fromIntegral nIn) pOut pLen

initStdDigest :: StablePtr StdInstance -> CULong -> IO ()
initStdDigest ctx h =
  haskokiStdDigestInit ctx h 0x250 nullPtr 0 >>= assertEqual "SHA-256 init" rvOK

-- | Drive the session's digest job and complete it into the buffer.
completeStdBorrowed :: StdInstance -> CULong -> Ptr Word8 -> Int -> IO ()
completeStdBorrowed inst h pOut width = do
  view <- stdAsyncView inst h
  binding <- stdDigestBinding inst h
  assertEqual "binding function" JobDigest (sabFunction binding)
  pollAsync view JobDigest (sabJob binding) >>= assertEqual "first logical poll" rvPending
  pollAsync view JobDigest (sabJob binding) >>= assertEqual "second logical poll" rvOK
  allocaBytes structSize $ \pS -> do
    pokeArray (castPtr pS) (replicate structSize (0xA5 :: Word8))
    pokeByteOff pS offValue pOut
    pokeByteOff pS offValueLen (CULong (fromIntegral width))
    completeAsync view JobDigest (sabJob binding) pS >>= assertEqual "worker delivery" rvOK
    readField pS offValueLen >>= assertEqual "recipe output width" (fromIntegral width)
  liveCount view >>= assertZero "live_handles" "worker released handle"

withAsyncName :: ByteString -> (Ptr Word8 -> IO a) -> IO a
withAsyncName name action = BS.useAsCString name (action . castPtr)

expectAsync :: String -> ReturnCode -> IO CULong -> IO ()
expectAsync label code action = action >>= assertEqual (label ++ ": " ++ show code) (rvOf code)

startPublicDigest :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Word64 -> IO ()
startPublicDigest ctx h pOut cap = do
  initStdDigest ctx h
  alloca $ \pLen -> do
    poke pLen (CULong cap)
    expectAsync "admit" CKR_PENDING (stdDigestCall ctx h pOut pLen)
    peek pLen >>= assertEqual "submission length preserved" (CULong cap)

assertNoBinding :: StdInstance -> CULong -> IO ()
assertNoBinding inst h = do
  bindings <- readIORef (siAsyncBindings inst)
  assertBool "no binding or old output address" (isNothing (lookupStdAsyncBinding (stdSessionId h) JobDigest bindings))

