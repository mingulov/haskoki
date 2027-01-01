-- Durable per-key AEAD counters: tier-2 findings #1-#4 as tests.
module IvCounterSpec (spec) where

import Control.Exception (bracket)
import Control.Monad (replicateM)
import qualified Data.ByteString as BS
import Data.IORef (atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isPrefixOf)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import System.Directory (getTemporaryDirectory, removeFile)
import System.IO (hClose, openTempFile)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.Engine.Backend (BackendEnv, CryptoBackend (..), EngineResult (..))
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.FFI.MessageParams (CounterUse (..), NoIv (..))
import Haskoki.FFI.Notify (invokeNativeNotify)
import Haskoki.FFI.Standard
  ( StdInstance (..)
  , StdStore (..)
  , homeTokenId
  , reserveIvCounter
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async (newAsyncTable)
import Haskoki.Runtime.Lifecycle (defaultInitArgs, initialize, newEnv)
import Haskoki.Runtime.SlotEvents (newSlotEvents)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , emptyDelta
  )
import Memory (newMemoryWorld, openMemoryStore)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStore)
import Haskoki.Types (Outcome (..))

spec :: TestTree
spec = testGroup "IV counters"
  [ testCase "xor basis is first-use-wins per key" caseXorBasisEnforced
  , testCase "zero-basis xor shares the plain map" caseZeroXorSharesPlain
  , testCase "counter layout pins across operations" caseLayoutPinned
  , testCase "live operations skip the generator check" caseLiveOpSkipsGen
  , testCase "development rows refuse" caseLegacyRowsMigrate
  , testCase "protected stores refuse counters" caseProtectedRefuses
  , testCase "counter reservations are durable" caseReserveDurable
  , testCase "restart continues a short counter" caseRestartContinues
  , testCase "failed begin still ends the write turn" caseBeginReleases
  ]

otherUse, unreadable :: Either NoIv (Word64, Integer)
otherUse = Left IvOtherUse
unreadable = cannotKeep "its record is not readable"

cannotKeep :: String -> Either NoIv (Word64, Integer)
cannotKeep = Left . IvUnavailable . ("the IV counter cannot be kept: " ++)

-- | A live instance with the given store (a memory store in most of
-- these tests; the reservation path is backend-agnostic).
openCounterInstance :: Maybe Store -> IO StdInstance
openCounterInstance mStore = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeErr code -> fail ("counter init failed: " ++ show code)
    OutcomeOk () -> pure ()
  eBe <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  be <- case eBe of
    EngineFail err -> fail ("counter backend failed: " ++ show err)
    EngineOk b -> pure b
  cursors <- newIORef Map.empty
  table <- newAsyncTable 8
  views <- newIORef Map.empty
  bindings <- newIORef Map.empty
  detached <- newIORef Map.empty
  notify <- newIORef Map.empty
  hub <- newSlotEvents [] >>= either (fail . show) pure
  serving <- newIORef Map.empty
  dirty <- newIORef []
  usdtRetain <- newIORef Map.empty
  ivCounters <- newIORef Map.empty
  let mStd = (\s -> StdStore s homeTokenId Map.empty) <$> mStore
  pure (StdInstance env be cursors mStd Map.empty Map.empty
    serving dirty hub (closeBackend be) table Map.empty views bindings
    detached notify invokeNativeNotify Nothing usdtRetain mempty Nothing ivCounters)

-- | Round 2 finding #1: numbering maps never mix. Plain 0, 1, 2
-- followed by a basis-2 XOR would take 2 ^ 3 = 1, the second IV
-- again, so the switch refuses; the generator pins, while the basis
-- stays first-use-wins (callers reuse the buffer).
caseXorBasisEnforced :: IO ()
caseXorBasisEnforced = do
  world <- newMemoryWorld
  store <- openMemoryStore world >>= either (fail . show) pure
  inst <- openCounterInstance (Just store)
  let fp = BS.replicate 32 0x41
      res = reserveIvCounter inst fp False
  first <- res (CounterXor 0xa5) (Just 32)
  assertEqual "first use wins" (Right (0, 0xa5)) first
  second <- res (CounterXor 0xde) (Just 32)
  assertEqual "later buffer ignored" (Right (1, 0xa5)) second
  mixed <- res CounterPlain (Just 32)
  assertEqual "plain after xor refuses" otherUse mixed
  again <- res (CounterXor 0xa5) (Just 32)
  assertEqual "same generator continues" (Right (2, 0xa5)) again

-- | Round 2 finding #1, the sharing half: a zero XOR basis counts
-- the plain map, so zeroed buffers share it; a nonzero basis after
-- plain use refuses.
caseZeroXorSharesPlain :: IO ()
caseZeroXorSharesPlain = do
  inst <- openCounterInstance Nothing
  let fp = BS.replicate 32 0x45
      res = reserveIvCounter inst fp False
  r0 <- res CounterPlain (Just 32)
  r1 <- res (CounterXor 0) (Just 32)
  r2 <- res CounterPlain (Just 32)
  assertEqual "zero xor shares the map"
    [Right (0, 0), Right (1, 0), Right (2, 0)] [r0, r1, r2]
  bad <- res (CounterXor 5) (Just 32)
  assertEqual "nonzero xor after plain refuses" otherUse bad

-- | Round 2 finding #2: the fixed-bits layout subscribes on first
-- use and pins across operations; an operation that already holds
-- IV state skips the key check (the planner owns within-operation
-- consistency).
caseLayoutPinned :: IO ()
caseLayoutPinned = do
  inst <- openCounterInstance Nothing
  let fp = BS.replicate 32 0x46
      res = reserveIvCounter inst fp False
  r0 <- res CounterPlain (Just 32)
  assertEqual "first layout subscribes" (Right (0, 0)) r0
  bad <- res CounterPlain (Just 40)
  assertEqual "layout change refuses" otherUse bad
  r1 <- res CounterPlain (Just 32)
  assertEqual "same layout continues" (Right (1, 0)) r1
  r2 <- res CounterPlain Nothing
  assertEqual "open operation skips the check" (Right (2, 0)) r2

-- | Round 3 finding #4: within one operation the core owns
-- generator consistency, so the key check skips it: a zeroed XOR
-- buffer evolves across calls (0, 0, 1, ...) and must not refuse
-- on the third call.
caseLiveOpSkipsGen :: IO ()
caseLiveOpSkipsGen = do
  inst <- openCounterInstance Nothing
  let fp = BS.replicate 32 0x4d
      res = reserveIvCounter inst fp False
  r0 <- res (CounterXor 0) (Just 32)
  r1 <- res (CounterXor 0) Nothing
  r2 <- res (CounterXor 1) Nothing
  assertEqual "live xor reuse continues"
    [Right (0, 0), Right (1, 0), Right (2, 0)] [r0, r1, r2]
  bad <- res (CounterXor 1) (Just 32)
  assertEqual "new operation still pins" otherUse bad

-- | Round 3 finding #2: the rows the unreleased development builds
-- wrote (a bare value, a value\/basis pair) refuse everything: no
-- recorded layout means any numbering could repeat one, so the key
-- must rotate.
caseLegacyRowsMigrate :: IO ()
caseLegacyRowsMigrate = do
  world <- newMemoryWorld
  store <- openMemoryStore world >>= either (fail . show) pure
  inst <- openCounterInstance (Just store)
  let seed fp row = do
        before <- storeLoadMeta store >>= either (fail . show) pure
        _ <- reserveIvCounter inst fp False CounterPlain (Just 32)
        after <- storeLoadMeta store >>= either (fail . show) pure
        let keys m = [k | (k, _) <- m, "ivctr." `isPrefixOf` k]
        k <- case filter (`notElem` keys before) (keys after) of
          [k0] -> pure k0
          _ -> fail "seed left no single new counter row"
        res <- bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \begun ->
          case begun of
            Left err -> fail ("seed begin failed: " ++ show err)
            Right () -> storeCommit store emptyDelta { sdPutMeta = [(k, row)] }
        case res of
          Committed -> pure ()
          _ -> fail "seed commit refused"
        writeIORef (siIvCounters inst) Map.empty
  seed (BS.replicate 32 0x47) "7"
  s <- reserveIvCounter inst (BS.replicate 32 0x47) False CounterPlain (Just 32)
  assertEqual "scalar row refuses" unreadable s
  sx <- reserveIvCounter inst (BS.replicate 32 0x47) False (CounterXor 9) (Just 32)
  assertEqual "scalar row refuses xor" unreadable sx
  seed (BS.replicate 32 0x48) "(5,Nothing)"
  p <- reserveIvCounter inst (BS.replicate 32 0x48) False CounterPlain (Just 32)
  assertEqual "pair row refuses" unreadable p
  seed (BS.replicate 32 0x49) "(3,Just 9)"
  b <- reserveIvCounter inst (BS.replicate 32 0x49) False (CounterXor 9) (Just 32)
  assertEqual "recorded basis still refuses" unreadable b
  bp <- reserveIvCounter inst (BS.replicate 32 0x49) False CounterPlain (Just 32)
  assertEqual "migrated xor refuses plain" unreadable bp

-- | Round 3 finding #1: on a write-protected store every counter
-- reservation refuses. Two clients sharing the store would mint
-- from separate memory maps, and a shared durable reservation is
-- impossible without writes — so fail closed.
caseProtectedRefuses :: IO ()
caseProtectedRefuses = do
  world <- newMemoryWorld
  store <- openMemoryStore world >>= either (fail . show) pure
  inst <- openCounterInstance (Just store)
  let fp = BS.replicate 32 0x4a
  r <- reserveIvCounter inst fp True CounterPlain (Just 32)
  assertEqual "protected refuses" (cannotKeep "the token is write-protected") r
  meta <- storeLoadMeta store >>= either (fail . show) pure
  assertBool "protected wrote a row"
    (not (any (("ivctr." `isPrefixOf`) . fst) meta))

-- | Finding #2: every reservation reaches the store, so a copy
-- (same material, whichever object counts first) never restarts
-- at zero.
caseReserveDurable :: IO ()
caseReserveDurable = do
  world <- newMemoryWorld
  store <- openMemoryStore world >>= either (fail . show) pure
  inst <- openCounterInstance (Just store)
  let fp = BS.replicate 32 0x42
  r <- reserveIvCounter inst fp False CounterPlain (Just 32)
  assertEqual "first value" (Right (0, 0)) r
  meta <- storeLoadMeta store >>= either (fail . show) pure
  assertBool "reservation left no durable row"
    (any (("ivctr." `isPrefixOf`) . fst) meta)

-- | Finding #3: a restart continues the counter instead of skipping
-- an unused batch. A real database file, closed and opened again: the
-- row has to survive the disk, not only the instance.
caseRestartContinues :: IO ()
caseRestartContinues = do
  dir <- getTemporaryDirectory
  bracket (openTempFile dir "haskoki-ivctr.db") (removeFile . fst) $ \(path, h) -> do
    hClose h
    let fp = BS.replicate 32 0x43
        withInstance act =
          bracket (openSQLiteStore path >>= either (fail . show) pure) storeClose $ \store -> do
            inst <- openCounterInstance (Just store)
            act (reserveIvCounter inst fp False CounterPlain (Just 32))
    first <- withInstance (replicateM 2)
    assertEqual "first values" [Right (0, 0), Right (1, 0)] first
    again <- withInstance (replicateM 1)
    assertEqual "restart continues" [Right (2, 0)] again

-- | Finding #4: whatever 'storeBeginWrite' answers, the turn ends.
caseBeginReleases :: IO ()
caseBeginReleases = do
  world <- newMemoryWorld
  base <- openMemoryStore world >>= either (fail . show) pure
  ended <- newIORef (0 :: Int)
  let mock = base
        { storeBeginWrite = pure (Left (StoreIO "mock begin failure"))
        , storeEndWrite = atomicModifyIORef' ended (\n -> (n + 1, ()))
        }
  inst <- openCounterInstance (Just mock)
  r <- reserveIvCounter inst (BS.replicate 32 0x44) False CounterPlain (Just 32)
  assertEqual "failed begin refuses" (cannotKeep (show (StoreIO "mock begin failure"))) r
  n <- readIORef ended
  assertEqual "failed begin still ends the turn" 1 n
