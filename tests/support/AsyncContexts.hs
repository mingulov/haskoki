{-# LANGUAGE OverloadedStrings #-}
-- | Async contexts for the job tests: a fresh environment with one
-- open read-write session on slot 0, a job table, a real OpenSSL
-- backend and, when a store is given, the detach state of its home
-- token. Reads no environment variable.
module AsyncContexts
  ( withBareCtx
  , withStoreCtx
  , openCtx
  , openSiblingCtx
  , closeCtx
  , ctxDetach
  , initDigestOn
  , submitDigest
  , submitDetached
  , liveCount
  , homeStore
  , seatHome
  ) where

import Control.Exception (bracket)
import Control.Monad (forM_)
import Data.ByteString (ByteString)
import qualified Data.Set as Set
import Data.Word (Word64)
import Foreign.C.Types (CULong)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Engine.Backend (EngineResult (..), closeBackend, openBackend)
import Haskoki.Engine.Driver (encodeResult, runEffect)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , cancelAsync
  , detachAsync
  , liveAsyncJobs
  , newAsyncCtx
  , submitAsync
  )
import Haskoki.Model (Model (..), lookupSession)

import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( EffectRequest (..)
  , PlanResult (..)
  , PreparedCommit (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request (FunctionId (..), Request (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async (JobFunction (..), enableAsyncSession, newAsyncTable)
import Haskoki.Runtime.Detached
  ( DetachCtx
  , noDetachEffect
  , openDetached
  , retireLiveTable
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , defaultInitArgs
  , initialize
  , newEnv
  , publish
  , seatToken
  , snapshotModel
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , Store (..)
  , StoreDelta (..)
  , TokenRecord (..)
  , emptyDelta
  )
import Haskoki.Runtime.Storage.Memory (MemoryWorld, newMemoryWorld, openMemoryStore)
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (finishEffect, planCall)
import Haskoki.Types
  ( Generation (..)
  , JobId
  , Outcome (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )

-- | Run on a context without a store: its jobs cannot be detached.
withBareCtx :: (AsyncCtx -> IO a) -> IO a
withBareCtx = bracket (openCtx Nothing) closeCtx

-- | Run on a context over an open store that holds the home token.
withStoreCtx :: Store -> (AsyncCtx -> IO a) -> IO a
withStoreCtx store = bracket (openCtx (Just store)) closeCtx

openCtx :: Maybe Store -> IO AsyncCtx
openCtx mStore = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeOk () -> pure ()
    OutcomeErr c -> assertFailure ("init failed: " ++ show c)
  seatToken env (SlotId 0) >>= assertEqual "seat ok" (Right ())
  sid <- openSession env
  detach <- traverse homeDetach mStore
  table <- newAsyncTable 8
  enableAsyncSession table sid
  opened <- openBackend "provider=default"
  be <- case opened of
    EngineOk b -> pure b
    EngineFail err -> assertFailure ("openssl open failed: " ++ show err)
  newAsyncCtx env be sid table detach
  where
    homeDetach store = openDetached store (TokenId 1)
      >>= either (\e -> assertFailure ("openDetached failed: " ++ show e)) pure

-- | The context of a second session of the same instance. It shares
-- everything but the live jobs, and closes with the first one.
openSiblingCtx :: AsyncCtx -> IO AsyncCtx
openSiblingCtx c = do
  sid <- openSession (acEnv c)
  enableAsyncSession (acTable c) sid
  newAsyncCtx (acEnv c) (acBackend c) sid (acTable c) (acDetach c)

openSession :: Env -> IO SessionId
openSession env = do
  m <- snapshotModel env
  let sid = SessionId (mNextSession m)
  case planCall defaultRules m (Request Pkcs11_3_2 F_OpenSession Nothing Nothing "slot=0,rw" []) of
    Immediate pc -> publish env (pcDelta pc) >>= assertEqual "session opens" (Right ())
    other -> assertFailure ("open did not plan immediate: " ++ show other)
  opened <- lookupSession <$> snapshotModel env
  assertBool "session is open" (maybe False (const True) (opened sid))
  pure sid

-- | End a context as an instance close does: cancel its live jobs,
-- retire its joins, close the backend. The store stays open.
closeCtx :: AsyncCtx -> IO ()
closeCtx c = do
  liveAsyncJobs c >>= mapM_ (cancelAsync c)
  forM_ (acDetach c) retireLiveTable
  closeBackend (acBackend c)

ctxDetach :: AsyncCtx -> IO DetachCtx
ctxDetach c = maybe (assertFailure "context has no detach state") pure (acDetach c)

-- | C_DigestInit with SHA-256 on the session of the context.
initDigestOn :: AsyncCtx -> IO ()
initDigestOn c = do
  m <- snapshotModel (acEnv c)
  let req = Request Pkcs11_3_2 F_DigestInit (Just (acSession c)) Nothing
        (encodeInitInput (MechanismId 0x250) [] False "") []
  case planCall defaultRules m req of
    Execute res (EffectCrypto fx) -> do
      done <- encodeResult <$> runEffect (acBackend c) (const Nothing) fx
      m2 <- snapshotModel (acEnv c)
      case finishEffect defaultRules m2 res done of
        Left rej -> assertFailure ("digest-init finish rejected: " ++ show rej)
        Right pc -> publish (acEnv c) (pcDelta pc) >>= assertEqual "digest-init publishes" (Right ())
    other -> assertFailure ("digest-init did not plan execute: " ++ show other)

-- | Submit a digest job (input, output capacity, pending polls).
submitDigest :: AsyncCtx -> ByteString -> Word64 -> Int -> IO JobId
submitDigest c input cap ticks =
  submitAsync c JobDigest input cap ticks >>= expectRight "submit"

-- | Submit a digest job of "abc" and detach it: its persistent id.
submitDetached :: AsyncCtx -> IO Word64
submitDetached c = do
  jid <- submitDigest c "abc" 32 1
  detachAsync c JobDigest jid noDetachEffect >>= expectRight "detach"

expectRight :: String -> Either CULong a -> IO a
expectRight what = either (\rv -> assertFailure (what ++ " refused: " ++ show rv)) pure

liveCount :: AsyncCtx -> IO Int
liveCount c = Set.size <$> liveAsyncJobs c

-- | A memory store that holds the home token, with its world.
homeStore :: IO (MemoryWorld, Store)
homeStore = do
  world <- newMemoryWorld
  store <- openMemoryStore world
    >>= either (\e -> assertFailure ("memory store open failed: " ++ show e)) pure
  seatHome store
  pure (world, store)

-- | Commit the home token (token 1 on slot 0) to a fresh store.
seatHome :: Store -> IO ()
seatHome store = storeCommit store emptyDelta { sdPutTokens = [tok] }
  >>= assertEqual "home token seats" Committed
  where
    tok = TokenRecord
      { trId = TokenId 1
      , trSlot = SlotId 0
      , trGeneration = Generation 0
      , trLabel = "async-home"
      , trAuth = tokenAuthNew
      }
