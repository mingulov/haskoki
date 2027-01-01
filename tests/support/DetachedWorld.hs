{- | What the detach suites share: the home token in a memory world,
its detach context, a live generation and the HMAC key seed.
-}
{-# LANGUAGE OverloadedStrings #-}
module DetachedWorld
  ( tokHome
  , slotHome
  , hmacMech
  , hmacOid
  , hmacHandle
  , LiveGen (..)
  , openLiveGenPlain
  , mkTokenWorld
  , mkDetached
  , openDigestWorld
  , reopenWorld
  , loadJobs
  , captureWrites
  , runImmediate
  , seedHmacKey
  , signInit
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef
  ( IORef
  , newIORef
  , modifyIORef'
  )
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit (assertFailure)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model (SessionState (..))
import Haskoki.Operation.Codec (encodeInitInput)
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , StateDelta (..)
  )
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Async
  ( AsyncTable
  , Delivery (..)
  , enableAsyncSession
  , newAsyncTable
  )
import Haskoki.Runtime.Detached
  ( DetachCtx
  , openDetached
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , publish
  , snapshotModel
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , JobRecord
  , Store (..)
  , StoreDelta (..)
  , TokenRecord (..)
  , emptyDelta
  )
import Haskoki.Transition (planCall)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import Memory
  ( MemoryWorld
  , newMemoryWorld
  , openMemoryStore
  )
import SessionEnv

tokHome :: TokenId
tokHome = TokenId 1

slotHome :: SlotId
slotHome = SlotId 0

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

hmacOid :: ObjectId
hmacOid = ObjectId 21

hmacHandle :: ExternalHandle
hmacHandle = ExternalHandle 201

-- | One live provider generation: initialized env, seated token, one
-- open session, one async-enabled table.
data LiveGen = LiveGen
  { lgEnv :: !Env
  , lgTable :: !AsyncTable
  , lgSession :: !SessionState
  }

openLiveGenPlain :: Int -> IO LiveGen
openLiveGenPlain cap = do
  (env, _, st) <- openEnvSession
  table <- newAsyncTable cap
  enableAsyncSession table (ssId st)
  pure LiveGen { lgEnv = env, lgTable = table, lgSession = st }

-- | A memory world with the home token record seated (generation 0).
mkTokenWorld :: String -> IO (MemoryWorld, Store)
mkTokenWorld label = do
  world <- newMemoryWorld
  eStore <- openMemoryStore world
  store <- case eStore of
    Right s -> pure s
    Left err -> assertFailure ("world open failed: " ++ show err)
  let tok = TokenRecord
        { trId = tokHome
        , trSlot = slotHome
        , trGeneration = Generation 0
        , trLabel = label
        , trAuth = tokenAuthNew
        }
  res <- storeCommit store emptyDelta { sdPutTokens = [tok] }
  case res of
    Committed -> pure (world, store)
    other -> assertFailure ("token seat failed: " ++ show other)

mkDetached :: Store -> IO DetachCtx
mkDetached store = do
  eDc <- openDetached store tokHome
  case eDc of
    Right dc -> pure dc
    Left err -> assertFailure ("openDetached failed: " ++ show err)

-- | A store with its detach context, and beside them an env with one
-- digest-initialized session.
openDigestWorld :: String -> IO (Store, DetachCtx, Env, SessionId)
openDigestWorld label = do
  (_, store) <- mkTokenWorld label
  dc <- mkDetached store
  (env, _, st) <- openEnvSession
  seatDigest env (ssId st) (MechanismId 0x250) (EngineResourceId 31)
  pure (store, dc, env, ssId st)

-- | Reopen a memory world: close the old handle, open a fresh one
-- over the same durable state (the in-process restart).
reopenWorld :: MemoryWorld -> Store -> IO Store
reopenWorld world old = do
  storeClose old
  eStore <- openMemoryStore world
  case eStore of
    Right s -> pure s
    Left err -> assertFailure ("world reopen failed: " ++ show err)

loadJobs :: Store -> IO [JobRecord]
loadJobs store = do
  eJobs <- storeLoadJobs store
  case eJobs of
    Right jobs -> pure jobs
    Left err -> assertFailure ("loadJobs failed: " ++ show err)

-- | A delivery of the given capacity that captures its writes.
captureWrites :: Word64 -> IO (Delivery, IORef [ByteString])
captureWrites cap = do
  ref <- newIORef []
  pure (Delivery
    { dCapacity = cap
    , dWrite = \bs -> modifyIORef' ref (++ [bs])
    , dReportNeeded = \_ -> pure ()
    }, ref)

runImmediate :: Env -> Request -> String -> IO ()
runImmediate env req what = do
  m <- snapshotModel env
  case planCall defaultRules m req of
    Immediate pc -> do
      pr <- publish env (pcDelta pc)
      case pr of
        Right () -> pure ()
        Left f -> assertFailure (what ++ " publish failed: " ++ show f)
    other -> assertFailure (what ++ " did not plan immediate: " ++ show other)

-- | Seed the HMAC key object + handle (mirrors the E2E seed shape).
seedHmacKey :: LiveGen -> IO ()
seedHmacKey gen = do
  let attrs = Map.fromList
        [(AttrClass, ValULong 4), (AttrPrivate, ValBool False)]
      delta = StateDelta
        [ DeltaCreateObjectFull hmacOid attrs Nothing slotHome
        , DeltaBindHandle hmacHandle hmacOid
        ]
  pr <- publish (lgEnv gen) delta
  case pr of
    Right () -> pure ()
    Left f -> assertFailure ("hmac seed failed: " ++ show f)

signInit :: LiveGen -> IO ()
signInit gen = do
  let sid = ssId (lgSession gen)
      req = Request Pkcs11_3_2 F_SignInit (Just sid) (Just hmacHandle)
        (encodeInitInput hmacMech [OpSign] False BS.empty) []
  runImmediate (lgEnv gen) req "sign-init"
