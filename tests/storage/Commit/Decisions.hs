{- | Commit-protocol pure decisions.
-}
{-# LANGUAGE OverloadedStrings #-}
module Commit.Decisions
  ( testAdvice
  , testReconcile
  , testDeltaClasses
  , testAuthCodec
  , testScrubbedReconcile
  , testAuthProjection
  , testAuthPutsSkipLoad
  , testNextJobReservation
  , testObjectRecordBytes
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model (Model (..), addToken, emptyModel)
import Haskoki.Outcome (StateDelta (..))
import Data.Word (Word64)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , PublicationAdvice (..)
  , Reconcile (..)
  , Store (..)
  , StoreDelta (..)
  , StoreDeltaClass (..)
  , StoreError (..)
  , TokenRecord (..)
  , coverDeletedJobIds
  , decidePublication
  , decodeTokenRecord
  , defaultLimits
  , deltaClasses
  , emptyDelta
  , encodeHexWord64
  , encodeAttrsDoc
  , encodeObjectRecord
  , objectRecordBytes
  , encodeTokenRecord
  , nextJobReservation
  , noFaults
  , reconcileReload
  , scrubDeltaAuth
  , scrubTokenAuth
  )
import Haskoki.FFI.Standard (authPutsOf, projectAuthPuts)
import Haskoki.Runtime.Storage.Memory (newMemoryWorld, openMemoryStoreWith)
import Haskoki.Session (ActiveLogin (..), TokenAuth (..), tokenAuthNew)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SlotId (..)
  , TokenId (..)
  )
import StoreSpec (demoJobPending, expectJust, expectRight)
import Commit.Fixtures

-- ---------------------------------------------------------------------------
-- Pure decisions
-- ---------------------------------------------------------------------------

-- | Classification drives publication: only 'Committed' publishes;
-- 'CommitUnknown' reloads first.
testAdvice :: IO ()
testAdvice = do
  assertEqual "committed publishes" PublishDelta (decidePublication Committed)
  assertEqual "refused publishes nothing" PublishNothing
    (decidePublication (NotCommitted (StoreIO "x")))
  assertEqual "unknown reloads first" ReloadFirst
    (decidePublication (CommitUnknown (StoreIO "x")))

-- | Reconciliation compares full records: wrong content or a
-- surviving drop-target both read absent.
testReconcile :: IO ()
testReconcile = do
  let tok = demoToken (TokenId 1)
      rec = demoObject (TokenId 1) (ObjectId 2)
      delta = emptyDelta
        { sdPutTokens = [tok]
        , sdPutObjects = [ObjectPut Nothing rec]
        , sdDropObjects = [ObjectId 9]
        }
  assertEqual "exact reload reconciles present" ReconciledPresent
    (reconcileReload delta [(tok, [rec])])
  assertEqual "missing put reconciles absent" ReconciledAbsent
    (reconcileReload delta [(tok, [])])
  assertEqual "surviving drop-target reconciles absent" ReconciledAbsent
    (reconcileReload delta [(tok, [rec, demoObject (TokenId 1) (ObjectId 9)])])
  assertEqual "altered content reconciles absent" ReconciledAbsent
    (reconcileReload delta [(tok { trLabel = "changed" }, [rec])])

-- | Delta classification is exhaustive with no catch-all: the
-- empty delta names nothing, each singleton delta names exactly
-- its own list, and the full delta pins the whole
-- @[minBound .. maxBound]@ class set, so a new delta list
-- without a classifier arm fails here instead of classifying
-- silently. An auth-only change is 'DeltaTokensPut': a real
-- write class, never a bypass.
testDeltaClasses :: IO ()
testDeltaClasses = do
  let tok = demoToken (TokenId 1)
      rec = demoObject (TokenId 1) (ObjectId 2)
      job = demoJobPending 9 (TokenId 1) (Generation 1)
  assertEqual "empty names nothing" [] (deltaClasses emptyDelta)
  assertEqual "token puts" [DeltaTokensPut]
    (deltaClasses emptyDelta { sdPutTokens = [tok] })
  assertEqual "token drops" [DeltaTokensDrop]
    (deltaClasses emptyDelta { sdDropTokens = [TokenId 1] })
  assertEqual "object puts" [DeltaObjectsPut]
    (deltaClasses emptyDelta { sdPutObjects = [ObjectPut Nothing rec] })
  assertEqual "object drops" [DeltaObjectsDrop]
    (deltaClasses emptyDelta { sdDropObjects = [ObjectId 2] })
  assertEqual "job puts" [DeltaJobsPut]
    (deltaClasses emptyDelta { sdPutJobs = [job] })
  assertEqual "job drops" [DeltaJobsDrop]
    (deltaClasses emptyDelta { sdDropJobs = [9] })
  assertEqual "meta puts" [DeltaMetaPut]
    (deltaClasses emptyDelta { sdPutMeta = [("mark", "1")] })
  assertEqual "credential puts" [DeltaCredentialsPut]
    (deltaClasses emptyDelta { sdPutCredentials = [demoCred] })
  assertEqual "credential drops" [DeltaCredentialsDrop]
    (deltaClasses emptyDelta { sdDropCredentials = [TokenId 1] })
  let full = emptyDelta
        { sdPutTokens = [tok]
        , sdDropTokens = [TokenId 2]
        , sdPutObjects = [ObjectPut Nothing rec]
        , sdDropObjects = [ObjectId 3]
        , sdPutJobs = [job]
        , sdDropJobs = [10]
        , sdPutMeta = [("mark", "1")]
        , sdPutCredentials = [demoCred]
        , sdDropCredentials = [TokenId 2]
        }
  assertEqual "full delta pins every class"
    [minBound .. maxBound] (deltaClasses full)
  where
    demoCred = CredentialRecord (TokenId 1) "so-pin" (Just "user-pin")

-- | The token codec persists retry counters and lock flags only:
-- the encoded bytes carry no login, principal, or epoch, and the
-- decoded auth is transient-cleared with the durable half
-- intact. Legacy transient keys from an older writer decode to
-- the same cleared form (tolerated, never restored); a document
-- missing a durable key, or carrying a malformed durable value,
-- refuses.
testAuthCodec :: IO ()
testAuthCodec = do
  let full = tokenAuthNew
        { taLogin = Just AuthUser
        , taPrincipal = Just "alice"
        , taAuthEpoch = 7
        , taUserAttempts = 2
        , taSoAttempts = 1
        , taUserLocked = True
        }
      tok = (demoToken (TokenId 1)) { trAuth = full }
      doc = encodeTokenRecord tok
  assertBool "no login key" (not ("\"login\"" `isInfixOf` doc))
  assertBool "no principal key" (not ("principal" `isInfixOf` doc))
  assertBool "no epoch key" (not ("auth_epoch" `isInfixOf` doc))
  assertBool "no principal bytes" (not ("alice" `isInfixOf` doc))
  tok' <- expectJust "durable doc decodes" (decodeTokenRecord doc)
  assertEqual "transient cleared, durable kept"
    (tokenAuthNew { taUserAttempts = 2, taSoAttempts = 1, taUserLocked = True })
    (trAuth tok')
  let legacy = "{\"auth\":{\"auth_epoch\":\"0000000000000007\",\"login\":\"user\","
        ++ "\"principal\":\"mallory\",\"so_attempts\":\"0000000000000001\","
        ++ "\"so_locked\":false,\"user_attempts\":\"0000000000000002\","
        ++ "\"user_locked\":true},\"format_version\":1,"
        ++ "\"generation\":\"0000000000000001\",\"label\":\"demo\","
        ++ "\"slot\":\"0000000000000000\",\"token_id\":\"0000000000000001\"}"
  legacy' <- expectJust "legacy doc decodes" (decodeTokenRecord legacy)
  assertEqual "legacy transient ignored, counters kept"
    (tokenAuthNew { taUserAttempts = 2, taSoAttempts = 1, taUserLocked = True })
    (trAuth legacy')
  let complete =
        "{\"auth\":{\"so_attempts\":\"0000000000000001\",\"so_locked\":false,"
        ++ "\"user_attempts\":\"0000000000000002\",\"user_locked\":true},"
        ++ "\"format_version\":1,\"generation\":\"0000000000000001\","
        ++ "\"label\":\"demo\",\"slot\":\"0000000000000000\","
        ++ "\"token_id\":\"0000000000000001\"}"
  -- The complete durable-only doc decodes; the refusal fixtures
  -- below drop and corrupt one durable key each.
  _ <- expectJust "complete durable doc decodes" (decodeTokenRecord complete)
  let dropped =
        "{\"auth\":{\"so_attempts\":\"0000000000000001\",\"so_locked\":false,"
        ++ "\"user_locked\":true},\"format_version\":1,"
        ++ "\"generation\":\"0000000000000001\",\"label\":\"demo\","
        ++ "\"slot\":\"0000000000000000\",\"token_id\":\"0000000000000001\"}"
  assertEqual "missing durable key refuses" Nothing (decodeTokenRecord dropped)
  let corrupt =
        "{\"auth\":{\"so_attempts\":\"nope\",\"so_locked\":false,"
        ++ "\"user_attempts\":\"0000000000000002\",\"user_locked\":true},"
        ++ "\"format_version\":1,\"generation\":\"0000000000000001\","
        ++ "\"label\":\"demo\",\"slot\":\"0000000000000000\","
        ++ "\"token_id\":\"0000000000000001\"}"
  assertEqual "malformed durable value refuses" Nothing (decodeTokenRecord corrupt)

-- | Reconciliation compares scrubbed token puts: the scrubbed
-- put reconciles present against the scrubbed load, while the
-- same put with its transient half attached reconciles absent.
-- This pins why the projection scrubs before issuing: an
-- unscrubbed auth-only write could never verify after an
-- ambiguous commit.
testScrubbedReconcile :: IO ()
testScrubbedReconcile = do
  let full = (demoToken (TokenId 1))
        { trAuth = tokenAuthNew
            { taLogin = Just AuthUser
            , taPrincipal = Just "alice"
            , taAuthEpoch = 4
            , taUserAttempts = 2
            }
        }
      scrubbed = scrubTokenAuth full
  assertEqual "scrubbed put reconciles present" ReconciledPresent
    (reconcileReload emptyDelta { sdPutTokens = [scrubbed] } [(scrubbed, [])])
  assertEqual "unscrubbed put reconciles absent" ReconciledAbsent
    (reconcileReload emptyDelta { sdPutTokens = [full] } [(scrubbed, [])])
  assertEqual "scrubbed delta reconciles present" ReconciledPresent
    (reconcileReload (scrubDeltaAuth emptyDelta { sdPutTokens = [full] })
      [(scrubbed, [])])

-- | The authentication projection commits durable moves only: a
-- counter move becomes a token put carrying the cleared
-- post-state over the stored row; a transient-only move (login
-- granted on settled counters, logout-shaped epoch bump)
-- projects to no puts; and a moved slot with no stored row
-- fails closed ('Nothing'). The comparison reads the pre\/post
-- model maps directly, so the projection needs no delta-op
-- shape to find a durable move.
testAuthProjection :: IO ()
testAuthProjection = do
  m0 <- expectRight "seat" (publishDelta (addToken emptyModel (SlotId 0)) (StateDelta []))
  let withAuth a = m0 { mTokenAuth = Map.singleton (SlotId 0) a }
      stored = (demoToken (TokenId 1)) { trSlot = SlotId 0 }
      ids = Map.singleton (SlotId 0) (TokenId 1)
      loaded = [(stored, [])]
      moved = tokenAuthNew { taUserAttempts = 1 }
      granted = tokenAuthNew
        { taLogin = Just AuthUser
        , taPrincipal = Just "alice"
        , taAuthEpoch = 1
        }
      resetGrant = tokenAuthNew
        { taLogin = Just AuthUser
        , taPrincipal = Just "alice"
        , taAuthEpoch = 2
        }
  case projectAuthPuts ids loaded (withAuth tokenAuthNew) (withAuth moved) of
    Just [put] -> do
      assertEqual "same row" (trId stored) (trId put)
      assertEqual "same slot" (trSlot stored) (trSlot put)
      assertEqual "durable carried, transient cleared" moved (trAuth put)
    other -> assertFailure ("counter move must put once, got: " ++ show other)
  assertEqual "fresh grant projects nothing" (Just [])
    (projectAuthPuts ids loaded (withAuth tokenAuthNew) (withAuth granted))
  case projectAuthPuts ids loaded (withAuth moved) (withAuth resetGrant) of
    Just [put] -> assertEqual "reset grant puts cleared counters"
      tokenAuthNew (trAuth put)
    other -> assertFailure ("reset grant must put once, got: " ++ show other)
  assertEqual "unchanged models project nothing" (Just [])
    (projectAuthPuts ids [] (withAuth moved) (withAuth moved))
  assertEqual "missing row fails closed" Nothing
    (projectAuthPuts ids [] (withAuth tokenAuthNew) (withAuth moved))

-- | The loader skips its read when durable auth is unchanged:
-- even against a closed store (whose load would fail), an
-- unchanged step projects to no puts without touching the
-- handle.
testAuthPutsSkipLoad :: IO ()
testAuthPutsSkipLoad = do
  world <- newMemoryWorld
  eStore <- openMemoryStoreWith world defaultLimits noFaults
  s <- either (assertFailure . show) pure eStore
  storeClose s
  m0 <- expectRight "seat" (publishDelta (addToken emptyModel (SlotId 0)) (StateDelta []))
  let same = m0 { mTokenAuth = Map.singleton (SlotId 0) tokenAuthNew }
  r <- authPutsOf s Map.empty m0 same
  assertEqual "unchanged step skips the load" (Right []) r

-- | The shared reservation step: absent marks start at 1,
-- stored jobs reconcile the mark upward without lowering,
-- corrupt marks fail closed, and exhaustion refuses before wrap.
testNextJobReservation :: IO ()
testNextJobReservation = do
  assertEqual "absent mark starts at 1"
    (Right (1, encodeHexWord64 2)) (nextJobReservation Nothing [])
  assertEqual "stored mark serves"
    (Right (7, encodeHexWord64 8))
    (nextJobReservation (Just (encodeHexWord64 7)) [3])
  assertEqual "jobs reconcile upward"
    (Right (42, encodeHexWord64 43))
    (nextJobReservation (Just (encodeHexWord64 2)) [41])
  assertEqual "mark never lowers"
    (Right (100, encodeHexWord64 101))
    (nextJobReservation (Just (encodeHexWord64 100)) [41])
  case nextJobReservation (Just "bogus") [] of
    Left (StoreCorrupt _) -> pure ()
    other -> assertFailure ("expected StoreCorrupt, got: " ++ show other)
  let nearMax = maxBound - 1 :: Word64
  assertEqual "next-to-last hands out"
    (Right (nearMax, encodeHexWord64 maxBound))
    (nextJobReservation (Just (encodeHexWord64 nearMax)) [])
  case nextJobReservation (Just (encodeHexWord64 maxBound)) [] of
    Left (StoreFull _) -> pure ()
    other -> assertFailure ("expected StoreFull, got: " ++ show other)
  case nextJobReservation Nothing [maxBound] of
    Left (StoreFull _) -> pure ()
    other -> assertFailure ("expected StoreFull, got: " ++ show other)
  assertEqual "deleted pids fold into the mark"
    (Just (encodeHexWord64 42))
    (coverDeletedJobIds (Just (encodeHexWord64 1)) [41])
  assertEqual "empty doomed set leaves the mark alone"
    (Just (encodeHexWord64 7))
    (coverDeletedJobIds (Just (encodeHexWord64 7)) [])
  assertEqual "empty doomed set keeps the key absent"
    Nothing
    (coverDeletedJobIds Nothing [])
  assertEqual "cover saturates instead of wrapping"
    (Just (encodeHexWord64 maxBound))
    (coverDeletedJobIds (Just (encodeHexWord64 5)) [maxBound])
  assertEqual "corrupt mark stays corrupt under deletion"
    (Just "bogus")
    (coverDeletedJobIds (Just "bogus") [41])

-- | The size computed from the part lengths is the size of the
-- document, for every shape of an object.
testObjectRecordBytes :: IO ()
testObjectRecordBytes = sequence_
  [ assertEqual (show (kty, BS.length <$> mat, Map.size attrs))
      (length (encodeObjectRecord rec))
      (objectRecordBytes (kty /= Nothing) (length (encodeAttrsDoc attrs))
        (length enc) (BS.length <$> mat))
  | kty <- [Nothing, Just 31]
  , (enc, mat) <- ("none", Nothing) : [("raw", Just (BS.replicate n 7)) | n <- [0 .. 4]]
  , attrs <- [Map.empty, Map.fromList [(AttrLabel, ValBytes "k\"1"), (AttrToken, ValBool True)]]
  , let rec = ObjectRecord
          { orId = ObjectId 7, orToken = TokenId 1, orClass = 4, orKeyType = kty
          , orAttrs = attrs, orMaterialEncoding = enc, orMaterial = mat
          , orRevision = Revision 3 }
  ]
