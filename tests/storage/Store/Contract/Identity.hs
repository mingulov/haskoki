{- | Contract identity cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Identity
  ( expectLoaded
  , testIdentitySeedAppend
  , testIdentityReorderRefuses
  , testIdentityInsertion
  , testIdentityRemovalRefuses
  , testIdentityLabelChangeKeepsStored
  , testIdentitySlotMoves
  , testIdentityFreshSeeds
  , idTmpl
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf, sort)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( addToken
  , emptyModel
  , lookupObject
  , lookupSession
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , StateDelta (..)
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , IdentityRefusal (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , ReconcilePlan (..)
  , SlotMoveRefusal (..)
  , Store (..)
  , StoreDelta (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , emptyDelta
  , objectToRecord
  , planSlotMoves
  , labelNotes
  , reconcileIdentities
  , renderIdentityRefusal
  , renderSlotMoveRefusal
  )
import Haskoki.Runtime.Catalog (desiredTokens, effectiveCatalog, identityCatalog)
import Haskoki.Runtime.Config
  ( Config (..)
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import Store.Fixtures
import Store.Contract.Fixtures

-- | Which credential reaches which objects: per slot, the
-- configured user PIN, the durable identity seated there, and
-- its owned object ids. Call only on aligned layouts (after an
-- accepted reconciliation); refused layouts keep the previous
-- mapping.
credentialReach :: Config -> [(TokenRecord, [ObjectRecord])] -> [(String, TokenId, [ObjectId])]
credentialReach cfg loaded =
  [ (userPin, tid, sort [orId o | o <- objs])
  | (slot, (tid, _)) <- Map.toAscList (identityCatalog cfg)
  , Just (t, objs) <- [lookup tid byId]
  , trSlot t == slot
  , Just (_, _, userPin) <- [Map.lookup slot (effectiveCatalog cfg)]
  ]
  where
    byId = [(trId t, (t, os)) | (t, os) <- loaded]

-- | Exact stored bytes: table, key, and full document per row.
snapshotBytes :: Store -> IO [(String, String, String)]
snapshotBytes s = do
  docs <- expectInspect s
  pure [(docTable d, docKey d, docJson d) | d <- docs]

-- | Load every token with its objects or fail the case.
expectLoaded :: Store -> IO [(TokenRecord, [ObjectRecord])]
expectLoaded s = storeLoadTokens s >>= expectRight "load tokens"

-- | Seed three positional tokens (demo/ops/audit at slots 0/1/2
-- with ids 1/2/3), each owning one labeled object; return the
-- token records in slot order.
seedThreeTokens :: Store -> IO [TokenRecord]
seedThreeTokens store = do
  let s0 = SlotId 0
      s1 = SlotId 1
      s2 = SlotId 2
  mSeated <- expectRight "id3 seat+open" (publishDelta
    (addToken (addToken (addToken emptyModel s0) s1) s2)
    (StateDelta [ DeltaOpenSession (SessionId 1) s0 False
                , DeltaOpenSession (SessionId 2) s1 False
                , DeltaOpenSession (SessionId 3) s2 False
                ]))
  st0 <- expectJust "id3 session 0" (lookupSession mSeated (SessionId 1))
  st1 <- expectJust "id3 session 1" (lookupSession mSeated (SessionId 2))
  st2 <- expectJust "id3 session 2" (lookupSession mSeated (SessionId 3))
  (m1, _, oid1) <- expectCreated mSeated st0 (idTmpl "id3-demo")
  (m2, _, oid2) <- expectCreated m1 st1 (idTmpl "id3-ops")
  (m3, _, oid3) <- expectCreated m2 st2 (idTmpl "id3-audit")
  ost1 <- expectJust "id3 object 1" (lookupObject m3 oid1)
  ost2 <- expectJust "id3 object 2" (lookupObject m3 oid2)
  ost3 <- expectJust "id3 object 3" (lookupObject m3 oid3)
  let toks =
        [ TokenRecord (TokenId 1) s0 (Generation 1) "haskoki-demo" tokenAuthNew
        , TokenRecord (TokenId 2) s1 (Generation 1) "haskoki-ops" tokenAuthNew
        , TokenRecord (TokenId 3) s2 (Generation 1) "haskoki-audit" tokenAuthNew
        ]
  result <- storeCommit store emptyDelta
    { sdPutTokens = toks
    , sdPutObjects =
        [ ObjectPut Nothing (objectToRecord (TokenId 1) ost1)
        , ObjectPut Nothing (objectToRecord (TokenId 2) ost2)
        , ObjectPut Nothing (objectToRecord (TokenId 3) ost3)
        ]
    }
  assertEqual "id3 seed commit" Committed result
  pure toks

-- | Reconciliation seeds new identities and keeps durable ones:
-- a matching catalog plans nothing (steady state, zero
-- writes); an appended token seeds with generation zero and
-- fresh auth while every existing token, object, and
-- credential mapping survives untouched.
testIdentitySeedAppend :: Opener -> IO ()
testIdentitySeedAppend o = withStore o $ \s -> do
  toks <- seedThreeTokens s
  assertEqual "three seeded" 3 (length toks)
  loaded <- expectLoaded s
  cfg <- parseCatalog positionalDoc
  snapBefore <- snapshotBytes s
  case reconcileIdentities (desiredTokens cfg) [t | (t, _) <- loaded] of
    Left refusal ->
      assertFailure ("matching catalog refused: " ++ renderIdentityRefusal refusal)
    Right plan -> assertEqual "steady state seeds nothing" [] (planSeeds plan)
  snapSteady <- snapshotBytes s
  assertEqual "steady reconcile writes nothing" snapBefore snapSteady
  let reachBefore = credentialReach cfg loaded
  assertEqual "three credentials served" 3 (length reachBefore)
  cfgAppend <- parseCatalog (catalogDoc
    (threeLabels ++ ["haskoki-vault"]) (threeSo ++ ["8901"]) (threeUser ++ ["4567"]) [])
  plan <- case reconcileIdentities (desiredTokens cfgAppend) [t | (t, _) <- loaded] of
    Left refusal -> assertFailure ("append refused: " ++ renderIdentityRefusal refusal)
    Right p -> pure p
  case planSeeds plan of
    [seed] -> do
      assertEqual "seed identity" (TokenId 4) (trId seed)
      assertEqual "seed slot" (SlotId 3) (trSlot seed)
      assertEqual "seed label" "haskoki-vault" (trLabel seed)
      assertEqual "seed generation" (Generation 0) (trGeneration seed)
      assertEqual "seed auth" tokenAuthNew (trAuth seed)
    other -> assertFailure ("append must seed exactly one token: " ++ show other)
  rSeed <- storeCommit s emptyDelta { sdPutTokens = planSeeds plan }
  assertEqual "seed commit" Committed rSeed
  loadedAfter <- expectLoaded s
  assertEqual "old credentials keep their objects"
    (reachBefore ++ [( "4567", TokenId 4, [])])
    (credentialReach cfgAppend loadedAfter)

-- | A reordered catalog reopens refused: swapping two entries
-- changes which credential would reach which token's objects,
-- so the reconciler names the first drifted token and the
-- durable bytes survive exactly.
testIdentityReorderRefuses :: Opener -> IO ()
testIdentityReorderRefuses o = withStore o $ \s -> do
  _ <- seedThreeTokens s
  loaded <- expectLoaded s
  cfg <- parseCatalog positionalDoc
  let reachBefore = credentialReach cfg loaded
  bytesBefore <- snapshotBytes s
  cfgSwap <- parseCatalog swappedDoc
  case reconcileIdentities (desiredTokens cfgSwap) [t | (t, _) <- loaded] of
    Left refusal@(RefuseSlotChanged tid _ _ _) -> do
      assertEqual "first drifted token" (TokenId 2) tid
      assertBool "refusal names the explicit move"
        ("planSlotMoves" `isInfixOf` renderIdentityRefusal refusal)
    Left refusal ->
      assertFailure ("reorder refused for the wrong reason: " ++ show refusal)
    Right plan -> assertFailure ("reorder accepted: " ++ show (planSeeds plan))
  bytesAfter <- snapshotBytes s
  assertEqual "refused reorder preserves bytes exactly" bytesBefore bytesAfter
  loadedAfter <- expectLoaded s
  assertEqual "refused reorder keeps the mapping"
    reachBefore (credentialReach cfg loadedAfter)

-- | Insertion in the middle refuses under both readings (the
-- legacy positional layout sees a taken label; the pinned
-- layout sees a slot shift). Neither refusal writes a byte.
testIdentityInsertion :: Opener -> IO ()
testIdentityInsertion o = withStore o $ \s -> do
  _ <- seedThreeTokens s
  loaded <- expectLoaded s
  let stored = [t | (t, _) <- loaded]
  bytesBefore <- snapshotBytes s
  cfgLegacyMid <- parseCatalog (catalogDoc
    ["haskoki-demo", "haskoki-new", "haskoki-ops", "haskoki-audit"]
    ["5678", "1111", "6789", "7890"]
    ["1234", "2222", "2345", "3456"] [])
  case reconcileIdentities (desiredTokens cfgLegacyMid) stored of
    Left (RefuseLabelTaken tid _ label _) ->
      assertEqual "legacy insert pushes a stored label to a new token"
        (TokenId 4, "haskoki-audit") (tid, label)
    other -> assertFailure
      ("legacy middle insert must refuse as a taken label: " ++ show other)
  cfgPinnedMid <- parseCatalog (catalogDoc
    ["haskoki-demo", "haskoki-new", "haskoki-ops", "haskoki-audit"]
    ["5678", "1111", "6789", "7890"]
    ["1234", "2222", "2345", "3456"]
    ["1", "9", "2", "3"])
  case reconcileIdentities (desiredTokens cfgPinnedMid) stored of
    Left (RefuseSlotChanged tid _ _ _) ->
      assertEqual "pinned insert hits id 2" (TokenId 2) tid
    other -> assertFailure
      ("pinned middle insert must refuse as a slot change: " ++ show other)
  bytesAfter <- snapshotBytes s
  assertEqual "refused insertions preserve bytes exactly" bytesBefore bytesAfter

-- | A removed entry reopens refused: the durable token stays
-- authoritative, its objects survive, and the bytes are exact.
testIdentityRemovalRefuses :: Opener -> IO ()
testIdentityRemovalRefuses o = withStore o $ \s -> do
  _ <- seedThreeTokens s
  loaded <- expectLoaded s
  bytesBefore <- snapshotBytes s
  cfgShrunk <- parseCatalog (catalogDoc
    ["haskoki-demo", "haskoki-ops"] ["5678", "6789"] ["1234", "2345"] [])
  case reconcileIdentities (desiredTokens cfgShrunk) [t | (t, _) <- loaded] of
    Left refusal@(RefuseStoredUnconfigured tid _ _) -> do
      assertEqual "unconfigured token" (TokenId 3) tid
      assertBool "refusal rules out pruning"
        ("never pruned" `isInfixOf` renderIdentityRefusal refusal)
    Left refusal ->
      assertFailure ("removal refused for the wrong reason: " ++ show refusal)
    Right plan -> assertFailure ("removal accepted: " ++ show (planSeeds plan))
  bytesAfter <- snapshotBytes s
  assertEqual "refused removal preserves bytes exactly" bytesBefore bytesAfter
  reloaded <- expectLoaded s
  case [os | (t, os) <- reloaded, trId t == TokenId 3] of
    [objs] -> assertEqual "audit keeps its object" 1 (length objs)
    _ -> assertFailure "audit token missing after refused removal"

-- | An edited label is accepted and changes nothing: the durable
-- label serves, and the notes tell the operator so. A new entry may
-- not take the label of a stored token.
testIdentityLabelChangeKeepsStored :: Opener -> IO ()
testIdentityLabelChangeKeepsStored o = withStore o $ \s -> do
  _ <- seedThreeTokens s
  loaded <- expectLoaded s
  let stored = [t | (t, _) <- loaded]
  bytesBefore <- snapshotBytes s
  cfgRenamed <- parseCatalog (catalogDoc
    ["haskoki-demo", "haskoki-ops-renamed", "haskoki-audit"]
    threeSo threeUser [])
  case reconcileIdentities (desiredTokens cfgRenamed) stored of
    Right plan -> assertEqual "nothing to seed" [] (planSeeds plan)
    Left refusal -> assertFailure ("edited label refused: " ++ show refusal)
  case labelNotes (desiredTokens cfgRenamed) stored of
    [note] -> assertBool ("names slot and both labels: " ++ note)
      (all (`isInfixOf` note) ["slot 1", "\"haskoki-ops\"", "\"haskoki-ops-renamed\""])
    notes -> assertFailure ("one note expected: " ++ show notes)
  cfgTaken <- parseCatalog (catalogDoc
    ["haskoki-demo", "haskoki-ops-renamed", "haskoki-audit", "haskoki-ops"]
    (threeSo ++ ["8901"]) (threeUser ++ ["4567"]) [])
  case reconcileIdentities (desiredTokens cfgTaken) stored of
    Left (RefuseLabelTaken (TokenId 4) (SlotId 3) "haskoki-ops" (TokenId 2)) -> pure ()
    other -> assertFailure ("a second token with a stored label: " ++ show other)
  bytesAfter <- snapshotBytes s
  assertEqual "refused relabel preserves bytes exactly" bytesBefore bytesAfter
  reloaded <- expectLoaded s
  case [trLabel t | (t, _) <- reloaded, trId t == TokenId 2] of
    ["haskoki-ops"] -> pure ()
    other -> assertFailure ("durable label drifted: " ++ show other)

-- | The explicit slot move is the only path between serving
-- layouts: a swap commits atomically in one plan; occupied
-- targets, unknown tokens, the home anchor, clashing targets,
-- duplicated movers, and negative slots all refuse; settled
-- plans are the empty delta. Objects ride along under their
-- durable identity
-- throughout, and the reconciler accepts the matching pinned
-- catalog afterwards with the credentials following the
-- identities.
testIdentitySlotMoves :: Opener -> IO ()
testIdentitySlotMoves o = withStore o $ \s -> do
  _ <- seedThreeTokens s
  loaded0 <- expectLoaded s
  let stored0 = [t | (t, _) <- loaded0]
      owned m = sort [(orToken oo, orId oo, orRevision oo) | (_, os) <- m, oo <- os]
  case planSlotMoves [(TokenId 2, SlotId 2)] stored0 of
    Left refusal@(MoveSlotOccupied slot holder) -> do
      assertEqual "occupied slot" (SlotId 2) slot
      assertEqual "holder named" (TokenId 3) holder
      assertBool "refusal reroutes through a free slot"
        ("free slot" `isInfixOf` renderSlotMoveRefusal refusal)
    other -> assertFailure
      ("lone move onto an occupied slot must refuse: " ++ show other)
  case planSlotMoves [(TokenId 1, SlotId 1)] stored0 of
    Left (MoveHomeAnchored tid slot) -> do
      assertEqual "home token" (TokenId 1) tid
      assertEqual "home target" (SlotId 1) slot
    other -> assertFailure ("home move must refuse: " ++ show other)
  case planSlotMoves [(TokenId 2, SlotId 0)] stored0 of
    Left (MoveHomeAnchored _ _) -> pure ()
    other -> assertFailure ("move into slot 0 must refuse: " ++ show other)
  case planSlotMoves [(TokenId 9, SlotId 5)] stored0 of
    Left (MoveUnknownToken tid) -> assertEqual "unknown token" (TokenId 9) tid
    other -> assertFailure ("unknown move must refuse: " ++ show other)
  case planSlotMoves [(TokenId 2, SlotId 5), (TokenId 3, SlotId 5)] stored0 of
    Left (MoveTargetClash slot) -> assertEqual "clashing slot" (SlotId 5) slot
    other -> assertFailure ("clashing plan must refuse: " ++ show other)
  case planSlotMoves [(TokenId 2, SlotId 5), (TokenId 2, SlotId 6)] stored0 of
    Left (MoveDuplicateMover tid) -> assertEqual "duplicated mover" (TokenId 2) tid
    other -> assertFailure ("duplicated mover must refuse: " ++ show other)
  case planSlotMoves [(TokenId 2, SlotId (-1))] stored0 of
    Left (MoveBadSlot slot) -> assertEqual "bad slot" (SlotId (-1)) slot
    other -> assertFailure ("negative target must refuse: " ++ show other)
  case planSlotMoves [(TokenId 2, SlotId 1)] stored0 of
    Right delta -> assertEqual "settled plan is empty" emptyDelta delta
    Left refusal -> assertFailure ("settled plan must be empty: " ++ show refusal)
  swap <- case planSlotMoves [(TokenId 2, SlotId 2), (TokenId 3, SlotId 1)] stored0 of
    Left refusal -> assertFailure ("atomic swap must plan: " ++ show refusal)
    Right delta -> pure delta
  rSwap <- storeCommit s swap
  assertEqual "atomic swap commits" Committed rSwap
  assertSlotProjection s [(TokenId 1, SlotId 0), (TokenId 2, SlotId 2), (TokenId 3, SlotId 1)]
  loaded1 <- expectLoaded s
  assertEqual "objects ride along under their identities" (owned loaded0) (owned loaded1)
  cfgSwap <- parseCatalog swappedDoc
  case reconcileIdentities (desiredTokens cfgSwap) [t | (t, _) <- loaded1] of
    Left refusal ->
      assertFailure ("post-swap catalog refused: " ++ renderIdentityRefusal refusal)
    Right planAfter ->
      assertEqual "post-swap layout is steady" [] (planSeeds planAfter)
  let objsOf tid = sort [orId oo | (_, os) <- loaded1, oo <- os, orToken oo == tid]
  assertEqual "credentials follow identities"
    [ ("1234", TokenId 1, objsOf (TokenId 1))
    , ("3456", TokenId 3, objsOf (TokenId 3))
    , ("2345", TokenId 2, objsOf (TokenId 2))
    ]
    (credentialReach cfgSwap loaded1)
  spare <- case planSlotMoves [(TokenId 2, SlotId 7)] [t | (t, _) <- loaded1] of
    Left refusal -> assertFailure ("spare move must plan: " ++ show refusal)
    Right delta -> pure delta
  rSpare <- storeCommit s spare
  assertEqual "spare move commits" Committed rSpare
  assertSlotProjection s [(TokenId 1, SlotId 0), (TokenId 2, SlotId 7), (TokenId 3, SlotId 1)]
  loadedSpare <- expectLoaded s
  back <- case planSlotMoves [(TokenId 2, SlotId 2)] [t | (t, _) <- loadedSpare] of
    Left refusal -> assertFailure ("return move must plan: " ++ show refusal)
    Right delta -> pure delta
  rBack <- storeCommit s back
  assertEqual "return move commits" Committed rBack
  assertSlotProjection s [(TokenId 1, SlotId 0), (TokenId 2, SlotId 2), (TokenId 3, SlotId 1)]

-- | A fresh store seeds every configured token: each seed
-- carries its pinned identity, slot, and label with generation
-- zero and fresh auth.
testIdentityFreshSeeds :: Opener -> IO ()
testIdentityFreshSeeds o = withStore o $ \s -> do
  loaded <- expectLoaded s
  assertEqual "fresh store loads empty" [] loaded
  cfg <- parseCatalog (catalogDoc threeLabels threeSo threeUser ["1", "2", "3"])
  case reconcileIdentities (desiredTokens cfg) [] of
    Left refusal -> assertFailure ("fresh seeds refused: " ++ renderIdentityRefusal refusal)
    Right plan -> do
      let seeds = planSeeds plan
      assertEqual "three seeds" 3 (length seeds)
      assertEqual "seed layout"
        [(TokenId 1, SlotId 0), (TokenId 2, SlotId 1), (TokenId 3, SlotId 2)]
        [(trId t, trSlot t) | t <- seeds]
      assertEqual "seed labels" threeLabels [trLabel t | t <- seeds]
      assertEqual "seed generations" [Generation 0, Generation 0, Generation 0]
        [trGeneration t | t <- seeds]
      assertEqual "seed auths" [tokenAuthNew, tokenAuthNew, tokenAuthNew]
        [trAuth t | t <- seeds]

-- | Token-object template with a distinct label.
idTmpl :: BS.ByteString -> [(AttributeType, AttributeValue)]
idTmpl label =
  [ (AttrClass, ValULong 3)
  , (AttrKeyType, ValULong 5)
  , (AttrToken, ValBool True)
  , (AttrLabel, ValBytes label)
  , (AttrValue, ValBytes "id3-bytes")
  ]
