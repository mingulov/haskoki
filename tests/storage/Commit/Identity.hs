{- | Commit-protocol identity cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Commit.Identity
  ( identityCases
  ) where

import qualified Data.Map.Strict as Map
import Test.Tasty (TestTree)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , DesiredToken (..)
  , IdentityRefusal (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , ReconcilePlan (..)
  , Store (..)
  , StoreDelta (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , noFaults
  , planSlotMoves
  , reconcileIdentities
  , renderIdentityRefusal
  )
import Haskoki.Runtime.Catalog (identityCatalog)
import Haskoki.Runtime.Config (Config (..), parseConfig)
import Haskoki.Types
  ( ObjectId (..)
  , SlotId (..)
  , TokenId (..)
  )
import StoreSpec (expectInspect, expectRight)
import Commit.Fixtures

-- ---------------------------------------------------------------------------
-- Identity upgrade fixtures
-- ---------------------------------------------------------------------------

-- | The identity-upgrade cases every backend runs: legacy
-- stores reopen byte-identical under matching catalogs,
-- interrupted move sequences refuse until completed, and
-- positional downgrades over moved stores refuse. These
-- fixtures pin the no-mutation-of-old-stores behavior the
-- explicit move operation builds on; the same scenarios
-- through the production open live in StoreSpec's
-- standard-open group.
identityCases :: ((OpenWith -> IO ()) -> IO ()) -> [TestTree]
identityCases withIdentity =
  [ testCase "legacy store reopens byte-identical under matching config" $
      withIdentity testLegacyReopenStable
  , testCase "interrupted move sequence refuses until completed" $
      withIdentity testInterruptedMoveRefuses
  , testCase "positional downgrade over a moved store refuses" $
      withIdentity testDowngradeRefuses
  ]

-- | A @[tokens]@ document with the given parallel arrays (an
-- empty id list omits the @token_ids@ key).
tokensDoc :: [String] -> [String] -> [String] -> [String] -> String
tokensDoc labels soPins userPins ids = unlines $
  [ "schema_version = 1"
  , "[tokens]"
  , "labels = " ++ show labels
  , "so_pins = " ++ show soPins
  , "user_pins = " ++ show userPins
  ] ++ ["token_ids = " ++ show ids | not (null ids)]

-- | The legacy positional three-token document.
legacyThreeDoc :: String
legacyThreeDoc = tokensDoc
  ["haskoki-demo", "haskoki-ops", "haskoki-audit"]
  ["5678", "6789", "7890"]
  ["1234", "2345", "3456"]
  []

-- | The same catalog with pinned positional ids.
pinnedThreeDoc :: String
pinnedThreeDoc = tokensDoc
  ["haskoki-demo", "haskoki-ops", "haskoki-audit"]
  ["5678", "6789", "7890"]
  ["1234", "2345", "3456"]
  ["1", "2", "3"]

-- | The swapped pinned document: audit at slot 1, ops at
-- slot 2, each with its own PINs.
swapThreeDoc :: String
swapThreeDoc = tokensDoc
  ["haskoki-demo", "haskoki-audit", "haskoki-ops"]
  ["5678", "7890", "6789"]
  ["1234", "3456", "2345"]
  ["1", "3", "2"]

-- | Parse a catalog document or fail the case.
parseUpgrade :: String -> IO Config
parseUpgrade body = case parseConfig body of
  Left err -> assertFailure ("catalog must parse: " ++ show err)
  Right cfg -> pure cfg

-- | Desired tokens from a config, in slot order.
desiredUpgrade :: Config -> [DesiredToken]
desiredUpgrade cfg =
  [ DesiredToken slot tid label
  | (slot, (tid, label)) <- Map.toAscList (identityCatalog cfg)
  ]

-- | Open the case identity with default limits and no faults.
openClean :: OpenWith -> IO Store
openClean open = open defaultLimits noFaults >>= expectRight "open"

-- | Load every token with its objects or fail the case.
loadedOf :: Store -> IO [(TokenRecord, [ObjectRecord])]
loadedOf s = storeLoadTokens s >>= expectRight "load tokens"

-- | Exact stored bytes: table, key, and full document per row.
bytesOf :: Store -> IO [(String, String, String)]
bytesOf s = do
  docs <- expectInspect s
  pure [(docTable d, docKey d, docJson d) | d <- docs]

-- | Seed a legacy positional store: identities positional,
-- generation one, each token owning one object.
seedIdentityThree :: Store -> IO [TokenRecord]
seedIdentityThree store = do
  let toks =
        [ (demoToken (TokenId 1)) { trSlot = SlotId 0, trLabel = "haskoki-demo" }
        , (demoToken (TokenId 2)) { trSlot = SlotId 1, trLabel = "haskoki-ops" }
        , (demoToken (TokenId 3)) { trSlot = SlotId 2, trLabel = "haskoki-audit" }
        ]
      objs =
        [ demoObject (TokenId 1) (ObjectId 1)
        , demoObject (TokenId 2) (ObjectId 2)
        , demoObject (TokenId 3) (ObjectId 3)
        ]
  result <- storeCommit store emptyDelta
    { sdPutTokens = toks
    , sdPutObjects = [ObjectPut Nothing o | o <- objs]
    }
  assertEqual "upg seed commit" Committed result
  pure toks

-- | A legacy positional store (seeded the way older releases
-- wrote: positional identities, no pinned catalog) closes and
-- reopens byte-identical under both the matching legacy
-- catalog and the matching pinned catalog. The steady
-- reconcile plans nothing: reopening never mutates an old
-- store.
testLegacyReopenStable :: OpenWith -> IO ()
testLegacyReopenStable open = do
  s1 <- openClean open
  _ <- seedIdentityThree s1
  bytesSeeded <- bytesOf s1
  storeClose s1
  s2 <- openClean open
  bytesReopened <- bytesOf s2
  assertEqual "close/reopen preserves legacy bytes exactly" bytesSeeded bytesReopened
  loaded <- loadedOf s2
  cfgLegacy <- parseUpgrade legacyThreeDoc
  case reconcileIdentities (desiredUpgrade cfgLegacy) [t | (t, _) <- loaded] of
    Left refusal ->
      assertFailure ("legacy steady state refused: " ++ renderIdentityRefusal refusal)
    Right plan -> assertEqual "legacy steady state plans nothing" [] (planSeeds plan)
  cfgPinned <- parseUpgrade pinnedThreeDoc
  case reconcileIdentities (desiredUpgrade cfgPinned) [t | (t, _) <- loaded] of
    Left refusal ->
      assertFailure ("pinned steady state refused: " ++ renderIdentityRefusal refusal)
    Right plan -> assertEqual "pinned steady state plans nothing" [] (planSeeds plan)
  bytesFinal <- bytesOf s2
  assertEqual "steady reconciles write nothing" bytesSeeded bytesFinal
  storeClose s2

-- | An interrupted move sequence (one leg committed, the rest
-- never issued) reopens refused under BOTH the old and the
-- target catalog: the mid-state matches neither endpoint, so
-- the operator completes the remaining legs explicitly and
-- only then reconciles clean.
testInterruptedMoveRefuses :: OpenWith -> IO ()
testInterruptedMoveRefuses open = do
  s1 <- openClean open
  _ <- seedIdentityThree s1
  loaded <- loadedOf s1
  move <- case planSlotMoves [(TokenId 2, SlotId 7)] [t | (t, _) <- loaded] of
    Left refusal -> assertFailure ("first leg must plan: " ++ show refusal)
    Right delta -> pure delta
  rMove <- storeCommit s1 move
  assertEqual "first leg commits" Committed rMove
  storeClose s1
  -- The crash window: reopen with only the first leg durable.
  s2 <- openClean open
  bytesMid <- bytesOf s2
  loadedMid <- loadedOf s2
  let storedMid = [t | (t, _) <- loadedMid]
  cfgOld <- parseUpgrade legacyThreeDoc
  case reconcileIdentities (desiredUpgrade cfgOld) storedMid of
    Left (RefuseSlotChanged tid _ _ _) ->
      assertEqual "old catalog sees drifted id 2" (TokenId 2) tid
    other -> assertFailure
      ("interrupted state must refuse the old catalog: " ++ show other)
  cfgTarget <- parseUpgrade swapThreeDoc
  case reconcileIdentities (desiredUpgrade cfgTarget) storedMid of
    Left (RefuseSlotChanged {}) -> pure ()
    other -> assertFailure
      ("interrupted state must refuse the target catalog: " ++ show other)
  bytesRefused <- bytesOf s2
  assertEqual "refused reopens preserve the mid-state exactly" bytesMid bytesRefused
  -- Complete the reroute explicitly: audit to slot 1, ops home
  -- to slot 2.
  rest <- case planSlotMoves [(TokenId 3, SlotId 1), (TokenId 2, SlotId 2)] storedMid of
    Left refusal -> assertFailure ("remaining legs must plan: " ++ show refusal)
    Right delta -> pure delta
  rRest <- storeCommit s2 rest
  assertEqual "remaining legs commit" Committed rRest
  loadedDone <- loadedOf s2
  case reconcileIdentities (desiredUpgrade cfgTarget) [t | (t, _) <- loadedDone] of
    Left refusal ->
      assertFailure ("completed layout refused: " ++ renderIdentityRefusal refusal)
    Right plan -> assertEqual "completed layout is steady" [] (planSeeds plan)
  storeClose s2

-- | A positional downgrade (dropping @token_ids@) over a moved
-- store refuses: the legacy reading would seat the wrong
-- credential over moved objects, so the reconciler refuses
-- and the bytes survive exactly.
testDowngradeRefuses :: OpenWith -> IO ()
testDowngradeRefuses open = do
  s <- openClean open
  _ <- seedIdentityThree s
  loaded <- loadedOf s
  swap <- case planSlotMoves [(TokenId 2, SlotId 2), (TokenId 3, SlotId 1)] [t | (t, _) <- loaded] of
    Left refusal -> assertFailure ("swap must plan: " ++ show refusal)
    Right delta -> pure delta
  rSwap <- storeCommit s swap
  assertEqual "swap commits" Committed rSwap
  storeClose s
  s2 <- openClean open
  loadedMoved <- loadedOf s2
  bytesBefore <- bytesOf s2
  cfgLegacy <- parseUpgrade legacyThreeDoc
  case reconcileIdentities (desiredUpgrade cfgLegacy) [t | (t, _) <- loadedMoved] of
    Left (RefuseSlotChanged tid _ _ _) ->
      assertEqual "downgrade hits id 2" (TokenId 2) tid
    other -> assertFailure ("positional downgrade must refuse: " ++ show other)
  bytesAfter <- bytesOf s2
  assertEqual "refused downgrade preserves bytes exactly" bytesBefore bytesAfter
  storeClose s2
