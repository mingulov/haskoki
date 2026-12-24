{- | Detached durable token identity.
-}
module Haskoki.Runtime.Storage.TokenIdentity
  ( DesiredToken (..)
  , IdentityRefusal (..)
  , ReconcilePlan (..)
  , tokensWithoutCredentials
  , reconcileIdentities
  , renderIdentityRefusal
  , labelNotes
  , SlotMoveRefusal (..)
  , planSlotMoves
  , renderSlotMoveRefusal
  ) where

import qualified Data.ByteString.Char8 as BC8
import Data.Char (isPrint)
import Data.List (sort, sortOn)
import qualified Data.Set as Set
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Text.Encoding.Error (lenientDecode)
import Haskoki.Session
  ( tokenAuthNew
  )
import Haskoki.Types
  ( Generation (..)
  , SlotId (..)
  , TokenId (..)
  )
import Haskoki.Runtime.Storage.Deltas
import Haskoki.Runtime.Storage.Records

-- ---------------------------------------------------------------------------
-- Durable token identity (configuration reconciliation contract)
-- ---------------------------------------------------------------------------
--
-- A token's durable identity is its 'TokenId'; the serving slot is a
-- separate assignment ('trSlot'). Configuration seeds a NEW token;
-- an EXISTING durable token is authoritative over its identity,
-- label, slot, objects, jobs, and auth counters. Labels alone
-- never identify a token.
--
-- 'reconcileIdentities' compares the configured catalog against the
-- stored tokens at open. Matches proceed; new identities seed;
-- every ambiguous identity-changing reconfiguration REFUSES with
-- an 'IdentityRefusal' carrying an actionable message
-- ('renderIdentityRefusal'). There are no automatic migrations:
-- a reorder of pinned ids, an insertion that shifts slots, or a
-- removal reopens refused, with the durable
-- bytes untouched, until the operator either restores the
-- matching catalog or performs the explicit slot move
-- ('planSlotMoves'). The label is not part of identity either:
-- the configured one counts when the token is created, later only
-- @C_InitToken@ changes it, and 'labelNotes' tells where the two
-- differ. PINs are not part of identity: a token's
-- PINs are its durable credential row (seeded from the catalog
-- when the token is created), so a later catalog PIN edit is
-- accepted here and changes nothing durable. The credential
-- lifecycle itself stays outside this contract.
--
-- The home anchor is unconditional: 'TokenId' 1 sits at 'SlotId'
-- 0 and 'SlotId' 0 holds 'TokenId' 1. The configuration parser,
-- the reconciler, and the move planner each enforce it, so no
-- layer can silently relocate the home token.
--
-- Version and refusal policy, one layer at a time:
--
-- * Configuration keeps @schema_version = 1@: the @token_ids@
--   key is optional and additive, so older files parse
--   unchanged (legacy positional reading: slot @n@ owns
--   @TokenId (n+1)@). Dropping @token_ids@ from a file is a
--   downgrade to that positional reading: it reopens only when
--   the positional layout still matches the durable one, and
--   otherwise refuses (never silently reassigns).
-- * Durable documents keep @format_version = 1@ with no new
--   fields: 'TokenRecord' already separates identity
--   (@token_id@) from assignment (@slot@). Unknown format
--   versions keep refusing on decode, as before.
-- * The SQLite schema marker is @schema_version = 3@: versions 1
--   and 2 refuse at open as migration-required without writing a
--   byte (only the explicit @store migrate@ upgrades them), and
--   any other version refuses as unsupported. The durable
--   documents keep @format_version = 1@.
-- * An interrupted multi-step move sequence reopens refused:
--   the mid-state matches neither endpoint, the reconciler
--   names the first drifted token, and the operator completes
--   the remaining moves explicitly. Nothing auto-repairs and
--   nothing rolls back on its own.
-- * Binary rollback sits outside this contract: a moved store
--   keeps versions every predecessor accepts, but
--   predecessors predate reconciliation and would serve the
--   moved layout positionally (the wrong credential over
--   moved objects). Operators upgrade every serving binary
--   before moving tokens and never roll one back across a
--   move; a future format bump is the mechanism that would
--   make such rollback refuse loudly.

-- | One configured token as the reconciler sees it: serving
-- slot, stable identity, and label. PINs are not part of
-- identity (see the section note above).
data DesiredToken = DesiredToken
  { dtSlot :: !SlotId
  , dtId :: !TokenId
  , dtLabel :: !String
  } deriving (Eq, Show)

-- | Why the configured catalog cannot serve the durable store.
-- Every constructor renders through 'renderIdentityRefusal' to
-- an actionable operator message; the open then fails without
-- writing.
data IdentityRefusal
  = RefuseDuplicateDesired !TokenId
  | RefuseHomeAnchor !TokenId !SlotId
  | RefuseStoredUnconfigured !TokenId !SlotId !String
  -- | Only for a token without a credential row: the catalog entry is
  -- about to supply its PINs, so it must be the entry of this token.
  | RefuseLabelChanged !TokenId !SlotId !String !String
  | RefuseLabelTaken !TokenId !SlotId !String !TokenId
  | RefuseSlotChanged !TokenId !SlotId !SlotId !String
  deriving (Eq, Show)

-- | The accepted reconciliation outcome: the tokens to seed
-- (identities the configuration names and the store does not
-- hold yet). An empty plan is the steady state: the open
-- proceeds and commits nothing.
data ReconcilePlan = ReconcilePlan
  { planSeeds :: ![TokenRecord]
  } deriving (Eq, Show)

-- | The stored tokens with no credential row, ascending by id: the
-- set a legacy store must freeze before it serves.
tokensWithoutCredentials :: [TokenRecord] -> [TokenId] -> [TokenId]
tokensWithoutCredentials tokens holders =
  sort [trId t | t <- tokens, trId t `Set.notMember` withRow]
  where
    withRow = Set.fromList holders

-- | Compare the configured catalog against the stored tokens.
-- Shape checks (home anchor, duplicate identities) run first;
-- then each stored token, in identity order, must be
-- configured at its durable slot (under any label: the durable
-- one serves);
-- then every configured-but-unknown identity becomes a seed
-- (generation zero, fresh auth), unless a stored token already has
-- its label. The first mismatch wins, so
-- the refusal is deterministic for a given pair of inputs.
reconcileIdentities :: [DesiredToken] -> [TokenRecord] -> Either IdentityRefusal ReconcilePlan
reconcileIdentities desired stored = do
  mapM_ checkAnchor desired
  checkDuplicates desired
  mapM_ checkStored (sortOn (unTokenId . trId) stored)
  mapM_ checkSeed seeds
  pure (ReconcilePlan seeds)
  where
    byId = [(dtId d, d) | d <- desired]
    storedIds = [trId t | t <- stored]
    checkAnchor d
      | dtId d == TokenId 1 && dtSlot d /= SlotId 0 =
          Left (RefuseHomeAnchor (dtId d) (dtSlot d))
      | dtSlot d == SlotId 0 && dtId d /= TokenId 1 =
          Left (RefuseHomeAnchor (dtId d) (dtSlot d))
      | otherwise = Right ()
    checkDuplicates ds = case dupIds (sort (map dtId ds)) of
      (tid : _) -> Left (RefuseDuplicateDesired tid)
      [] -> Right ()
    checkStored t = case lookup (trId t) byId of
      Nothing ->
        Left (RefuseStoredUnconfigured (trId t) (trSlot t) (trLabel t))
      Just d
        | trSlot t /= dtSlot d ->
            Left (RefuseSlotChanged (trId t) (trSlot t) (dtSlot d) (trLabel t))
        | otherwise -> Right ()
    checkSeed s = case [trId t | not (tokenBlank s), t <- stored, trLabel t == trLabel s] of
      holder : _ -> Left (RefuseLabelTaken (trId s) (trSlot s) (trLabel s) holder)
      [] -> Right ()
    seeds =
      [ TokenRecord tid slot (Generation 0) label tokenAuthNew
      | d <- desired
      , let tid = dtId d
      , let slot = dtSlot d
      , let label = dtLabel d
      , tid `notElem` storedIds
      ]

-- | Where a stored token has another label than its catalog entry, in
-- words for the operator who edited the entry and expects a new name.
labelNotes :: [DesiredToken] -> [TokenRecord] -> [String]
labelNotes desired stored =
  [ "the token in slot " ++ show (unSlotId (trSlot t)) ++ " is "
      ++ (if tokenBlank t then "blank" else "named \"" ++ labelText (trLabel t) ++ "\"")
      ++ ", not \"" ++ dtLabel d ++ "\" as in tokens.labels, which counts only when a token"
      ++ " is made. C_InitToken " ++ (if tokenBlank t then "names it"
        else "with a new label renames it, and empties it")
  | t <- sortOn (unSlotId . trSlot) stored
  , d <- desired
  , dtId d == trId t
  , trLabel t /= dtLabel d
  , not (null (dtLabel d)) -- blank when it was made
  ]

-- | A stored label as text: the store keeps the bytes a client gave.
-- Control characters become question marks.
labelText :: String -> String
labelText = map visible . T.unpack . TE.decodeUtf8With lenientDecode . BC8.pack
  where visible c = if isPrint c then c else '?'

-- | First repeated identity in a sorted list ('[]' when unique).
dupIds :: [TokenId] -> [TokenId]
dupIds (x : y : rest)
  | x == y = x : dupIds (y : rest)
  | otherwise = dupIds (y : rest)
dupIds _ = []

-- | How the messages name a token and a slot.
token :: TokenId -> String
token tid = "token " ++ show (unTokenId tid)

place :: SlotId -> String
place slot = "slot " ++ show (unSlotId slot)

-- | Render the operator message for a refusal: what drifted,
-- why the open refuses instead of migrating silently, and the
-- concrete next action (restore the entry, pin @token_ids@, or
-- run the explicit slot move).
renderIdentityRefusal :: IdentityRefusal -> String
renderIdentityRefusal r = case r of
  RefuseDuplicateDesired tid ->
    "the token catalog lists " ++ token tid ++ " twice: stable identities "
      ++ "must be unique. Give each [tokens] entry its own token_ids value "
      ++ "and reopen."
  RefuseHomeAnchor tid slot ->
    "the token catalog seats " ++ token tid ++ " in " ++ place slot ++ ": "
      ++ "slot 0 always has token 1. Restore "
      ++ "[tokens] so slot 0 carries token_ids 1 and reopen."
  RefuseStoredUnconfigured tid slot label ->
    "the stored " ++ token tid ++ " (\"" ++ label ++ "\" in " ++ place slot
      ++ ") has no catalog entry: the durable token is authoritative and "
      ++ "is never pruned automatically, so its objects and auth state "
      ++ "stay exactly as stored. Restore its [tokens] entry (with its "
      ++ "pinned token_ids value) and reopen; "
      ++ "a token cannot be removed by editing the catalog."
  RefuseLabelChanged tid slot durableLabel desiredLabel ->
    "the stored " ++ token tid ++ " in " ++ place slot ++ " is labeled \""
      ++ durableLabel ++ "\" but the catalog says \"" ++ desiredLabel
      ++ "\", and the token has no PINs of its own yet: the migration "
      ++ "would give it the PINs of an entry that may belong to another "
      ++ "token. Restore the label in [tokens] and migrate again."
  RefuseLabelTaken tid slot label holder ->
    "the token catalog adds " ++ token tid ++ " in " ++ place slot ++ " as \""
      ++ label ++ "\", but stored " ++ token holder ++ " has that label. "
      ++ "Give the new [tokens] entry another label and reopen."
  RefuseSlotChanged tid durableSlot desiredSlot label ->
    "the stored " ++ token tid ++ " (\"" ++ label ++ "\") is in "
      ++ place durableSlot ++ " but the catalog seats it in " ++ place desiredSlot
      ++ ": slot assignment is separate from token identity and never "
      ++ "moves automatically, so the wrong credential cannot silently "
      ++ "reach this token's objects. Either restore the durable slot "
      ++ "in [tokens], or move the token with the Haskell library "
      ++ "operation planSlotMoves (committed before reopening; there is "
      ++ "no installed command for it) and then reopen with the new layout."

-- | Why an explicit slot move cannot run. Every constructor
-- renders through 'renderSlotMoveRefusal'.
data SlotMoveRefusal
  = MoveUnknownToken !TokenId
  | MoveHomeAnchored !TokenId !SlotId
  | MoveTargetClash !SlotId
  | MoveDuplicateMover !TokenId
  | MoveSlotOccupied !SlotId !TokenId
  | MoveBadSlot !SlotId
  deriving (Eq, Show)

-- | Plan the explicit slot-move operation: the ONLY path by
-- which a served token changes slots. The plan is one atomic
-- delta, validated against the projected layout before
-- anything commits:
--
-- * every moved token must exist ('MoveUnknownToken');
-- * no target may be negative ('MoveBadSlot');
-- * the home anchor holds in the projection: 'TokenId' 1
--   stays at 'SlotId' 0 and nothing else enters 'SlotId' 0
--   ('MoveHomeAnchored');
-- * two moves in one plan must not claim the same target
--   ('MoveTargetClash');
-- * a token must appear at most once per plan
--   ('MoveDuplicateMover'): list each moved token once with
--   its final target, never two legs for one token;
-- * a target held by a token outside the plan stays put
--   ('MoveSlotOccupied', naming the holder); a holder that
--   itself moves away vacates, so swaps and rotation chains
--   commit atomically in one plan, while a lone move onto an
--   occupied slot reroutes through a free slot first.
--
-- Moves that change nothing filter out, so a fully settled
-- plan is the empty delta (idempotent, commits nothing).
-- Objects, jobs, labels, generations, and auth counters ride
-- along untouched: only the serving slot changes, and only
-- this operation changes it.
planSlotMoves :: [(TokenId, SlotId)] -> [TokenRecord] -> Either SlotMoveRefusal StoreDelta
planSlotMoves moves stored = do
  mapM_ checkTarget moves
  mapM_ checkKnown moves
  checkMovers moving
  checkClash moving
  mapM_ checkAnchor moving
  mapM_ (checkVacated (map fst moving)) moving
  pure emptyDelta { sdPutTokens = puts }
  where
    byId = [(trId t, t) | t <- stored]
    current = [(trId t, trSlot t) | t <- stored]
    moving = [(tid, slot) | (tid, slot) <- moves, lookup tid current /= Just slot]
    checkTarget (_, slot)
      | unSlotId slot < 0 = Left (MoveBadSlot slot)
      | otherwise = Right ()
    checkKnown (tid, _)
      | tid `elem` map fst current = Right ()
      | otherwise = Left (MoveUnknownToken tid)
    checkMovers ms = case dupIds (sort (map fst ms)) of
      (tid : _) -> Left (MoveDuplicateMover tid)
      [] -> Right ()
    checkClash ms = case dupSlots (sort (map snd ms)) of
      (slot : _) -> Left (MoveTargetClash slot)
      [] -> Right ()
    checkAnchor (tid, slot)
      | tid == TokenId 1 && slot /= SlotId 0 = Left (MoveHomeAnchored tid slot)
      | slot == SlotId 0 && tid /= TokenId 1 = Left (MoveHomeAnchored tid slot)
      | otherwise = Right ()
    checkVacated movers (_, target) = case lookup target holders of
      Nothing -> Right ()
      Just holder
        | holder `elem` movers -> Right ()
        | otherwise -> Left (MoveSlotOccupied target holder)
      where
        holders = [(slot, tid) | (tid, slot) <- current]
    puts = [t { trSlot = target } | (tid, target) <- moving, Just t <- [lookup tid byId]]

-- | First repeated slot in a sorted list ('[]' when unique).
dupSlots :: [SlotId] -> [SlotId]
dupSlots (x : y : rest)
  | x == y = x : dupSlots (y : rest)
  | otherwise = dupSlots (y : rest)
dupSlots _ = []

-- | Render the operator message for a refused move plan.
renderSlotMoveRefusal :: SlotMoveRefusal -> String
renderSlotMoveRefusal r = case r of
  MoveUnknownToken tid ->
    "cannot move " ++ token tid ++ ": no stored token carries that "
      ++ "identity. List the stored token ids and move one of them."
  MoveHomeAnchored tid slot ->
    "cannot move " ++ token tid ++ " to " ++ place slot ++ ": slot 0 is "
      ++ "always token 1. The home token "
      ++ "never moves and no other token enters slot 0."
  MoveTargetClash slot ->
    "two moves in one plan claim " ++ place slot ++ ": each target "
      ++ "slot takes exactly one token. Split the plan so every "
      ++ "target is distinct."
  MoveDuplicateMover tid ->
    token tid ++ " is listed twice in one move plan: list each "
      ++ "moved token once with its final target slot."
  MoveSlotOccupied slot holder ->
    place slot ++ " is held by " ++ token holder ++ ", which this plan "
      ++ "does not move: a lone move never displaces another token. "
      ++ "Either include " ++ token holder ++ " in the same plan "
      ++ "(swaps and rotation chains commit atomically) or reroute "
      ++ "through a free slot first."
  MoveBadSlot slot ->
    "cannot move a token to " ++ place slot ++ ": slot numbers start "
      ++ "at 0. Pick a non-negative target slot."
