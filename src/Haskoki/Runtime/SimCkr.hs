{- | Sim-gated CKR override policy for the scenario runner.

The override map rides the runner path as explicit data (seeded and
live maps on the runner state, both defaulting to empty): this
module never reads ambient configuration beyond the 'Config' value
its callers pass in, and core code never sees the maps at all.

Enablement predicate (two distinct activation paths):

* config activation: 'seedCkrOverrides' seeds entries from
  @sim.ckr_overrides@, consulted only while @sim.enabled@ holds
  (the 'seedFault' discipline);
* verb activation: @ckr.override@ steps arm entries live, accepted
  only on a test-enabled instance ('withSimGate' over
  @control.test_enabled@), consulted only while that holds.

'lookupCkrOverride' consults a verb entry first, then a seeded
entry, each under its own gate; anything else (empty maps, closed
gates, untraced verbs) answers 'Nothing' and the runner serves its
unmodified result. The traced-function vocabulary is the single
'Config.simCkrVerbs' table.
-}
module Haskoki.Runtime.SimCkr
  ( CkrOverrides
  , applyTokenScript
  , functionOfVerb
  , lookupCkrOverride
  , seedCkrOverrides
  , seedFault
  , simScript
  , withSimGate
  ) where

import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)

import Haskoki.Runtime.Config
  ( Config (..)
  , ControlCfg (..)
  , SimCfg (..)
  , simCkrVerbs
  )
import Haskoki.Runtime.Events
  ( TokenRegistry
  , insertToken
  , removeToken
  )
import Haskoki.Types (SlotId (..))

-- | Per-function override map: traced C function name to the CKR
-- code name replayed at the result boundary.
type CkrOverrides = Map String String

-- | The traced C function a runner verb reports, if it traces one.
-- Sim test controls answer 'Nothing': they are never overridable.
functionOfVerb :: String -> Maybe String
functionOfVerb verb = lookup verb simCkrVerbs

-- | Config activation: the seeded override map. Entries come from
-- @sim.ckr_overrides@ in file order with the last entry winning
-- per function (the delay-schedule precedence); the map is empty
-- unless @sim.enabled@ holds.
seedCkrOverrides :: Config -> CkrOverrides
seedCkrOverrides cfg
  | scEnabled (cfgSim cfg) = Map.fromList (scCkrOverrides (cfgSim cfg))
  | otherwise = Map.empty

-- | The consulted override for a traced function, if any: a live
-- (verb-armed) entry wins while @control.test_enabled@ holds,
-- else a seeded entry applies while @sim.enabled@ holds. Each
-- provenance stays under its own gate.
lookupCkrOverride :: Config -> CkrOverrides -> CkrOverrides -> String -> Maybe String
lookupCkrOverride cfg live seed fn =
  case Map.lookup fn live of
    Just code | ccTestEnabled (cfgControl cfg) -> Just code
    _ -> case Map.lookup fn seed of
      Just code | scEnabled (cfgSim cfg) -> Just code
      _ -> Nothing

-- | The effective token script (empty unless sim is enabled).
simScript :: Config -> [(String, Int)]
simScript cfg
  | scEnabled (cfgSim cfg) = scTokenScript (cfgSim cfg)
  | otherwise = []

-- | The seeded fault window (only when sim is enabled).
seedFault :: Config -> Maybe (Int, Int)
seedFault cfg
  | scEnabled sim = Just (scFaultWindowStart sim, scFaultWindowTicks sim)
  | otherwise = Nothing
  where sim = cfgSim cfg

-- | Run the token script in file order (config validation admits
-- only @insert N@ \/ @remove N@; anything else is a no-op).
applyTokenScript :: TokenRegistry -> [(String, Int)] -> IO ()
applyTokenScript reg script = mapM_ one script
  where
    one ("insert", s) = insertToken reg (SlotId s) >> pure ()
    one ("remove", s) = removeToken reg (SlotId s) >> pure ()
    one _ = pure ()

-- | Refuse sim verbs without mutation unless test-enabled (the
-- scenario.load gating discipline). These verbs also skip the
-- lifecycle gate: they are test controls that run on any instance
-- state.
withSimGate :: Config -> IO (Either String a) -> IO (Either String a)
withSimGate cfg action
  | ccTestEnabled (cfgControl cfg) = action
  | otherwise = pure (Left "test_instance_required (sim verbs need a test-enabled instance)")
