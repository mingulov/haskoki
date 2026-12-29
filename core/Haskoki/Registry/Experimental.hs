{- | Experimental registry: the curated registry plus enabled behavior.

'experimentalRegistry' extends 'curatedRegistry' with the behavior
descriptors of the enabled experimental mechanisms (the KMAC
sign/verify rows; later units add the rest) and extends the
catalog by every enabled id (rows without behavior yet stay
inventory-only, never executable). Nothing else changes: the
stable inventory, behavior and catalog projections keep their
exact contents, and 'curatedRegistry' itself never serves an
experimental id.

Descriptors resolve ids through the experimental generated table
(never hand-typed); routes cite the working allocation source.
The baseline span is empty: no published interface carries these
mechanisms.

This module is pure core: no IO, no FFI, no engine imports.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.Experimental
  ( kmacDescs
  , expRoute
  , experimentalEnabled
  , experimentalRegistry
  ) where

import Control.Monad (foldM)
import Data.Text (Text)
import Data.Word (Word64)

import Haskoki.Recipe.Kmac (KmacRecipe (..), kmacCodecFor, kmacRecipes)
import Haskoki.Registry
  ( Descriptor (..)
  , MechanismId (..)
  , Operation (..)
  , ParameterCodec
  , Registry
  , RoutePolicy (..)
  , SourceRef (..)
  , addInventory
  , curatedRegistry
  , inventoryIds
  , lookupBehavior
  , mechanismList
  , registerDescriptor
  , setCatalog
  )
import Haskoki.Registry.Experimental.Generated
  ( experimentalInventory
  , mustExperimentalId
  )
import Haskoki.Registry.Types (Family (..), KeySizeUnit (..), MechanismName)

-- | Aliases for one enabled experimental id, resolved through the
-- generated table (never hand-typed).
experimentalAliases :: MechanismId -> [MechanismName]
experimentalAliases (MechanismId w) =
  [ a | (w', _, als) <- experimentalInventory, w' == w, a <- als ]

-- | One source-backed route over the working allocation ref.
expRoute :: Operation -> MechanismName -> [Text] -> RoutePolicy
expRoute op ck cases =
  RoutePolicy op [SourceRef "S-TC-33-WORKING" ("raw_ids.db:" <> ck)] cases

-- | Promote one enabled experimental mechanism to a behavior
-- descriptor: id and aliases resolve through the experimental
-- generated table (never hand-typed); the baseline span is empty
-- (no published interface carries it).
experimentalDesc :: MechanismName -> Family -> ParameterCodec
                 -> [RoutePolicy] -> KeySizeUnit -> Word64 -> Word64 -> Descriptor
experimentalDesc name fam codec routes unit lo hi =
  let mid = MechanismId (mustExperimentalId name)
  in Descriptor
    { descId = mid
    , descCanonical = name
    , descAliases = experimentalAliases mid
    , descBaseline = []
    , descFamily = fam
    , descCodec = Just codec
    , descRoutes = routes
    , descKeyUnit = unit
    , descMinKey = lo
    , descMaxKey = hi
    }

-- | The KMAC behavior group, derived from the recipe table: one
-- descriptor per recipe row, codec from 'kmacCodecFor', sign and
-- verify routes citing synthetic A37 and real-KAT A39. No message
-- routes: the draft claims sign/verify only. Any generic secret or
-- KMAC key; the bounds are the pinned backend's (4..512 bytes).
kmacDescs :: [Descriptor]
kmacDescs =
  [ experimentalDesc (krName r) FamilyMac
      (kmacCodecFor r)
      [ expRoute OpSign (krName r) ["A37", "A39"]
      , expRoute OpVerify (krName r) ["A37", "A39"]
      ]
      KeyBytes 4 512
  | r <- kmacRecipes
  ]

-- | Whether a registry serves experimental behavior: any enabled
-- experimental id carries behavior. The C discovery gate asks this
-- through the instance rules (no config reaches C directly).
experimentalEnabled :: Registry -> Bool
experimentalEnabled reg =
  any hasBehavior [MechanismId w | (w, _, _) <- experimentalInventory]
  where
    hasBehavior mid = case lookupBehavior reg mid of
      Just _ -> True
      Nothing -> False

-- | The curated registry plus the enabled experimental behavior:
-- the behavior descriptors registered, every other enabled id an
-- inventory-only row (catalog-only, never executable), the catalog
-- extended by all enabled ids. Fails loudly at first use when
-- registration or the catalog extension rejects (same discipline
-- as 'curatedRegistry').
experimentalRegistry :: Registry
experimentalRegistry =
  case build of
    Right r -> r
    Left err -> error ("experimentalRegistry: " ++ show err)
  where
    build = do
      r1 <- foldM registerDescriptor curatedRegistry kmacDescs
      let have = inventoryIds r1
          bare = [(w, n, als) | (w, n, als) <- experimentalInventory
                              , MechanismId w `notElem` have]
      r2 <- foldM (\r (w, n, als) -> addInventory r (MechanismId w) n als) r1 bare
      setCatalog r2 (mechanismList curatedRegistry ++
        [MechanismId w | (w, _, _) <- experimentalInventory])
