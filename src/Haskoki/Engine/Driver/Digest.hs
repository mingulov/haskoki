{- | The digest mechanisms of the engine.
-}
module Haskoki.Engine.Driver.Digest
  ( digestAlgFor
  ) where

import Haskoki.Engine.Backend (DigestAlg, digestOfStem)
import Haskoki.Recipe.Digest (digestRecipeFor, digestStem)
import Haskoki.Registry (MechanismId)

-- | The engine's algorithm for a digest mechanism.
digestAlgFor :: MechanismId -> Maybe DigestAlg
digestAlgFor mech = digestRecipeFor mech >>= digestOfStem . digestStem
