{- | Finding the row of a recipe table by mechanism id. -}
module Haskoki.Recipe.Lookup
  ( recipeLookup
  ) where

import qualified Data.Map.Strict as Map
import Data.Word (Word64)

import Haskoki.Registry.Types (MechanismId (..), MechanismName)

-- | The lookup of one table: how to get an id from a name, the name of a
-- row, and the rows. The first row of a mechanism counts. The map is made
-- once, where the result is a constant.
recipeLookup
  :: (MechanismName -> Word64) -> (r -> MechanismName) -> [r]
  -> MechanismId -> Maybe r
recipeLookup idOf nameOf rows = (`Map.lookup` table)
  where
    table = Map.fromListWith (\_ first -> first)
      [(MechanismId (idOf (nameOf r)), r) | r <- rows]
