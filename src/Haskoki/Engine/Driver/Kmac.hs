{- | KMAC driver mapping: the enabled experimental rows to 'MacSpec'.

'kmacSpecFor' agrees with the recipe table ('kmacRecipeFor',
'kmacParamsValid'), threading the exact tag length and the
customization string into 'MacKMAC128'/'MacKMAC256'. The
params-carried key handle never reaches the backend (the
operation planner already judged the params/init equality).
-}
module Haskoki.Engine.Driver.Kmac
  ( kmacSpecFor
  , isKmacMech
  ) where

import Data.ByteString (ByteString)
import Data.Maybe (isJust)

import Haskoki.Engine.Backend (MacSpec (..))
import Haskoki.Recipe.Kmac
  ( KmacRecipe (..)
  , decodeKmacParams
  , kmacParamsValid
  , kmacRecipeFor
  )
import Haskoki.Registry (MechanismId)

-- | Map a covered (mechanism, params) pair to its backend spec.
-- 'Nothing' refuses honestly: foreign id, malformed frame, or a
-- length outside 1..256.
kmacSpecFor :: MechanismId -> ByteString -> Maybe MacSpec
kmacSpecFor mech params
  | Just r <- kmacRecipeFor mech
  , kmacParamsValid r params
  , Just (_, macLen, custom) <- decodeKmacParams params =
      case krStrength r of
        128 -> Just (MacKMAC128 macLen custom)
        256 -> Just (MacKMAC256 macLen custom)
        _ -> Nothing
  | otherwise = Nothing

-- | Whether the mechanism id belongs to the KMAC group (covered or
-- not: the driver error branch distinguishes malformed KMAC params
-- from foreign ids).
isKmacMech :: MechanismId -> Bool
isKmacMech mech = isJust (kmacRecipeFor mech)
