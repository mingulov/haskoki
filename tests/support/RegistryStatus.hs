{- | What a registry says about one mechanism, as the registry
tests ask it. The product asks 'lookupBehavior' and the catalog
directly, so this view lives with the tests.
-}
module RegistryStatus
  ( MechanismStatus (..)
  , describeStatus
  , isExecutable
  ) where

import Haskoki.Registry

-- | Executability status of one mechanism id.
data MechanismStatus
  = StatusUnknown
  | StatusCatalogOnly
  | StatusSupported
  deriving (Eq, Show)

-- | Status of one id: supported needs behavior; catalog membership
-- without behavior is catalog-only.
describeStatus :: Registry -> MechanismId -> MechanismStatus
describeStatus reg mid = case lookupBehavior reg mid of
  Just _ -> StatusSupported
  Nothing
    | mid `elem` mechanismList reg -> StatusCatalogOnly
    | otherwise -> StatusUnknown

-- | Executability: behavior present, catalog-listed, operation
-- permitted by the descriptor routes, and supported by the engine.
isExecutable :: Registry -> EngineCapabilities -> MechanismId -> Operation -> Bool
isExecutable reg caps mid op = case lookupBehavior reg mid of
  Nothing -> False
  Just d ->
    mid `elem` mechanismList reg
    && any ((== op) . routeOperation) (descRoutes d)
    && supports caps mid op
