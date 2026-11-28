{- | Shared descriptor-builder combinators.

Small pure helpers behind the curated tables: baseline spans,
identity refs, synthetic routes, the no-parameter codec, generated
inventory aliases, and the promoted-descriptor smart constructor.
Both table modules build on these; the registry shell never uses
them directly.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.TableBuilders
  ( allBaselines
  , idSources
  , synthRoute
  , noParams
  , generatedAliases
  , mechRoute
  , promotedDesc
  ) where

import Data.Text (Text)
import Data.Word (Word64)
import Haskoki.Registry.Generated (generatedInventory, mustGeneratedId)
import Haskoki.Registry.Types
import Haskoki.Types (Pkcs11Version (..))
-- | All four baseline interfaces.
allBaselines :: [Pkcs11Version]
allBaselines = [Pkcs11_2_40, Pkcs11_3_0, Pkcs11_3_1, Pkcs11_3_2]

-- | Identity ref: the single locked header, naming the exact @CKM_*@
-- definition in the byte-locked artifact.
idSources :: MechanismName -> [SourceRef]
idSources ck =
  [ SourceRef "S-PD-32" ("pkcs11.h:" <> ck) ]

-- | One source-backed synthetic route (A37: same fixture/seed/schedule
-- gives equivalent normalized outputs).
synthRoute :: Operation -> MechanismName -> RoutePolicy
synthRoute op ck = RoutePolicy op (idSources ck) ["A37"]

noParams :: ParameterCodec
noParams = ParameterCodec "no-params" 1

-- | Aliases for one inventoried id, resolved through the generated
-- table (header-derived, never hand-typed). Unknown ids (test-local)
-- carry no aliases.
generatedAliases :: MechanismId -> [MechanismName]
generatedAliases (MechanismId w) =
  [ a | (w', _, als) <- generatedInventory, w' == w, a <- als ]

-- | One source-backed route over the identity ref.
mechRoute :: Operation -> MechanismName -> [Text] -> RoutePolicy
mechRoute op ck cases = RoutePolicy op (idSources ck) cases

-- | Promote one inventoried mechanism to a behavior descriptor: id
-- and aliases resolve through the generated table (never hand-typed);
-- baseline span, family, codec, routes and key bounds are the
-- reviewed promotion content.
promotedDesc :: MechanismName -> [Pkcs11Version] -> Family -> ParameterCodec
             -> [RoutePolicy] -> KeySizeUnit -> Word64 -> Word64 -> Descriptor
promotedDesc name baseline fam codec routes unit lo hi =
  let mid = MechanismId (mustGeneratedId name)
  in Descriptor
    { descId = mid
    , descCanonical = name
    , descAliases = generatedAliases mid
    , descBaseline = baseline
    , descFamily = fam
    , descCodec = Just codec
    , descRoutes = routes
    , descKeyUnit = unit
    , descMinKey = lo
    , descMaxKey = hi
    }
