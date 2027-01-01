{- | Descriptor registry: inventory/behavior/engine/catalog separation.

Header constants establish mechanism identity; they do not specify
legal operations or behavior. This registry keeps four projections
apart:

* official inventory: every baseline identifier and alias, including
  catalog-only and historical entries;
* behavior registry: only descriptors with a parameter codec and a
  source-backed operation policy;
* engine capabilities: executable @(mechanism, operation)@ pairs, owned
  by each backend but typed here so the pure core can intersect them;
* active token catalog: the configured projection exposed to consumers.

A catalog-only entry stays in the coverage denominator but never
becomes executable. Descriptors are only populated with concrete
reviewed rules; the header inventory is never mass-marked supported.

This module is pure core: no IO, no FFI, no engine imports.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry
  ( -- * Identifiers and vocabularies
    module Haskoki.Registry.Types
    -- * Descriptors
  , RegistryError (..)
    -- * Registry
  , Registry
  , InventoryEntry (..)
  , EngineCapabilities
  , mkCapabilities
  , supports
  , MechanismStatus (..)
  , emptyRegistry
  , addInventory
  , registerDescriptor
  , promoteInventory
  , setCatalog
  , lookupBehavior
  , lookupByName
  , behaviorRoutes
  , mechanismList
  , behaviorIds
  , inventoryIds
  , describeStatus
  , isExecutable
    -- * Curated population and dump
  , curatedRegistry
  , renderMechId
  , dumpRegistry
  ) where

import Control.Monad (foldM)
import Data.Char (toUpper)
import Data.List (sort, sortOn)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word64)
import Numeric (showHex)

import Haskoki.Registry.ExplicitTables
import Haskoki.Registry.Generated (generatedInventory)
import Haskoki.Registry.Tables
import Haskoki.Registry.Types

-- | Registration failures. Every case keeps the row out of the
-- behavior registry; nothing is silently widened.
data RegistryError
  = MissingCodec !MechanismName
  | MissingPolicy !MechanismName !Text
  | DuplicateMechanism !MechanismId
  | AliasConflict !MechanismName !MechanismId !MechanismId
  | UnknownCatalogMember !MechanismId
  | PromoteMismatch !MechanismId !MechanismName !MechanismName
  deriving (Eq, Show)

-- | Official-inventory row: identity and aliases only, no behavior.
data InventoryEntry = InventoryEntry
  { invCanonical :: !MechanismName
  , invAliases :: ![MechanismName]
  } deriving (Eq, Show)

-- | Executable @(mechanism, operation)@ pairs of one backend.
newtype EngineCapabilities = EngineCapabilities
  { unEngineCapabilities :: Set (MechanismId, Operation) }
  deriving (Eq, Show)

-- | Build capabilities from a pair list.
mkCapabilities :: [(MechanismId, Operation)] -> EngineCapabilities
mkCapabilities = EngineCapabilities . Set.fromList

-- | Test one executable pair.
supports :: EngineCapabilities -> MechanismId -> Operation -> Bool
supports (EngineCapabilities s) mid op = Set.member (mid, op) s

-- | Registry holding the inventory, behavior, and catalog projections.
data Registry = Registry
  { regInventory :: !(Map MechanismId InventoryEntry)
  , regBehavior :: !(Map MechanismId Descriptor)
  , regCatalog :: !(Set MechanismId)
  , regNames :: !(Map MechanismName MechanismId)
    -- ^ Every canonical name and alias of the inventory.
  } deriving (Eq, Show)

-- | Executability status of one mechanism id.
data MechanismStatus
  = StatusUnknown
  | StatusCatalogOnly
  | StatusSupported
  deriving (Eq, Show)

-- | Empty registry: no inventory, no behavior, no catalog.
emptyRegistry :: Registry
emptyRegistry = Registry Map.empty Map.empty Set.empty Map.empty

-- | Claim the names of a row: the names with the new claims, or the
-- first name that another row holds.
claimNames :: Registry -> MechanismId -> MechanismName -> [MechanismName]
           -> Either RegistryError (Map MechanismName MechanismId)
claimNames reg mid canon aliases =
  case [ (n, owner) | n <- canon : aliases
                   , Just owner <- [Map.lookup n (regNames reg)]
                   , owner /= mid ] of
    [] -> Right (Map.union (regNames reg)
      (Map.fromList [(n, mid) | n <- canon : aliases]))
    ((n, owner) : _) -> Left (AliasConflict n owner mid)

-- | Add an inventory-only row (catalog-only / historical). No codec or
-- policy is attached, so the row can never become executable.
addInventory :: Registry -> MechanismId -> MechanismName -> [MechanismName]
             -> Either RegistryError Registry
addInventory reg mid canon aliases
  | Map.member mid (regInventory reg) = Left (DuplicateMechanism mid)
  | otherwise = do
      names <- claimNames reg mid canon aliases
      let entry = InventoryEntry canon aliases
      Right reg
        { regInventory = Map.insert mid entry (regInventory reg)
        , regNames = names
        }

-- | Register a behavior descriptor. Rejects rows with no codec, with
-- no routes, or with any route lacking source refs, plus duplicate
-- ids and alias conflicts.
registerDescriptor :: Registry -> Descriptor -> Either RegistryError Registry
registerDescriptor reg d = do
  case descCodec d of
    Nothing -> Left (MissingCodec (descCanonical d))
    Just _ -> Right ()
  case descRoutes d of
    [] -> Left (MissingPolicy (descCanonical d) "no operation routes")
    routes -> case [ r | r <- routes, null (routeSources r) ] of
      [] -> Right ()
      (r : _) -> Left (MissingPolicy (descCanonical d)
        ("operation " <> operationName (routeOperation r) <> " has no source refs"))
  if Map.member (descId d) (regInventory reg)
    then Left (DuplicateMechanism (descId d))
    else Right ()
  names <- claimNames reg (descId d) (descCanonical d) (descAliases d)
  let entry = InventoryEntry (descCanonical d) (descAliases d)
  Right reg
    { regInventory = Map.insert (descId d) entry (regInventory reg)
    , regBehavior = Map.insert (descId d) d (regBehavior reg)
    , regNames = names
    }

-- | Promote a catalog-only inventory row to a behavior descriptor.
-- The id must already be in the inventory WITHOUT behavior, and the
-- descriptor's canonical name must match the inventory row exactly;
-- anything else is rejected (no silent renames, no double behavior,
-- no promotion of unknown ids). This is the catalog-to-behavior
-- path: identity comes from the generated inventory, behavior from
-- the reviewed descriptor.
promoteInventory :: Registry -> Descriptor -> Either RegistryError Registry
promoteInventory reg d = do
  case descCodec d of
    Nothing -> Left (MissingCodec (descCanonical d))
    Just _ -> Right ()
  case descRoutes d of
    [] -> Left (MissingPolicy (descCanonical d) "no operation routes")
    routes -> case [ r | r <- routes, null (routeSources r) ] of
      [] -> Right ()
      (r : _) -> Left (MissingPolicy (descCanonical d)
        ("operation " <> operationName (routeOperation r) <> " has no source refs"))
  case Map.lookup (descId d) (regInventory reg) of
    Nothing -> Left (UnknownCatalogMember (descId d))
    Just inv
      | Map.member (descId d) (regBehavior reg) ->
          Left (DuplicateMechanism (descId d))
      | invCanonical inv /= descCanonical d ->
          Left (PromoteMismatch (descId d) (invCanonical inv) (descCanonical d))
      | otherwise -> do
          names <- claimNames reg (descId d) (descCanonical d) (descAliases d)
          let entry = InventoryEntry (descCanonical d) (descAliases d)
          Right reg
            { regInventory = Map.insert (descId d) entry (regInventory reg)
            , regBehavior = Map.insert (descId d) d (regBehavior reg)
            , regNames = names
            }

-- | Replace the catalog projection. Every member must already be in
-- the inventory.
setCatalog :: Registry -> [MechanismId] -> Either RegistryError Registry
setCatalog reg mids =
  case [ m | m <- mids, not (Map.member m (regInventory reg)) ] of
    (m : _) -> Left (UnknownCatalogMember m)
    [] -> Right reg { regCatalog = Set.fromList mids }

-- | Behavior lookup: 'Nothing' for unknown and catalog-only ids.
lookupBehavior :: Registry -> MechanismId -> Maybe Descriptor
lookupBehavior reg mid = Map.lookup mid (regBehavior reg)

-- | Resolve a canonical or alias name to its behavior descriptor.
lookupByName :: Registry -> MechanismName -> Maybe Descriptor
lookupByName reg name =
  Map.lookup name (regNames reg) >>= Map.lookup `flip` regBehavior reg

-- | Every behavior-backed @(mechanism, operation)@ pair, ascending by
-- id. Backends derive their capabilities from this so that only
-- reviewed descriptors execute.
behaviorRoutes :: Registry -> [(MechanismId, Operation)]
behaviorRoutes reg =
  [(i, routeOperation r) | (i, d) <- Map.toAscList (regBehavior reg), r <- descRoutes d]

-- | Catalog projection as a deduplicated ascending id list. Aliases
-- never appear here: alias names share their numeric id.
mechanismList :: Registry -> [MechanismId]
mechanismList = Set.toAscList . regCatalog

-- | Behavior ids, ascending.
behaviorIds :: Registry -> [MechanismId]
behaviorIds = Map.keys . regBehavior

-- | Inventory ids, ascending.
inventoryIds :: Registry -> [MechanismId]
inventoryIds = Map.keys . regInventory

-- | Status of one id: supported needs behavior; catalog membership
-- without behavior is catalog-only.
describeStatus :: Registry -> MechanismId -> MechanismStatus
describeStatus reg mid
  | Map.member mid (regBehavior reg) = StatusSupported
  | Set.member mid (regCatalog reg) = StatusCatalogOnly
  | otherwise = StatusUnknown

-- | Executability: behavior present, catalog-listed, operation
-- permitted by the descriptor routes, and supported by the engine.
isExecutable :: Registry -> EngineCapabilities -> MechanismId -> Operation -> Bool
isExecutable reg caps mid op =
  case Map.lookup mid (regBehavior reg) of
    Nothing -> False
    Just d ->
      Set.member mid (regCatalog reg)
      && any ((== op) . routeOperation) (descRoutes d)
      && supports caps mid op

-- | The curated population: 295 reviewed behavior descriptors
-- with concrete rules, plus the full header inventory (464
-- canonical rows covering all 480 header CKM names) folded in from
-- the generated table. Catalog-only rows (169: everything but the
-- 295 behavior ids) stay in the coverage denominator but never
-- become executable. The catalog covers the full inventory.
curatedRegistry :: Registry
curatedRegistry =
  case build of
    Right r -> r
    Left err -> error ("curatedRegistry: " ++ show err)
  where
    behaviorDescs :: [Descriptor]
    behaviorDescs =
      ( [ dSHA256, dAESKeyGen, dDES3KeyGen, dHotpKeyGen, dGenericSecretKeyGen, dBlake2b512KeyGen, dChacha20KeyGen
        , dECKeyPairGen, dECExtraBitsKeyPairGen, dRsaPkcsKeyPairGen, dMlKemKeyPairGen, dDsaKeyPairGen, dDsaParameterGen, dDhKeyPairGen, dDhPkcsParameterGen, dX9_42DhKeyPairGen, dX9_42DhParameterGen, dEdwardsKeyPairGen, dMontgomeryKeyPairGen, dMlDsaKeyPairGen, dSlhDsaKeyPairGen, dHkdfDerive, dHkdfData, dMlKem
        , dSHA224, dSHA384, dSHA512, dSHA512_224, dSHA512_256
        , dSHA3_224, dSHA3_256, dSHA3_384, dSHA3_512
        , dSHA1, dMD5, dRIPEMD160, dBLAKE2B_512
        , dBLAKE2B_160, dBLAKE2B_256, dBLAKE2B_384
        ] ++ hmacDescs ++ cipherDescs ++ aeadDescs ++ chachaStreamDescs ++ keygenSweepDescs ++ premasterDescs ++ rsaPkcs1Descs
          ++ rsaPssDescs ++ rsaOaepDescs ++ rsaX509Descs ++ ecdsaDescs ++ dsaDescs ++ eddsaDescs ++ mldsaDescs ++ slhdsaDescs ++ ecdhDescs ++ dhDescs ++ wrapCompDescs
          ++ cmacDescs ++ des3macDescs ++ cbcmacDescs ++ xcbcDescs ++ gmacDescs ++ kdfDescs ++ tlsPrfDescs ++ sp800Descs ++ tlsKdfDescs ++ ikeDescs ++ byteOpsDescs ++ tlsKeyMatDescs ++ pbeDescs ++ ssl3Descs ++ otpDescs ++ encryptDataDescs ++ rsaX931Descs ++ poly1305Descs ++ pubPrivDescs
      )
    behaviorIds0 :: Set Word64
    behaviorIds0 = Set.fromList (map (unMechanismId . descId) behaviorDescs)
    addGenerated :: Registry -> (Word64, Text, [Text])
                 -> Either RegistryError Registry
    addGenerated reg (w, name, aliases)
      | w `Set.member` behaviorIds0 = Right reg
      | otherwise = addInventory reg (MechanismId w) name aliases
    build :: Either RegistryError Registry
    build = do
      r0 <- Right emptyRegistry
      r1 <- foldM registerDescriptor r0 behaviorDescs
      r2 <- foldM addGenerated r1 generatedInventory
      setCatalog r2 [MechanismId w | (w, _, _) <- generatedInventory]

-- ---------------------------------------------------------------------------
-- Canonical dump (consistency projection for spec/mechanisms.json)
-- ---------------------------------------------------------------------------

-- | Render @0x00000250@-style ids (lowercase prefix, 8 uppercase hex).
renderMechId :: MechanismId -> Text
renderMechId (MechanismId w) =
  T.pack ("0x" ++ map toUpper (padLeft 8 '0' (showHex w "")))
  where
    padLeft :: Int -> Char -> String -> String
    padLeft n c s = replicate (n - length s) c ++ s

renderCodec :: ParameterCodec -> Text
renderCodec c = codecName c <> "/" <> T.pack (show (codecVersion c))

renderRoute :: RoutePolicy -> Text
renderRoute r =
  operationName (routeOperation r) <> ":" <> T.intercalate "," (sort (routeAcceptance r))

dumpMech :: Descriptor -> Text
dumpMech d = T.intercalate "|"
  [ "mech"
  , renderMechId (descId d)
  , descCanonical d
  , T.intercalate "," (sort (descAliases d))
  , familyName (descFamily d)
  , maybe "none/0" renderCodec (descCodec d)
  , keyUnitName (descKeyUnit d) <> ":" <> T.pack (show (descMinKey d))
      <> "-" <> T.pack (show (descMaxKey d))
  , T.intercalate ";" (map renderRoute (sortOn (operationName . routeOperation) (descRoutes d)))
  ]

dumpInv :: MechanismId -> InventoryEntry -> Text
dumpInv mid e = T.intercalate "|"
  [ "inv"
  , renderMechId mid
  , invCanonical e
  , T.intercalate "," (sort (invAliases e))
  , "catalog-only"
  ]

-- | Canonical projection of the registry, line-oriented so that
-- @scripts/check-mechanisms.py@ can render the same text from
-- @spec/mechanisms.json@ without a Haskell JSON dependency.
dumpRegistry :: Registry -> Text
dumpRegistry reg = T.unlines $
  ["schema 1"]
  ++ [ dumpMech d | (_, d) <- Map.toAscList (regBehavior reg) ]
  ++ [ dumpInv i e | (i, e) <- Map.toAscList (regInventory reg)
                  , not (Map.member i (regBehavior reg)) ]
  ++ ["catalog|" <> T.intercalate "," (map renderMechId (mechanismList reg))]
