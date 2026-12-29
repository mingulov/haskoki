{- | The built-in mechanism objects: one read-only
@CKO_MECHANISM@ object per served mechanism, carrying
@CKA_MECHANISM_TYPE@, @CKA_FLAGS@ (the
@CK_MECHANISM_INFO.flags@ mirror), and
@CKA_SUPPORTED_PARAMETER_SETS@ (the actual per-operation
sets: ML-DSA\/ML-KEM 1..3, SLH-DSA 1..12, empty elsewhere).
They are read-only and never stored; each slot has its own.
Find serves them only under the experimental opt-in (see
'planFindObjects'); the handles below resolve regardless,
like the profile objects'.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.Mechanisms
  ( mechanismTable
  , mechanismSets
  , mechanismFlags
  , mechanismObjects
  , mechanismOfHandle
  , firstMechanism
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Generated (mustClassId)
import Haskoki.Model (Model (..), ObjectState (..))
import Haskoki.Registry (MechanismId (..))
import Haskoki.Registry.Experimental.Generated (experimentalMechanismFlags)
import Haskoki.Registry.MechanismFlags (stableMechanismFlags)
import Haskoki.Types
  (ExternalHandle (..), ObjectId (..), Revision (..), SlotId (..))

-- | One object per served mechanism @(id, flags, sets)@ in ID
-- order: the stable served rows plus the enabled
-- experimental rows (which carry flags but no OASIS
-- parameter sets).
mechanismTable :: [(MechanismId, Word64, [Word64])]
mechanismTable =
  [ (MechanismId mid, flags, mechanismSets (MechanismId mid))
  | (mid, flags) <- stableMechanismFlags ++ experimentalMechanismFlags
  ]

-- | The actual per-operation parameter sets served: the
-- ML-DSA and ML-KEM families take 1..3, the SLH-DSA family
-- 1..12 (every operation over the family: key generation
-- accepts them per 'mldsaSetOf'\/'kemAlgOf'\/'slhdsaSetOf'
-- and use serves any served key); every other mechanism
-- takes the empty array.
mechanismSets :: MechanismId -> [Word64]
mechanismSets (MechanismId mid)
  | mid == 0x0f || mid == 0x17 = [1, 2, 3] -- ML-KEM pair
  | mid == 0x1c || mid == 0x1d || mid == 0x1f = [1, 2, 3] -- ML-DSA trio
  | mid >= 0x23 && mid <= 0x2c = [1, 2, 3] -- HashML-DSA
  | mid == 0x403c = [1, 2, 3] -- ML-DSA external mu
  | mid == 0x403b = [1, 2, 3] -- ML-DSA external-mu producer
  | mid == 0x2d || mid == 0x2e || mid == 0x34 = [1 .. 12] -- SLH-DSA trio
  | mid >= 0x36 && mid <= 0x3f = [1 .. 12] -- HashSLH-DSA
  | otherwise = []

-- | The flags word served for a mechanism, if it has an
-- object.
mechanismFlags :: MechanismId -> Maybe Word64
mechanismFlags mid = lookup mid [(m, f) | (m, f, _) <- mechanismTable]

-- | The mechanism objects of the token in a slot, with their
-- handles.
mechanismObjects :: Model -> SlotId -> [(ExternalHandle, ObjectState)]
mechanismObjects _ slot@(SlotId n)
  | n < 0 || n >= 2 ^ (32 :: Int) = []
  | otherwise = [object idx entry | (idx, entry) <- zip [0 ..] mechanismTable]
  where
    object idx ((MechanismId w), flags, sets) =
      ( ExternalHandle (firstMechanism + 512 * n + idx)
      , ObjectState
          { osId = ObjectId (firstMechanism + 512 * n + idx)
          , osRevision = Revision 1
          , osAttrs = Map.fromList
              [ (AttrClass, ValULong (mustClassId "CKO_MECHANISM"))
              , (AttrMechanismType, ValULong w)
              , (AttrFlags, ValULong flags)
              , (AttrSupportedParameterSets, ValBytes (encodeNativeULongs sets))
              , (AttrToken, ValBool True)
              , (AttrPrivate, ValBool False)
              , (AttrModifiable, ValBool False)
              , (AttrCopyable, ValBool False)
              , (AttrDestroyable, ValBool False)
              ]
          , osOwner = Nothing
          , osSlot = slot
          } )

-- | The mechanism object a handle names. The handles lie
-- above the profile range.
mechanismOfHandle :: Model -> ExternalHandle -> Maybe ObjectState
mechanismOfHandle model h@(ExternalHandle n)
  | n < firstMechanism = Nothing
  | otherwise =
      lookup h (mechanismObjects model (SlotId ((n - firstMechanism) `div` 512)))

firstMechanism :: Int
firstMechanism = 2 ^ (49 :: Int)

-- | Pack parameter sets as the native @CK_ULONG@ array the
-- attribute carries. 'ValBytes' passes through to the caller
-- verbatim (see 'nativeEncodeAttr'), so arrays pack
-- host-order (little-endian @CK_ULONG@s on the LP64 targets
-- this module serves); the unit-7 consumer pins the wire
-- order.
encodeNativeULongs :: [Word64] -> ByteString
encodeNativeULongs ws = BS.pack (concatMap word ws)
  where
    word w = [fromIntegral ((w `div` (256 ^ s)) `mod` 256) | s <- [0 .. 7] :: [Int]]
