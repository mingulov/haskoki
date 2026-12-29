{- | External-mu producer recipe (experimental).

@CKM_ML_DSA_EXTERNAL_MU_GEN@ (0x403b) computes the FIPS 204
@mu@ value (@SHAKE256(TR | 0x00 | len(ctx) | ctx | M)@, 64
bytes) over a caller message, with the pre-hash @TR@ supplied
either explicitly (64 bytes) or by reference (an ML-DSA
public-key handle whose raw public key hashes to @TR@). The
exclusive-input rule is a conservative experimental reading
of the draft (@ml_dsa.md@: a key handle or a precomputed TR;
an empty handle expects a TR): both together or neither is
malformed. The parameter set rides no field: the handle leg
accepts any of the three served sets (the set never enters
@mu@), and the TR leg is set-free.

The canonical frame (@mu-params\/1@) is the external key
handle (u64be, 0 = absent), the TR length (u64be: 0 or 64)
plus the TR bytes, and the length-prefixed context (0..255
bytes).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.MuGen
  ( MuKind (..)
  , MuRecipe (..)
  , muCodec
  , muCodecFor
  , muRecipes
  , muRecipeFor
  , encodeMuParams
  , decodeMuParams
  , muParamsKey
  , muParamsValid
  , muTrLen
  , muCtxMax
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Registry.Experimental.Generated (mustExperimentalId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The external-mu parameter shape.
data MuKind
  = MuGen
  deriving (Eq, Show)

-- | One external-mu recipe: the mechanism name and its shape.
data MuRecipe = MuRecipe
  { muName :: !MechanismName
  , muKind :: !MuKind
  } deriving (Eq, Show)

-- | The mu frame codec.
muCodec :: ParameterCodec
muCodec = ParameterCodec "mu-params" 1

-- | The codec rides the producer row.
muCodecFor :: MuRecipe -> ParameterCodec
muCodecFor _ = muCodec

-- | The TR width in bytes (FIPS 204: 64).
muTrLen :: Int
muTrLen = 64

-- | The context ceiling in bytes (one length octet).
muCtxMax :: Int
muCtxMax = 255

-- | Encode the canonical mu frame: the external handle (0 =
-- absent), the optional TR, and the context.
encodeMuParams :: Word64 -> Maybe ByteString -> ByteString -> ByteString
encodeMuParams hKey mTr ctx =
  u64be (fromIntegral hKey)
    <> u64be (maybe 0 BS.length mTr) <> maybe BS.empty id mTr
    <> u64be (BS.length ctx) <> ctx

-- | Decode the canonical mu frame ('Nothing' on truncation
-- or trailing bytes).
decodeMuParams :: ByteString -> Maybe (Word64, Maybe ByteString, ByteString)
decodeMuParams bs = do
  (hKey, r0) <- takeU64be bs
  (trLen, r1) <- takeU64be r0
  (tr, r2) <- splitChecked (fromIntegral trLen) r1
  (ctxLen, r3) <- takeU64be r2
  (ctx, rest) <- splitChecked (fromIntegral ctxLen) r3
  if not (BS.null rest) then Nothing
    else pure (fromIntegral hKey, if trLen == 0 then Nothing else Just tr, ctx)
  where
    splitChecked n rest
      | n < 0 || n > BS.length rest = Nothing
      | otherwise = Just (BS.splitAt n rest)

-- | The frame's external key handle, if the frame parses.
muParamsKey :: ByteString -> Maybe Word64
muParamsKey bs = case decodeMuParams bs of
  Just (hKey, _, _) -> Just hKey
  Nothing -> Nothing

-- | Frame validation: exactly one of a nonzero handle or a
-- 64-byte TR, and a context of 0..'muCtxMax' bytes.
muParamsValid :: MuRecipe -> ByteString -> Bool
muParamsValid _ bs = case decodeMuParams bs of
  Nothing -> False
  Just (hKey, mTr, ctx)
    | BS.length ctx > muCtxMax -> False
    | hKey /= 0 -> mTr == Nothing
    | otherwise -> maybe False ((== muTrLen) . BS.length) mTr

-- | The covered mechanisms.
muRecipes :: [MuRecipe]
muRecipes =
  [ MuRecipe "CKM_ML_DSA_EXTERNAL_MU_GEN" MuGen
  ]

-- | Resolve a mechanism id to its external-mu recipe, if covered.
muRecipeFor :: MechanismId -> Maybe MuRecipe
muRecipeFor mid =
  case [ r | r <- muRecipes
           , MechanismId (mustExperimentalId (muName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
