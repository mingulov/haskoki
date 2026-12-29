{- | IKEv2 multi-key and resumption recipes (experimental).

The two enabled experimental IKEv2 rows derive HMAC-based
keying material from a base key (generic-secret or HMAC-typed,
the explicit token policy: the chapter omits eligibility) plus
per-row inputs:

* @CKM_IKE2_PRF_MULTI_KEY_DERIVE@ (0x54): @prf(base_key,
  SK(0) | Ni | Nr | SK(1) | ... SK(n))@, or the prf+ iteration
  over that seed (RFC 9370), with the SK array resolved from
  its params-carried handles (@SK(0)@ is the first array
  element);
* @CKM_IKE2_PRF_RESUME_DERIVE@ (0x55): @prf(SK_d_old,
  \"Resumption\" | Ni | Nr)@ (RFC 5723 section 5.1), served in
  the resumption row.

  The resumption canonical frame (@ike2-resume-params\/1@) is the
  PRF code byte (same 0/1..13 rule) and the two
  length-prefixed blobs (Ni, Nr); no handles, no flags.

The multi-key canonical frame (@ike2-multi-params\/1@) is the
PRF code byte (0 = unmapped selector, structurally valid so
the planner can deny it with the spec code; 1..13 served, the
'ikePrfCodeFor' HMAC space shared with 'Haskoki.Recipe.Ike'),
a flags byte (bit 0 = prf+), the SK external-handle array
(u64be count, then the handles; 1..'maxIke2Sk', zero handles
refuse), and two length-prefixed blobs (Ni, Nr).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Ike2
  ( Ike2Kind (..)
  , Ike2Recipe (..)
  , ike2MultiCodec
  , ike2ResumeCodec
  , ike2CodecFor
  , ike2Recipes
  , ike2RecipeFor
  , encodeIke2MultiParams
  , decodeIke2MultiParams
  , ike2MultiParamsValid
  , encodeIke2ResumeParams
  , decodeIke2ResumeParams
  , ike2ResumeParamsValid
  , maxIke2Sk
  , maxIke2SeedBytes
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64, Word8)

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Recipe.Ike (maxIkeMaterial)
import Haskoki.Registry.Experimental.Generated (mustExperimentalId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The experimental IKEv2 parameter shapes.
data Ike2Kind
  = Ike2MultiKey
  | Ike2Resume
  deriving (Eq, Show)

-- | One experimental IKEv2 recipe: the mechanism name and its shape.
data Ike2Recipe = Ike2Recipe
  { ik2Name :: !MechanismName
  , ik2Kind :: !Ike2Kind
  } deriving (Eq, Show)

-- | The multi-key frame codec.
ike2MultiCodec :: ParameterCodec
ike2MultiCodec = ParameterCodec "ike2-multi-params" 1

-- | The resumption frame codec.
ike2ResumeCodec :: ParameterCodec
ike2ResumeCodec = ParameterCodec "ike2-resume-params" 1

-- | The codec by row kind.
ike2CodecFor :: Ike2Recipe -> ParameterCodec
ike2CodecFor r = case ik2Kind r of
  Ike2MultiKey -> ike2MultiCodec
  Ike2Resume -> ike2ResumeCodec

-- | SK-array ceiling: sixteen handles bound the caller chase
-- (128 bytes) and the planner resolutions; RFC 9370
-- intermediate sets are a handful.
maxIke2Sk :: Int
maxIke2Sk = 16

-- | Seed ceiling in bytes: the SK materials plus Ni and Nr must
-- fit (the driver concatenates the seed for one HMAC pass).
maxIke2SeedBytes :: Int
maxIke2SeedBytes = 1048576

-- | Encode the canonical multi-key frame.
encodeIke2MultiParams :: Word8 -> Bool -> [Word64] -> ByteString -> ByteString -> ByteString
encodeIke2MultiParams prf plus sks b1 b2 =
  BS.singleton prf <> BS.singleton (if plus then 1 else 0)
    <> u64be (length sks) <> mconcat (map (u64be . fromIntegral) sks)
    <> u64be (BS.length b1) <> b1
    <> u64be (BS.length b2) <> b2

decodeSized :: ByteString -> Maybe (ByteString, ByteString)
decodeSized bs = do
  (n, r0) <- takeU64be bs
  if n < 0 || n > BS.length r0 then Nothing
    else Just (BS.splitAt n r0)

decodeHandles :: Int -> ByteString -> Maybe ([Word64], ByteString)
decodeHandles 0 bs = Just ([], bs)
decodeHandles n bs = do
  (w, r0) <- takeU64be bs
  (ws, r1) <- decodeHandles (n - 1) r0
  pure (fromIntegral w : ws, r1)

-- | Decode the canonical multi-key frame ('Nothing' on
-- truncation or trailing bytes).
decodeIke2MultiParams :: ByteString -> Maybe (Word8, Word8, [Word64], ByteString, ByteString)
decodeIke2MultiParams bs = case BS.uncons bs of
  Nothing -> Nothing
  Just (prf, r0) -> case BS.uncons r0 of
    Nothing -> Nothing
    Just (flags, r1) -> do
      (n, r2) <- takeU64be r1
      if n < 0 then Nothing else do
        (sks, r3) <- decodeHandles n r2
        (b1, r4) <- decodeSized r3
        (b2, rest) <- decodeSized r4
        if not (BS.null rest) then Nothing
          else Just (prf, flags, sks, b1, b2)

-- | Frame validation: PRF 0..13 (0 structurally valid for the
-- planner's spec denial), the plus flag only, 1..'maxIke2Sk'
-- nonzero handles, and Ni+Nr within 'maxIkeMaterial'.
ike2MultiParamsValid :: Ike2Recipe -> ByteString -> Bool
ike2MultiParamsValid _ bs = case decodeIke2MultiParams bs of
  Nothing -> False
  Just (prf, flags, sks, b1, b2)
    | prf > 13 -> False
    | flags > 1 -> False
    | length sks < 1 || length sks > maxIke2Sk -> False
    | any (== 0) sks -> False
    | BS.length b1 + BS.length b2 > maxIkeMaterial -> False
    | otherwise -> True

-- | Encode the canonical resumption frame.
encodeIke2ResumeParams :: Word8 -> ByteString -> ByteString -> ByteString
encodeIke2ResumeParams prf b1 b2 =
  BS.singleton prf
    <> u64be (BS.length b1) <> b1
    <> u64be (BS.length b2) <> b2

-- | Decode the canonical resumption frame ('Nothing' on
-- truncation or trailing bytes).
decodeIke2ResumeParams :: ByteString -> Maybe (Word8, ByteString, ByteString)
decodeIke2ResumeParams bs = case BS.uncons bs of
  Nothing -> Nothing
  Just (prf, r0) -> do
    (b1, r1) <- decodeSized r0
    (b2, rest) <- decodeSized r1
    if not (BS.null rest) then Nothing
      else Just (prf, b1, b2)

-- | Resumption validation: PRF 0..13 (0 structurally valid
-- for the planner's spec denial) and Ni+Nr within
-- 'maxIkeMaterial'.
ike2ResumeParamsValid :: Ike2Recipe -> ByteString -> Bool
ike2ResumeParamsValid _ bs = case decodeIke2ResumeParams bs of
  Nothing -> False
  Just (prf, b1, b2)
    | prf > 13 -> False
    | BS.length b1 + BS.length b2 > maxIkeMaterial -> False
    | otherwise -> True

-- | The covered mechanisms.
ike2Recipes :: [Ike2Recipe]
ike2Recipes =
  [ Ike2Recipe "CKM_IKE2_PRF_MULTI_KEY_DERIVE" Ike2MultiKey
  , Ike2Recipe "CKM_IKE2_PRF_RESUME_DERIVE" Ike2Resume
  ]

-- | Resolve a mechanism id to its experimental IKEv2 recipe, if covered.
ike2RecipeFor :: MechanismId -> Maybe Ike2Recipe
ike2RecipeFor mid =
  case [ r | r <- ike2Recipes
           , MechanismId (mustExperimentalId (ik2Name r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
