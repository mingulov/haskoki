{- | SP 800-108 recipe: the eleventh shape-group recipe.

Three header mechanisms - @CKM_SP800_108_COUNTER_KDF@,
@CKM_SP800_108_FEEDBACK_KDF@, @CKM_SP800_108_DOUBLE_PIPELINE_KDF@
(NIST SP 800-108 section 5.1\/5.2\/5.3 over an HMAC or AES-CMAC PRF) -
share the derive shape with a canonical parameter frame
(@sp800-params\/1@): the engine-local PRF code (the 'kdfCodeDigest'
space), the feedback IV, and the PRF input as the caller lists it, one
'Sp800Segment' per @CK_PRF_DATA_PARAM@. The mode rides the mechanism,
never the frame. The values of the counters, of the iteration variable
and of the DKM length are computed at execution.

The segments stand in any order. 'sp800ParamsValid' has the rules of
PKCS#11 section 6.42.3-6.42.5: one iteration variable, with a counter
format in counter mode only; a separate counter outside counter mode
only; one DKM length at most. A key handle as a segment is not served.
Pure core only.

Consumers:

* 'Haskoki.Registry' builds the behavior descriptors from
  'sp800CodecFor' (never a re-typed codec literal);
* 'Haskoki.Operation.Derive.planDerive' accepts SP 800-108
  frames via 'sp800RecipeFor' + 'sp800ParamsValid', capped by
  'maxSp800Total' with the L-width fit check;
* 'Haskoki.Engine.Driver.sp800ParamsFor' maps frames to the
  execution tuple; RecipeSp800108Spec pins the mapping against
  this table;
* the driver composes the three modes over the HMAC route
  (real digests on the real backend, test constructions on
  synthetic) - pinned by RoutingE2ESpec vectors and
  SyntheticSpec constructions.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.Sp800108
  ( Sp800Mode (..)
  , Sp800Recipe (..)
  , Sp800Params (..)
  , Sp800Segment (..)
  , Sp800Int (..)
  , Sp800LengthOf (..)
  , sp800Widths
  , sp800Blocks
  , sp800LengthFits
  , encodeSp800Lens
  , decodeSp800Lens
  , sp800Recipes
  , sp800RecipeFor
  , sp800Codec
  , sp800CodecFor
  , encodeSp800Params
  , decodeSp800Params
  , sp800ParamsValid
  , maxSp800Total
  , maxSp800Fixed
  , sp800PrfCodeFor
  , Sp800Cmac (..)
  , sp800CmacFor
  , sp800BaseKeyOk
  , sp800AnyBaseKeyOk
  ) where

import Control.Applicative ((<|>))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64, Word8)

import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Recipe.Hmac (HmacRecipe (..), hmacRecipeFor, hmacRecipes)
import Haskoki.Recipe.Kdf (kdfCodeDigest)
import Haskoki.Recipe.Lookup (recipeLookup)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The SP 800-108 mode: counter (section 5.1), feedback (section 5.2), or
-- double-pipeline (section 5.3). Rides the mechanism, never the frame.
data Sp800Mode = Sp800Counter | Sp800Feedback | Sp800DoublePipeline
  deriving (Eq, Show)

-- | One SP 800-108 recipe: the mechanism name plus its mode.
data Sp800Recipe = Sp800Recipe
  { rsName :: !MechanismName
  , rsMode :: !Sp800Mode
  } deriving (Eq, Show)

-- | How a counter or a length is written: byte order and width in
-- bits (one of 'sp800Widths').
data Sp800Int = Sp800Int
  { siLittleEndian :: !Bool
  , siBits :: !Int
  } deriving (Eq, Show)

-- | What the DKM length counts: the bytes of the derived keys, or all
-- PRF output made for them.
data Sp800LengthOf = Sp800Keys | Sp800Segments
  deriving (Eq, Show)

-- | One piece of the PRF input.
data Sp800Segment
  = Sp800Iteration !(Maybe Sp800Int)
    -- ^ The counter in counter mode (with its format), the running
    -- block in the other modes (without one).
  | Sp800Count !Sp800Int
    -- ^ The optional counter of the other modes.
  | Sp800Length !Sp800LengthOf !Sp800Int
  | Sp800Bytes !ByteString
  deriving (Eq, Show)

-- | Decoded parameters: the engine-local PRF code (the
-- 'Haskoki.Recipe.Kdf.kdfCodeDigest' space), the feedback IV, and
-- the PRF input in order.
data Sp800Params = Sp800Params
  { spPrf :: !Word8
  , spIv :: !ByteString
  , spInput :: ![Sp800Segment]
  } deriving (Eq, Show)

-- | SP 800-108 takes the canonical parameter frame.
sp800Codec :: ParameterCodec
sp800Codec = ParameterCodec "sp800-params" 1

-- | Output ceiling in bytes (the largest sane derived object;
-- the XOF precedent): larger derivations refuse typed.
maxSp800Total :: Int
maxSp800Total = 65536

-- | Fixed-input + IV ceiling in bytes (the derive info
-- ceiling): larger frames refuse typed.
maxSp800Fixed :: Int
maxSp800Fixed = 65536

-- | The served counter/length widths in bits.
sp800Widths :: [Int]
sp800Widths = [8, 16, 24, 32]

-- | Encode the canonical parameter frame.
encodeSp800Params :: Sp800Params -> ByteString
encodeSp800Params (Sp800Params prf iv input) =
  BS.singleton prf <> sized iv <> foldMap segment input
  where
    sized b = u64be (BS.length b) <> b
    int (Sp800Int le bits) = BS.pack [if le then 1 else 0, fromIntegral bits]
    segment (Sp800Iteration Nothing) = BS.singleton 0
    segment (Sp800Iteration (Just f)) = BS.singleton 1 <> int f
    segment (Sp800Count f) = BS.singleton 2 <> int f
    segment (Sp800Length Sp800Keys f) = BS.singleton 3 <> int f
    segment (Sp800Length Sp800Segments f) = BS.singleton 4 <> int f
    segment (Sp800Bytes b) = BS.singleton 5 <> sized b

-- | Decode the canonical parameter frame ('Nothing' on an
-- unmapped PRF code, an unknown segment, a width outside
-- 8\/16\/24\/32, an over-ceiling input, or truncation).
decodeSp800Params :: ByteString -> Maybe Sp800Params
decodeSp800Params bs = do
  (prf, r1) <- BS.uncons bs
  _ <- (() <$ sp800CmacFor prf) <|> (() <$ kdfCodeDigest (fromIntegral prf))
  (iv, r2) <- sized r1
  input <- segments r2
  if BS.length iv + sum [BS.length b | Sp800Bytes b <- input] > maxSp800Fixed
    then Nothing
    else Just (Sp800Params prf iv input)
  where
    sized b = do
      (n, rest) <- takeU64be b
      if BS.length rest < n then Nothing else Just (BS.splitAt n rest)
    int b = do
      (le, r1) <- BS.uncons b
      (w, r2) <- BS.uncons r1
      let bits = fromIntegral w
      if le > 1 || bits `notElem` sp800Widths
        then Nothing
        else Just (Sp800Int (le == 1) bits, r2)
    segments b = case BS.uncons b of
      Nothing -> Just []
      Just (tag, rest) -> do
        (seg, rest') <- case tag of
          0 -> Just (Sp800Iteration Nothing, rest)
          1 -> with (Sp800Iteration . Just) (int rest)
          2 -> with Sp800Count (int rest)
          3 -> with (Sp800Length Sp800Keys) (int rest)
          4 -> with (Sp800Length Sp800Segments) (int rest)
          5 -> with Sp800Bytes (sized rest)
          _ -> Nothing
        (seg :) <$> segments rest'
    with f = fmap (\(x, rest) -> (f x, rest))

-- | Parameter validation: the frame decodes and its segments and IV
-- fit the mode.
sp800ParamsValid :: Sp800Recipe -> ByteString -> Bool
sp800ParamsValid r params = case decodeSp800Params params of
  Nothing -> False
  Just p ->
    let counters = length [() | Sp800Count _ <- spInput p]
        iterations = [f | Sp800Iteration f <- spInput p]
        lengths = length [() | Sp800Length _ _ <- spInput p]
    in lengths <= 1 && case (rsMode r, iterations) of
      (Sp800Counter, [Just _]) -> counters == 0 && BS.null (spIv p)
      (Sp800Feedback, [Nothing]) -> counters <= 1
      (Sp800DoublePipeline, [Nothing]) -> counters <= 1 && BS.null (spIv p)
      _ -> False

-- | The PRF outputs one key takes: every key starts a new one
-- (PKCS#11 section 6.42.6), so a derive of several keys has the sum.
sp800Blocks :: Integral a => a -> a -> a
sp800Blocks hashLen n = (n + hashLen - 1) `div` hashLen

-- | Do the values an SP 800-108 derive writes into its PRF input fit
-- their widths? The DKM length in bits and, where one is written, the
-- last counter value.
sp800LengthFits :: Sp800Params -> Int -> [Integer] -> Bool
sp800LengthFits p hashLen lens = all fits (spInput p)
  where
    blocks = sum (map (sp800Blocks (toInteger hashLen)) lens)
    fits seg = case seg of
      Sp800Iteration (Just f) -> blocks `within` f
      Sp800Count f -> blocks `within` f
      Sp800Length Sp800Keys f -> (sum lens * 8) `within` f
      Sp800Length Sp800Segments f -> (blocks * toInteger hashLen * 8) `within` f
      _ -> True
    within v f = v < 2 ^ siBits f

-- | The lengths of several keys, for the effect: a single key has its
-- length there already and sends nothing.
encodeSp800Lens :: [Int] -> ByteString
encodeSp800Lens lens
  | length lens < 2 = BS.empty
  | otherwise = foldMap u64be lens

-- | The key lengths of an effect with this total.
decodeSp800Lens :: Int -> ByteString -> Maybe [Int]
decodeSp800Lens total info
  | BS.null info = Just [total]
  | otherwise = do
      lens <- go info
      if all (> 0) lens && sum (map toInteger lens) == toInteger total
        then Just lens else Nothing
  where
    go b
      | BS.null b = Just []
      | otherwise = do
          (n, rest) <- takeU64be b
          (n :) <$> go rest

-- | The codec rides every recipe row.
sp800CodecFor :: Sp800Recipe -> ParameterCodec
sp800CodecFor _ = sp800Codec

-- | The three covered mechanisms.
sp800Recipes :: [Sp800Recipe]
sp800Recipes =
  [ Sp800Recipe "CKM_SP800_108_COUNTER_KDF" Sp800Counter
  , Sp800Recipe "CKM_SP800_108_FEEDBACK_KDF" Sp800Feedback
  , Sp800Recipe "CKM_SP800_108_DOUBLE_PIPELINE_KDF" Sp800DoublePipeline
  ]

-- | Resolve a mechanism id to its SP 800-108 recipe, if covered.
sp800RecipeFor :: MechanismId -> Maybe Sp800Recipe
sp800RecipeFor = recipeLookup mustGeneratedId rsName sp800Recipes

-- | A PRF mechanism id onto its frame code: the mechanism must
-- resolve to a served HMAC row whose stem sits in the
-- 'kdfCodeDigest' space (BLAKE2B HMACs are served HMACs but
-- have no PRF code - a named gap). 'Nothing' means unserved
-- (non-HMAC mechanism, unserved HMAC, or GENERAL/tag-length
-- rows, which name the same PRF - the tag length is not a KDF
-- input, so GENERAL rows map too).
sp800PrfCodeFor :: MechanismId -> Maybe Word8
sp800PrfCodeFor mid
  | (code : _) <- [c | (c, m) <- sp800Cmacs, mid == MechanismId (mustGeneratedId (scMac m))] = Just code
  | otherwise = do
    r <- hmacRecipeFor mid
    let n = hrName r
        match code = case kdfCodeDigest (fromIntegral code) of
          Just stem
            | n == "CKM_" <> stem <> "_HMAC"
            || n == "CKM_" <> stem <> "_HMAC_GENERAL" -> Just code
          _ -> Nothing
    foldr (\c acc -> case match c of Just k -> Just k; Nothing -> acc) Nothing [1 .. 13]

-- | A CMAC as the PRF. The HMAC PRFs carry their 'kdfCodeDigest' codes in
-- the frame, these the codes behind them.
data Sp800Cmac = Sp800Cmac
  { scMac :: !MechanismName
  , scCipher :: !MechanismName -- ^ the CBC row the MAC is made of
  , scKeyTypes :: ![Word64]
  , scWidth :: !Int -- ^ bytes of one output
  } deriving (Eq, Show)

sp800Cmacs :: [(Word8, Sp800Cmac)]
sp800Cmacs =
  [ (14, Sp800Cmac "CKM_AES_CMAC" "CKM_AES_CBC" [mustKeyTypeId "CKK_AES"] 16)
  , (15, Sp800Cmac "CKM_DES3_CMAC" "CKM_DES3_CBC" (map mustKeyTypeId ["CKK_DES3", "CKK_DES2"]) 8) ]

sp800CmacFor :: Word8 -> Maybe Sp800Cmac
sp800CmacFor = (`lookup` sp800Cmacs)

-- | Does the base key type fit the PRF? AES-CMAC takes an AES
-- key; an HMAC PRF takes a generic secret or the key type of its
-- own HMAC.
sp800BaseKeyOk :: Word8 -> Word64 -> Bool
sp800BaseKeyOk prf kty
  | Just m <- sp800CmacFor prf = kty `elem` scKeyTypes m
  | otherwise = kty == mustKeyTypeId "CKK_GENERIC_SECRET"
      || kty `elem`
           [ mustKeyTypeId (hrKeyType r)
           | r <- hmacRecipes
           , sp800PrfCodeFor (MechanismId (mustGeneratedId (hrName r))) == Just prf
           ]

-- | A key type some served PRF takes (checked before the frame).
sp800AnyBaseKeyOk :: Word64 -> Bool
sp800AnyBaseKeyOk kty = any (`sp800BaseKeyOk` kty) (map fst sp800Cmacs ++ [1 .. 13])
