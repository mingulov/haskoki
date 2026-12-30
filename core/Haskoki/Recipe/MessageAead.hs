{- | Per-message parameters of the AEAD mechanisms: AES-GCM, AES-CCM and
ChaCha20-Poly1305 in the message functions.

A message carries the parameter image of its mechanism
(@gcm-params\/1@, @ccm-params\/1@, @chacha20poly1305-params\/1@). The AAD
is an argument of the message call, so the place it has in that image is
free: it is empty for an IV of the caller, and says how to make the IV
otherwise (generator, fixed bits, random bytes; the @CKG_@ generators of
PKCS#11 v3.2, 6.13.2).

'makeIv' is pure. The state it returns belongs to the message operation.
-}
module Haskoki.Recipe.MessageAead
  ( AeadMessage (..)
  , IvSource (..)
  , IvGenerator (..)
  , IvState (..)
  , IvRefusal (..)
  , isMessageAead
  , encodeAeadMessage
  , decodeAeadMessage
  , makeIv
  , oneShotIv
  , needsRandom
  , isCounterGenerator
  , ivGeneratorFor
  , toBytes
  ) where

import Control.Monad (guard)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)

import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Recipe.Ccm
  (ccmParamsValid, ccmRecipeFor, decodeCcmParams, encodeCcmParams)
import Haskoki.Recipe.Chacha20
  ( chachaCodecFor
  , chachaParamsValid
  , chachaPolyCodec
  , chachaRecipeFor
  , decodeChachaPolyParams
  , encodeChachaPolyParams
  )
import Haskoki.Recipe.Gcm
  (decodeGcmParams, encodeGcmParams, gcmParamsValid, gcmRecipeFor)
import Haskoki.Registry.Types (MechanismId)

-- | The parameters of one message. Only CCM has a data length.
data AeadMessage = AeadMessage
  { amIv :: !ByteString
  , amTagLen :: !Int
  , amDataLen :: !Int
  , amSource :: !IvSource
  } deriving (Eq, Show)

-- | Whose IV it is: the caller's, or one to make from the fixed leading
-- bits and auxiliary bytes. Random generators take as many random bytes
-- as the IV has; the counter generators take the 8-byte big-endian
-- durable value the FFI reserved for this message (never empty: a
-- counter without a reservation refuses instead of counting from a
-- guess).
data IvSource
  = IvGiven
  | IvMade !IvGenerator !Int !ByteString
  deriving (Eq, Show)

-- | The @CKG_@ generators, in the order of their numbers from 1.
data IvGenerator = IvAny | IvCounter | IvRandom | IvCounterXor
  deriving (Eq, Show, Enum, Bounded)

-- | What an operation remembers of the IVs it made. The first one fixes
-- the generator, the IV length and the fixed bits: with another split of
-- the IV the same counter could give the same IV again.
data IvState = IvState
  { ivsGenerator :: !IvGenerator
  , ivsLength :: !Int
  , ivsFixedBits :: !Int
  , ivsStart :: !Integer
  , ivsCount :: !Integer
  , ivsLast :: !ByteString
  } deriving (Eq, Show)

-- | Why no IV is made: the parameters do not allow it, or every value of
-- the counter was used.
data IvRefusal = IvBadRequest !String | IvUsedUp
  deriving (Eq, Show)

-- | The generator of a @CK_GENERATOR_FUNCTION@ number other than
-- @CKG_NO_GENERATE@.
ivGeneratorFor :: Int -> Maybe IvGenerator
ivGeneratorFor n = lookup n (zip [1 ..] [minBound .. maxBound])

needsRandom :: IvGenerator -> Bool
needsRandom g = g `elem` [IvAny, IvRandom]

-- | The generators that count a durable per-key value.
isCounterGenerator :: IvGenerator -> Bool
isCounterGenerator g = g == IvCounter || g == IvCounterXor

isMessageAead :: MechanismId -> Bool
isMessageAead mech =
  isJust (gcmRecipeFor mech) || isJust (ccmRecipeFor mech) || isPoly mech

isPoly :: MechanismId -> Bool
isPoly mech = fmap chachaCodecFor (chachaRecipeFor mech) == Just chachaPolyCodec

encodeAeadMessage :: MechanismId -> AeadMessage -> ByteString
encodeAeadMessage mech (AeadMessage iv tagLen dataLen source)
  | isJust (ccmRecipeFor mech) = encodeCcmParams iv how tagLen dataLen
  | isPoly mech = encodeChachaPolyParams iv how tagLen
  | otherwise = encodeGcmParams iv how tagLen
  where
    how = case source of
      IvGiven -> BS.empty
      IvMade g fixed random -> u64be (fromEnum g + 1) <> u64be fixed <> random

-- | 'Nothing' for another mechanism and for parameters its recipe refuses.
decodeAeadMessage :: MechanismId -> ByteString -> Maybe AeadMessage
decodeAeadMessage mech image
  | Just r <- gcmRecipeFor mech = do
      guard (gcmParamsValid r image)
      (iv, how, tagLen) <- decodeGcmParams image
      AeadMessage iv tagLen 0 <$> source how
  | Just r <- ccmRecipeFor mech = do
      guard (ccmParamsValid r image)
      (iv, how, tagLen, dataLen) <- decodeCcmParams image
      AeadMessage iv tagLen dataLen <$> source how
  | isPoly mech, Just r <- chachaRecipeFor mech = do
      guard (chachaParamsValid r image)
      (iv, how, tagLen) <- decodeChachaPolyParams image
      guard (BS.null how)
      Just (AeadMessage iv tagLen 0 IvGiven)
  | otherwise = Nothing
  where
    source how
      | BS.null how = Just IvGiven
      | otherwise = do
          (g, rest) <- takeU64be how
          (fixed, random) <- takeU64be rest
          generator <- ivGeneratorFor g
          Just (IvMade generator fixed random)

-- | The IV of the next message and the state after it.
--
-- @CKG_GENERATE@ starts at a random value and counts in the operation;
-- the counter generators count in the key instead: each message brings
-- the durable value the FFI reserved for it, so IVs never repeat
-- across operations or restarts (NIST SP 800-38D). A counter message
-- without a reservation refuses. The XOR generator keeps the variable
-- part of the first call: the token returns the IV in the caller's
-- buffer, so the next call often brings the previous IV, and a
-- counter XORed with that gives old IVs again.
-- @CKG_GENERATE_RANDOM@ remembers nothing and so needs 64 variable bits.
makeIv :: Maybe IvState -> AeadMessage -> Either IvRefusal (ByteString, Maybe IvState)
makeIv before msg = case amSource msg of
  IvGiven -> Right (amIv msg, before)
  IvMade g fixed random
    | fixed < 0 || width < 0 -> bad "more fixed bits than the IV has"
    | g == IvRandom && width < 64 ->
        bad "a random IV needs 64 bits that are not fixed"
    | needsRandom g && BS.length random /= len -> bad "random bytes missing"
    | isCounterGenerator g, BS.length random /= 8 -> bad "a counter needs its reserved value"
    | Just s <- before
    , (ivsGenerator s, ivsLength s, ivsFixedBits s) /= (g, len, fixed) ->
        bad "one operation makes its IVs in one way"
    | count > low -> Left IvUsedUp
    | otherwise ->
        let iv = toBytes len ((toInt (amIv msg) .&. (low `xor` allBits)) .|. value)
        in Right (iv, Just (IvState g len fixed start (count + 1) iv))
    where
      len = BS.length (amIv msg)
      width = 8 * len - fixed
      low = (1 `shiftL` width) - 1 :: Integer
      allBits = (1 `shiftL` (8 * len)) - 1 :: Integer
      -- Counter generators count the reservation, not the operation:
      -- the FFI hands each message a fresh durable value.
      count
        | isCounterGenerator g = toInt random
        | otherwise = maybe 0 ivsCount before
      start = maybe firstStart ivsStart before
      firstStart = case g of
        IvAny -> toInt random .&. low
        IvCounterXor -> toInt (amIv msg) .&. low
        _ -> 0
      value = case g of
        IvAny -> (start + count) .&. low
        IvCounter -> count
        IvCounterXor -> start `xor` count
        IvRandom -> toInt random .&. low
  where
    bad = Left . IvBadRequest

toInt :: ByteString -> Integer
toInt = BS.foldl' (\n b -> n `shiftL` 8 .|. toInteger b) 0

toBytes :: Int -> Integer -> ByteString
toBytes len n = BS.pack
  [fromInteger (n `shiftR` (8 * i) .&. 255) | i <- [len - 1, len - 2 .. 0]]

-- | The IV of a call that belongs to no operation: an authenticated wrap.
-- There is nothing to count with, so a counter generator is refused: from
-- zero each time it would repeat IVs.
oneShotIv :: AeadMessage -> Either IvRefusal ByteString
oneShotIv msg = case amSource msg of
  IvMade g _ _ | not (needsRandom g) ->
    Left (IvBadRequest "a counter needs an operation to count in")
  _ -> fst <$> makeIv Nothing msg
