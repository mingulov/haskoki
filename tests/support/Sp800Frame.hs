-- | SP 800-108 parameter frames for the test suites.
module Sp800Frame
  ( sp800Frame
  , sp800FrameInput
  ) where

import Data.ByteString (ByteString)
import Data.Word (Word8)

import Haskoki.Recipe.Sp800108

-- | The usual PRF input: the iteration variable, the bytes, the DKM
-- length of the keys. Counter width 0 is the iteration variable of the
-- modes without a counter, length width 0 leaves the length out.
sp800Frame :: Word8 -> Int -> Int -> ByteString -> ByteString -> ByteString
sp800Frame prf r l iv fixed =
  encodeSp800Params (Sp800Params prf iv (sp800FrameInput r l fixed))

sp800FrameInput :: Int -> Int -> ByteString -> [Sp800Segment]
sp800FrameInput r l fixed =
  [Sp800Iteration (if r == 0 then Nothing else Just (big r)), Sp800Bytes fixed]
    ++ [Sp800Length Sp800Keys (big l) | l /= 0]
  where
    big = Sp800Int False
