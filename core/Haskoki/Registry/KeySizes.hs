{- | The sizes of the asymmetric keys that the token generates, for the
mechanism table, the key planner, the live settings and the engine.
-}
module Haskoki.Registry.KeySizes
  ( rsaMinBits
  , rsaMaxBits
  , rsaModulusOk
  , fips186Sizes
  ) where

-- | The bounds of an RSA modulus in bits.
rsaMinBits, rsaMaxBits :: Num a => a
rsaMinBits = 1024
rsaMaxBits = 4096

-- | Whether the token generates an RSA modulus of this many bits.
rsaModulusOk :: Integral a => a -> Bool
rsaModulusOk n = n >= rsaMinBits && n <= rsaMaxBits && even n

-- | The sizes of P and Q in bits for which the engine makes DSA and DH
-- parameters (FIPS 186-2 for the first, 186-4 for the others). The last
-- one for a size of P is its default.
fips186Sizes :: [(Int, Int)]
fips186Sizes = [(1024, 160), (2048, 224), (2048, 256), (3072, 256)]
