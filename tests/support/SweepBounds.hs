-- | Shared keygen sweep bounds.
--
-- The (label, good lengths, bad lengths) matrix both the OpenSSL
-- and synthetic keygen sweeps mint against. One table keeps the
-- two backends' bounds from drifting apart; each backend keeps
-- its own checker (their refusal labels differ).
module SweepBounds
  ( sweepLabelBounds
  ) where

-- | (label, good lengths, bad lengths) for the sweep keygens.
sweepLabelBounds :: [(String, [Int], [Int])]
sweepLabelBounds =
  [ ("DES", [8], [0, 7, 9])
  , ("DES2", [16], [0, 15, 17])
  , ("IDEA", [16], [0, 15, 17])
  , ("SEED", [16], [0, 15, 17])
  , ("POLY1305", [32], [0, 16, 33])
  , ("ARIA", [16, 24, 32], [0, 8, 20, 40])
  , ("CAMELLIA", [16, 24, 32], [0, 8, 20, 40])
  , ("AES-XTS", [32, 64], [0, 16, 48, 65])
  , ("CAST", [1, 4, 8], [0, 9])
  , ("CAST3", [1, 4, 8], [0, 9])
  , ("CAST128", [1, 8, 16], [0, 17])
  , ("RC2", [1, 64, 128], [0, 129])
  , ("RC4", [1, 128, 255], [0, 256])
  , ("BLOWFISH", [4, 32, 56], [0, 3, 57])
  , ("HKDF", [1, 128, 255], [0, 256])
  , ("SHA-1-HMAC", [1, 32, 1024], [0, 1025])
  , ("SHA224-HMAC", [1, 32, 1024], [0, 1025])
  , ("SHA256-HMAC", [1, 32, 1024], [0, 1025])
  , ("SHA384-HMAC", [1, 48, 1024], [0, 1025])
  , ("SHA512-HMAC", [1, 64, 1024], [0, 1025])
  , ("SHA512-224-HMAC", [1, 28, 1024], [0, 1025])
  , ("SHA512-256-HMAC", [1, 32, 1024], [0, 1025])
  , ("SHA3-224-HMAC", [1, 28, 1024], [0, 1025])
  , ("SHA3-256-HMAC", [1, 32, 1024], [0, 1025])
  , ("SHA3-384-HMAC", [1, 48, 1024], [0, 1025])
  , ("SHA3-512-HMAC", [1, 64, 1024], [0, 1025])
  , ("BLAKE2B-160-HMAC", [1, 20, 1024], [0, 1025])
  , ("BLAKE2B-256-HMAC", [1, 32, 1024], [0, 1025])
  , ("BLAKE2B-384-HMAC", [1, 48, 1024], [0, 1025])
  , ("TLS-PRE-MASTER", [46], [0, 45, 47])
  ]
