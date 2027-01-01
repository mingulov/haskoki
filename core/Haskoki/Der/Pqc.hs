{- | Haskoki.Der.Pqc: ML-DSA, SLH-DSA and ML-KEM DER codecs.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Der.Pqc
  ( PqcTable
  , mldsaTable
  , mlkemTable
  , slhdsaTable
  , pqcWidthsOfOid
  , pqcOidOfCkp
  , pqcCkpOfOid
  , pqcSetLabel
  , pqcPublicBounds
  , mlkemNumberOfCkp
  , mlkemCkpOfNumber
  , mldsaSpkiFields
  , mldsaPkcs8Fields
  , mldsaPrivateExpanded
  , mlkemPrivateDer
  , mlkemSpkiFields
  , mlkemPkcs8Fields
  , mlkemEkWellFormed
  , slhdsaSpkiFields
  , slhdsaPkcs8Fields
  , pqcExpandedKey
  , pqcSeedDer
  ) where


import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.Maybe (listToMaybe)
import Text.Read (readMaybe)

import Haskoki.Der.Classical (barePkcs8Der)
import Haskoki.Der.Primitives

-- | The parameter sets of one family: name, OID, widths of the public
-- key, the private key and the output, and the number in
-- @CKA_PARAMETER_SET@.
type PqcTable = [(ByteString, ByteString, Int, Int, Int, Int)]

-- | ML-DSA parameter sets: engine name, DER algorithm OID
-- (2.16.840.1.101.3.4.3.17/18/19), public-key width, private
-- (expanded) width, signature width, and the 'CKP_ML_DSA_*' id
-- carried by @CKA_PARAMETER_SET@. Widths are FIPS 204 (sig
-- 2420 and the flat private import additionally
-- provider-witnessed).
mldsaTable :: PqcTable
mldsaTable =
  [ ("ML-DSA-44", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11], 1312, 2560, 2420, 1)
  , ("ML-DSA-65", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12], 1952, 4032, 3309, 2)
  , ("ML-DSA-87", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13], 2592, 4896, 4627, 3)
  ]

-- | The widths of a set by its OID, and its OID by the number that
-- @CKA_PARAMETER_SET@ carries.
pqcWidthsOfOid :: PqcTable -> ByteString -> Maybe (Int, Int, Int)
pqcWidthsOfOid table oid = listToMaybe [(pub, priv, out) | (_, o, pub, priv, out, _) <- table, o == oid]

pqcOidOfCkp :: PqcTable -> Int -> Maybe ByteString
pqcOidOfCkp table ckp = listToMaybe [oid | (_, oid, _, _, _, c) <- table, c == ckp]

pqcCkpOfOid :: PqcTable -> ByteString -> Maybe Int
pqcCkpOfOid table oid = listToMaybe [c | (_, o, _, _, _, c) <- table, o == oid]

-- | The name of a set without its family: @44@, @768@, @SHA2-128s@.
pqcSetLabel :: PqcTable -> Int -> Maybe String
pqcSetLabel table ckp = listToMaybe
  [afterDash (afterDash (BC8.unpack name)) | (name, _, _, _, _, c) <- table, c == ckp]
  where afterDash = drop 1 . dropWhile (/= '-')

-- | The smallest and the largest public key of a family.
pqcPublicBounds :: Num a => PqcTable -> (a, a)
pqcPublicBounds table = (fromIntegral (minimum widths), fromIntegral (maximum widths))
  where widths = [pub | (_, _, pub, _, _, _) <- table]

-- | SLH-DSA parameter sets: engine name, DER algorithm OID
-- (2.16.840.1.101.3.4.3.20-31), public-key width (2n),
-- private-key width (4n, the full FIPS 205 secret), signature
-- width, and the 'CKP_SLH_DSA_*' id carried by
-- @CKA_PARAMETER_SET@. Widths are FIPS 205 (sig widths and
-- the flat private shape additionally provider-witnessed).
slhdsaTable :: PqcTable
slhdsaTable =
  [ ("SLH-DSA-SHA2-128s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14], 32, 64, 7856, 1)
  , ("SLH-DSA-SHA2-128f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15], 32, 64, 17088, 3)
  , ("SLH-DSA-SHA2-192s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16], 48, 96, 16224, 5)
  , ("SLH-DSA-SHA2-192f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17], 48, 96, 35664, 7)
  , ("SLH-DSA-SHA2-256s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18], 64, 128, 29792, 9)
  , ("SLH-DSA-SHA2-256f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19], 64, 128, 49856, 11)
  , ("SLH-DSA-SHAKE-128s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a], 32, 64, 7856, 2)
  , ("SLH-DSA-SHAKE-128f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b], 32, 64, 17088, 4)
  , ("SLH-DSA-SHAKE-192s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1c], 48, 96, 16224, 6)
  , ("SLH-DSA-SHAKE-192f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d], 48, 96, 35664, 8)
  , ("SLH-DSA-SHAKE-256s", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e], 64, 128, 29792, 10)
  , ("SLH-DSA-SHAKE-256f", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f], 64, 128, 49856, 12)
  ]

-- | ML-KEM parameter sets: engine name, DER algorithm OID
-- (2.16.840.1.101.3.4.4.1\/2\/3), encapsulation-key width,
-- decapsulation-key width, ciphertext width, and the
-- 'CKP_ML_KEM_*' id carried by @CKA_PARAMETER_SET@. Widths
-- are FIPS 203 Table 2 (every shared secret is 32 bytes, so
-- no column is needed).
mlkemTable :: PqcTable
mlkemTable =
  [ ("ML-KEM-512", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01], 800, 1632, 768, 1)
  , ("ML-KEM-768", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02], 1184, 2400, 1088, 2)
  , ("ML-KEM-1024", BS.pack [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03], 1568, 3168, 1568, 3)
  ]

-- | The number in the name of an ML-KEM set (512, 768, 1024), by which
-- the key objects and the engine know it, and the way back.
mlkemNumberOfCkp :: Int -> Maybe Int
mlkemNumberOfCkp ckp = pqcSetLabel mlkemTable ckp >>= readMaybe

mlkemCkpOfNumber :: Int -> Maybe Int
mlkemCkpOfNumber n = listToMaybe [c | (_, _, _, _, _, c) <- mlkemTable, mlkemNumberOfCkp c == Just n]

-- | An encapsulation key is well-formed when its set OID is
-- served, its width is exact, and every 12-bit-packed
-- coefficient of the @t@ vector is reduced modulo @q = 3329@
-- (FIPS 203 section 7.2 modulus check; the trailing 32-byte @rho@
-- seed is unchecked). Non-canonical keys MUST be rejected
-- (the oracle's encaps-modulus legs), and the provider
-- refuses them at fromdata - this pure check moves the
-- refusal to import time with the spec-correct code.
mlkemEkWellFormed :: ByteString -> ByteString -> Bool
mlkemEkWellFormed oid ek = case pqcWidthsOfOid mlkemTable oid of
  Just (ekW, _, _)
    | BS.length ek == ekW -> coeffsOk (BS.take (ekW - 32) ek)
  _ -> False
  where
    coeffsOk bs
      | BS.null bs = True
      | BS.length bs < 3 = False
      | otherwise =
          let b0 = fromIntegral (BS.index bs 0) :: Int
              b1 = fromIntegral (BS.index bs 1) :: Int
              b2 = fromIntegral (BS.index bs 2) :: Int
              d0 = b0 + 256 * (b1 `mod` 16)
              d1 = (b1 `div` 16) + 16 * b2
          in d0 < 3329 && d1 < 3329 && coeffsOk (BS.drop 3 bs)

-- | PKCS#8 for an ML-KEM private key from the DER algorithm OID,
-- the 64-byte seed (@d || z@), and the raw decapsulation key:
-- the provider's own @SEQ { seed, dk }@ form, which the pinned
-- decoder accepts (a flat @OCTET(dk)@ is refused - proven by
-- probe - so dk-only import stores raw bytes instead and this
-- builder serves seed+dk templates only).
mlkemPrivateDer :: ByteString -> ByteString -> ByteString -> ByteString
mlkemPrivateDer oid seed dk =
  barePkcs8Der oid (derSeq [derOctet seed, derOctet dk])

-- | The OID and the raw public key of an ML-DSA SPKI.
mldsaSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
mldsaSpkiFields der = spkiParts der >>= ofWidth (fmap publicWidth . pqcWidthsOfOid mldsaTable)

-- | The OID, the seed and the expanded key of an ML-DSA PKCS#8 that holds
-- both, as OpenSSL writes it. An import
-- without a seed has another form ('barePkcs8Der'), which this does
-- not read.
mldsaPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString, ByteString)
mldsaPkcs8Fields der = do
  (algorithm, key) <- pkcs8Parts der
  (seed, expanded) <- seedAndKey 32 key
  (oid, _) <- ofWidth (fmap privateWidth . pqcWidthsOfOid mldsaTable) (algorithm, expanded)
  pure (oid, seed, expanded)

-- | The expanded key of a stored ML-DSA private key, with a seed or
-- without. Bytes 64 to 127 are tr (FIPS 204).
mldsaPrivateExpanded :: ByteString -> Maybe ByteString
mldsaPrivateExpanded der = do
  (algorithm, key) <- pkcs8Parts der
  let expanded = maybe key snd (seedAndKey 32 key)
  snd <$> ofWidth (fmap privateWidth . pqcWidthsOfOid mldsaTable) (algorithm, expanded)

-- | The OID and the raw public key of an SLH-DSA SPKI.
slhdsaSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
slhdsaSpkiFields der = spkiParts der >>= ofWidth (fmap publicWidth . pqcWidthsOfOid slhdsaTable)

-- | The OID and the raw secret of an SLH-DSA PKCS#8.
slhdsaPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString)
slhdsaPkcs8Fields der = pkcs8Parts der >>= ofWidth (fmap privateWidth . pqcWidthsOfOid slhdsaTable)

-- | The OID and the raw public key of an ML-KEM SPKI.
mlkemSpkiFields :: ByteString -> Maybe (ByteString, ByteString)
mlkemSpkiFields der = spkiParts der >>= ofWidth (fmap publicWidth . pqcWidthsOfOid mlkemTable)

-- | The OID, the seed and the expanded key of an ML-KEM PKCS#8 that holds
-- both, as OpenSSL writes it. An
-- import without a seed is stored as raw bytes, not as DER.
mlkemPkcs8Fields :: ByteString -> Maybe (ByteString, ByteString, ByteString)
mlkemPkcs8Fields der = do
  (algorithm, key) <- pkcs8Parts der
  (seed, expanded) <- seedAndKey 64 key
  (oid, _) <- ofWidth (fmap privateWidth . pqcWidthsOfOid mlkemTable) (algorithm, expanded)
  pure (oid, seed, expanded)

-- | The expanded key inside ML-DSA or ML-KEM PKCS#8 key octets: SEQ
-- { seed, expanded }, a lone expanded OCTET STRING, or the bare key.
-- 'Nothing' for the seed-only form (@[0]@), which carries no
-- expanded key.
pqcExpandedKey :: ByteString -> Maybe ByteString
pqcExpandedKey oct = case whole 0x30 oct >>= seqTop of
  Just [_, expOct] | Just expanded <- whole 0x04 expOct -> Just expanded
  _ -> case (whole 0x04 oct, whole 0x80 oct) of
    (Just expanded, _) -> Just expanded
    (_, Just _) -> Nothing
    _ -> Just oct

-- | Seed-only PKCS#8 for an ML-DSA or ML-KEM private key (the
-- @[0] seed@ choice of RFC 9881 and RFC 9935). Never stored: the
-- engine expands it into the full key.
pqcSeedDer :: ByteString -> ByteString -> ByteString
pqcSeedDer oid seed =
  barePkcs8Der oid (tagged 0x80 seed)

publicWidth, privateWidth :: (Int, Int, Int) -> Int
publicWidth (w, _, _) = w
privateWidth (_, w, _) = w

-- | The seed of this many bytes and the expanded key behind it.
seedAndKey :: Int -> ByteString -> Maybe (ByteString, ByteString)
seedAndKey width key = do
  [seedOct, keyOct] <- whole 0x30 key >>= seqTop
  seed <- whole 0x04 seedOct
  guard (BS.length seed == width)
  (,) seed <$> whole 0x04 keyOct
