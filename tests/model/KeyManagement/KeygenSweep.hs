{- | KeyManagement keygen sweep (slice 11a).
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.KeygenSweep
  ( SweepLens
  , keygenSweepTable
  , sweepLengths
  , caseKeygenSweep
  , caseKeygenForeignMechanism
  , genSweepKey
  , sweepTmpl
  ) where

import Data.Bits (popCount)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64, Word8)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoResult (..))
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , ckkAes
  , ckkAesXts
  , ckkDes
  , ckkDes2
  , ckkCast
  , ckkCast3
  , ckkCast128
  , ckkRc2
  , ckkRc4
  , ckkIdea
  , ckkBlowfish
  , ckkSeed
  , ckkAria
  , ckkCamellia
  , ckkPoly1305
  , ckkHkdf
  , ckkSha1Hmac
  , ckkSha224Hmac
  , ckkSha256Hmac
  , ckkSha384Hmac
  , ckkSha512Hmac
  , ckkSha512_224Hmac
  , ckkSha512_256Hmac
  , ckkSha3_224Hmac
  , ckkSha3_256Hmac
  , ckkSha3_384Hmac
  , ckkSha3_512Hmac
  , ckkBlake2b160Hmac
  , ckkBlake2b256Hmac
  , ckkBlake2b384Hmac
  , ckoSecretKey
  , keyBytesOf
  , planGenerateKey
  )
import Haskoki.Outcome
  ( PreparedCommit (..)
  )
import Haskoki.Registry.Generated
import Haskoki.Registry (MechanismId (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import KeyManagement.Fixtures

-- ---------------------------------------------------------------------------
-- Keygen sweep (slice 11a)
-- ---------------------------------------------------------------------------

-- | Sweep length shapes: fixed sizes mint the headline length when
-- @CKA_VALUE_LEN@ is absent; discrete and ranged shapes require it.
data SweepLens
  = SweepFixed Int
  | SweepDiscrete [Int]
  | SweepRange Int Int
  deriving (Eq, Show)

-- | (label, mechanism, key type, lengths, DES-parity?).
keygenSweepTable :: [(String, MechanismId, Word64, SweepLens, Bool)]
keygenSweepTable =
  [ ("DES", MechanismId ckm_DES_KEY_GEN, ckkDes, SweepFixed 8, True)
  , ("DES2", MechanismId ckm_DES2_KEY_GEN, ckkDes2, SweepFixed 16, True)
  , ("IDEA", MechanismId ckm_IDEA_KEY_GEN, ckkIdea, SweepFixed 16, False)
  , ("SEED", MechanismId ckm_SEED_KEY_GEN, ckkSeed, SweepFixed 16, False)
  , ("POLY1305", MechanismId ckm_POLY1305_KEY_GEN, ckkPoly1305, SweepFixed 32, False)
  , ("ARIA", MechanismId ckm_ARIA_KEY_GEN, ckkAria, SweepDiscrete [16, 24, 32], False)
  , ("CAMELLIA", MechanismId ckm_CAMELLIA_KEY_GEN, ckkCamellia, SweepDiscrete [16, 24, 32], False)
  , ("AES-XTS", MechanismId ckm_AES_XTS_KEY_GEN, ckkAesXts, SweepDiscrete [32, 64], False)
  , ("CAST", MechanismId ckm_CAST_KEY_GEN, ckkCast, SweepRange 1 8, False)
  , ("CAST3", MechanismId ckm_CAST3_KEY_GEN, ckkCast3, SweepRange 1 8, False)
  , ("CAST128", MechanismId ckm_CAST128_KEY_GEN, ckkCast128, SweepRange 1 16, False)
  , ("RC2", MechanismId ckm_RC2_KEY_GEN, ckkRc2, SweepRange 1 128, False)
  , ("RC4", MechanismId ckm_RC4_KEY_GEN, ckkRc4, SweepRange 1 255, False)
  , ("BLOWFISH", MechanismId ckm_BLOWFISH_KEY_GEN, ckkBlowfish, SweepRange 4 56, False)
  , ("HKDF", MechanismId ckm_HKDF_KEY_GEN, ckkHkdf, SweepRange 1 255, False)
  , ("SHA-1-HMAC", MechanismId ckm_SHA_1_KEY_GEN, ckkSha1Hmac, SweepRange 1 1024, False)
  , ("SHA224-HMAC", MechanismId ckm_SHA224_KEY_GEN, ckkSha224Hmac, SweepRange 1 1024, False)
  , ("SHA256-HMAC", MechanismId ckm_SHA256_KEY_GEN, ckkSha256Hmac, SweepRange 1 1024, False)
  , ("SHA384-HMAC", MechanismId ckm_SHA384_KEY_GEN, ckkSha384Hmac, SweepRange 1 1024, False)
  , ("SHA512-HMAC", MechanismId ckm_SHA512_KEY_GEN, ckkSha512Hmac, SweepRange 1 1024, False)
  , ("SHA512/224-HMAC", MechanismId ckm_SHA512_224_KEY_GEN, ckkSha512_224Hmac, SweepRange 1 1024, False)
  , ("SHA512/256-HMAC", MechanismId ckm_SHA512_256_KEY_GEN, ckkSha512_256Hmac, SweepRange 1 1024, False)
  , ("SHA3-224-HMAC", MechanismId ckm_SHA3_224_KEY_GEN, ckkSha3_224Hmac, SweepRange 1 1024, False)
  , ("SHA3-256-HMAC", MechanismId ckm_SHA3_256_KEY_GEN, ckkSha3_256Hmac, SweepRange 1 1024, False)
  , ("SHA3-384-HMAC", MechanismId ckm_SHA3_384_KEY_GEN, ckkSha3_384Hmac, SweepRange 1 1024, False)
  , ("SHA3-512-HMAC", MechanismId ckm_SHA3_512_KEY_GEN, ckkSha3_512Hmac, SweepRange 1 1024, False)
  , ("BLAKE2B-160-HMAC", MechanismId ckm_BLAKE2B_160_KEY_GEN, ckkBlake2b160Hmac, SweepRange 1 1024, False)
  , ("BLAKE2B-256-HMAC", MechanismId ckm_BLAKE2B_256_KEY_GEN, ckkBlake2b256Hmac, SweepRange 1 1024, False)
  , ("BLAKE2B-384-HMAC", MechanismId ckm_BLAKE2B_384_KEY_GEN, ckkBlake2b384Hmac, SweepRange 1 1024, False)
  ]

-- | Good lengths, bad lengths, and the missing-length default (fixed
-- sizes only) for one sweep shape.
sweepLengths :: SweepLens -> ([Int], [Int], Maybe Int)
sweepLengths (SweepFixed n) =
  ([n], [x | x <- [n - 1, n + 1], x >= 0], Just n)
sweepLengths (SweepDiscrete ns) =
  (ns, filter (`notElem` ns) [0, 1, 8, 20, 48, 65], Nothing)
sweepLengths (SweepRange lo hi) =
  ([lo, (lo + hi) `div` 2, hi], 0 : [x | x <- [lo - 1, hi + 1], x > 0], Nothing)

caseKeygenSweep :: IO ()
caseKeygenSweep = withSynth $ \answer -> do
  m0 <- seedModel
  st <- getSession m0
  go answer st m0 keygenSweepTable
  where
    go _ _ _m [] = pure ()
    go answer st m (row : rows) = do
      m' <- runSweepRow answer st m row
      go answer st m' rows

runSweepRow
  :: (Model -> CryptoEffect -> IO CryptoResult)
  -> SessionState -> Model
  -> (String, MechanismId, Word64, SweepLens, Bool)
  -> IO Model
runSweepRow answer st m (label, mech, kt, lens, parity) = do
  let (good, bad, defLen) = sweepLengths lens
  case good of
    [] -> assertFailure (label ++ " sweep has no good length") >> pure m
    (g0 : _) -> do
      m1 <- mintGood m good
      mapM_ refuseBad bad
      m2 <- missingLen m1 g0 defLen
      case planGenerateKey st mech BS.empty (sweepTmpl ckkAes g0) of
        KeyDenied deny -> assertEqual (label ++ " wrong type code")
          CKR_TEMPLATE_INCONSISTENT (kdCode deny)
        other -> assertFailure (label ++ " wrong key type must refuse: " ++ show other)
      pure m2
  where
    mintGood m' [] = pure m'
    mintGood m' (n : ns) = do
      (m'', h) <- genSweepKey answer m' st mech (sweepTmpl kt n)
      Just ost <- pure (resolveHandle m'' h)
      assertEqual (label ++ " class")
        (Just (ValULong ckoSecretKey)) (Map.lookup AttrClass (osAttrs ost))
      assertEqual (label ++ " type")
        (Just (ValULong kt)) (Map.lookup AttrKeyType (osAttrs ost))
      case keyBytesOf ost of
        Just mat -> do
          assertEqual (label ++ " material length") n (BS.length mat)
          if parity
            then assertBool (label ++ " odd parity") (BS.all oddParity mat)
            else pure ()
        Nothing -> assertFailure (label ++ " generated key lacks material")
      mintGood m'' ns
    refuseBad n = case planGenerateKey st mech BS.empty (sweepTmpl kt n) of
      KeyDenied deny -> assertEqual (label ++ " bad length code " ++ show n)
        CKR_ATTRIBUTE_VALUE_INVALID (kdCode deny)
      other -> assertFailure (label ++ " length " ++ show n ++ " must refuse: " ++ show other)
    missingLen m' n (Just d) = do
      (m'', h) <- genSweepKey answer m' st mech (dropValueLen (sweepTmpl kt n))
      Just ost <- pure (resolveHandle m'' h)
      case keyBytesOf ost of
        Just mat -> assertEqual (label ++ " default material") d (BS.length mat)
        Nothing -> assertFailure (label ++ " generated key lacks material")
      pure m''
    missingLen m' n Nothing =
      case planGenerateKey st mech BS.empty (dropValueLen (sweepTmpl kt n)) of
        KeyDenied deny -> do
          assertEqual (label ++ " missing length code")
            CKR_TEMPLATE_INCOMPLETE (kdCode deny)
          pure m'
        other -> assertFailure (label ++ " missing length must refuse: " ++ show other)
    dropValueLen tmpl = [a | a@(t, _) <- tmpl, t /= AttrValueLen]

-- | Odd DES parity: every key byte carries an odd number of 1 bits.
oddParity :: Word8 -> Bool
oddParity b = odd (popCount b)

-- | Generate one sweep key through the planner + synthetic backend.
genSweepKey :: (Model -> CryptoEffect -> IO CryptoResult)
  -> Model -> SessionState -> MechanismId
  -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle)
genSweepKey answer m st mech tmpl = case planGenerateKey st mech BS.empty tmpl of
  KeyEffect pw fx -> do
    res <- answer m fx
    c <- finishCommit m st pw res 1
    h <- handleOf (pcOutputs c !! 0)
    m' <- expectRight (publishDelta m (pcDelta c))
    pure (m', h)
  other -> assertFailure ("keygen plan is not an effect: " ++ show other) >> undefined

sweepTmpl :: Word64 -> Int -> [(AttributeType, AttributeValue)]
sweepTmpl kt n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong kt)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrSign, ValBool True)
  ]

-- | A mechanism that makes no key is refused as such, whatever
-- parameter it carries.
caseKeygenForeignMechanism :: IO ()
caseKeygenForeignMechanism = do
  m <- seedModel
  st <- getSession m
  let aesCbc = MechanismId 0x1082
      iv = BS.replicate 16 7
  mapM_
    (\params -> case planGenerateKey st aesCbc params (sweepTmpl ckkAes 16) of
      KeyDenied deny ->
        assertEqual "code" CKR_MECHANISM_INVALID (kdCode deny)
      other -> assertFailure ("must refuse: " ++ show other))
    [iv, BS.empty]
