{- | Caller-native mechanism structs into the canonical parameter images
of the recipes.

A caller passes C structs: words in host order, header ids, pointers. The
recipes take a canonical byte image without pointers. This module
translates while the caller's memory is still live. Every struct is
declared once as a 'Struct', field by field in the order of the header;
the recipe decides whether the values are acceptable.

A struct that cannot be translated - another size, an unknown id, a null
pointer with a length, a length over 'Haskoki.FFI.Decode.maxInputBytes' -
passes the caller's bytes on as they are, so the recipe refuses them with
its own code. The mechanisms whose canonical image is not framed pass an
empty image instead: their raw struct bytes could look like parameters.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.FFI.NativeParams
  ( normalizeMechParams
  , normalizeDeriveParams
  , masterVersionSlot
    -- * Parameters that also carry output locations
  , KeyMatSlots (..)
  , hkdfStruct
  , keyMatStructFor
  , DerivedKeySlot (..)
  , sp800Struct
  , pbeStruct
    -- * Structs
  , pssStruct
  , oaepStruct
  , gcmStruct
  , ccmStruct
  , ctrStruct
  , rc2EcbStruct
  , rc2CbcStruct
  , chachaStreamStruct
  , chachaPolyStruct
  , eddsaStruct
  , signContextStruct
  , hashSignContextStruct
  , otpStruct
  , kmacStruct
  , muStruct
  , wrapCompEcdhStruct
  , wrapCompRsaStruct
  , ecdhStruct
  , dhX942Struct
  , dhPkcsToCanonical
  , tlsPrfStruct
  , ssl3MasterStruct
  , tlsMaster10Struct
  , tlsMaster12Struct
  , tlsExtendedStruct
  , tlsKdfFreeStruct
  , tlsKeyMat10Struct
  , tlsKeyMat12Struct
  , tlsKeySafeStruct
  , ssl3KeyMatStruct
  , ikePrfPlusStruct
  , ikePrfStruct
  , ike1PrfStruct
  , ike1ExtStruct
  , ike2MultiStruct
  , ike2ResumeStruct
  , sshKdfStruct
  , concatKeyStruct
  , stringDataStruct
  , extractStruct
  , encryptDataCbcStruct
  , encryptDataEcbStruct
  , pbkd2Struct
    -- * Translations of the values
  , digestStemByCkm
  , mgfStemByCkg
  , chachaPolyNonceBytes
  , chachaStreamToCanonical
  , ccmToCanonical
  , OtpEntry (..)
  , otpEntriesToCanonical
  , muToCanonical
  , sshKdfToCanonical
  , ikePrfPlusToCanonical
  , ikePrfToCanonical
  , ike1PrfToCanonical
  , ike1ExtToCanonical
  , ike2MultiToCanonical
  , ike2ResumeToCanonical
  , tlsMaster10ToCanonical
  , tlsMaster12ToCanonical
  , tlsExtendedToCanonical
  , tlsKdfFreeToCanonical
  , tlsKeyMat10ToCanonical
  , tlsKeyMat12ToCanonical
  , pbkd2ToCanonical
  , sp800ToCanonical
  ) where

import Control.Monad (guard, replicateM)
import Data.Bits ((.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.List (find, nub)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Foreign.C.Types (CULong)
import Foreign.Ptr (Ptr, nullPtr)

import Haskoki.Bytes (foldBE)
import Haskoki.FFI.Memory (writable)
import Haskoki.FFI.NativeTemplates (chaseAttrRecords)
import Haskoki.FFI.Struct
import Haskoki.Operation.Derive (encodeHkdfInfo, hkdfDataMech)
import Haskoki.Recipe.ByteOps (ByteOpsKind (..), ByteOpsRecipe (..), byteOpsRecipeFor, encodeByteOpsParams)
import Haskoki.Recipe.Ccm (ccmRecipeFor, encodeCcmParams)
import Haskoki.Recipe.Chacha20
import Haskoki.Recipe.Cipher (ctrRecipeFor, encodeCtrParams, encodeRc2CbcParams, rc2RecipeFor)
import Haskoki.Recipe.Dh (DhRecipe (..), dhRecipeFor, encodeDhParams)
import Haskoki.Recipe.Ecdh (ecdhRecipeFor, encodeEcdhParams)
import Haskoki.Recipe.Eddsa (eddsaRecipeFor, encodeEddsaParams)
import Haskoki.Recipe.EncryptData (EncryptDataRecipe (..), encryptDataRecipeFor)
import Haskoki.Recipe.Gcm (encodeGcmParams, gcmRecipeFor)
import Haskoki.Recipe.Gmac (gmacRecipeFor)
import Haskoki.Recipe.Ike (IkeKind (..), IkeRecipe (..), encodeIkeParams, ikePrfCodeFor, ikeRecipeFor)
import Haskoki.Recipe.Ike2 (Ike2Kind (..), Ike2Recipe (..), encodeIke2MultiParams, encodeIke2ResumeParams, ike2RecipeFor, maxIke2Sk)
import Haskoki.Recipe.Kdf (KdfRecipe (..), encodePbkd2Params, hkdfPrfCodeFor, kdfRecipeFor, maxPbkd2Iters)
import Haskoki.Recipe.Kmac (encodeKmacParams, kmacRecipeFor)
import Haskoki.Recipe.MuGen (encodeMuParams, muRecipeFor, muTrLen)
import Haskoki.Recipe.Otp
  ( OtpRequest (..)
  , encodeOtpRequest
  , hotpRecipeFor
  , otpParamChallenge
  , otpParamPin
  , otpParamTime
  )
import Haskoki.Recipe.Pbe (encodePbeParams)
import Haskoki.Recipe.PqcSign
import Haskoki.Recipe.RsaOaep (encodeOaepParams, rsaOaepRecipeFor)
import Haskoki.Recipe.RsaPss (encodePssParams, rsaPssRecipeFor)
import Haskoki.Recipe.Sp800108
import Haskoki.Recipe.SshKdf (encodeSshKdfParams, maxSshKdfInput, sshHashCodeFor, sshRecipeFor)
import Haskoki.Recipe.Ssl3 (Ssl3Kind (..), Ssl3Recipe (..), encodeSsl3KeyMatParams, encodeSsl3MasterParams, ssl3RecipeFor)
import Haskoki.Recipe.TlsKdf (TlsKdfKind (..), TlsKdfRecipe (..), encodeTlsKdfParams, tlsKdfPrfCodeFor, tlsKdfRecipeFor)
import Haskoki.Recipe.TlsKeyMat (TlsKeyMatKind (..), TlsKeyMatRecipe (..), encodeTlsKeyMatParams, tlsKeyMatRecipeFor)
import Haskoki.Recipe.TlsPrf (encodeTlsPrfParams, tlsPrfRecipeFor)
import Haskoki.Recipe.WrapComp (encodeWrapCompEcdhParams, wrapCompEcdhRecipeFor)
import Haskoki.Recipe.WrapCompRsa (encodeWrapCompRsaParams, wrapCompRsaRecipeFor)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismId (..))
import Haskoki.Types (ReturnCode (..))

-- ---------------------------------------------------------------------------
-- Which struct a mechanism takes

-- | The canonical image of the parameters of every call but a derive. The
-- last argument is a copy of the caller's bytes.
normalizeMechParams :: MechanismId -> Ptr Word8 -> Word64 -> ByteString -> IO ByteString
normalizeMechParams mid p len raw
  | isJust (hotpRecipeFor mid) = translate BS.empty [otpStruct] p len
  | otherwise = translate raw structs p len
  where
    structs
      | isJust (kmacRecipeFor mid) = [kmacStruct]
      | isJust (muRecipeFor mid) = [muStruct]
      | isJust (rsaPssRecipeFor mid) = [pssStruct]
      | isJust (rsaOaepRecipeFor mid) = [oaepStruct]
      | isJust (gcmRecipeFor mid) || isJust (gmacRecipeFor mid) = [gcmStruct]
      | isJust (ccmRecipeFor mid) = [ccmStruct]
      | isJust (ctrRecipeFor mid) = [ctrStruct]
      | isJust (rc2RecipeFor mid) = [rc2EcbStruct, rc2CbcStruct]
      | isJust (eddsaRecipeFor mid) = [eddsaStruct]
      | Just r <- pqcSignRecipeFor mid =
          [if psMode r == PqcGeneric then hashSignContextStruct else signContextStruct]
      | Just r <- chachaRecipeFor mid = case chachaName r of
          "CKM_CHACHA20" -> [chachaStreamStruct]
          "CKM_CHACHA20_POLY1305" -> [chachaPolyStruct]
          _ -> []
      | isJust (wrapCompEcdhRecipeFor mid) = [wrapCompEcdhStruct]
      | isJust (wrapCompRsaRecipeFor mid) = [wrapCompRsaStruct]
      | otherwise = []

-- | The canonical image of the parameters of a derive that makes one key.
-- PBKD2 takes its password from the base key here, so the recipe refuses
-- a struct that carries one.
normalizeDeriveParams :: MechanismId -> Ptr Word8 -> Word64 -> ByteString -> IO ByteString
normalizeDeriveParams mid p len raw
  | Just r <- dhRecipeFor mid, dhName r == "CKM_DH_PKCS_DERIVE" =
      pure (fromMaybe raw (dhPkcsToCanonical raw))
  | Just r <- encryptDataRecipeFor mid =
      let struct = case erIvBytes r of
            0 -> encryptDataEcbStruct
            n -> encryptDataCbcStruct n
      in translate BS.empty [struct] p len
  | otherwise = translate raw structs p len
  where
    structs
      | isJust (ecdhRecipeFor mid) = [ecdhStruct]
      | isJust (dhRecipeFor mid) = [dhX942Struct]
      | isJust (tlsPrfRecipeFor mid) = [tlsPrfStruct]
      | Just r <- ssl3RecipeFor mid = [ssl3MasterStruct | ssl3Kind r `elem` [Ssl3Master, Ssl3MasterDh]]
      | Just r <- tlsKdfRecipeFor mid = case tkKind r of
          TlsMaster10 -> [tlsMaster10Struct]
          TlsMaster12 -> [tlsMaster12Struct]
          TlsExtended12 -> [tlsExtendedStruct]
          TlsKdfFree -> [tlsKdfFreeStruct]
      | Just r <- ikeRecipeFor mid = case ikKind r of
          Ike2PrfPlus -> [ikePrfPlusStruct]
          IkePrf -> [ikePrfStruct]
          Ike1Prf -> [ike1PrfStruct]
          Ike1Extended -> [ike1ExtStruct]
      | Just r <- ike2RecipeFor mid = case ik2Kind r of
          Ike2MultiKey -> [ike2MultiStruct]
          Ike2Resume -> [ike2ResumeStruct]
      | isJust (sshRecipeFor mid) = [sshKdfStruct]
      | Just r <- byteOpsRecipeFor mid = case boKind r of
          ConcatBaseAndKey -> [concatKeyStruct]
          ExtractKeyFromKey -> [extractStruct]
          _ -> [stringDataStruct]
      | Just r <- kdfRecipeFor mid = [pbkd2Struct | rkPbkd2 r]
      | otherwise = []

-- | Read the struct whose size fits, or answer the given image.
translate :: ByteString -> [Struct ByteString] -> Ptr Word8 -> Word64 -> IO ByteString
translate refused structs p len =
  case find ((== len) . fromIntegral . structSize) structs of
    Just struct -> fromMaybe refused <$> readStruct struct p len
    Nothing -> pure refused

-- ---------------------------------------------------------------------------
-- RSA

pssStruct :: Struct ByteString
pssStruct = orRefuse (canonical <$> word <*> word <*> word)
  where
    canonical hashId mgfId salt =
      encodePssParams <$> Map.lookup hashId digestStemByCkm
        <*> Map.lookup mgfId mgfStemByCkg <*> word64ToInt salt

oaepStruct :: Struct ByteString
oaepStruct = (\(digest, mgf, label) -> encodeOaepParams digest mgf label) <$> oaepFields

-- | The digest, the MGF digest and the label. The only source of a label
-- is @CKZ_DATA_SPECIFIED@.
oaepFields :: Struct (Text, Text, ByteString)
oaepFields = orRefuse (fields <$> word <*> word <*> word <*> blob)
  where
    fields hashId mgfId source label = do
      guard (source == 1)
      (,,label) <$> Map.lookup hashId digestStemByCkm <*> Map.lookup mgfId mgfStemByCkg

wrapCompRsaStruct :: Struct ByteString
wrapCompRsaStruct = canonical <$> word <*> pointed oaepFields
  where
    canonical aesBits (digest, mgf, label) =
      encodeWrapCompRsaParams digest mgf label (fromIntegral aesBits)

-- | @CKM_*@ hash ids.
digestStemByCkm :: Map Word64 Text
digestStemByCkm = Map.fromList
  [ (mustGeneratedId ("CKM_" <> stem), stem)
  | stem <-
      [ "MD5", "SHA_1", "SHA224", "SHA256", "SHA384", "SHA512"
      , "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "RIPEMD160" ]
  ]

-- | @CKG_MGF1_*@ ids. The generated names have no @CKG_@ values.
mgfStemByCkg :: Map Word64 Text
mgfStemByCkg = Map.fromList $ zip [1 ..]
  [ "SHA_1", "SHA256", "SHA384", "SHA512", "SHA224"
  , "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512" ]

-- ---------------------------------------------------------------------------
-- Ciphers

-- | @ulIvBits@ is ignored: callers fill it in different ways. An empty IV
-- asks for a made one, which the recipe answers.
gcmStruct :: Struct ByteString
gcmStruct = orRefuse (canonical <$> blob <* skip word <*> blob <*> word)
  where
    canonical iv aad tagBits = do
      guard (not (BS.null iv))
      encodeGcmParams iv aad <$> bitsToBytes tagBits

ccmStruct :: Struct ByteString
ccmStruct = orRefuse (ccmToCanonical <$> word <*> blob <*> blob <*> word)

ccmToCanonical :: Word64 -> ByteString -> ByteString -> Word64 -> Maybe ByteString
ccmToCanonical dataLen nonce aad macLen =
  encodeCcmParams nonce aad <$> word64ToInt macLen <*> word64ToInt dataLen

ctrStruct :: Struct ByteString
ctrStruct = orRefuse (canonical <$> word <*> inline 16)
  where canonical bits block = (`encodeCtrParams` block) <$> word64ToInt bits

-- | The ECB row passes the effective key bits alone.
rc2EcbStruct, rc2CbcStruct :: Struct ByteString
rc2EcbStruct = rc2Struct 0
rc2CbcStruct = rc2Struct 8

rc2Struct :: Int -> Struct ByteString
rc2Struct ivLen = orRefuse (canonical <$> word <*> inline ivLen)
  where canonical bits iv = (`encodeRc2CbcParams` iv) <$> word64ToInt bits

-- | Both lengths are in bits.
chachaStreamStruct :: Struct ByteString
chachaStreamStruct = orRefuse (chachaStreamToCanonical <$> bitBlob <*> bitBlob)
  where bitBlob = blobOf (fmap fromIntegral . bitsToBytes)

-- | The counter is little-endian (the state words of RFC 8439; the
-- standard does not say).
chachaStreamToCanonical :: ByteString -> ByteString -> Maybe ByteString
chachaStreamToCanonical counter nonce = do
  guard (BS.length counter <= 8)
  value <- word64ToInt (BS.foldr (\b a -> a * 256 + fromIntegral b) 0 counter)
  pure (encodeChachaStreamParams value nonce)

chachaPolyStruct :: Struct ByteString
chachaPolyStruct = canonical <$> blobOf chachaPolyNonceBytes <*> blob
  where canonical nonce aad = encodeChachaPolyParams nonce aad chachaPolyTagLen

-- | The standard counts this nonce in bits, and callers often count it in
-- bytes. The two cannot be confused.
chachaPolyNonceBytes :: Word64 -> Maybe Word64
chachaPolyNonceBytes n
  | n == 64 || n == 96 = Just (n `div` 8)
  | n == 8 || n == 12 = Just n
  | otherwise = Nothing

-- ---------------------------------------------------------------------------
-- Signatures and MACs

eddsaStruct :: Struct ByteString
eddsaStruct = encodeEddsaParams <$> flag <*> blobLengthFirst

signContextStruct, hashSignContextStruct :: Struct ByteString
signContextStruct = encodeSignContext <$> hedge <*> blob
hashSignContextStruct = encodeHashSignContext <$> hedge <*> blob <*> word

hedge :: Struct Hedge
hedge = refine hedgeOfWord word

kmacStruct :: Struct ByteString
kmacStruct = canonical <$> word <*> word <*> blob
  where canonical key macLen = encodeKmacParams key (fromIntegral macLen)

-- | One element of the @CK_OTP_PARAM@ array. The value of another type is
-- not read: HOTP has no use for it.
data OtpEntry
  = OtpCounter !ByteString
  | OtpOutputLength !Word64
  | OtpFlags !Word64
  | OtpOutputFormat !Word64
  | OtpOther !Word64
  deriving (Eq, Show)

otpStruct :: Struct ByteString
otpStruct = refine otpEntriesToCanonical (arrayOf 0 8 entry)
  where
    entry = chased value ((,,) <$> word <*> pointer <*> word)
    value (typ, p, len) = case typ of
      4 -> fmap OtpCounter <$> chaseBytes p len
      5 -> fmap OtpFlags <$> readStruct word p len
      6 -> fmap OtpOutputLength <$> readStruct word p len
      7 -> fmap OtpOutputFormat <$> readStruct word p len
      _ -> pure (Just (OtpOther typ))

-- | The parameters as an 'OtpRequest': each type at most once, a counter
-- of 8 bytes (big endian), and no type that is not an input.
otpEntriesToCanonical :: [OtpEntry] -> Maybe ByteString
otpEntriesToCanonical entries = do
  counter <- one [c | OtpCounter c <- entries]
  guard (maybe True ((== 8) . BS.length) counter)
  digits <- one [d | OtpOutputLength d <- entries]
  flags <- one [f | OtpFlags f <- entries]
  format <- one [f | OtpOutputFormat f <- entries]
  let others = [t | OtpOther t <- entries]
  guard (all (`elem` [otpParamPin, otpParamChallenge, otpParamTime]) others
    && length (nub others) == length others)
  pure (encodeOtpRequest (OtpRequest (fromInteger . foldBE <$> counter) digits
    (fromMaybe 0 flags) format others))
  where
    one [] = Just Nothing
    one [x] = Just (Just x)
    one _ = Nothing

muStruct :: Struct ByteString
muStruct = orRefuse (muToCanonical <$> word <*> optionalBlob <*> blob)
  where
    optionalBlob = chased given ((,) <$> pointer <*> word)
    given (p, len)
      | p == nullPtr && len == 0 = pure (Just Nothing)
      | otherwise = fmap Just <$> chaseBytes p len

-- | Either the handle of the public key or its hash @tr@, not both.
muToCanonical :: Word64 -> Maybe ByteString -> ByteString -> Maybe ByteString
muToCanonical key tr ctx = do
  guard (if key /= 0 then tr == Nothing else fmap BS.length tr == Just muTrLen)
  Just (encodeMuParams key tr ctx)

-- ---------------------------------------------------------------------------
-- Key agreement

-- | The canonical code of @CKD_NULL@ is 0, so a 0 from the caller refuses.
-- Any other selector passes on for the recipe to refuse.
kdfSelector :: Struct Int
kdfSelector = refine code word
  where
    code 0 = Nothing
    code 1 = Just 0
    code n = Just (fromIntegral n)

ecdhStruct :: Struct ByteString
ecdhStruct = encodeEcdhParams <$> kdfSelector <*> blobLengthFirst <*> blobLengthFirst

wrapCompEcdhStruct :: Struct ByteString
wrapCompEcdhStruct = canonical <$> word <*> kdfSelector <*> blobLengthFirst
  where canonical aesBits kdf shared = encodeWrapCompEcdhParams kdf shared (fromIntegral aesBits)

-- | The layout of the ECDH struct. There is no KDF and no place for shared
-- data.
dhX942Struct :: Struct ByteString
dhX942Struct = orRefuse (canonical <$> kdfSelector <*> blobLengthFirst <*> blobLengthFirst)
  where
    canonical kdf shared peer = do
      guard (kdf == 0 && BS.null shared)
      Just (encodeDhParams 0 peer)

-- | PKCS #3 has no struct: the parameter is the value of the peer. It
-- always wraps whole, also when it looks like a canonical image. A longer
-- value gives the empty image, which the recipe refuses.
dhPkcsToCanonical :: ByteString -> Maybe ByteString
dhPkcsToCanonical peer
  | BS.null peer = Nothing
  | BS.length peer <= 4096 = Just (encodeDhParams 0 peer)
  | otherwise = Just BS.empty

-- ---------------------------------------------------------------------------
-- SSL 3.0 and TLS

-- | @CK_SSL3_RANDOM_DATA@: the client's and the server's random.
randoms :: Struct (ByteString, ByteString)
randoms = (,) <$> blob <*> blob

-- | The places for the output are skipped: the derive makes a key.
tlsPrfStruct :: Struct ByteString
tlsPrfStruct = flip encodeTlsPrfParams <$> blob <*> blob
  <* skip (replicateM 2 (pointer :: Struct (Ptr Word8)))

ssl3MasterStruct, tlsMaster10Struct, tlsMaster12Struct, tlsExtendedStruct, tlsKdfFreeStruct
  :: Struct ByteString
ssl3MasterStruct = uncurry encodeSsl3MasterParams <$> randoms <* versionPointer
tlsMaster10Struct = refine (uncurry tlsMaster10ToCanonical) (randoms <* versionPointer)
tlsMaster12Struct = orRefuse
  ((\(client, server) prf -> tlsMaster12ToCanonical prf client server)
    <$> randoms <* versionPointer <*> word)
tlsExtendedStruct = orRefuse
  (tlsExtendedToCanonical <$> word <*> blob <* versionPointer)
tlsKdfFreeStruct = orRefuse
  ((\prf label (client, server) -> tlsKdfFreeToCanonical prf label client server)
    <$> word <*> blob <*> randoms <*> blob)

versionPointer :: Struct (Ptr Word8)
versionPointer = place 2

-- | Where a master-key derive reports the version in the pre-master key.
-- The result may be null.
masterVersionSlot :: MechanismId -> Ptr Word8 -> Word64 -> IO (Maybe (Ptr Word8))
masterVersionSlot (MechanismId mid) p len =
  maybe (pure Nothing) (\struct -> readStruct struct p len) $ lookup mid
    [ (mustGeneratedId "CKM_SSL3_MASTER_KEY_DERIVE", skip randoms *> versionPointer)
    , (mustGeneratedId "CKM_TLS_MASTER_KEY_DERIVE", skip randoms *> versionPointer)
    , (mustGeneratedId "CKM_TLS12_MASTER_KEY_DERIVE", skip randoms *> versionPointer <* skip word)
    , (mustGeneratedId "CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE", skip word *> skip blob *> versionPointer)
    ]

-- | TLS 1.0 has one PRF, with code 0.
tlsMaster10ToCanonical :: ByteString -> ByteString -> Maybe ByteString
tlsMaster10ToCanonical client server =
  (\both -> encodeTlsKdfParams 0 "master secret" both BS.empty) <$> tlsRandoms client server

tlsMaster12ToCanonical :: Word64 -> ByteString -> ByteString -> Maybe ByteString
tlsMaster12ToCanonical prf client server = do
  code <- tls12Prf prf
  both <- tlsRandoms client server
  Just (encodeTlsKdfParams code "master secret" both BS.empty)

-- | The session hash is the output of a real hash: 16 to 64 bytes.
tlsExtendedToCanonical :: Word64 -> ByteString -> Maybe ByteString
tlsExtendedToCanonical prf session = do
  code <- tls12Prf prf
  guard (BS.length session >= 16 && BS.length session <= 64)
  Just (encodeTlsKdfParams code "extended master secret" session BS.empty)

-- | The TLS 1.0 construction has no context.
tlsKdfFreeToCanonical
  :: Word64 -> ByteString -> ByteString -> ByteString -> ByteString -> Maybe ByteString
tlsKdfFreeToCanonical prf label client server ctx = do
  code <- tlsKdfPrfCodeFor (MechanismId prf)
  both <- tlsRandoms client server
  guard (not (BS.null label) && (code /= 0 || BS.null ctx))
  Just (encodeTlsKdfParams code label both ctx)

tlsRandoms :: ByteString -> ByteString -> Maybe ByteString
tlsRandoms client server =
  (client <> server) <$ guard (BS.length client == 32 && BS.length server == 32)

-- | TLS 1.2 names a hash; the TLS 1.0 PRF does not count.
tls12Prf :: Word64 -> Maybe Word8
tls12Prf prf = do
  code <- tlsKdfPrfCodeFor (MechanismId prf)
  code <$ guard (code /= 0)

-- | Where a key-material derive writes its keys and IVs. Without a MAC
-- the two MAC handles are left out.
data KeyMatSlots = KeyMatSlots
  { kmsHandles :: ![Ptr CULong]
  , kmsIvC :: !(Ptr Word8)
  , kmsIvCLen :: !Int
  , kmsIvS :: !(Ptr Word8)
  , kmsIvSLen :: !Int
  } deriving (Eq, Show)

-- | The struct of a mechanism that derives the keys of a connection.
keyMatStructFor :: MechanismId -> Maybe (Struct (ByteString, KeyMatSlots))
keyMatStructFor mid
  | Just r <- tlsKeyMatRecipeFor mid = Just $ case tkmKind r of
      KeyMatTls10 -> tlsKeyMat10Struct
      KeyMatTls12 -> tlsKeyMat12Struct
      KeyMatTls12Safe -> tlsKeySafeStruct
  | Just r <- ssl3RecipeFor mid, ssl3Kind r == Ssl3KeyMat = Just ssl3KeyMatStruct
  | otherwise = Nothing

tlsKeyMat10Struct, tlsKeyMat12Struct, tlsKeySafeStruct, ssl3KeyMatStruct
  :: Struct (ByteString, KeyMatSlots)
tlsKeyMat10Struct = keyMatStruct True
  (\mac key iv export () -> tlsKeyMat10ToCanonical mac key iv export) (pure ())
tlsKeyMat12Struct = keyMatStruct True tlsKeyMat12ToCanonical word
-- No IVs, whatever size the caller gives.
tlsKeySafeStruct = keyMatStruct False tlsKeyMat12ToCanonical word
ssl3KeyMatStruct = keyMatStruct True canonical (pure ())
  where
    canonical macBits keyBits ivBits export () client server = do
      (mac, key, iv) <- keyMatSizes macBits keyBits ivBits export
      Just (encodeSsl3KeyMatParams mac key iv client server)

-- | The sizes in bits, the export flag, the randoms and the place for the
-- output. TLS 1.2 adds its hash.
keyMatStruct
  :: Bool
  -> (Word64 -> Word64 -> Word64 -> Bool -> prf -> ByteString -> ByteString -> Maybe ByteString)
  -> Struct prf -> Struct (ByteString, KeyMatSlots)
keyMatStruct withIvs canonical prfField = chased ivPlaces $ orRefuse $
  build <$> word <*> word <*> word <*> ((/= 0) <$> byte) <*> randoms <*> pointed out <*> prfField
  where
    out = (,,) <$> replicateM 4 (slot word) <*> pointer <*> pointer
    build macBits keyBits ivBits export (client, server) (handles, ivC, ivS) prf = do
      image <- canonical macBits keyBits ivBits export prf client server
      let ivLen = if withIvs then fromIntegral (ivBits `div` 8) else 0
      pure (image, KeyMatSlots (if macBits > 0 then handles else drop 2 handles) ivC ivLen ivS ivLen)
    ivPlaces made@(_, slots) = do
      there <- and <$> sequence
        [ writable iv (fromIntegral n)
        | (iv, n) <- [(kmsIvC slots, kmsIvCLen slots), (kmsIvS slots, kmsIvSLen slots)] ]
      pure (made <$ guard there)

tlsKeyMat10ToCanonical
  :: Word64 -> Word64 -> Word64 -> Bool -> ByteString -> ByteString -> Maybe ByteString
tlsKeyMat10ToCanonical macBits keyBits ivBits export client server = do
  (mac, key, iv) <- keyMatSizes macBits keyBits ivBits export
  Just (encodeTlsKeyMatParams 0 mac key iv client server)

tlsKeyMat12ToCanonical
  :: Word64 -> Word64 -> Word64 -> Bool -> Word64 -> ByteString -> ByteString -> Maybe ByteString
tlsKeyMat12ToCanonical macBits keyBits ivBits export prf client server = do
  (mac, key, iv) <- keyMatSizes macBits keyBits ivBits export
  code <- tls12Prf prf
  Just (encodeTlsKeyMatParams code mac key iv client server)

-- | Export ciphers are not served.
keyMatSizes :: Word64 -> Word64 -> Word64 -> Bool -> Maybe (Int, Int, Int)
keyMatSizes mac key iv export = do
  guard (not export)
  (,,) <$> bitsToBytes mac <*> bitsToBytes key <*> bitsToBytes iv

-- ---------------------------------------------------------------------------
-- HKDF

-- | A salt or an info string belongs to its stage; without the stage it is
-- ignored. A salt without its bytes or its key is a bad argument. A salt
-- that is a key, and a hash outside SHA-1 and SHA-2, are well formed but
-- not served.
hkdfStruct :: MechanismId -> Struct (Either ReturnCode ByteString)
hkdfStruct mid = chased params $
  (,,,,) <$> flags2 <*> word <*> word <*> ((,,) <$> pointer <*> word <*> word) <*> ((,) <$> pointer <*> word)
  where
    params ((extract, expand), prf, saltType, (pSalt, saltLen, saltKey), (pInfo, infoLen)) = do
      mSalt <- stage extract (if saltType == saltIsData then pSalt else nullPtr)
        (if saltType == saltIsKey then 0 else saltLen)
      mInfo <- stage expand pInfo infoLen
      pure $ do
        guard (extract || expand)
        guard (not extract || (saltType `elem` [saltIsNull, saltIsData, saltIsKey]
          && isJust (optionalKey (saltType == saltIsKey) saltKey)))
        salt <- mSalt
        info <- mInfo
        Just $ case hkdfPrfCodeFor (MechanismId prf) (mid == hkdfDataMech) of
          Just code | not (extract && saltType == saltIsKey) ->
            Right (encodeHkdfInfo code (bit extract 1 .|. bit expand 2) salt info)
          _ -> Left CKR_MECHANISM_PARAM_INVALID
    stage on p len = if on then chaseBytes p len else pure (Just BS.empty)
    bit on b = if on then b else 0
    (saltIsNull, saltIsData, saltIsKey) = (1, 2, 4)

-- | The handle of an optional key counts only when the struct says that the
-- key is there; then it must not be zero. Otherwise it is ignored.
optionalKey :: Bool -> Word64 -> Maybe Word64
optionalKey present key
  | present = key <$ guard (key /= 0)
  | otherwise = Just 0

-- ---------------------------------------------------------------------------
-- IKE and SSH

ikePrfPlusStruct, ikePrfStruct, ike1PrfStruct, ike1ExtStruct, ike2MultiStruct, ike2ResumeStruct
  :: Struct ByteString
-- | A seed key is not served.
ikePrfPlusStruct = orRefuse (canonical <$> word <*> flag <*> word <*> blob)
  where
    canonical prf hasSeedKey _seedKey seed =
      ikePrfPlusToCanonical prf seed <$ guard (not hasSeedKey)
ikePrfStruct = orRefuse
  ((\prf (dataAsKey, rekey) -> ikePrfToCanonical prf dataAsKey rekey)
    <$> word <*> flags2 <*> blob <*> blob <*> word)
ike1PrfStruct = orRefuse
  (ike1PrfToCanonical <$> word <*> flag <*> word <*> word <*> blob <*> blob <*> byte)
ike1ExtStruct = orRefuse (ike1ExtToCanonical <$> word <*> flag <*> word <*> blob)
ike2MultiStruct = orRefuse
  ((\prf plus ni nr keys -> ike2MultiToCanonical prf plus keys ni nr)
    <$> word <*> flag <*> blob <*> blob <*> arrayOf 1 (fromIntegral maxIke2Sk) word)
ike2ResumeStruct = ike2ResumeToCanonical <$> word <*> blob <*> blob

-- | A PRF without a code becomes code 0, which the recipe refuses with its
-- own answer.
ikePrfPlusToCanonical :: Word64 -> ByteString -> ByteString
ikePrfPlusToCanonical prf seed = encodeIkeParams (ikePrf prf) 0 0 0 seed BS.empty 0

-- | The rekey form takes a second key and is not served.
ikePrfToCanonical :: Word64 -> Bool -> Bool -> ByteString -> ByteString -> Word64 -> Maybe ByteString
ikePrfToCanonical prf dataAsKey rekey ni nr _newKey = do
  guard (not rekey)
  Just (encodeIkeParams (ikePrf prf) (if dataAsKey then 1 else 0) 0 0 ni nr 0)

ike1PrfToCanonical
  :: Word64 -> Bool -> Word64 -> Word64 -> ByteString -> ByteString -> Word8 -> Maybe ByteString
ike1PrfToCanonical prf hasPrev keyGxy prevKey cookieI cookieR number = do
  guard (keyGxy /= 0)
  encodeIkeParams (ikePrf prf) 0 number keyGxy cookieI cookieR <$> optionalKey hasPrev prevKey

ike1ExtToCanonical :: Word64 -> Bool -> Word64 -> ByteString -> Maybe ByteString
ike1ExtToCanonical prf hasKeyGxy keyGxy extra = do
  key <- optionalKey hasKeyGxy keyGxy
  Just (encodeIkeParams (ikePrf prf) 0 0 key extra BS.empty 0)

ike2MultiToCanonical
  :: Word64 -> Bool -> [Word64] -> ByteString -> ByteString -> Maybe ByteString
ike2MultiToCanonical prf plus keys ni nr = do
  guard (not (null keys) && length keys <= maxIke2Sk && notElem 0 keys)
  Just (encodeIke2MultiParams (ikePrf prf) plus keys ni nr)

ike2ResumeToCanonical :: Word64 -> ByteString -> ByteString -> ByteString
ike2ResumeToCanonical prf = encodeIke2ResumeParams (ikePrf prf)

ikePrf :: Word64 -> Word8
ikePrf prf = fromMaybe 0 (ikePrfCodeFor (MechanismId prf))

sshKdfStruct :: Struct ByteString
sshKdfStruct = orRefuse (sshKdfToCanonical <$> word <*> word <*> blob <*> blob)

-- | The selector is the letter A to F of RFC 4253.
sshKdfToCanonical :: Word64 -> Word64 -> ByteString -> ByteString -> Maybe ByteString
sshKdfToCanonical hashMech selector h session = do
  code <- sshHashCodeFor (MechanismId hashMech)
  guard (selector >= 1 && selector <= 6)
  guard (BS.length h + BS.length session <= maxSshKdfInput)
  Just (encodeSshKdfParams code (fromIntegral selector) h session)

-- ---------------------------------------------------------------------------
-- Derives from bytes and passwords

-- | The handle of the key to append. Zero is no handle.
concatKeyStruct :: Struct ByteString
concatKeyStruct = refine canonical word
  where canonical key = encodeByteOpsParams key 0 BS.empty <$ guard (key /= 0)

stringDataStruct :: Struct ByteString
stringDataStruct = encodeByteOpsParams 0 0 <$> blob

-- | The bit at which the new key starts.
extractStruct :: Struct ByteString
extractStruct = (\bit -> encodeByteOpsParams 0 bit BS.empty) <$> word

-- | The IV of the given size is in the struct.
encryptDataCbcStruct :: Int -> Struct ByteString
encryptDataCbcStruct ivLen = (<>) <$> inline ivLen <*> blob

encryptDataEcbStruct :: Struct ByteString
encryptDataEcbStruct = blob

-- | @CK_PKCS5_PBKD2_PARAMS2@: the length of the password is a value, as in
-- the 2.40 errata.
pbkd2Struct :: Struct ByteString
pbkd2Struct = orRefuse
  (pbkd2ToCanonical <$> word <*> blob <*> word <*> word <*> blob <*> blob)

-- | The salt must be given (@CKZ_SALT_SPECIFIED@), and no PRF takes data.
-- The code of a PRF is its @CKP_@ number, but 2 for SHA-1; GOST (2) is
-- not served.
pbkd2ToCanonical
  :: Word64 -> ByteString -> Word64 -> Word64 -> ByteString -> ByteString -> Maybe ByteString
pbkd2ToCanonical source salt iterations prf prfData password = do
  guard (source == 1 && BS.null prfData)
  code <- lookup prf ((1, 2) : [(fromIntegral n, n) | n <- [3 .. 8]])
  count <- word64ToInt iterations
  guard (count >= 1 && count <= maxPbkd2Iters)
  pure (encodePbkd2Params code count salt password)

-- | The place for the IV comes along; it may be null.
pbeStruct :: Struct (ByteString, Maybe (Ptr Word8))
pbeStruct = build <$> pointer <*> blob <*> blob <*> word
  where
    build iv password salt iterations =
      (encodePbeParams iterations password salt, if iv == nullPtr then Nothing else Just iv)

-- ---------------------------------------------------------------------------
-- SP 800-108

-- | An additional key of a derive: its template, not yet decoded, and the
-- place for its handle.
data DerivedKeySlot = DerivedKeySlot
  { dksRecords :: ![(Word64, ByteString)]
  , dksOut :: !(Ptr CULong)
  } deriving (Eq, Show)

-- | The feedback mode has an IV. 'Nothing' for a PRF without a code.
sp800Struct :: Sp800Mode -> Struct (ByteString, [DerivedKeySlot])
sp800Struct mode = orRefuse (build <$> word <*> segments <*> iv <*> additionalKeys)
  where
    segments = chased (\(count, p) -> if count < 1 || count > 32 then pure Nothing else readArray sp800Segment p count)
      ((,) <$> word <*> pointer)
    iv = if mode == Sp800Feedback then blobLengthFirst else pure BS.empty
    build prf input ivBytes keys = (, keys) <$> sp800ToCanonical prf input ivBytes

-- | At most 15. No keys means a zero count and a null pointer.
additionalKeys :: Struct [DerivedKeySlot]
additionalKeys = chased keys ((,) <$> word <*> pointer)
  where
    keys (0, p) = pure ([] <$ guard (p == nullPtr))
    keys (count, p)
      | count > 15 = pure Nothing
      | otherwise = readArray derivedKey p count
    derivedKey = chased template
      ((,,) <$> pointer <*> word <*> place (fromIntegral (structSize word)))
    template (p, count, out)
      | out == nullPtr = pure Nothing
      | otherwise = fmap (`DerivedKeySlot` out) <$> chaseAttrRecords p count

-- | One @CK_PRF_DATA_PARAM@. An iteration variable without a format is the
-- one that the mode implies.
sp800Segment :: Struct Sp800Segment
sp800Segment = chased segment ((,,) <$> word <*> pointer <*> word)
  where
    segment (typ, p, len) = case typ of
      1 | p == nullPtr && len == 0 -> pure (Just (Sp800Iteration Nothing))
        | otherwise -> fmap (Sp800Iteration . Just) <$> readStruct integer p len
      2 -> fmap Sp800Count <$> readStruct integer p len
      3 -> readStruct (Sp800Length <$> refine lengthOf word <*> integer) p len
      4 -> fmap Sp800Bytes <$> chaseBytes p len
      _ -> pure Nothing
    lengthOf m = lookup m [(1, Sp800Keys), (2, Sp800Segments)]
    integer = orRefuse (format <$> byte <*> word)
    format little width = do
      bits <- word64ToInt width
      Sp800Int (little /= 0) bits <$ guard (bits `elem` sp800Widths)

sp800ToCanonical :: Word64 -> [Sp800Segment] -> ByteString -> Maybe ByteString
sp800ToCanonical prf segments iv = do
  code <- sp800PrfCodeFor (MechanismId prf)
  Just (encodeSp800Params (Sp800Params code iv segments))

-- ---------------------------------------------------------------------------
-- Numbers

-- | A pointer to an array and its count, within bounds.
arrayOf :: Word64 -> Word64 -> Struct a -> Struct [a]
arrayOf lo hi element = chased elements ((,) <$> pointer <*> word)
  where
    elements (p, count)
      | count < lo || count > hi = pure Nothing
      | otherwise = readArray element p count

bitsToBytes :: Word64 -> Maybe Int
bitsToBytes bits = word64ToInt (bits `div` 8) <* guard (bits `mod` 8 == 0)

word64ToInt :: Word64 -> Maybe Int
word64ToInt w = fromIntegral w <$ guard (w <= fromIntegral (maxBound :: Int))
