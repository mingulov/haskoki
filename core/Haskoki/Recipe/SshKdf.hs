{- | SSH-KDF recipe (experimental): the @CKM_HASKOKI_SSH_KDF@
(0x80535348) row serves the PKCS#11 SSH-KDF proposal's
mechanics (RFC 4253 section 7.2) under the vendor id: the
base holds the raw shared secret @K@, hashed mpint-encoded
exactly once, with the caller's exchange hash @H@, selector
@X@ (@CKP_SSH_KDF_*@ 1..6, the character @'A'@..@'F'@), and
session id. @K1 = HASH(mpint(K) || H || X || session)@;
@Kn = HASH(mpint(K) || H || K1 .. Kn-1)@ (no session past
@K1@, cumulative, per RFC 4253 section 7.2). The nine
proposal hashes map densely to codes 1..9 (code 0 is
structurally valid; the planner refuses it).

The canonical frame (@ssh-kdf-params\/1@) is the hash code,
the selector, and the two length-prefixed blobs.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Recipe.SshKdf
  ( SshKind (..)
  , SshRecipe (..)
  , SshRole (..)
  , sshCodec
  , sshCodecFor
  , sshRecipes
  , sshRecipeFor
  , encodeSshKdfParams
  , decodeSshKdfParams
  , sshKdfParamsValid
  , sshCodeDigest
  , sshCodeWidth
  , sshHashCodeFor
  , sshSelectorChar
  , sshSelectorRole
  , encodeMpint
  , maxSshKdfInput
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Char (chr)
import Data.Text (Text)
import Data.Word (Word8)

import Haskoki.Bytes (takeU64be, u32be, u64be)
import Haskoki.Registry.Experimental.Generated (mustExperimentalId)
import Haskoki.Registry.Generated
  ( ckm_SHA224
  , ckm_SHA256
  , ckm_SHA384
  , ckm_SHA3_224
  , ckm_SHA3_256
  , ckm_SHA3_384
  , ckm_SHA3_512
  , ckm_SHA512
  , ckm_SHA_1
  )
import Haskoki.Registry.Types (MechanismId (..), MechanismName, ParameterCodec (..))

-- | The SSH-KDF parameter shape.
data SshKind
  = SshKdf
  deriving (Eq, Show)

-- | One SSH-KDF recipe: the mechanism name and its shape.
data SshRecipe = SshRecipe
  { sshName :: !MechanismName
  , sshKind :: !SshKind
  } deriving (Eq, Show)

-- | The derived-key role a selector serves: the IV rows give
-- readable material, ENC rows cipher keys, MAC rows MAC keys.
data SshRole
  = SshIv
  | SshEnc
  | SshMac
  deriving (Eq, Show)

-- | The frame codec.
sshCodec :: ParameterCodec
sshCodec = ParameterCodec "ssh-kdf-params" 1

-- | The codec rides the SSH-KDF row.
sshCodecFor :: SshRecipe -> ParameterCodec
sshCodecFor _ = sshCodec

-- | The ceiling on the exchange hash plus the session id, in
-- bytes (real inputs are hashes; the bound stops abuse).
maxSshKdfInput :: Int
maxSshKdfInput = 65536

-- | Encode the canonical frame: the hash code, the selector,
-- and the two blobs.
encodeSshKdfParams :: Word8 -> Word8 -> ByteString -> ByteString -> ByteString
encodeSshKdfParams hashCode sel h session =
  BS.singleton hashCode <> BS.singleton sel
    <> u64be (BS.length h) <> h
    <> u64be (BS.length session) <> session

-- | Decode the canonical frame ('Nothing' on truncation or
-- trailing bytes).
decodeSshKdfParams :: ByteString -> Maybe (Word8, Word8, ByteString, ByteString)
decodeSshKdfParams bs = case BS.uncons bs of
  Nothing -> Nothing
  Just (hashCode, r0) -> case BS.uncons r0 of
    Nothing -> Nothing
    Just (sel, r1) -> do
      (hLen, r2) <- takeU64be r1
      (h, r3) <- splitChecked hLen r2
      (sLen, r4) <- takeU64be r3
      (session, rest) <- splitChecked sLen r4
      if not (BS.null rest) then Nothing
        else Just (hashCode, sel, h, session)
  where
    splitChecked n rest
      | n < 0 || n > BS.length rest = Nothing
      | otherwise = Just (BS.splitAt n rest)

-- | Frame validation: a code 0..9, a selector 1..6, and the
-- blobs within 'maxSshKdfInput'. Code 0 is structurally
-- valid; the planner refuses it unmapped.
sshKdfParamsValid :: SshRecipe -> ByteString -> Bool
sshKdfParamsValid _ bs = case decodeSshKdfParams bs of
  Nothing -> False
  Just (hashCode, sel, h, session)
    | hashCode > 9 -> False
    | sel < 1 || sel > 6 -> False
    | BS.length h + BS.length session > maxSshKdfInput -> False
    | otherwise -> True

-- | The dense hash codes to their digest stems (code 0 is
-- unmapped by construction); the driver resolves stems to
-- algorithms through 'rsaDigest'.
sshCodeDigest :: Word8 -> Maybe Text
sshCodeDigest code = case code of
  1 -> Just "SHA_1"
  2 -> Just "SHA224"
  3 -> Just "SHA256"
  4 -> Just "SHA384"
  5 -> Just "SHA512"
  6 -> Just "SHA3_224"
  7 -> Just "SHA3_256"
  8 -> Just "SHA3_384"
  9 -> Just "SHA3_512"
  _ -> Nothing

-- | The dense hash codes to their digest widths in bytes (the
-- planner's ceiling source; 'Nothing' off the 1..9 range).
sshCodeWidth :: Word8 -> Maybe Int
sshCodeWidth code = case code of
  1 -> Just 20
  2 -> Just 28
  3 -> Just 32
  4 -> Just 48
  5 -> Just 64
  6 -> Just 28
  7 -> Just 32
  8 -> Just 48
  9 -> Just 64
  _ -> Nothing

-- | The proposal's @prfHashMechanism@ ids to dense codes
-- (whatever else the caller passes refuses at the intake).
sshHashCodeFor :: MechanismId -> Maybe Word8
sshHashCodeFor (MechanismId mid)
  | mid == ckm_SHA_1 = Just 1
  | mid == ckm_SHA224 = Just 2
  | mid == ckm_SHA256 = Just 3
  | mid == ckm_SHA384 = Just 4
  | mid == ckm_SHA512 = Just 5
  | mid == ckm_SHA3_224 = Just 6
  | mid == ckm_SHA3_256 = Just 7
  | mid == ckm_SHA3_384 = Just 8
  | mid == ckm_SHA3_512 = Just 9
  | otherwise = Nothing

-- | The selector to its RFC 4253 key-type character.
sshSelectorChar :: Word8 -> Maybe Char
sshSelectorChar sel
  | sel >= 1 && sel <= 6 = Just (chr (fromIntegral sel + 64))
  | otherwise = Nothing

-- | The selector to its derived-key role.
sshSelectorRole :: Word8 -> Maybe SshRole
sshSelectorRole sel = case sel of
  1 -> Just SshIv
  2 -> Just SshIv
  3 -> Just SshEnc
  4 -> Just SshEnc
  5 -> Just SshMac
  6 -> Just SshMac
  _ -> Nothing

-- | RFC 4251 mpint encoding: the 4-byte length plus the
-- minimal two's-complement bytes (leading zeros stripped, a
-- 0x00 prefix when the top bit is set; zero encodes empty).
encodeMpint :: ByteString -> ByteString
encodeMpint k =
  let stripped = BS.dropWhile (== 0) k
      body
        | BS.null stripped = BS.empty
        | BS.head stripped >= 0x80 = BS.cons 0 stripped
        | otherwise = stripped
  in u32be (BS.length body) <> body

-- | The covered mechanisms.
sshRecipes :: [SshRecipe]
sshRecipes =
  [ SshRecipe "CKM_HASKOKI_SSH_KDF" SshKdf
  ]

-- | Resolve a mechanism id to its SSH-KDF recipe, if covered.
sshRecipeFor :: MechanismId -> Maybe SshRecipe
sshRecipeFor mid =
  case [ r | r <- sshRecipes
           , MechanismId (mustExperimentalId (sshName r)) == mid ] of
    (r : _) -> Just r
    [] -> Nothing
