{- | Driver-wide shared workers: key resolution, the refusal
shapes every family renders, raw-bytes extraction, the recipe
digest and PQC level stems, pub-from-priv extraction, and the
byte utilities shared across families (xor, MAC tags and their
compare).

Below all 'Haskoki.Engine.Driver.*' family modules: families import
this (and 'Haskoki.Engine.Driver.Result'); nothing here imports a
family. 'Haskoki.Engine.Driver' re-exports 'KeyResolver' so existing
imports keep working.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Common
  ( KeyResolver
  , withKey
  , unsupported
  , keyBytesOf
  , compSpec
  , runPubFromPriv
  , digestOfStem
  , levelOfName

  , xorB
  , x963Kdf
  , Tagger
  , tagWithKeyBytes
  , macVerdict
  ) where

import Data.Bits ((.|.), xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Text as T

import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , DigestAlg, digestOfStem
  , EcdhSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  )
import Haskoki.Bytes (u32be)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoEffect, CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.WrapComp (WrapCompEcdhRecipe, wceCofactor)
import Haskoki.Types (ObjectId)

-- | Engine level names onto backend algorithms.
levelOfName :: T.Text -> Maybe PqcSigAlg
levelOfName name = case T.unpack name of
  "ML-DSA-44" -> Just ML_DSA_44
  "ML-DSA-65" -> Just ML_DSA_65
  "ML-DSA-87" -> Just ML_DSA_87
  "SLH-DSA-SHA2-128s" -> Just SLH_DSA_SHA2_128s
  "SLH-DSA-SHA2-128f" -> Just SLH_DSA_SHA2_128f
  "SLH-DSA-SHA2-192s" -> Just SLH_DSA_SHA2_192s
  "SLH-DSA-SHA2-192f" -> Just SLH_DSA_SHA2_192f
  "SLH-DSA-SHA2-256s" -> Just SLH_DSA_SHA2_256s
  "SLH-DSA-SHA2-256f" -> Just SLH_DSA_SHA2_256f
  "SLH-DSA-SHAKE-128s" -> Just SLH_DSA_SHAKE_128s
  "SLH-DSA-SHAKE-128f" -> Just SLH_DSA_SHAKE_128f
  "SLH-DSA-SHAKE-192s" -> Just SLH_DSA_SHAKE_192s
  "SLH-DSA-SHAKE-192f" -> Just SLH_DSA_SHAKE_192f
  "SLH-DSA-SHAKE-256s" -> Just SLH_DSA_SHAKE_256s
  "SLH-DSA-SHAKE-256f" -> Just SLH_DSA_SHAKE_256f
  _ -> Nothing

-- | Resolve a bound key object to backend key material. 'Nothing'
-- means the object is unknown to the caller (reported as
-- 'CryptoBadKey', never fabricated).
type KeyResolver = ObjectId -> Maybe KeyMaterial

withKey :: KeyResolver -> Maybe ObjectId -> (KeyMaterial -> IO CryptoResult) -> IO CryptoResult
withKey _ Nothing _ = pure (GotCryptoError (CryptoBadKey "driver" "effect binds no key"))
withKey resolve (Just oid) k = case resolve oid of
  Nothing -> pure (GotCryptoError (CryptoBadKey "driver" ("unknown key object: " ++ show oid)))
  Just mat -> k mat

-- | The ANSI X9.63 KDF: the first @n@ bytes of
-- @H(Z || 1 || info) || H(Z || 2 || info) || ...@ with a
-- four-byte counter.
x963Kdf
  :: CryptoBackend b
  => BackendEnv b -> DigestAlg -> ByteString -> ByteString -> Int
  -> IO (EngineResult ByteString)
x963Kdf env alg z info n = go 1 0 []
  where
    go counter have blocks
      | have >= n = pure (EngineOk (BS.take n (BS.concat (reverse blocks))))
      | otherwise = do
          r <- digestOneShot env alg (z <> u32be counter <> info)
          case r of
            EngineOk block | not (BS.null block) ->
              go (counter + 1) (have + BS.length block) (block : blocks)
            EngineOk _ -> pure (EngineFail (BackendInvalidState "driver" "empty KDF block"))
            EngineFail err -> pure (EngineFail err)

-- | The agreement spec for a composition row: cofactor from
-- the row (COF over EC only; X over Montgomery is plain).
compSpec :: WrapCompEcdhRecipe -> EcdhSpec
compSpec r = if wceCofactor r then EcdhCofactor else EcdhPlain

-- | Raw bytes out of key material (DER halves and byte seeds;
-- backend references carry no bytes here). Arms are explicit so a
-- future 'KeyMaterial' constructor fails at compile time instead
-- of silently mapping to 'Nothing'.
keyBytesOf :: KeyMaterial -> Maybe ByteString
keyBytesOf (KeyBytes b) = Just b
keyBytesOf (KeyDer b) = Just b
keyBytesOf (KeyRefMaterial _) = Nothing

-- | Pub-from-priv extraction: the backend answers the DER
-- SPKI for the base half (any material shape the backend
-- resolves); the finisher parses and stamps per key type.
runPubFromPriv :: CryptoBackend b => BackendEnv b -> KeyMaterial -> IO CryptoResult
runPubFromPriv env key = do
  r <- pubFromPriv env key
  pure $ case r of
    EngineFail err -> GotCryptoError (toCryptoError err)
    EngineOk spki -> GotBytes spki

unsupported :: CryptoEffect -> CryptoResult
unsupported e = GotCryptoError (CryptoUnsupported "driver" (show e))

-- | Byte-wise xor (block pairs by construction).
xorB :: ByteString -> ByteString -> ByteString
xorB = BS.packZipWith xor

-- | Makes the tag of a MAC.
type Tagger = KeyMaterial -> ByteString -> IO (Either CryptoError ByteString)

-- | A tagger for a secret key: the key bytes give what the tag needs, or
-- refuse the key length or the parameters.
tagWithKeyBytes
  :: String -> (ByteString -> Maybe a)
  -> (a -> KeyMaterial -> ByteString -> IO (EngineResult ByteString)) -> Tagger
tagWithKeyBytes name needs tag key input = case key of
  KeyBytes kb -> case needs kb of
    Just a -> tag a key input >>= \r -> pure $ case r of
      EngineOk bytes -> Right bytes
      EngineFail err -> Left (toCryptoError err)
    Nothing -> refuse (CryptoFailed
      ("driver: " ++ name ++ " (mechanism, key length, params) rejected by the recipe"))
  _ -> refuse (CryptoBadKey "driver" (name ++ " needs raw symmetric key bytes"))
  where refuse = pure . Left

-- | Constant-time byte equality for driver-level MAC verification
-- (mirrors the backend-local compares).
driverCtEq :: ByteString -> ByteString -> Bool
driverCtEq a b =
  BS.length a == BS.length b
    && foldl' (\acc (x, y) -> acc .|. (x `xor` y)) 0 (BS.zip a b) == 0

-- | The answer of a MAC verification: a tag of another length than the
-- expected one is a length error (PKCS#11 v3.2 section 5.1.6), any
-- other mismatch the 'False' verdict.
macVerdict :: ByteString -> ByteString -> CryptoResult
macVerdict want tag
  | BS.length want /= BS.length tag = GotCryptoError (CryptoSigLenRange "mac")
  | otherwise = GotValid (driverCtEq want tag)
