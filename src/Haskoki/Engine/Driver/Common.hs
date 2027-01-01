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
  , modelKeys
  , withKey
  , withSecret
  , deriveUpTo
  , firstBytes
  , unsupported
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

import Data.Bits (xor)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.List (find)
import qualified Data.Map.Strict as Map
import qualified Data.Text as T

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoError (..)
  , CryptoBackend (..)
  , DigestAlg, digestOfStem
  , EcdhSpec (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , PqcSigAlg (..)
  , parameterSetName
  )
import Haskoki.Bytes (sameBytes, u32be)
import Haskoki.Model (Model (..))
import Haskoki.Operation.KeyManagement (keyBytesOf)
import Haskoki.Operation.Effect (CryptoEffect, CryptoResult (..))
import Haskoki.Recipe.WrapComp (WrapCompEcdhRecipe, wceCofactor)
import Haskoki.Types (ObjectId)

-- | Engine level names onto backend algorithms.
levelOfName :: T.Text -> Maybe PqcSigAlg
levelOfName name = find ((== T.unpack name) . parameterSetName) [minBound .. maxBound]

-- | Resolve a bound key object to backend key material. 'Nothing'
-- means the object is unknown to the caller (reported as
-- 'CryptoBadKey', never fabricated).
type KeyResolver = ObjectId -> Maybe KeyMaterial

-- | The keys of a model snapshot, as raw bytes; the driver reads them as
-- the recipe says.
modelKeys :: Model -> KeyResolver
modelKeys m oid = KeyBytes <$> (keyBytesOf =<< Map.lookup oid (mObjects m))

withKey :: KeyResolver -> Maybe ObjectId -> (KeyMaterial -> IO CryptoResult) -> IO CryptoResult
withKey _ Nothing _ = pure (GotCryptoError (CryptoBadKey "driver" "effect binds no key"))
withKey resolve (Just oid) k = case resolve oid of
  Nothing -> pure (GotCryptoError (CryptoBadKey "driver" ("unknown key object: " ++ show oid)))
  Just mat -> k mat

-- | The bytes of a secret key, for a derivation.
withSecret :: KeyMaterial -> (ByteString -> IO CryptoResult) -> IO CryptoResult
withSecret key use = case key of
  KeyBytes kb -> use kb
  _ -> pure (GotCryptoError (CryptoBadKey "driver" "key derivation needs raw secret bytes"))

-- | A derivation of 1 to @most@ bytes from a secret key. The planner keeps
-- to the limit; only hand-built effects are refused here.
deriveUpTo :: Int -> KeyMaterial -> Int -> (ByteString -> IO (EngineResult ByteString)) -> IO CryptoResult
deriveUpTo most key outLen make = withSecret key $ \kb ->
  if outLen >= 1 && outLen <= most
    then firstBytes outLen <$> make kb
    else pure (GotCryptoError (CryptoFailed "driver: derive length out of range"))

firstBytes :: Int -> EngineResult ByteString -> CryptoResult
firstBytes n made = case made of
  EngineFail err -> GotCryptoError err
  EngineOk out -> GotBytes (BS.take n out)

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
            EngineOk _ -> pure (EngineFail (CryptoInvalidState "driver" "empty KDF block"))
            EngineFail err -> pure (EngineFail err)

-- | The agreement spec for a composition row: cofactor from
-- the row (COF over EC only; X over Montgomery is plain).
compSpec :: WrapCompEcdhRecipe -> EcdhSpec
compSpec r = if wceCofactor r then EcdhCofactor else EcdhPlain

-- | Pub-from-priv extraction: the backend answers the DER
-- SPKI for the base half (any material shape the backend
-- resolves); the finisher parses and stamps per key type.
runPubFromPriv :: CryptoBackend b => BackendEnv b -> KeyMaterial -> IO CryptoResult
runPubFromPriv env key = do
  r <- pubFromPriv env key
  pure $ case r of
    EngineFail err -> GotCryptoError err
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
      EngineFail err -> Left err
    Nothing -> refuse (CryptoFailed
      ("driver: " ++ name ++ " (mechanism, key length, params) rejected by the recipe"))
  _ -> refuse (CryptoBadKey "driver" (name ++ " needs raw symmetric key bytes"))
  where refuse = pure . Left

-- | The answer of a MAC verification: a tag of another length than the
-- expected one is a length error (PKCS#11 v3.2 section 5.1.6), any
-- other mismatch the 'False' verdict.
macVerdict :: ByteString -> ByteString -> CryptoResult
macVerdict want tag
  | BS.length want /= BS.length tag = GotCryptoError (CryptoSigLenRange "mac")
  | otherwise = GotValid (sameBytes want tag)
