{- | Attributes that only the engine can compute. An object does not
store them: they are filled in when a call names them.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Computed
  ( computedAttrs
  , fillComputed
  , settleComputed
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..), isSecretClass)
import Haskoki.Attribute.Generated (mustClassId, mustKeyTypeId)
import Haskoki.Engine.Backend
import Haskoki.Model (ObjectState (..))
import Haskoki.Object (exportPrivateKeyInfo, isKeyClass, ownsCheckValue, pqcExpandedOfPkcs8, pqcSeedPkcs8)
import Haskoki.Outcome (DeltaOp (..), ModelFault (..), StateDelta (..))

-- | The attributes this module computes.
computedAttrs :: [AttributeType]
computedAttrs = [AttrCheckValue, AttrPublicKeyInfo]

-- | The object with those of the named attributes that it owns. A
-- stored check value wins: an empty one means that the caller wanted
-- none.
fillComputed
  :: CryptoBackend b
  => BackendEnv b -> [AttributeType] -> ObjectState -> IO (Either CryptoError ObjectState)
fillComputed be names ost = do
  let attrs = osAttrs ost
      wanted = [ t | t <- computedAttrs, t `elem` names
               , t /= AttrCheckValue || Map.notMember t attrs ]
  new <- mapM (\t -> fmap (fmap ((,) t . ValBytes)) <$> compute be t attrs) wanted
  pure $ do
    found <- sequence new
    pure ost { osAttrs = Map.union (Map.fromList [e | Just e <- found]) attrs }

-- | What the engine says about its input: a value, 'Nothing' when it
-- refuses it, or its error when it could not tell.
type Verdict a = Either CryptoError (Maybe a)

verdict :: EngineResult a -> Verdict a
verdict r = case r of
  EngineOk a -> Right (Just a)
  EngineFail err
    | couldNotTell err -> Left err
    | otherwise -> Right Nothing
  where
    couldNotTell err = case err of
      CryptoNoMemory _ -> True
      CryptoInvalidState _ _ -> True
      CryptoResourceGone _ _ -> True
      _ -> False

compute
  :: CryptoBackend b
  => BackendEnv b -> AttributeType -> Map AttributeType AttributeValue -> IO (Verdict ByteString)
compute be t attrs = case t of
  AttrCheckValue -> checkValue be attrs
  AttrPublicKeyInfo -> publicKeyInfo be attrs
  _ -> pure (Right Nothing)

-- | @CKA_PUBLIC_KEY_INFO@ of a key: a public key is stored in this
-- form, a private key gives it.
publicKeyInfo
  :: CryptoBackend b
  => BackendEnv b -> Map AttributeType AttributeValue -> IO (Verdict ByteString)
publicKeyInfo be attrs = case (Map.lookup AttrClass attrs, Map.lookup AttrValue attrs) of
  (Just (ValULong c), Just (ValBytes mat))
    | c == mustClassId "CKO_PUBLIC_KEY" -> pure (Right (Just mat))
    | c == mustClassId "CKO_PRIVATE_KEY" ->
        verdict <$> pubFromPriv be (KeyDer (exportPrivateKeyInfo attrs mat))
  _ -> pure (Right Nothing)

-- | What only the engine can say about new objects. A computed value
-- that a template supplies must be the right one (PKCS#11 v3.2 section
-- 4.11); it is then not stored. An ML-DSA or ML-KEM private key from
-- outside must load, because the engine checks these keys as a whole,
-- and a seed next to it must be its seed: the token would hold two
-- different keys in one object otherwise.
settleComputed
  :: CryptoBackend b => BackendEnv b -> StateDelta -> IO (Either ModelFault StateDelta)
settleComputed be (StateDelta ops) = fmap StateDelta . sequence <$> mapM settle ops
  where
    settle op = case op of
      DeltaCreateObjectFull oid attrs owner slot -> do
        broken <- brokenKey attrs
        case broken of
          Just fault -> pure (Left fault)
          Nothing -> fmap (\a -> DeltaCreateObjectFull oid a owner slot) <$> attrsOf attrs
      _ -> pure (Right op)
    brokenKey attrs
      | has AttrClass (mustClassId "CKO_PRIVATE_KEY")
      , any (has AttrKeyType . mustKeyTypeId) ["CKK_ML_DSA", "CKK_ML_KEM"]
      , Map.lookup AttrLocal attrs /= Just (ValBool True)
      , Just (ValBytes mat) <- Map.lookup AttrValue attrs = do
          let whole = exportPrivateKeyInfo attrs mat
          -- Without a seed, or one of its own, the key as a whole is next.
          seed <- maybe (pure (Right True)) (seedOf (pqcExpandedOfPkcs8 whole)) (pqcSeedPkcs8 attrs)
          case seed of
            Left err -> pure (Just (FaultEngine err))
            Right False -> pure (Just (FaultKeySeed "the seed is not the one of the private key"))
            Right True -> either (Just . FaultEngine)
              (maybe (Just (FaultKeyMaterial "the engine refuses this private key")) (const Nothing))
              . verdict <$> checkKey be KeyHalfPrivate whole
      | otherwise = pure Nothing
      where
        has t v = Map.lookup t attrs == Just (ValULong v)
        seedOf expanded seed =
          fmap (maybe False ((== expanded) . pqcExpandedOfPkcs8)) . verdict <$> checkKey be KeyHalfPrivate seed
    attrsOf attrs = go attrs
      [ (t, v) | t <- computedAttrs, Just (ValBytes v) <- [Map.lookup t attrs], not (BS.null v)
      -- A certificate keeps what the caller says about its key.
      , t /= AttrPublicKeyInfo || isKeyClass attrs ]
    go attrs [] = pure (Right attrs)
    go attrs ((t, v) : rest) = do
      let bare = Map.delete t attrs
      right <- compute be t bare
      same <- case right of
        Right found
          | found == Just v -> pure (Right True)
          -- One key has several encodings (compressed points).
          | t == AttrPublicKeyInfo ->
              fmap (\again -> again /= Nothing && again == found) . verdict <$> checkKey be KeyHalfPublic v
          | otherwise -> pure (Right False)
        Left err -> pure (Left err)
      case same of
        Left err -> pure (Left (FaultEngine err))
        Right True -> go bare rest
        Right False -> pure (Left (FaultAttributeValue "a supplied value is not the computed one"))

-- | @CKA_CHECK_VALUE@: three bytes of the SHA-1 of a certificate, or
-- of the encryption of a zero block with a secret key. A key without
-- a block cipher takes the SHA-1 of its value, as the text says for
-- generic secret, ChaCha20 and Salsa20 keys.
checkValue
  :: CryptoBackend b
  => BackendEnv b -> Map AttributeType AttributeValue -> IO (Verdict ByteString)
checkValue be attrs = case (ownsCheckValue attrs, Map.lookup AttrValue attrs) of
  (True, Just (ValBytes v)) | not (BS.null v) -> fmap (fmap (BS.take 3)) . verdict <$> case cipherOf v of
    Just (spec, iv, block) -> cipherEncrypt be spec (KeyBytes v) iv (BS.replicate block 0)
    Nothing -> digestOneShot be D_SHA1 v
  _ -> pure (Right Nothing)
  where
    cipherOf v = case (Map.lookup AttrClass attrs, Map.lookup AttrKeyType attrs) of
      (Just (ValULong c), Just (ValULong k))
        | isSecretClass c -> blockCipher k (BS.length v)
      _ -> Nothing

-- | The ECB cipher of a key type (or CBC, which is the same for one
-- block and a zero IV), its IV and its block size.
blockCipher :: Word64 -> Int -> Maybe (CipherSpec, ByteString, Int)
blockCipher k len
  | is "CKK_AES" = ecb 16 =<< sized C_AES128_ECB C_AES192_ECB C_AES256_ECB
  | is "CKK_ARIA" = ecb 16 =<< sized C_ARIA128_ECB C_ARIA192_ECB C_ARIA256_ECB
  | is "CKK_CAMELLIA" = ecb 16 =<< sized C_CAMELLIA128_ECB C_CAMELLIA192_ECB C_CAMELLIA256_ECB
  | is "CKK_DES3" || is "CKK_DES2" = ecb 8 C_DES3_ECB
  | is "CKK_DES" = ecb 8 C_DES_ECB
  | is "CKK_SEED" = ecb 16 C_SEED_ECB
  | is "CKK_IDEA" = ecb 8 C_IDEA_ECB
  | is "CKK_CAST" = ecb 8 C_CAST_ECB
  | is "CKK_CAST3" = ecb 8 C_CAST3_ECB
  | is "CKK_CAST128" = ecb 8 C_CAST128_ECB
  | is "CKK_RC2" = ecb 8 (C_RC2_ECB (8 * len))
  | is "CKK_BLOWFISH" = Just (C_BLOWFISH_CBC, BS.replicate 8 0, 8)
  | otherwise = Nothing
  where
    is name = k == mustKeyTypeId name
    ecb block spec = Just (spec, BS.empty, block)
    sized a b c = lookup len [(16, a), (24, b), (32, c)]
