{- | How a mechanism signs and verifies, in one table for the plain and
the message calls.
-}
module Haskoki.Engine.Driver.Sign
  ( Signer (..)
  , signerFor
  , signsMessages
  , signWith
  , verifyWith
  ) where

import Control.Applicative (asum)
import Data.ByteString (ByteString)

import Haskoki.Engine.Backend (BackendEnv, CryptoBackend (..), KeyMaterial, MacSpec, SigSpec)
import Haskoki.Engine.Driver.BlockMac (blockMacFor)
import Haskoki.Engine.Driver.Common (Tagger, macVerdict)
import Haskoki.Engine.Driver.Dsa (dsaRefusal, dsaSpecFor, isDsaMech)
import Haskoki.Engine.Driver.Ecdsa (ecdsaRefusal, ecdsaSpecFor, isEcdsaMech)
import Haskoki.Engine.Driver.Eddsa (eddsaRefusal, eddsaSpecFor, isEddsaMech)
import Haskoki.Engine.Driver.Gmac (gmacFor)
import Haskoki.Engine.Driver.Hmac (hmacSpecFor, isHmacMech)
import Haskoki.Engine.Driver.Hotp (hotpFor, isHotpMech)
import Haskoki.Engine.Driver.Kmac (isKmacMech, kmacSpecFor)
import Haskoki.Engine.Driver.MlDsa (isMldsaMech, mldsaRefusalFor, mldsaSpecFor)
import Haskoki.Engine.Driver.Poly1305 (isPoly1305Mech, poly1305MacFor)
import Haskoki.Engine.Driver.Result (toBytes, toVerifyBool, toVerifyUnit)
import Haskoki.Engine.Driver.Rsa
  ( isRsaPkcs1Mech
  , isRsaPssMech
  , isRsaX509Mech
  , isRsaX931Mech
  , rsaPkcs1SpecFor
  , rsaPssSpecFor
  , rsaX509SigFor
  , rsaX931SigFor
  )
import Haskoki.Engine.Driver.SlhDsa (isSlhdsaMech, slhdsaRefusalFor, slhdsaSpecFor)
import Haskoki.Engine.Driver.Ssl3 (isSsl3MacMech, ssl3MacFor)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Registry (MechanismId)

data Signer
  = ByMac MacSpec -- ^ A MAC of the backend, which also verifies.
  | ByTag Tagger -- ^ A tag made here: to verify is to make it again.
  | BySignature (KeyMaterial -> Either CryptoResult SigSpec)
    -- ^ A signature of the backend. The key may take part in the choice.
  | Refused CryptoResult -- ^ Parameters that the mechanism does not take.

-- | The signer of a mechanism with these parameters, or 'Nothing' if it
-- does not sign.
signerFor :: CryptoBackend b => BackendEnv b -> MechanismId -> ByteString -> Maybe Signer
signerFor env mech params = asum
  [ fixed isHmacMech hmacSpecFor ByMac (CryptoMechParamInvalid "hmac"
      "HMAC: plain takes empty params, GENERAL takes the 8-byte tag length")
  , fixed isKmacMech kmacSpecFor ByMac (CryptoMechParamInvalid "kmac"
      "KMAC takes kmac-params/1 (key handle, tag length 1..256, customization)")
  , ByTag <$> blockMacFor env mech params
  , ByTag <$> gmacFor env mech params
  , ByTag <$> hotpFor env mech params
  , fixed isPoly1305Mech poly1305MacFor ByMac
      (CryptoFailed "Poly1305 takes empty mechanism parameters")
  , fixed isSsl3MacMech (ssl3MacFor env) ByTag
      (CryptoFailed "driver: SSL3 MAC takes a tag length of 4 to 8 bytes")
  , fixed isRsaPkcs1Mech rsaPkcs1SpecFor anyKey
      (CryptoFailed "RSA v1.5 takes empty mechanism parameters")
  , fixed isRsaPssMech rsaPssSpecFor anyKey
      (CryptoFailed "RSA-PSS takes pss-params/1 (hash, MGF1 hash, salt length)")
  , fixed isRsaX509Mech rsaX509SigFor anyKey
      (CryptoFailed "RSA-X.509 takes empty mechanism parameters")
  , fixed isRsaX931Mech rsaX931SigFor anyKey
      (CryptoFailed "RSA-X9.31 takes empty mechanism parameters")
  , perKey isEcdsaMech ecdsaSpecFor ecdsaRefusal
  , perKey isDsaMech (\m p _ -> dsaSpecFor m p) dsaRefusal
  , perKey isEddsaMech eddsaSpecFor eddsaRefusal
  , perKey isMldsaMech mldsaSpecFor (mldsaRefusalFor mech)
  , perKey isSlhdsaMech slhdsaSpecFor (slhdsaRefusalFor mech)
  ]
  where
    -- Parameters that do not fit refuse before the key is looked up.
    fixed
      :: (MechanismId -> Bool) -> (MechanismId -> ByteString -> Maybe a)
      -> (a -> Signer) -> CryptoError -> Maybe Signer
    fixed is specFor signer refusal
      | is mech = Just (maybe (Refused (GotCryptoError refusal)) signer (specFor mech params))
      | otherwise = Nothing
    anyKey = BySignature . const . Right
    perKey is specFor refusal
      | is mech = Just (BySignature (maybe (Left refusal) Right . specFor mech params))
      | otherwise = Nothing

-- | The message calls leave out the MACs that the standard gives no
-- message flags.
signsMessages :: MechanismId -> Bool
signsMessages mech = not (isKmacMech mech || isHotpMech mech || isSsl3MacMech mech)

signWith :: CryptoBackend b => BackendEnv b -> Signer -> KeyMaterial -> ByteString -> IO CryptoResult
signWith env signer key input = case signer of
  ByMac spec -> toBytes <$> macSign env spec key input
  ByTag tag -> either GotCryptoError GotBytes <$> tag key input
  BySignature specFor -> case specFor key of
    Right spec -> toBytes <$> sign env spec key input
    Left refusal -> pure refusal
  Refused refusal -> pure refusal

verifyWith
  :: CryptoBackend b
  => BackendEnv b -> Signer -> KeyMaterial -> ByteString -> ByteString -> IO CryptoResult
verifyWith env signer key input sig = case signer of
  ByMac spec -> toVerifyBool <$> macVerify env spec key input sig
  ByTag tag -> either GotCryptoError (`macVerdict` sig) <$> tag key input
  BySignature specFor -> case specFor key of
    Right spec -> toVerifyUnit <$> verify env spec key input sig
    Left refusal -> pure refusal
  Refused refusal -> pure refusal
