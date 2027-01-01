{- | Init key-type matrix: reviewed mechanism\/operation key
compatibility.

'matrixKeyTypes' answers which @CKK_*@ key types may serve one
@(mechanism, operation)@ pair. 'Just' lists the permitted types;
'Nothing' means that the matrix does not cover the operation. Rows
derive from the recipe tables, and a test holds that every mechanism
that signs, verifies, encrypts or decrypts has its rows.

Coverage (classic Init path only): HMAC sign\/verify wants
@CKK_GENERIC_SECRET@ or the row's per-digest @CKK_*_HMAC@ type
(digest-precise: a SHA-512 HMAC key does not serve SHA-256 HMAC);
RSA v1.5\/PSS sign\/verify, raw v1.5 encrypt\/decrypt and RSA-OAEP
encrypt\/decrypt want @CKK_RSA@; ECDSA sign\/verify wants @CKK_EC@;
DSA, EdDSA, ML-DSA and SLH-DSA want their own key type;
block-cipher encrypt\/decrypt wants the recipe row's key type;
CMAC sign\/verify wants @CKK_AES@ (@CKK_DES3@ or @CKK_DES2@ for the
DES3 rows); 3DES-MAC sign\/verify wants the same two; CBC-MAC
sign\/verify wants the row's cipher key type (@CKK_AES@\/@CKK_ARIA@\/
@CKK_CAMELLIA@); XCBC-MAC and GMAC sign\/verify want @CKK_AES@;
HOTP sign\/verify wants @CKK_HOTP@.
Derive, wrap\/unwrap, KEM, and message-family framing have their
own planners and gates and are not matrix rows; digest is unkeyed.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.KeyMatrix
  ( matrixKeyTypes
  , cipherKeyTypes
  , keyTypeServes
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Word (Word64)

import Haskoki.Attribute.Generated (mustKeyTypeId)
import Haskoki.Recipe.CbcMac (CbcMacCipher (..), CbcMacRecipe (..), cbcmacRecipes)
import Haskoki.Recipe.Ccm (CcmRecipe (..), ccmRecipes)
import Haskoki.Recipe.Chacha20 (Chacha20Recipe (..), chachaRecipes)
import Haskoki.Recipe.Cipher (BlockCipherRecipe (..), cipherRecipes)
import Haskoki.Recipe.Cmac (CmacRecipe (..), cmacRecipes)
import Haskoki.Recipe.Des3Mac (Des3MacRecipe (..), des3macRecipes)
import Haskoki.Recipe.Dsa (DsaRecipe (..), dsaRecipes)
import Haskoki.Recipe.Ecdsa (EcdsaRecipe (..), ecdsaRecipes)
import Haskoki.Recipe.Eddsa (EddsaRecipe (..), eddsaRecipes)
import Haskoki.Recipe.Gcm (GcmRecipe (..), gcmRecipes)
import Haskoki.Recipe.Gmac (GmacRecipe (..), gmacRecipes)
import Haskoki.Recipe.Hmac (HmacRecipe (..), hmacRecipes)
import Haskoki.Recipe.Kmac (KmacRecipe (..), kmacRecipes)
import Haskoki.Recipe.Otp (OtpRecipe (..), hotpRecipes)
import Haskoki.Recipe.Poly1305 (Poly1305Recipe (..), poly1305Recipes)
import Haskoki.Recipe.PqcSign (PqcSignRecipe (..), mldsaRecipes, slhdsaRecipes)
import Haskoki.Recipe.RsaOaep (RsaOaepRecipe (..), rsaOaepRecipes)
import Haskoki.Recipe.RsaPkcs1 (RsaPkcs1Recipe (..), rsaPkcs1Recipes)
import Haskoki.Recipe.RsaPss (RsaPssRecipe (..), rsaPssRecipes)
import Haskoki.Recipe.RsaX509 (RsaX509Recipe (..), rsaX509Recipes)
import Haskoki.Recipe.RsaX931 (RsaX931Recipe (..), rsaX931Recipes)
import Haskoki.Recipe.Ssl3 (Ssl3Kind (..), Ssl3Recipe (..), ssl3Recipes)
import Haskoki.Recipe.WrapComp (WrapCompEcdhRecipe (..), wrapCompEcdhRecipes)
import Haskoki.Recipe.XcbcMac (XcbcRecipe (..), xcbcRecipes)
import Haskoki.Registry (Operation (..))
import Haskoki.Registry.Experimental.Generated
  ( mustExperimentalId
  , mustExperimentalKeyTypeId
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Registry.Types (MechanismName)
import Haskoki.Registry.Types (MechanismId (..))

-- | Permitted @CKK_*@ key types for one @(mechanism, operation)@
-- pair, or 'Nothing' when the pair is outside the reviewed matrix.
matrixKeyTypes :: MechanismId -> Operation -> Maybe [Word64]
matrixKeyTypes mid op = Map.lookup (mid, op) matrixTable

-- | The key types that serve a cipher whose key type is the given one.
-- The Triple-DES mechanisms take double-length keys too; the engine
-- runs them as K1, K2, K1.
cipherKeyTypes :: MechanismName -> [Word64]
cipherKeyTypes t
  | t == "CKK_DES3" = [mustKeyTypeId t, mustKeyTypeId "CKK_DES2"]
  | otherwise = [mustKeyTypeId t]

-- | Whether a key of this @CKK_*@ type has a mechanism for the
-- operation.
keyTypeServes :: Operation -> Word64 -> Bool
keyTypeServes op kt = Set.member (op, kt) servedTypes

-- | The matrix rows, plus the operations whose planners check the
-- key type themselves.
servedTypes :: Set (Operation, Word64)
servedTypes = Set.fromList (matrixPairs ++ named ++ ecdhWrap)
  where
    matrixPairs = [(op, kt) | ((_, op), kts) <- Map.toList matrixTable, kt <- kts]
    named =
      [ (op, mustKeyTypeId kt)
      | (ops, kts) <-
          [ ([OpWrap, OpUnwrap], ["CKK_AES", "CKK_RSA"])
          , ([OpEncapsulate, OpDecapsulate], ["CKK_ML_KEM"])
          ]
      , op <- ops
      , kt <- kts
      ]
    ecdhWrap =
      [ (op, mustKeyTypeId kt)
      | r <- wrapCompEcdhRecipes, kt <- wceKeyTypes r, op <- [OpWrap, OpUnwrap] ]

-- | The reviewed table, derived from the recipe rows. One entry per
-- (recipe row, covered operation); pairs outside the table look up
-- to 'Nothing'.
matrixTable :: Map (MechanismId, Operation) [Word64]
matrixTable = Map.fromList (concat
  [ [ ((midOf (hrName r), o), [ckkGeneric, mustKeyTypeId (hrKeyType r)])
    | r <- hmacRecipes, o <- [OpSign, OpVerify] ]
  -- The SSL 3.0 MACs take a generic secret (PKCS#11 3.2, 6.39.7
  -- and 6.39.8).
  , [ ((midOf (ssl3Name r), o), [ckkGeneric])
    | r <- ssl3Recipes, ssl3Kind r `elem` [Ssl3Md5Mac, Ssl3Sha1Mac], o <- [OpSign, OpVerify] ]
  , [ ((midOf (rrName r), o), [ckkRsa]) | r <- rsaPkcs1Recipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf "CKM_RSA_PKCS", o), [ckkRsa]) | o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf m, o), [ckkRsa])
    | m <- ["CKM_RSA_PKCS", "CKM_RSA_X_509"], o <- [OpSignRecover, OpVerifyRecover] ]
  , [ ((midOf (rpName r), o), [ckkRsa]) | r <- rsaPssRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (roName r), o), [ckkRsa]) | r <- rsaOaepRecipes, o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf (rxName r), o), [ckkRsa]) | r <- rsaX509Recipes, o <- [OpSign, OpVerify, OpEncrypt, OpDecrypt] ]
  , [ ((midOf (rx931Name r), o), [ckkRsa]) | r <- rsaX931Recipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (polyName r), o), [ckkPoly1305]) | r <- poly1305Recipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (reName r), o), [ckkEc]) | r <- ecdsaRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf name, o), [mustKeyTypeId keyType])
    | (keyType, names) <-
        [ ("CKK_DSA", map rdName dsaRecipes)
        , ("CKK_EC_EDWARDS", map redName eddsaRecipes)
        , ("CKK_ML_DSA", map psName mldsaRecipes)
        , ("CKK_SLH_DSA", map psName slhdsaRecipes)
        ]
    , name <- names, o <- [OpSign, OpVerify] ]
  , [ ((midOf (crName r), o), cipherKeyTypes (crKeyType r))
    | r <- cipherRecipes, o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf (gcmName r), o), [ckkAes])
    | r <- gcmRecipes, o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf (ccmName r), o), [ckkAes])
    | r <- ccmRecipes, o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf (chachaName r), o), [ckkChacha20])
    | r <- chachaRecipes, o <- [OpEncrypt, OpDecrypt] ]
  , [ ((midOf (rcName r), o), if rcDes3 r then tripleDes else [ckkAes])
    | r <- cmacRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (rdmName r), o), tripleDes)
    | r <- des3macRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (cbmName r), o), [cbmKeyType r])
    | r <- cbcmacRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (xcbName r), o), [ckkAes])
    | r <- xcbcRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (gmName r), o), [ckkAes])
    | r <- gmacRecipes, o <- [OpSign, OpVerify] ]
  , [ ((midOf (otpName r), o), [mustKeyTypeId (otpKeyType r)])
    | r <- hotpRecipes, o <- [OpSign, OpVerify] ]
  -- The enabled experimental KMAC rows take a generic secret or a
  -- KMAC key (the draft key table). The pairs are reachable only
  -- through the experimental registry; the stable registry never
  -- plans them.
  , [ ((midExpOf (krName r), o), [ckkGeneric, ckkKmac])
    | r <- kmacRecipes, o <- [OpSign, OpVerify] ]
  ])
  where
    midOf name = MechanismId (mustGeneratedId name)
    midExpOf name = MechanismId (mustExperimentalId name)
    ckkGeneric = mustKeyTypeId "CKK_GENERIC_SECRET"
    ckkKmac = mustExperimentalKeyTypeId "CKK_KMAC"
    ckkRsa = mustKeyTypeId "CKK_RSA"
    ckkEc = mustKeyTypeId "CKK_EC"
    ckkAes = mustKeyTypeId "CKK_AES"
    tripleDes = cipherKeyTypes "CKK_DES3"
    ckkAria = mustKeyTypeId "CKK_ARIA"
    ckkCamellia = mustKeyTypeId "CKK_CAMELLIA"
    ckkChacha20 = mustKeyTypeId "CKK_CHACHA20"
    ckkPoly1305 = mustKeyTypeId "CKK_POLY1305"
    cbmKeyType r = case cbmCipher r of
      CbcAes -> ckkAes
      CbcAria -> ckkAria
      CbcCamellia -> ckkCamellia
