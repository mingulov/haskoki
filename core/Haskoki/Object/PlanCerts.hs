{- | Object certificate and key-type support.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.PlanCerts
  ( ckkEcMontgomery
  , isAsymmetricKeyType
  , ckoCertificate
  , ckoData
  , checkCertificateTemplate
  , checkCertificateDates
  , isDate
  , checkTrustChange
  , certImmutable
  , certModifiable
  , ckoPrivateKey
  , ckoPublicKey
  , ckoSecretKey
  , ckkRsa
  , ckkEc
  , ckkAes
  , ckkDsa
  , ckkDh
  , ckkX9_42Dh
  , ckkEcEdwards
  , ckkMlDsa
  , ckkSlhDsa
  , ckkMlKem
  ) where

import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Attribute.Generated
  (mustClassId, mustKeyTypeId)
import Haskoki.Object.TemplateValidation

ckoPrivateKey, ckoPublicKey, ckoSecretKey, ckkRsa, ckkEc, ckkAes, ckkDsa, ckkDh, ckkX9_42Dh, ckkEcEdwards, ckkMlDsa, ckkSlhDsa, ckkMlKem, ckkKea, ckkGostr3410, ckkHss, ckkXmss, ckkXmssMt :: Word64
ckoPrivateKey = mustClassId "CKO_PRIVATE_KEY"
ckoPublicKey = mustClassId "CKO_PUBLIC_KEY"
ckoSecretKey = mustClassId "CKO_SECRET_KEY"
ckkRsa = mustKeyTypeId "CKK_RSA"
ckkEc = mustKeyTypeId "CKK_EC"
ckkDsa = mustKeyTypeId "CKK_DSA"
ckkDh = mustKeyTypeId "CKK_DH"
ckkX9_42Dh = mustKeyTypeId "CKK_X9_42_DH"
ckkEcEdwards = mustKeyTypeId "CKK_EC_EDWARDS"
ckkEcMontgomery :: Word64
ckkEcMontgomery = mustKeyTypeId "CKK_EC_MONTGOMERY"
ckkMlDsa = mustKeyTypeId "CKK_ML_DSA"
ckkSlhDsa = mustKeyTypeId "CKK_SLH_DSA"
ckkMlKem = mustKeyTypeId "CKK_ML_KEM"
ckkAes = mustKeyTypeId "CKK_AES"
ckkKea = mustKeyTypeId "CKK_KEA"
ckkGostr3410 = mustKeyTypeId "CKK_GOSTR3410"
ckkHss = mustKeyTypeId "CKK_HSS"
ckkXmss = mustKeyTypeId "CKK_XMSS"
ckkXmssMt = mustKeyTypeId "CKK_XMSSMT"

-- | Key types that belong to asymmetric (public\/private) objects:
-- the signature, agreement and KEM types of the pinned header.
-- A secret-class object carrying one of these is incoherent and
-- refuses at creation, unwrap, derive and generate time.
isAsymmetricKeyType :: Word64 -> Bool
isAsymmetricKeyType k = k `elem`
  [ ckkRsa, ckkDsa, ckkDh, ckkEc, ckkX9_42Dh, ckkKea
  , ckkGostr3410, ckkEcEdwards, ckkEcMontgomery
  , ckkHss, ckkXmss, ckkXmssMt, ckkMlKem, ckkMlDsa, ckkSlhDsa
  ]

ckoCertificate :: Word64
ckoCertificate = mustClassId "CKO_CERTIFICATE"

ckoTrust :: Word64
ckoTrust = mustClassId "CKO_TRUST"

ckoData :: Word64
ckoData = mustClassId "CKO_DATA"

-- | Certificate types of the pinned header; there is no model
-- inventory of them.
ckcX509, ckcX509AttrCert, ckcWtls :: Word64
ckcX509 = 0
ckcX509AttrCert = 1
ckcWtls = 2

-- | What a certificate or trust template must carry (PKCS#11 v3.2
-- tables 21 to 25), over an already shape-validated template. An
-- X.509 or WTLS certificate names its value and subject; the value
-- may be empty when a URL and both key hashes stand in for it. An
-- empty X.509 subject is accepted (SAN-only certificates). A trust
-- object names its certificate, and also the hash of it as soon as
-- it grants any trust. Other certificate types need only their type.
-- Only TemplateIncomplete is ever produced here.
checkCertificateTemplate
  :: Map AttributeType AttributeValue -> Either TemplateError ()
checkCertificateTemplate attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c)
    | c == ckoCertificate -> case Map.lookup AttrCertificateType attrs of
        Nothing -> Left TemplateIncomplete
        Just (ValULong t)
          | t == ckcX509 -> need (all given [AttrValue, AttrSubject] && valueOrUrl)
          | t == ckcWtls -> need (all given [AttrValue, AttrSubject] && valueOrUrl
              && (filled AttrSubject || not (filled AttrValue)))
          | t == ckcX509AttrCert -> need (all given [AttrValue, AttrOwner])
        _ -> Right ()
    | c == ckoTrust -> need (all given [AttrIssuer, AttrSerialNumber]
        && (not (any grants trustAttrs)
          || all given [AttrHashOfCertificate, AttrNameHashAlgorithm]))
  _ -> Right ()
  where
    need ok = if ok then Right () else Left TemplateIncomplete
    given t = Map.member t attrs
    filled t = maybe False (/= ValBytes BS.empty) (Map.lookup t attrs)
    valueOrUrl
      | filled AttrUrl = filled AttrHashOfSubjectPublicKey && filled AttrHashOfIssuerPublicKey
      | otherwise = filled AttrValue
    -- CKT_TRUST_UNKNOWN and CKT_NOT_TRUSTED grant nothing.
    grants t = maybe False (`notElem` [ValULong 0, ValULong 3]) (Map.lookup t attrs)

-- | A changed trust object must still name the hash of a certificate
-- that it trusts.
checkTrustChange :: Map AttributeType AttributeValue -> Bool
checkTrustChange attrs =
  Map.lookup AttrClass attrs /= Just (ValULong ckoTrust)
    || checkCertificateTemplate attrs == Right ()

-- | The attributes that may change after the creation of this
-- certificate or trust object, next to the common ones.
certModifiable :: Map AttributeType AttributeValue -> [AttributeType]
certModifiable attrs = case (Map.lookup AttrClass attrs, Map.lookup AttrCertificateType attrs) of
  (Just (ValULong c), Just (ValULong t)) | c == ckoCertificate -> certs t
  (Just (ValULong c), _) | c == ckoTrust -> AttrHashOfCertificate : AttrNameHashAlgorithm : trustAttrs
  _ -> []
  where
    certs t
      | t == ckcX509 = [AttrIssuer, AttrSerialNumber]
      | t == ckcX509AttrCert = [AttrAcIssuer, AttrSerialNumber, AttrAttrTypes]
      | t == ckcWtls = [AttrIssuer]
      | otherwise = []

-- | Key and certificate date format over an already
-- shape-validated template: present START_DATE/END_DATE values
-- must pass 'isDate'. No validity period is enforced. Violations are
-- 'TemplateWrongType'; absence is fine. The create path runs
-- this before 'checkCertificateTemplate' so malformedness
-- precedes incompleteness; key generation runs it the same way.
checkCertificateDates
  :: Map AttributeType AttributeValue -> Either TemplateError ()
checkCertificateDates attrs = do
  checkOne AttrStartDate
  checkOne AttrEndDate
  where
    checkOne t = case Map.lookup t attrs of
      Nothing -> Right ()
      Just v
        | isDate v -> Right ()
        | otherwise -> Left (TemplateWrongType t)

-- | Empty (no date, the default) or a @CK_DATE@: eight ASCII digits with
-- the year from 1900, the month from 01 to 12 and the day from 01 to 31
-- (PKCS#11 v3.2, general data types).
isDate :: AttributeValue -> Bool
isDate (ValBytes bs) = BS.null bs
  || BS.length bs == 8 && BS.all (\w -> w >= 0x30 && w <= 0x39) bs
    -- Digits of equal length compare as the numbers do.
    && BS.take 4 bs >= "1900"
    && within "01" "12" (BS.take 2 (BS.drop 4 bs))
    && within "01" "31" (BS.drop 6 bs)
  where within lo hi v = lo <= v && v <= hi
isDate _ = False

-- | Certificate attributes a copy template may never override: the
-- identity fields plus the trust, category, and date attributes.
-- The copy guard scopes this set to certificate sources only.
certImmutable :: [AttributeType]
certImmutable =
  [ AttrClass, AttrCertificateType, AttrValue, AttrSubject, AttrOwner, AttrUrl
  , AttrPublicKeyInfo, AttrHashOfSubjectPublicKey, AttrHashOfIssuerPublicKey
  , AttrNameHashAlgorithm
  , AttrTrusted, AttrCertificateCategory, AttrStartDate, AttrEndDate
  ]
