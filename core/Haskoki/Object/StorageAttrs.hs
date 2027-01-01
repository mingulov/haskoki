{- | Object common storage-object attributes.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.StorageAttrs
  ( flagOr
  , isStorageObject
  , isKeyClass
  , isSecretKey
  , isPublicKeyClass
  , keyDefaults
  , stampUsageDefaults
  , effectiveAttrs
  , objectToken
  , objectPrivate
  , mergedIsToken
  , tmplWantsToken
  , mergedIsPrivate
  , tmplWantsPrivate
  , valueLenConflict
  , objectCopyable
  , objectDestroyable
  , objectVisible
  , tokenDefault
  , privateDefault
  , modifiableDefault
  , copyableDefault
  , destroyableDefault
  , effectiveSensitive
  , effectiveExtractable
  ) where

import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , isSecretClass
  )
import Haskoki.Attribute.Generated
  (mustClassId, mustKeyTypeId)
import Haskoki.Model
  ( ObjectState (..)
  , SessionState (..)
  )
import Haskoki.Session (SessionLogin (LoginContextUser, LoginUser))
import Haskoki.Object.Otp (otpDefaults)
import Haskoki.Object.PlanCerts
import Haskoki.Object.TemplateValidation (trustAttrs)
import Haskoki.Registry.KeyMatrix (keyTypeServes)
import Haskoki.Registry.Types (Operation (..))

-- | The value the provider enforces for each common storage flag an
-- object's stored attributes lack: an absent TOKEN is a session
-- object, an absent PRIVATE is public, and an absent MODIFIABLE,
-- COPYABLE or DESTROYABLE prohibits nothing. This is the one source
-- for both sides: the enforcement predicates below read these
-- values through 'flagOr', and so does the read/find view
-- ('effectiveAttrs'), so a reported default cannot drift from the
-- enforced one.
tokenDefault, privateDefault, modifiableDefault, copyableDefault, destroyableDefault :: Bool
tokenDefault = False
privateDefault = False
modifiableDefault = True
copyableDefault = True
destroyableDefault = True

-- | The common storage flags paired with their enforced defaults.
storageFlagDefaults :: [(AttributeType, Bool)]
storageFlagDefaults =
  [ (AttrToken, tokenDefault)
  , (AttrPrivate, privateDefault)
  , (AttrModifiable, modifiableDefault)
  , (AttrCopyable, copyableDefault)
  , (AttrDestroyable, destroyableDefault)
  ]

-- | A flag's effective value: the stored boolean, else the given
-- enforced default (absent or wrongly shaped = default).
flagOr :: Bool -> AttributeType -> Map AttributeType AttributeValue -> Bool
flagOr dflt t m = case Map.lookup t m of
  Just (ValBool b) -> b
  _ -> dflt

-- | The same over a raw template list (first match wins; duplicates
-- are rejected downstream by template validation).
tmplFlagOr :: Bool -> AttributeType -> [(AttributeType, AttributeValue)] -> Bool
tmplFlagOr dflt t tmpl = case lookup t tmpl of
  Just (ValBool b) -> b
  _ -> dflt

-- | Classes outside the PKCS#11 storage-object hierarchy: hardware
-- feature, mechanism, profile and validation objects own none of the
-- common storage attributes.
nonStorageClasses :: [Word64]
nonStorageClasses =
  map mustClassId ["CKO_HW_FEATURE", "CKO_MECHANISM", "CKO_PROFILE", "CKO_VALIDATION"]

-- | Whether stored attributes describe a storage object: any class
-- the provider admits except 'nonStorageClasses' (data,
-- certificates, the key classes, domain parameters, trust and
-- vendor-defined objects). A map without a class is not one.
isStorageObject :: Map AttributeType AttributeValue -> Bool
isStorageObject attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c) -> c `notElem` nonStorageClasses
  _ -> False

-- | Whether stored attributes describe a key object: the secret
-- (OTP keys too), private and public key classes. A map without a class is not one.
isKeyClass :: Map AttributeType AttributeValue -> Bool
isKeyClass attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c) -> isSecretClass c || c == ckoPrivateKey || c == ckoPublicKey
  _ -> False

-- | Whether an object is a secret key, OTP keys included.
isSecretKey :: ObjectState -> Bool
isSecretKey ost = case Map.lookup AttrClass (osAttrs ost) of
  Just (ValULong c) -> isSecretClass c
  _ -> False

-- | Whether stored attributes describe a public key object. A map
-- without a class is not one.
isPublicKeyClass :: Map AttributeType AttributeValue -> Bool
isPublicKeyClass attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c) -> c == ckoPublicKey
  _ -> False

-- | Defaults every key class shares: an empty identifier and no
-- validity dates.
commonKeyDefaults :: [(AttributeType, AttributeValue)]
commonKeyDefaults =
  [ (AttrId, ValBytes BS.empty)
  , (AttrStartDate, ValBytes BS.empty)
  , (AttrEndDate, ValBytes BS.empty)
  ]

-- | The usage attributes a key class owns, with the operation each
-- one permits. @CKA_DERIVE@ is not here: every key class owns it and
-- the standard fixes its default (CK_FALSE).
classUsage :: Word64 -> [(AttributeType, Operation)]
classUsage c
  | c == ckoPrivateKey =
      [ (AttrDecrypt, OpDecrypt), (AttrSign, OpSign)
      , (AttrSignRecover, OpSignRecover), (AttrUnwrap, OpUnwrap)
      , (AttrDecapsulate, OpDecapsulate) ]
  | isSecretClass c =
      [ (AttrEncrypt, OpEncrypt), (AttrDecrypt, OpDecrypt)
      , (AttrSign, OpSign), (AttrVerify, OpVerify)
      , (AttrWrap, OpWrap), (AttrUnwrap, OpUnwrap) ]
  | c == ckoPublicKey =
      [ (AttrEncrypt, OpEncrypt), (AttrVerify, OpVerify)
      , (AttrVerifyRecover, OpVerifyRecover), (AttrWrap, OpWrap)
      , (AttrEncapsulate, OpEncapsulate) ]
  | otherwise = []

-- | The usage rule for every new key, whether imported, generated,
-- unwrapped, derived or decapsulated: a usage attribute the template
-- leaves out is true when the token has a mechanism for that use with
-- this class and key type. The standard leaves the default to the
-- token, and clients such as @pkcs11-tool --write-object@ rely on a
-- usable key. Only the true ones are stored; an absent one reads and
-- enforces as false, so keys stored by releases without this rule
-- keep what they have. Supplied values win.
stampUsageDefaults :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampUsageDefaults attrs = case (Map.lookup AttrClass attrs, Map.lookup AttrKeyType attrs) of
  (Just (ValULong c), Just (ValULong k)) -> attrs `Map.union` Map.fromList
    [(t, ValBool True) | (t, op) <- classUsage c, keyTypeServes op k]
  _ -> attrs

-- | The attributes only one key class owns. An absent usage flag is
-- enforced as false ('policyFromObject'), so false is what it
-- reports.
privateOnlyDefaults, secretOnlyDefaults, publicOnlyDefaults
  :: [(AttributeType, AttributeValue)]
privateOnlyDefaults = none
  [AttrSubject, AttrUnwrapTemplate, AttrDeriveTemplate, AttrDecapsulateTemplate] ++ falseFlags
  (AttrAlwaysAuthenticate : AttrWrapWithTrusted : map fst (classUsage ckoPrivateKey))
secretOnlyDefaults = none [AttrWrapTemplate, AttrUnwrapTemplate, AttrDeriveTemplate] ++ falseFlags
  (AttrTrusted : AttrWrapWithTrusted : map fst (classUsage ckoSecretKey))
publicOnlyDefaults = none [AttrSubject, AttrWrapTemplate, AttrEncapsulateTemplate] ++ falseFlags
  (AttrTrusted : map fst (classUsage ckoPublicKey))

-- | Empty: no subject, or a template that asks for nothing.
none :: [AttributeType] -> [(AttributeType, AttributeValue)]
none = Map.toList . empties

falseFlags :: [AttributeType] -> [(AttributeType, AttributeValue)]
falseFlags ts = [(t, ValBool False) | t <- ts]

-- | The reported key attributes a private or secret key object
-- lacks: non-sensitive, unextractable, not derivable, with the
-- weakest history/origin claim (no false never-extracted
-- assurance for legacy rows). Key-generation mechanism reads
-- @CK_UNAVAILABLE_INFORMATION@: it carries a valid value only when
-- @CKA_LOCAL@ is true. @CKA_DERIVE@ is a common key attribute
-- with a CK_FALSE default (PKCS#11 Table 26), so every key
-- reports it.
keyDefaults :: [(AttributeType, AttributeValue)]
keyDefaults =
  [ (AttrSensitive, ValBool False)
  , (AttrExtractable, ValBool False)
  , (AttrAlwaysSensitive, ValBool False)
  , (AttrNeverExtractable, ValBool False)
  , (AttrLocal, ValBool False)
  , (AttrDerive, ValBool False)
  -- maxBound is CK_UNAVAILABLE_INFORMATION: KGM is valid only when
  -- LOCAL is TRUE (PKCS#11 Table 26).
  , (AttrKeyGenMechanism, ValULong maxBound)
  ]

-- | The reported key attributes a public key object lacks:
-- non-sensitive, extractable and not derivable, plus the origin
-- pair. Public keys own no ALWAYS_SENSITIVE\/NEVER_EXTRACTABLE
-- (Table 27), so reads of those report unknown. Public material
-- is always readable (the seal never applies to public keys), so
-- the defaults tell the truth. @CKA_DERIVE@ is a common key
-- attribute with a CK_FALSE default (PKCS#11 Table 26), so every
-- key reports it. Caller-supplied values are stored and
-- reported, but never seal.
publicKeyDefaults :: [(AttributeType, AttributeValue)]
publicKeyDefaults =
  [ (AttrSensitive, ValBool False)
  , (AttrExtractable, ValBool True)
  , (AttrLocal, ValBool False)
  , (AttrDerive, ValBool False)
  -- maxBound is CK_UNAVAILABLE_INFORMATION: KGM is valid only when
  -- LOCAL is TRUE (PKCS#11 Table 26).
  , (AttrKeyGenMechanism, ValULong maxBound)
  ]

-- | The attributes with a default that a certificate lacks (PKCS#11
-- v3.2 tables 21 to 24). @CKA_NAME_HASH_ALGORITHM@ stays absent: its
-- absence is what means SHA-1.
certificateDefaults :: Maybe AttributeValue -> Map AttributeType AttributeValue
certificateDefaults certType = Map.fromList
  [(AttrTrusted, ValBool False), (AttrCertificateCategory, ValULong 0)]
  `Map.union` empties ([AttrStartDate, AttrEndDate, AttrPublicKeyInfo] ++ case certType of
    Just (ValULong 0) -> [AttrId, AttrIssuer, AttrSerialNumber, AttrUrl] ++ keyHashes -- CKC_X_509
    Just (ValULong 1) -> [AttrAcIssuer, AttrSerialNumber, AttrAttrTypes] -- CKC_X_509_ATTR_CERT
    Just (ValULong 2) -> AttrIssuer : AttrUrl : keyHashes -- CKC_WTLS
    _ -> [])
  where keyHashes = [AttrHashOfSubjectPublicKey, AttrHashOfIssuerPublicKey]

empties :: [AttributeType] -> Map AttributeType AttributeValue
empties ts = Map.fromList [(t, ValBytes BS.empty) | t <- ts]

-- | The attribute view that reads and finds see. A storage object
-- owns every common storage attribute, so each one its stored map
-- lacks is filled in: the flags with the enforced defaults above,
-- @CKA_LABEL@ with the PKCS#11 empty default. Key objects
-- additionally own the key attributes and gain 'keyDefaults' for
-- the ones they lack; public keys gain 'publicKeyDefaults'
-- instead; each class adds its own attributes, certificates and data
-- objects too. Domain parameters
-- without a stored @CKA_LOCAL@ came from outside the token. Stored
-- values always win. The view is computed per call
-- and never stored, so stored records and their durable bytes are
-- unchanged. @CKA_UNIQUE_ID@ comes from the object id, not from here.
-- Non-storage objects pass through unchanged.
effectiveAttrs :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
effectiveAttrs attrs
  | isPublicKeyClass attrs = attrs `Map.union` storageDefaults `Map.union` publicKeyDefaultMap
  | hasClass ckoPrivateKey = attrs `Map.union` storageDefaults `Map.union` privateKeyDefaultMap
  | hasClass ckoSecretKey = attrs `Map.union` storageDefaults `Map.union` secretKeyDefaultMap
  | hasClass (mustClassId "CKO_OTP_KEY") =
      attrs `Map.union` storageDefaults `Map.union` secretKeyDefaultMap `Map.union` otpDefaults
  | hasClass (mustClassId "CKO_DOMAIN_PARAMETERS") =
      attrs `Map.union` storageDefaults `Map.union` Map.singleton AttrLocal (ValBool False)
  | hasClass (mustClassId "CKO_CERTIFICATE") =
      attrs `Map.union` storageDefaults `Map.union` certificateDefaults (Map.lookup AttrCertificateType attrs)
  | hasClass (mustClassId "CKO_DATA") =
      attrs `Map.union` storageDefaults `Map.union` empties [AttrApplication, AttrObjectId, AttrValue]
  | hasClass (mustClassId "CKO_TRUST") =
      attrs `Map.union` storageDefaults `Map.union` empties [AttrHashOfCertificate]
        `Map.union` Map.fromList [(t, ValULong 0) | t <- trustAttrs] -- CKT_TRUST_UNKNOWN
  | isStorageObject attrs = Map.union attrs storageDefaults
  | otherwise = attrs
  where
    storageDefaults = Map.fromList
      ((AttrLabel, ValBytes BS.empty)
        : [(t, ValBool d) | (t, d) <- storageFlagDefaults])
    hasClass c = Map.lookup AttrClass attrs == Just (ValULong c)
    privateKeyDefaultMap = Map.fromList (keyDefaults ++ commonKeyDefaults ++ privateOnlyDefaults)
    secretKeyDefaultMap = Map.fromList
      (keyDefaults ++ commonKeyDefaults ++ secretOnlyDefaults ++ secretLen)
    -- An unwrapped key is stored without its length. The DES types,
    -- SEED and GOST 28147 have no @CKA_VALUE_LEN@ in their tables
    -- (PKCS#11 v3.2), and IDEA has no table.
    secretLen = case (Map.lookup AttrKeyType attrs, Map.lookup AttrValue attrs) of
      (Just (ValULong k), Just (ValBytes v))
        | k `notElem` map mustKeyTypeId
            ["CKK_DES", "CKK_DES2", "CKK_DES3", "CKK_SEED", "CKK_GOST28147", "CKK_IDEA"] ->
            [(AttrValueLen, ValULong (fromIntegral (BS.length v)))]
      _ -> []
    publicKeyDefaultMap = Map.fromList (publicKeyDefaults ++ commonKeyDefaults ++ publicOnlyDefaults)

-- | Effective protection flags for enforcement: the stored value,
-- else the class default from 'effectiveAttrs' (public keys report
-- EXTRACTABLE=TRUE, all other keys FALSE). Non-key classes own no
-- flags and read FALSE (fail-closed). Every enforcement predicate
-- reads these, never a literal default, so a reported default
-- cannot drift from the enforced one.
effectiveSensitive, effectiveExtractable :: Map AttributeType AttributeValue -> Bool
effectiveSensitive attrs = case Map.lookup AttrSensitive (effectiveAttrs attrs) of
  Just (ValBool b) -> b
  _ -> False
effectiveExtractable attrs = case Map.lookup AttrExtractable (effectiveAttrs attrs) of
  Just (ValBool b) -> b
  _ -> False

-- | The object's token flag (absent or wrongly shaped = session object).
objectToken :: ObjectState -> Bool
objectToken = mergedIsToken . osAttrs

-- | The object's private flag (absent or wrongly shaped = public).
objectPrivate :: ObjectState -> Bool
objectPrivate = mergedIsPrivate . osAttrs

-- | Token-owner test over merged/stored attributes (absent or
-- wrongly shaped = session object). Single predicate behind the
-- owner derivation and the read-only writability checks.
mergedIsToken :: Map AttributeType AttributeValue -> Bool
mergedIsToken = flagOr tokenDefault AttrToken

-- | Token-owner test over a raw template list (first match wins;
-- duplicates are rejected downstream by template validation).
tmplWantsToken :: [(AttributeType, AttributeValue)] -> Bool
tmplWantsToken = tmplFlagOr tokenDefault AttrToken

-- | Privacy test over merged/stored attributes (absent or wrongly
-- shaped = public).
mergedIsPrivate :: Map AttributeType AttributeValue -> Bool
mergedIsPrivate = flagOr privateDefault AttrPrivate

-- | Privacy test over a raw template list (first match wins).
tmplWantsPrivate :: [(AttributeType, AttributeValue)] -> Bool
tmplWantsPrivate = tmplFlagOr privateDefault AttrPrivate

-- | Secret-key CKA_VALUE_LEN must match the value length. A huge
-- LEN over a short value is inconsistent (and must never become an
-- allocation); the copy path checks the merged template.
valueLenConflict :: Map AttributeType AttributeValue -> Maybe String
valueLenConflict m =
  case (Map.lookup AttrClass m, Map.lookup AttrValueLen m, Map.lookup AttrValue m) of
    (Just (ValULong c), Just (ValULong want), Just (ValBytes bs))
      | isSecretClass c, want /= fromIntegral (BS.length bs) ->
          Just "CKA_VALUE_LEN does not match the value length"
    _ -> Nothing

-- | Whether the object may be copied (absent = copyable, per the
-- PKCS#11 default; only an explicit false prohibits).
objectCopyable :: ObjectState -> Bool
objectCopyable = flagOr copyableDefault AttrCopyable . osAttrs

-- | Whether the object may be destroyed (absent = destroyable;
-- only an explicit false prohibits).
objectDestroyable :: ObjectState -> Bool
objectDestroyable = flagOr destroyableDefault AttrDestroyable . osAttrs

-- | Visibility per calling session: the object must live on the
-- session's slot, and private objects are additionally visible
-- only under a user login (plain or context grant). The SO sees
-- same-slot public objects only: SO sessions must neither see nor
-- use user @CKA_PRIVATE=true@ objects (PKCS#11 role separation).
objectVisible :: SessionState -> ObjectState -> Bool
objectVisible st ost =
  ssSlot st == osSlot ost
    && (not (objectPrivate ost) || ssLogin st `elem` [LoginUser, LoginContextUser])
