{- | Attribute types, codecs, and visibility rules (pure).

Attribute inventory, 'getAttributes' mixed-result read, and the
canonical external byte codecs ('encodeValue'/'decodeValue') with
the 'maxAttributeBytes' bound. The semantic value stays separate
from its external encoding; search and retrieval compare/return the
intended encoding, never 'Show' output.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , AttributeResult (..)
  , PartialReads (..)
  , getAttributes
  , payloadSealed
  , sealedAttrs
  , historyAttrs
  , keyUsageAttrs
  , isSecretClass
  , stampKeyDefaults
  , stampHistory
  , encodeValue
  , decodeValue
  , maxAttributeBytes
  , attributeName
  , attributeTypeByName
  , Shape (..)
  , shapeOf
  , shapeMatches
  , templateAttrs
  , encodeULong
  , decodeULong
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import Data.Word (Word64)

import Haskoki.Attribute.Generated (mustClassId)
import Haskoki.Bytes (takeU64be, u64be)
import Haskoki.Types (ReturnCode (..), redactShown)

-- | Attribute inventory: exactly the types the object flows
-- need (common storage/visibility flags, label/application search
-- keys, one sensitive payload, extractability flag), plus the
-- key-management attributes (key type, value length, usage flags,
-- always-authenticate mark, EC params, modulus bits, KEM parameter
-- set, encapsulate\/decapsulate flags), plus the standard-surface
-- attributes (key id search key, RSA public exponent), plus the
-- PQC attributes (parameter set, seed). Later
-- constructors are appended so the external tag order
-- ('Haskoki.Object.attrTag') is stable.
data AttributeType
  = AttrClass
  | AttrToken
  | AttrPrivate
  | AttrLabel
  | AttrApplication
  | AttrValue
  | AttrSensitive
  | AttrExtractable
  | AttrKeyType
  | AttrValueLen
  | AttrEncrypt
  | AttrDecrypt
  | AttrSign
  | AttrVerify
  | AttrWrap
  | AttrUnwrap
  | AttrDerive
  | AttrAlwaysAuthenticate
  | AttrEcParams
  | AttrModulusBits
  | AttrKemAlg
  | AttrEncapsulate
  | AttrDecapsulate
  | AttrId
  | AttrPublicExponent
  | AttrModulus
  | AttrPrivateExponent
  | AttrPrime1
  | AttrPrime2
  | AttrExponent1
  | AttrExponent2
  | AttrCoefficient
  | AttrEcPoint
  | AttrAllowedMechanisms
  | AttrCopyable
  | AttrDestroyable
  | AttrCertificateType
  | AttrSubject
  | AttrIssuer
  | AttrSerialNumber
  | AttrPublicKeyInfo
  | AttrHashOfSubjectPublicKey
  | AttrHashOfIssuerPublicKey
  | AttrModifiable
  | AttrPrime
  | AttrSubprime
  | AttrBase
  | AttrPrimeBits
  | AttrSubprimeBits
  | AttrParameterSet
  | AttrSeed
  | AttrSignRecover
  | AttrVerifyRecover
  | AttrTrusted
  | AttrCertificateCategory
  | AttrStartDate
  | AttrEndDate
  | AttrAlwaysSensitive
  | AttrNeverExtractable
  | AttrLocal
  | AttrKeyGenMechanism
  | AttrUniqueId
  | AttrNameHashAlgorithm
  | AttrWrapWithTrusted
  | AttrValueBits
  | AttrObjectId
  | AttrUrl
  | AttrCheckValue
  | AttrHashOfCertificate
  | AttrTrustServerAuth
  | AttrTrustClientAuth
  | AttrTrustCodeSigning
  | AttrTrustEmailProtection
  | AttrTrustIpsecIke
  | AttrTrustTimeStamping
  | AttrTrustOcspSigning
  | AttrOwner
  | AttrAcIssuer
  | AttrAttrTypes
  | AttrProfileId
  | AttrWrapTemplate
  | AttrUnwrapTemplate
  | AttrDeriveTemplate
  | AttrEncapsulateTemplate
  | AttrDecapsulateTemplate
  | AttrMechanismType
  | AttrFlags
  | AttrSupportedParameterSets
  | AttrOtpFormat
  | AttrOtpLength
  | AttrOtpUserFriendlyMode
  | AttrOtpChallengeRequirement
  | AttrOtpTimeRequirement
  | AttrOtpCounterRequirement
  | AttrOtpPinRequirement
  | AttrOtpCounter
  | AttrOtpTime
  | AttrOtpUserIdentifier
  | AttrOtpServiceIdentifier
  | AttrOtpServiceLogo
  | AttrOtpServiceLogoType
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Owned attribute values. The semantic value stays separate
-- from its external byte encoding. 'ValBytes' is a strict
-- 'ByteString': arbitrary binary keys and attributes
-- round-trip exactly, and the constructor no longer accepts values
-- (above codepoint 255) its encoder cannot preserve. 'ValULong'
-- is unsigned: negatives are unrepresentable, and the
-- codec is total over the 'Word64' domain. Conversions to
-- platform-width types ('Int' handles, ids, lengths) guard at
-- their own site, never in this representation.
data AttributeValue
  = ValBool !Bool
  | ValBytes !ByteString
  | ValULong !Word64
  deriving (Eq)

-- | 'Show' redacts byte payloads: 'ValBytes' renders its
-- kind and length only ('redactShown'), so an accidental
-- diagnostic can never expose key material. Scalars render
-- normally; explicit inspection pattern-matches the exported
-- constructors (never 'Show').
instance Show AttributeValue where
  show (ValBool b) = "ValBool " ++ show b
  show (ValULong n) = "ValULong " ++ show n
  show (ValBytes bs) = "ValBytes " ++ redactShown "bytes" (BS.length bs)

-- | Per-attribute read outcome: value delivered, withheld as
-- sensitive, or unavailable (absent type). Never an empty byte
-- array masquerading as either failure.
data AttributeResult
  = ResOk !AttributeValue
  | ResSensitive
  | ResUnavailable
  deriving (Eq, Show)

-- | One mixed read: an overall code plus per-attribute results.
-- A failing overall code still carries every readable value.
data PartialReads = PartialReads
  { prCode :: !ReturnCode
  , prResults :: ![(AttributeType, AttributeResult)]
  } deriving (Eq, Show)

-- | Read attributes from an owned attribute map. Absent types
-- report 'ResUnavailable'; the 'AttrValue' payload of an object with
-- @sensitive=true@ or @extractable=false@ redacts to 'ResSensitive'
-- (never leaks, on any path); anything else present delivers
-- 'ResOk'. Overall code: 'CKR_ATTRIBUTE_SENSITIVE' when any result
-- is sensitive (sensitivity dominates: its presence must never be
-- masked by an unrelated missing type), else
-- 'CKR_ATTRIBUTE_TYPE_INVALID' when any result is unavailable, else
-- 'CKR_OK'. Readable values ride alongside the failures in the one
-- outcome.
getAttributes :: Map AttributeType AttributeValue -> [AttributeType] -> PartialReads
getAttributes attrs wanted =
  let results = [(t, readOne t) | t <- wanted]
  in PartialReads (overallCode (map snd results)) results
  where
    readOne :: AttributeType -> AttributeResult
    readOne t = case Map.lookup t attrs of
      Nothing -> ResUnavailable
      Just v
        | t `elem` sealedAttrs && payloadSealed attrs -> ResSensitive
        | otherwise -> ResOk v
    overallCode :: [AttributeResult] -> ReturnCode
    overallCode rs
      | ResSensitive `elem` rs = CKR_ATTRIBUTE_SENSITIVE
      | ResUnavailable `elem` rs = CKR_ATTRIBUTE_TYPE_INVALID
      | otherwise = CKR_OK

-- | Attributes sealed by the payload rule (sensitive or
-- unextractable): the opaque value plus the private key components
-- (the RSA CRT set and the PQC private seed). Public components
-- (modulus, public exponent, curve point) stay readable under the
-- same flags.
sealedAttrs :: [AttributeType]
sealedAttrs =
  [ AttrValue
  , AttrPrivateExponent
  , AttrPrime1
  , AttrPrime2
  , AttrExponent1
  , AttrExponent2
  , AttrCoefficient
  , AttrSeed
  ]

-- | Token-assigned history/origin attributes: the module stamps
-- them at creation, so caller templates and copy overrides may
-- never carry them (every entry refuses them as read-only).
historyAttrs :: [AttributeType]
historyAttrs =
  [ AttrAlwaysSensitive
  , AttrNeverExtractable
  , AttrLocal
  , AttrKeyGenMechanism
  ]

-- | The key-usage flags: only key objects own them, so a
-- creation template naming one for another class is inconsistent
-- and setting one on another object refuses read-only.
keyUsageAttrs :: [AttributeType]
keyUsageAttrs =
  [ AttrEncrypt
  , AttrDecrypt
  , AttrSign
  , AttrVerify
  , AttrSignRecover
  , AttrVerifyRecover
  , AttrWrap
  , AttrUnwrap
  , AttrDerive
  , AttrEncapsulate
  , AttrDecapsulate
  ]

-- | The classes of secret keys. An OTP key has all attributes of a secret
-- key and more (PKCS#11 v3.2 section 6.53.2), so what holds for one holds
-- for the other.
isSecretClass :: Word64 -> Bool
isSecretClass c = c == mustClassId "CKO_SECRET_KEY" || c == mustClassId "CKO_OTP_KEY"

-- | The protection that a new key takes when its template says nothing:
-- not sensitive, and extractable only when it is public (public material
-- is always readable). Objects that are not keys stay as they are. Here
-- and not in the object planner, so that the recipes can use it.
stampKeyDefaults :: Word64 -> Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampKeyDefaults cls attrs
  | cls == mustClassId "CKO_PUBLIC_KEY" = fill [(AttrSensitive, False), (AttrExtractable, True)] attrs
  | cls == mustClassId "CKO_PRIVATE_KEY" || isSecretClass cls =
      fill [(AttrSensitive, False), (AttrExtractable, False)] attrs
  | otherwise = attrs
  where
    fill rows m = foldr insertMissing m rows
    insertMissing (t, v) acc
      | Map.member t acc = acc
      | otherwise = Map.insert t (ValBool v) acc

-- | Write where a key comes from: the mechanism that generated it here,
-- if any, and for a secret or private key whether it was always
-- sensitive and never extractable.
stampHistory
  :: Word64 -> Maybe Word64 -> Bool -> Bool
  -> Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampHistory cls generator always never attrs = Map.fromList rows `Map.union` attrs
  where
    -- maxBound is CK_UNAVAILABLE_INFORMATION.
    rows =
      (AttrKeyGenMechanism, ValULong (maybe maxBound id generator))
      : (AttrLocal, ValBool (maybe False (const True) generator))
      : [ row | cls /= mustClassId "CKO_PUBLIC_KEY"
        , row <- [(AttrNeverExtractable, ValBool never), (AttrAlwaysSensitive, ValBool always)] ]

-- | Whether the payload ('AttrValue') of the given attribute map is
-- sealed: sensitive or unextractable. Either flag alone seals it.
-- Public keys never seal: sensitivity and extractability protect
-- private and secret key values only, so whatever flags a public
-- object carries, its material stays readable.
payloadSealed :: Map AttributeType AttributeValue -> Bool
payloadSealed attrs
  | isPublicKey = False
  | otherwise = isTrue AttrSensitive || isFalse AttrExtractable
  where
    isTrue t = Map.lookup t attrs == Just (ValBool True)
    isFalse t = Map.lookup t attrs == Just (ValBool False)
    isPublicKey =
      Map.lookup AttrClass attrs == Just (ValULong (mustClassId "CKO_PUBLIC_KEY"))

-- | Bound on external byte-array attribute encodings (4 MiB;
-- pinned single source of truth, ConfigSpec pins the value).
-- 'decodeValue' rejects longer byte arrays for bytes-typed
-- attributes; scalar shapes have their own fixed widths. The C
-- packer enforces a looser 16 MiB per-value ceiling above this, so
-- this Haskell bound is the effective one. Sized for 1 MiB data
-- objects with headroom; worst-case transient per template stays
-- well under the C ceiling (64 entries). @limits.buffer_bytes@
-- does NOT drive this bound (reserved key, disclosed in the
-- capabilities report).
maxAttributeBytes :: Int
maxAttributeBytes = 4194304

-- | Value shapes: each attribute type owns exactly one.
data Shape = ShapeBool | ShapeULong | ShapeBytes
  deriving (Eq, Show)

-- | The shape owned by an attribute type. Flag attributes are
-- booleans, class is an unsigned long, labels/payloads are bytes.
-- 'AttrAllowedMechanisms' is bytes (a packed @CK_MECHANISM_TYPE@
-- array; 8-alignment is a planner range check, not a shape).
shapeOf :: AttributeType -> Shape
shapeOf t = case t of
  AttrToken -> ShapeBool
  AttrPrivate -> ShapeBool
  AttrSensitive -> ShapeBool
  AttrExtractable -> ShapeBool
  AttrEncrypt -> ShapeBool
  AttrDecrypt -> ShapeBool
  AttrSign -> ShapeBool
  AttrVerify -> ShapeBool
  AttrWrap -> ShapeBool
  AttrUnwrap -> ShapeBool
  AttrDerive -> ShapeBool
  AttrAlwaysAuthenticate -> ShapeBool
  AttrEncapsulate -> ShapeBool
  AttrDecapsulate -> ShapeBool
  AttrSignRecover -> ShapeBool
  AttrVerifyRecover -> ShapeBool
  AttrTrusted -> ShapeBool
  AttrWrapWithTrusted -> ShapeBool
  AttrClass -> ShapeULong
  AttrKeyType -> ShapeULong
  AttrValueLen -> ShapeULong
  AttrValueBits -> ShapeULong
  AttrModulusBits -> ShapeULong
  AttrKemAlg -> ShapeULong
  AttrCertificateCategory -> ShapeULong
  AttrLabel -> ShapeBytes
  AttrApplication -> ShapeBytes
  AttrValue -> ShapeBytes
  AttrEcParams -> ShapeBytes
  AttrId -> ShapeBytes
  AttrPublicExponent -> ShapeBytes
  AttrModulus -> ShapeBytes
  AttrPrivateExponent -> ShapeBytes
  AttrPrime1 -> ShapeBytes
  AttrPrime2 -> ShapeBytes
  AttrExponent1 -> ShapeBytes
  AttrExponent2 -> ShapeBytes
  AttrCoefficient -> ShapeBytes
  AttrEcPoint -> ShapeBytes
  AttrCopyable -> ShapeBool
  AttrDestroyable -> ShapeBool
  AttrModifiable -> ShapeBool
  AttrCertificateType -> ShapeULong
  AttrAllowedMechanisms -> ShapeBytes
  AttrSubject -> ShapeBytes
  AttrIssuer -> ShapeBytes
  AttrSerialNumber -> ShapeBytes
  AttrPublicKeyInfo -> ShapeBytes
  AttrHashOfSubjectPublicKey -> ShapeBytes
  AttrHashOfIssuerPublicKey -> ShapeBytes
  AttrNameHashAlgorithm -> ShapeULong
  AttrPrime -> ShapeBytes
  AttrSubprime -> ShapeBytes
  AttrBase -> ShapeBytes
  AttrPrimeBits -> ShapeULong
  AttrParameterSet -> ShapeULong
  AttrSeed -> ShapeBytes
  AttrSubprimeBits -> ShapeULong
  AttrStartDate -> ShapeBytes
  AttrEndDate -> ShapeBytes
  AttrAlwaysSensitive -> ShapeBool
  AttrNeverExtractable -> ShapeBool
  AttrLocal -> ShapeBool
  AttrKeyGenMechanism -> ShapeULong
  AttrUniqueId -> ShapeBytes
  AttrObjectId -> ShapeBytes
  AttrUrl -> ShapeBytes
  AttrCheckValue -> ShapeBytes
  AttrHashOfCertificate -> ShapeBytes
  AttrTrustServerAuth -> ShapeULong
  AttrTrustClientAuth -> ShapeULong
  AttrTrustCodeSigning -> ShapeULong
  AttrTrustEmailProtection -> ShapeULong
  AttrTrustIpsecIke -> ShapeULong
  AttrTrustTimeStamping -> ShapeULong
  AttrTrustOcspSigning -> ShapeULong
  AttrOwner -> ShapeBytes
  AttrAcIssuer -> ShapeBytes
  AttrAttrTypes -> ShapeBytes
  AttrProfileId -> ShapeULong
  AttrWrapTemplate -> ShapeBytes
  AttrUnwrapTemplate -> ShapeBytes
  AttrDeriveTemplate -> ShapeBytes
  AttrEncapsulateTemplate -> ShapeBytes
  AttrDecapsulateTemplate -> ShapeBytes
  AttrMechanismType -> ShapeULong
  AttrFlags -> ShapeULong
  AttrSupportedParameterSets -> ShapeBytes
  AttrOtpFormat -> ShapeULong
  AttrOtpLength -> ShapeULong
  AttrOtpUserFriendlyMode -> ShapeBool
  AttrOtpChallengeRequirement -> ShapeULong
  AttrOtpTimeRequirement -> ShapeULong
  AttrOtpCounterRequirement -> ShapeULong
  AttrOtpPinRequirement -> ShapeULong
  AttrOtpCounter -> ShapeBytes
  AttrOtpTime -> ShapeBytes
  AttrOtpUserIdentifier -> ShapeBytes
  AttrOtpServiceIdentifier -> ShapeBytes
  AttrOtpServiceLogo -> ShapeBytes
  AttrOtpServiceLogoType -> ShapeBytes

-- | The attributes whose value is a template. The model keeps it as the
-- bytes of 'Haskoki.Object.encodeTemplate', sorted by attribute.
templateAttrs :: [AttributeType]
templateAttrs =
  [ AttrWrapTemplate, AttrUnwrapTemplate, AttrDeriveTemplate
  , AttrEncapsulateTemplate, AttrDecapsulateTemplate ]

-- | Whether a value carries its type's shape. The template
-- wrong-type gate ('Haskoki.Object.validateTemplate' refuses
-- mismatches as invalid values) and nothing else; value RANGES stay
-- the planners' call.
shapeMatches :: AttributeType -> AttributeValue -> Bool
shapeMatches t v = valueShape v == shapeOf t
  where
    valueShape :: AttributeValue -> Shape
    valueShape (ValBool _) = ShapeBool
    valueShape (ValULong _) = ShapeULong
    valueShape (ValBytes _) = ShapeBytes

-- | Canonical external encoding: booleans as one byte (0x00/0x01),
-- unsigned longs as 8-byte big-endian, byte arrays as their raw
-- bytes. Decoding validates the owning type's shape strictly, so a
-- cross-shape encoding never decodes.
encodeValue :: AttributeValue -> ByteString
encodeValue v = case v of
  ValBool False -> BS.singleton 0
  ValBool True -> BS.singleton 1
  ValULong n -> encodeULong n
  ValBytes bs -> bs

-- | Decode external bytes against the owning attribute type's
-- shape: exact widths for scalars (bool one byte of 0x00/0x01,
-- ULong 8-byte big-endian over the whole 'Word64' domain),
-- bounded length for byte arrays. Anything else is 'Nothing'.
decodeValue :: AttributeType -> ByteString -> Maybe AttributeValue
decodeValue t bs = case shapeOf t of
  ShapeBool -> case BS.unpack bs of
    [0] -> Just (ValBool False)
    [1] -> Just (ValBool True)
    _ -> Nothing
  ShapeULong -> ValULong <$> decodeULong bs
  ShapeBytes
    | BS.length bs <= maxAttributeBytes -> Just (ValBytes bs)
    | otherwise -> Nothing

-- | 8-byte big-endian encoding of an unsigned-long value.
-- Total: every 'Word64' encodes (same bytes as before for
-- in-range values).
encodeULong :: Word64 -> ByteString
encodeULong w = u64be (fromIntegral w)

-- | The name of an attribute. Every other table of names comes from this
-- one. @AttrKemAlg@ is local to the model: no header names it.
attributeName :: AttributeType -> Text
attributeName t = case t of
  AttrClass -> "CKA_CLASS"
  AttrToken -> "CKA_TOKEN"
  AttrPrivate -> "CKA_PRIVATE"
  AttrLabel -> "CKA_LABEL"
  AttrApplication -> "CKA_APPLICATION"
  AttrValue -> "CKA_VALUE"
  AttrSensitive -> "CKA_SENSITIVE"
  AttrExtractable -> "CKA_EXTRACTABLE"
  AttrKeyType -> "CKA_KEY_TYPE"
  AttrValueLen -> "CKA_VALUE_LEN"
  AttrEncrypt -> "CKA_ENCRYPT"
  AttrDecrypt -> "CKA_DECRYPT"
  AttrSign -> "CKA_SIGN"
  AttrVerify -> "CKA_VERIFY"
  AttrWrap -> "CKA_WRAP"
  AttrUnwrap -> "CKA_UNWRAP"
  AttrDerive -> "CKA_DERIVE"
  AttrAlwaysAuthenticate -> "CKA_ALWAYS_AUTHENTICATE"
  AttrEcParams -> "CKA_EC_PARAMS"
  AttrModulusBits -> "CKA_MODULUS_BITS"
  AttrKemAlg -> "kem_alg"
  AttrEncapsulate -> "CKA_ENCAPSULATE"
  AttrDecapsulate -> "CKA_DECAPSULATE"
  AttrId -> "CKA_ID"
  AttrPublicExponent -> "CKA_PUBLIC_EXPONENT"
  AttrModulus -> "CKA_MODULUS"
  AttrPrivateExponent -> "CKA_PRIVATE_EXPONENT"
  AttrPrime1 -> "CKA_PRIME_1"
  AttrPrime2 -> "CKA_PRIME_2"
  AttrExponent1 -> "CKA_EXPONENT_1"
  AttrExponent2 -> "CKA_EXPONENT_2"
  AttrCoefficient -> "CKA_COEFFICIENT"
  AttrEcPoint -> "CKA_EC_POINT"
  AttrAllowedMechanisms -> "CKA_ALLOWED_MECHANISMS"
  AttrCopyable -> "CKA_COPYABLE"
  AttrDestroyable -> "CKA_DESTROYABLE"
  AttrCertificateType -> "CKA_CERTIFICATE_TYPE"
  AttrSubject -> "CKA_SUBJECT"
  AttrIssuer -> "CKA_ISSUER"
  AttrSerialNumber -> "CKA_SERIAL_NUMBER"
  AttrPublicKeyInfo -> "CKA_PUBLIC_KEY_INFO"
  AttrHashOfSubjectPublicKey -> "CKA_HASH_OF_SUBJECT_PUBLIC_KEY"
  AttrHashOfIssuerPublicKey -> "CKA_HASH_OF_ISSUER_PUBLIC_KEY"
  AttrModifiable -> "CKA_MODIFIABLE"
  AttrPrime -> "CKA_PRIME"
  AttrSubprime -> "CKA_SUBPRIME"
  AttrBase -> "CKA_BASE"
  AttrPrimeBits -> "CKA_PRIME_BITS"
  AttrSubprimeBits -> "CKA_SUBPRIME_BITS"
  AttrParameterSet -> "CKA_PARAMETER_SET"
  AttrSeed -> "CKA_SEED"
  AttrSignRecover -> "CKA_SIGN_RECOVER"
  AttrVerifyRecover -> "CKA_VERIFY_RECOVER"
  AttrTrusted -> "CKA_TRUSTED"
  AttrCertificateCategory -> "CKA_CERTIFICATE_CATEGORY"
  AttrStartDate -> "CKA_START_DATE"
  AttrEndDate -> "CKA_END_DATE"
  AttrAlwaysSensitive -> "CKA_ALWAYS_SENSITIVE"
  AttrNeverExtractable -> "CKA_NEVER_EXTRACTABLE"
  AttrLocal -> "CKA_LOCAL"
  AttrKeyGenMechanism -> "CKA_KEY_GEN_MECHANISM"
  AttrUniqueId -> "CKA_UNIQUE_ID"
  AttrNameHashAlgorithm -> "CKA_NAME_HASH_ALGORITHM"
  AttrWrapWithTrusted -> "CKA_WRAP_WITH_TRUSTED"
  AttrValueBits -> "CKA_VALUE_BITS"
  AttrObjectId -> "CKA_OBJECT_ID"
  AttrUrl -> "CKA_URL"
  AttrCheckValue -> "CKA_CHECK_VALUE"
  AttrHashOfCertificate -> "CKA_HASH_OF_CERTIFICATE"
  AttrTrustServerAuth -> "CKA_TRUST_SERVER_AUTH"
  AttrTrustClientAuth -> "CKA_TRUST_CLIENT_AUTH"
  AttrTrustCodeSigning -> "CKA_TRUST_CODE_SIGNING"
  AttrTrustEmailProtection -> "CKA_TRUST_EMAIL_PROTECTION"
  AttrTrustIpsecIke -> "CKA_TRUST_IPSEC_IKE"
  AttrTrustTimeStamping -> "CKA_TRUST_TIME_STAMPING"
  AttrTrustOcspSigning -> "CKA_TRUST_OCSP_SIGNING"
  AttrOwner -> "CKA_OWNER"
  AttrAcIssuer -> "CKA_AC_ISSUER"
  AttrAttrTypes -> "CKA_ATTR_TYPES"
  AttrProfileId -> "CKA_PROFILE_ID"
  AttrWrapTemplate -> "CKA_WRAP_TEMPLATE"
  AttrUnwrapTemplate -> "CKA_UNWRAP_TEMPLATE"
  AttrDeriveTemplate -> "CKA_DERIVE_TEMPLATE"
  AttrEncapsulateTemplate -> "CKA_ENCAPSULATE_TEMPLATE"
  AttrDecapsulateTemplate -> "CKA_DECAPSULATE_TEMPLATE"
  AttrMechanismType -> "CKA_MECHANISM_TYPE"
  AttrFlags -> "CKA_FLAGS"
  AttrSupportedParameterSets -> "CKA_SUPPORTED_PARAMETER_SETS"
  AttrOtpFormat -> "CKA_OTP_FORMAT"
  AttrOtpLength -> "CKA_OTP_LENGTH"
  AttrOtpUserFriendlyMode -> "CKA_OTP_USER_FRIENDLY_MODE"
  AttrOtpChallengeRequirement -> "CKA_OTP_CHALLENGE_REQUIREMENT"
  AttrOtpTimeRequirement -> "CKA_OTP_TIME_REQUIREMENT"
  AttrOtpCounterRequirement -> "CKA_OTP_COUNTER_REQUIREMENT"
  AttrOtpPinRequirement -> "CKA_OTP_PIN_REQUIREMENT"
  AttrOtpCounter -> "CKA_OTP_COUNTER"
  AttrOtpTime -> "CKA_OTP_TIME"
  AttrOtpUserIdentifier -> "CKA_OTP_USER_IDENTIFIER"
  AttrOtpServiceIdentifier -> "CKA_OTP_SERVICE_IDENTIFIER"
  AttrOtpServiceLogo -> "CKA_OTP_SERVICE_LOGO"
  AttrOtpServiceLogoType -> "CKA_OTP_SERVICE_LOGO_TYPE"

-- | The attribute with this name.
attributeTypeByName :: Text -> Maybe AttributeType
attributeTypeByName name = Map.lookup name attributesByName

attributesByName :: Map Text AttributeType
attributesByName = Map.fromList [(attributeName t, t) | t <- [minBound ..]]

-- | 8-byte big-endian decoding; total over 8-byte inputs (only
-- wrong lengths reject). Values past 'Int' range are first-class
-- model values; conversions to platform-width types guard at
-- their own site (e.g. 'Haskoki.Object.decodeHandle').
decodeULong :: ByteString -> Maybe Word64
decodeULong bs = case takeU64be bs of
  Just (n, rest) | BS.null rest -> Just (fromIntegral n)
  _ -> Nothing
