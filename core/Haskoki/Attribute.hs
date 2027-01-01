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
  , stampKeyDefaults
  , stampHistory
  , encodeValue
  , decodeValue
  , maxAttributeBytes
  , attributeTypeByName
  , Shape (..)
  , shapeOf
  , shapeMatches
  , templateAttrs
  , hasTextContract
  , decodeTextAttribute
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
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

-- | The protection that a new key takes when its template says nothing:
-- not sensitive, and extractable only when it is public (public material
-- is always readable). Objects that are not keys stay as they are. Here
-- and not in the object planner, so that the recipes can use it.
stampKeyDefaults :: Word64 -> Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampKeyDefaults cls attrs
  | cls == mustClassId "CKO_PUBLIC_KEY" = fill [(AttrSensitive, False), (AttrExtractable, True)] attrs
  | cls == mustClassId "CKO_PRIVATE_KEY" || cls == mustClassId "CKO_SECRET_KEY" =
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

-- | Whether an attribute type's bytes carry a text contract.
-- Exactly 'AttrLabel' and 'AttrApplication' do (PKCS#11 string
-- attributes); every other bytes-typed attribute ('AttrValue',
-- 'AttrEcParams', 'AttrId', 'AttrPublicExponent') is opaque binary
-- even when some layer stores ASCII in it (engine curve names stay
-- byte-compared, never text-decoded). Pinned by BytesSpec: a new
-- inventory entry defaults to non-contract until this predicate
-- says otherwise, explicitly.
hasTextContract :: AttributeType -> Bool
hasTextContract AttrLabel = True
hasTextContract AttrApplication = True
hasTextContract _ = False

-- | Decode a text-contract attribute's bytes as strict UTF-8: the
-- ONLY sanctioned text decoding of attribute bytes.
-- 'Nothing' for non-contract types (even over valid UTF-8 bytes)
-- and for invalid UTF-8.
decodeTextAttribute :: AttributeType -> ByteString -> Maybe Text
decodeTextAttribute t bs
  | hasTextContract t = either (const Nothing) Just (TE.decodeUtf8' bs)
  | otherwise = Nothing

-- | 8-byte big-endian encoding of an unsigned-long value.
-- Total: every 'Word64' encodes (same bytes as before for
-- in-range values).
encodeULong :: Word64 -> ByteString
encodeULong w = u64be (fromIntegral w)

-- | Standard @CKA_*@ name back to its inventory type. @AttrKemAlg@
-- is model-local (no standard @CKA_*@ names ML-KEM parameter sets in
-- the byte-locked headers), so it has no mapping; every other
-- constructor maps. Used by 'Haskoki.Object.checkRules' to interpret
-- template rules; pinned by TemplateRulesSpec.
attributeTypeByName :: Text -> Maybe AttributeType
attributeTypeByName name = case name of
  "CKA_CLASS" -> Just AttrClass
  "CKA_TOKEN" -> Just AttrToken
  "CKA_PRIVATE" -> Just AttrPrivate
  "CKA_LABEL" -> Just AttrLabel
  "CKA_APPLICATION" -> Just AttrApplication
  "CKA_VALUE" -> Just AttrValue
  "CKA_SENSITIVE" -> Just AttrSensitive
  "CKA_EXTRACTABLE" -> Just AttrExtractable
  "CKA_KEY_TYPE" -> Just AttrKeyType
  "CKA_VALUE_LEN" -> Just AttrValueLen
  "CKA_ENCRYPT" -> Just AttrEncrypt
  "CKA_DECRYPT" -> Just AttrDecrypt
  "CKA_SIGN" -> Just AttrSign
  "CKA_SIGN_RECOVER" -> Just AttrSignRecover
  "CKA_VERIFY" -> Just AttrVerify
  "CKA_VERIFY_RECOVER" -> Just AttrVerifyRecover
  "CKA_WRAP" -> Just AttrWrap
  "CKA_UNWRAP" -> Just AttrUnwrap
  "CKA_DERIVE" -> Just AttrDerive
  "CKA_ALWAYS_AUTHENTICATE" -> Just AttrAlwaysAuthenticate
  "CKA_EC_PARAMS" -> Just AttrEcParams
  "CKA_MODULUS_BITS" -> Just AttrModulusBits
  "CKA_ENCAPSULATE" -> Just AttrEncapsulate
  "CKA_DECAPSULATE" -> Just AttrDecapsulate
  "CKA_ID" -> Just AttrId
  "CKA_PUBLIC_EXPONENT" -> Just AttrPublicExponent
  "CKA_MODULUS" -> Just AttrModulus
  "CKA_PRIVATE_EXPONENT" -> Just AttrPrivateExponent
  "CKA_PRIME_1" -> Just AttrPrime1
  "CKA_PRIME_2" -> Just AttrPrime2
  "CKA_EXPONENT_1" -> Just AttrExponent1
  "CKA_EXPONENT_2" -> Just AttrExponent2
  "CKA_COEFFICIENT" -> Just AttrCoefficient
  "CKA_EC_POINT" -> Just AttrEcPoint
  "CKA_ALLOWED_MECHANISMS" -> Just AttrAllowedMechanisms
  "CKA_COPYABLE" -> Just AttrCopyable
  "CKA_DESTROYABLE" -> Just AttrDestroyable
  "CKA_MODIFIABLE" -> Just AttrModifiable
  "CKA_CERTIFICATE_TYPE" -> Just AttrCertificateType
  "CKA_SUBJECT" -> Just AttrSubject
  "CKA_ISSUER" -> Just AttrIssuer
  "CKA_SERIAL_NUMBER" -> Just AttrSerialNumber
  "CKA_PUBLIC_KEY_INFO" -> Just AttrPublicKeyInfo
  "CKA_HASH_OF_SUBJECT_PUBLIC_KEY" -> Just AttrHashOfSubjectPublicKey
  "CKA_HASH_OF_ISSUER_PUBLIC_KEY" -> Just AttrHashOfIssuerPublicKey
  "CKA_NAME_HASH_ALGORITHM" -> Just AttrNameHashAlgorithm
  "CKA_PRIME" -> Just AttrPrime
  "CKA_SUBPRIME" -> Just AttrSubprime
  "CKA_BASE" -> Just AttrBase
  "CKA_PRIME_BITS" -> Just AttrPrimeBits
  "CKA_SUBPRIME_BITS" -> Just AttrSubprimeBits
  "CKA_PARAMETER_SET" -> Just AttrParameterSet
  "CKA_SEED" -> Just AttrSeed
  "CKA_TRUSTED" -> Just AttrTrusted
  "CKA_WRAP_WITH_TRUSTED" -> Just AttrWrapWithTrusted
  "CKA_VALUE_BITS" -> Just AttrValueBits
  "CKA_CERTIFICATE_CATEGORY" -> Just AttrCertificateCategory
  "CKA_START_DATE" -> Just AttrStartDate
  "CKA_END_DATE" -> Just AttrEndDate
  "CKA_ALWAYS_SENSITIVE" -> Just AttrAlwaysSensitive
  "CKA_NEVER_EXTRACTABLE" -> Just AttrNeverExtractable
  "CKA_LOCAL" -> Just AttrLocal
  "CKA_KEY_GEN_MECHANISM" -> Just AttrKeyGenMechanism
  "CKA_UNIQUE_ID" -> Just AttrUniqueId
  "CKA_OBJECT_ID" -> Just AttrObjectId
  "CKA_URL" -> Just AttrUrl
  "CKA_CHECK_VALUE" -> Just AttrCheckValue
  "CKA_HASH_OF_CERTIFICATE" -> Just AttrHashOfCertificate
  "CKA_TRUST_SERVER_AUTH" -> Just AttrTrustServerAuth
  "CKA_TRUST_CLIENT_AUTH" -> Just AttrTrustClientAuth
  "CKA_TRUST_CODE_SIGNING" -> Just AttrTrustCodeSigning
  "CKA_TRUST_EMAIL_PROTECTION" -> Just AttrTrustEmailProtection
  "CKA_TRUST_IPSEC_IKE" -> Just AttrTrustIpsecIke
  "CKA_TRUST_TIME_STAMPING" -> Just AttrTrustTimeStamping
  "CKA_TRUST_OCSP_SIGNING" -> Just AttrTrustOcspSigning
  "CKA_OWNER" -> Just AttrOwner
  "CKA_AC_ISSUER" -> Just AttrAcIssuer
  "CKA_ATTR_TYPES" -> Just AttrAttrTypes
  "CKA_PROFILE_ID" -> Just AttrProfileId
  "CKA_WRAP_TEMPLATE" -> Just AttrWrapTemplate
  "CKA_UNWRAP_TEMPLATE" -> Just AttrUnwrapTemplate
  "CKA_DERIVE_TEMPLATE" -> Just AttrDeriveTemplate
  "CKA_ENCAPSULATE_TEMPLATE" -> Just AttrEncapsulateTemplate
  "CKA_DECAPSULATE_TEMPLATE" -> Just AttrDecapsulateTemplate
  "CKA_MECHANISM_TYPE" -> Just AttrMechanismType
  "CKA_FLAGS" -> Just AttrFlags
  "CKA_SUPPORTED_PARAMETER_SETS" -> Just AttrSupportedParameterSets
  _ -> Nothing

-- | 8-byte big-endian decoding; total over 8-byte inputs (only
-- wrong lengths reject). Values past 'Int' range are first-class
-- model values; conversions to platform-width types guard at
-- their own site (e.g. 'Haskoki.Object.decodeHandle').
decodeULong :: ByteString -> Maybe Word64
decodeULong bs = case takeU64be bs of
  Just (n, rest) | BS.null rest -> Just (fromIntegral n)
  _ -> Nothing
