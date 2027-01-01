{- | KeyManagement template checks: strict template validation,
usage defaults, derivation domains, generation/unwrap stamping,
byte-op protection, and object-reading policy.

Imports the Types/Codes/MechIds/Codec leaves only. Re-exported
via the shell.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Operation.KeyManagement.Template
  ( checkKeyTemplate
  , checkKeyTemplateAny
  , checkUnwrapTemplate
  , applyRules
  , DerivedDomain (..)
  , secretKeyDomain
  , domainAdmits
  , derivedObjectDomain
  , checkDerivedTarget
  , sealedByteOpChildOk
  , checkDataTemplate
  , pendingFromAttrs
  , ByteOpsProtection (..)
  , byteOpsProtectionOf
  , resolveByteOpsProtection
  , policyFromObject
  , keyTypeCompatible
  , keyClassCompatible
  , rsaPkcsKeyRoleOk
  , mechAllowed
  , rejectOf
  , withOutputOf
  , internal
  , keyBytesOf
  ) where

import Control.Monad (when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Bifunctor (first)
import Data.Foldable (for_)
import Data.List (find)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import qualified Data.Text as T
import Data.Word (Word64)
import Haskoki.Bytes (takeW64le)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , encodeValue
  , isSecretClass
  , sealedAttrs
  )
import Haskoki.Attribute.Generated
  ( classNameById
  , keyTypeNameById
  , mustClassId
  )
import Haskoki.Model (ObjectState (..), SessionState (..))
import Haskoki.Object
  ( RuleDeny (..)
  , checkRules
  , effectiveExtractable
  , effectiveSensitive
  , findRule
  , isAsymmetricKeyType
  , mergedIsToken
  , readTemplate
  )
import Haskoki.Operation.KeyManagement.Codes
import Haskoki.Operation.KeyManagement.MechIds
import Haskoki.Registry.SymKeygen
import Haskoki.Operation.KeyManagement.Types
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , refusal
  , success
  )
import Haskoki.Output (Fit (..), fitOf)
import Haskoki.Request (OutputIntent, OutputRegion (..))
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Registry.KeyMatrix (matrixKeyTypes)
import Haskoki.Types (ReturnCode (..))


-- | Check the template of a key whose mechanism fixes both its class and
-- its key type: what 'readNew' checks, the class, the
-- attributes that the rule for this kind of key requires or forbids, and
-- the key type, which the template may leave out.
checkKeyTemplate
  :: Word64 -> Word64 -> [(AttributeType, AttributeValue)]
  -> Either KeyDeny (Map AttributeType AttributeValue)
checkKeyTemplate theClass wantKey tmpl
  | isSecretClass wantClass && isAsymmetricKeyType wantKey =
      inconsistent "asymmetric key type on a secret template"
  | otherwise = do
      attrs <- readNew wantClass tmpl
      ofClass CKR_TEMPLATE_INCONSISTENT wantClass attrs
      applyRules wantClass wantKey attrs
      (k, typed) <- keyTypeOr wantKey attrs
      when (k /= wantKey) $ inconsistent
        ("template key type " ++ show k ++ " is not " ++ show wantKey)
      Right typed
  where
    wantClass = if wantKey == ckkHotp then secretClassOf theClass tmpl else theClass

-- | A HOTP key is an OTP key or, as older clients make it, a secret key:
-- the class that the template names, or else the given one.
secretClassOf :: Word64 -> [(AttributeType, AttributeValue)] -> Word64
secretClassOf theClass tmpl = case lookup AttrClass tmpl of
  Just (ValULong c) | isSecretClass theClass, isSecretClass c -> c
  _ -> theClass

-- | Check the template of a key whose type the template may choose, as
-- for derived and unwrapped keys; the given type is the default.
checkKeyTemplateAny
  :: Word64 -> Word64 -> [(AttributeType, AttributeValue)]
  -> Either KeyDeny (Map AttributeType AttributeValue)
checkKeyTemplateAny theClass defaultKey tmpl = do
  let wantClass = secretClassOf theClass tmpl
  attrs <- readNew wantClass tmpl
  ofClass CKR_TEMPLATE_INCONSISTENT wantClass attrs
  (k, typed) <- keyTypeOr
    (if wantClass == mustClassId "CKO_OTP_KEY" then ckkHotp else defaultKey) attrs
  when (isSecretClass wantClass && Map.member AttrKeyType attrs && isAsymmetricKeyType k) $
    inconsistent "asymmetric key type on a secret template"
  Right typed

-- | Check the template of a data object that a derivation makes
-- (@CKM_HKDF_DATA@): it has no key type.
checkDataTemplate
  :: Word64 -> [(AttributeType, AttributeValue)]
  -> Either KeyDeny (Map AttributeType AttributeValue)
checkDataTemplate wantData tmpl = do
  attrs <- readNew wantData tmpl
  ofClass CKR_KEY_TYPE_INCONSISTENT wantData attrs
  when (Map.member AttrKeyType attrs) $
    inconsistent "data template must not carry CKA_KEY_TYPE"
  Right attrs

-- | 'readTemplate' for an object that a mechanism makes. Its template may
-- not name what the mechanism makes (footnotes 4 and 6 of table 13 in
-- PKCS#11 v3.2): the caller would get another key than it asked for.
-- Parameters that a private key shares with its public key may be there;
-- the planners compare them.
readNew
  :: Word64 -> [(AttributeType, AttributeValue)]
  -> Either KeyDeny (Map AttributeType AttributeValue)
readNew cls tmpl = do
  attrs <- first (uncurry KeyDeny) (readTemplate (Just cls) tmpl)
  for_ (find (`Map.member` attrs) made) $ \t ->
    inconsistent ("the token makes this attribute of a new object: " ++ show t)
  Right attrs
  where
    made = sealedAttrs ++ [AttrModulus, AttrEcPoint]
      ++ [t | cls == ckoDomainParameters, t <- [AttrPrime, AttrSubprime, AttrBase]]

ofClass :: ReturnCode -> Word64 -> Map AttributeType AttributeValue -> Either KeyDeny ()
ofClass code want attrs = when (Map.lookup AttrClass attrs /= Just (ValULong want)) $
  Left (KeyDeny code ("template class is not " ++ show want ++ ": "
    ++ show (Map.lookup AttrClass attrs)))

-- | The key type of a template, or the default written into it.
keyTypeOr
  :: Word64 -> Map AttributeType AttributeValue
  -> Either KeyDeny (Word64, Map AttributeType AttributeValue)
keyTypeOr dflt attrs = case Map.lookup AttrKeyType attrs of
  Nothing -> Right (dflt, Map.insert AttrKeyType (ValULong dflt) attrs)
  Just (ValULong k) -> Right (k, attrs)
  Just _ -> inconsistent "template key type is malformed"

inconsistent :: String -> Either KeyDeny a
inconsistent = Left . KeyDeny CKR_TEMPLATE_INCONSISTENT

-- | Check an unwrap template: a secret key, or a private key when the
-- template says so. The key type must fit the class.
checkUnwrapTemplate
  :: [(AttributeType, AttributeValue)]
  -> Either KeyDeny (Map AttributeType AttributeValue)
checkUnwrapTemplate tmpl
  | lookup AttrClass tmpl /= Just (ValULong ckoPrivateKey) =
      checkKeyTemplateAny ckoSecretKey ckkGenericSecret tmpl
  | otherwise = do
      attrs <- checkKeyTemplateAny ckoPrivateKey ckkRsa tmpl
      case Map.lookup AttrKeyType attrs of
        Just (ValULong k) | isAsymmetricKeyType k -> Right attrs
        _ -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
          "symmetric key type on a private-key template")

-- | Enforce the generated template rule for a @(class, key-type)@
-- context selected by the planner (not by the template: the rule
-- applies even when the template omits the key type and it later
-- defaults). Contexts without a rule, or with unresolvable context
-- ids, carry no additional constraints. Missing-required denies
-- incomplete; forbidden-present denies inconsistent.
applyRules :: Word64 -> Word64 -> Map AttributeType AttributeValue -> Either KeyDeny ()
applyRules wantClass wantKey attrs =
  case (classNameById wantClass, keyTypeNameById wantKey) of
    (Just cn, Just kn) -> case findRule cn kn of
      Nothing -> Right ()
      Just rule -> case checkRules rule attrs of
        Right () -> Right ()
        Left (RuleMissingRequired n) -> Left (KeyDeny CKR_TEMPLATE_INCOMPLETE
          ("template rule " ++ T.unpack cn ++ "/" ++ T.unpack kn
            ++ " requires " ++ T.unpack n))
        Left (RuleForbiddenPresent n) -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
          ("template rule " ++ T.unpack cn ++ "/" ++ T.unpack kn
            ++ " forbids " ++ T.unpack n))
    _ -> Right ()

-- | The material-length domain of a derived object: any positive
-- length the mechanism yields, a discrete set of sizes, or an
-- inclusive byte range (PKCS#11 v3.2: a derive template may select
-- the key type, and a supplied length must fit that type).
data DerivedDomain
  = DomainAnyLength
  | DomainLengths ![Int]
  | DomainRange !Int !Int
  deriving (Eq, Show)

-- | The secret-key types that a derivation or an unwrapping can make,
-- with the lengths of each: those that 'symKeygens' generates, except
-- that generic secrets, HKDF and the HMAC families take any length. All
-- other types have no domain ('Nothing') and refuse.
secretKeyDomain :: Word64 -> Maybe DerivedDomain
secretKeyDomain kt
  | kt `elem` variableLength = Just DomainAnyLength
  -- DES3 generation also makes two-key values.
  | kt == ckkDes3 = Just (DomainLengths [24])
  -- RC4 keys are 1 to 256 bytes (generation stops at 255).
  | kt == ckkRc4 = Just (DomainRange 1 256)
  | otherwise = case [skLens s | s <- symKeygens, skKeyType s == kt]
      ++ [lens | (t, lens) <- retiredKeyLens, t == kt] of
      KeygenFixed d : _ -> Just (DomainLengths [d])
      KeygenOneOf _ ns : _ -> Just (DomainLengths ns)
      KeygenRange lo hi : _ -> Just (DomainRange lo hi)
      [] -> Nothing
  where
    variableLength =
      [ ckkGenericSecret, ckkHkdf
      , ckkSha1Hmac, ckkSha224Hmac, ckkSha256Hmac, ckkSha384Hmac
      , ckkSha512Hmac, ckkSha512_224Hmac, ckkSha512_256Hmac, ckkSha512THmac
      , ckkSha3_224Hmac, ckkSha3_256Hmac, ckkSha3_384Hmac, ckkSha3_512Hmac
      , ckkBlake2b160Hmac, ckkBlake2b256Hmac, ckkBlake2b384Hmac
      , ckkBlake2b512Hmac
      ]

-- | Resolve the destination domain of one derived object from its
-- validated attributes: data objects (HKDF-DATA) take any length; a
-- secret key takes its type's 'secretKeyDomain' (an absent type is
-- the generic default); an unserved or asymmetric key type, and any
-- other class, is a well-formed but incompatible template
-- (@CKR_TEMPLATE_INCONSISTENT@). A missing class stays incomplete
-- (the 'publishPending' rule).
derivedObjectDomain
  :: Map AttributeType AttributeValue -> Either KeyDeny DerivedDomain
derivedObjectDomain attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c)
    | c == ckoData -> Right DomainAnyLength
    | isSecretClass c -> case Map.lookup AttrKeyType attrs of
        Just (ValULong kt) -> case secretKeyDomain kt of
          Just d -> Right d
          Nothing -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
            ("derived key type " ++ show kt ++ " is not a served secret-key type"))
        -- An absent type is the derive default (generic secret);
        -- the planners stamp it, so only bare pending work omits it.
        Nothing -> Right DomainAnyLength
        Just _ -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
          "derived key type is malformed")
    | otherwise -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
        ("derived object class " ++ show c ++ " is not a secret key or data object"))
  _ -> Left (KeyDeny CKR_TEMPLATE_INCOMPLETE "derived object lacks a class")

-- | Whether a key domain admits @n@ material bytes. Shared by
-- the derive destination check and the unwrap finisher, so both
-- agree on every served type.
domainAdmits :: DerivedDomain -> Int -> Bool
domainAdmits DomainAnyLength n = n >= 1
domainAdmits (DomainLengths ns) n = n `elem` ns
domainAdmits (DomainRange lo hi) n = n >= lo && n <= hi

-- | THE shared derive destination check: the object's resolved
-- type admits @n@ material bytes, and a declared @CKA_VALUE_LEN@
-- agrees with @n@. Planners call it on every
-- resolved template before any effect (requested length) and
-- 'finishWork' calls it on the final material before publication
-- (returned length), so neither a template nor a wrong-sized answer
-- can create an object outside its key domain. Refusals are
-- @CKR_TEMPLATE_INCONSISTENT@ (the established type\/length
-- convention; the unwrap coherence precedent).
checkDerivedTarget :: Map AttributeType AttributeValue -> Int -> Either KeyDeny ()
checkDerivedTarget attrs n = do
  d <- derivedObjectDomain attrs
  if not (domainAdmits d n)
    then Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
      ("derived length " ++ show n ++ " is outside the "
        ++ show (Map.lookup AttrKeyType attrs) ++ " domain " ++ show d))
    else case Map.lookup AttrValueLen attrs of
      Just (ValULong m) | toInteger m /= toInteger n -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
        ("derived material length " ++ show n ++ " differs from CKA_VALUE_LEN "
          ++ show m))
      _ -> Right ()

-- | Child key types a sealed byte-op input may mint: generic
-- secrets, the HMAC families and vetted ciphers whose mechanisms
-- do not expose raw key bytes. Any other type - RC2, RC4,
-- Poly1305, DES2, DES3, DES, CAST, Salsa20 and the rest - refuses
-- closed with @CKR_TEMPLATE_INCONSISTENT@, since the child's own
-- mechanism would hand the sealed bytes back (a Poly1305 tag with
-- r = 0 is the sealed half; RC2 effective-bits stepping walks the
-- key; a known part of a DES3 key reduces the sealed bytes to
-- DES-strength search).
sealedByteOpChildOk :: Word64 -> Bool
sealedByteOpChildOk k = k `elem` sealedByteOpChildTypes
  where
    sealedByteOpChildTypes =
      [ ckkGenericSecret
      , ckkAes, ckkChacha20
      , ckkCamellia, ckkAria, ckkSeed
      , ckkSha1Hmac, ckkSha224Hmac, ckkSha256Hmac, ckkSha384Hmac
      , ckkSha512Hmac, ckkSha512_224Hmac, ckkSha512_256Hmac, ckkSha512THmac
      , ckkSha3_224Hmac, ckkSha3_256Hmac, ckkSha3_384Hmac, ckkSha3_512Hmac
      , ckkBlake2b160Hmac, ckkBlake2b256Hmac, ckkBlake2b384Hmac
      , ckkBlake2b512Hmac
      ]

-- | Pending object from validated template attributes: the token
-- flag decides the lifetime owner, the calling session the home
-- slot. Generation size parameters (@AttrModulusBits@,
-- @AttrPrimeBits@, @AttrSubprimeBits@) are dropped: the finisher
-- re-stamps the authoritative size where the object carries one
-- (RSA public @CKA_MODULUS_BITS@, domain-parameter prime widths);
-- DSA/DH key halves carry no size, so nothing is re-stamped there.
-- Everything else carries over verbatim.
pendingFromAttrs :: SessionState -> Map AttributeType AttributeValue -> PendingObject
pendingFromAttrs st attrs = PendingObject
  { poAttrs = Map.delete AttrSubprimeBits (Map.delete AttrPrimeBits (Map.delete AttrModulusBits attrs))
  , poOwner =
      if mergedIsToken attrs
        then Nothing
        else Just (ssId st)
  , poSlot = ssSlot st
  }

-- | Required byte-operation child protection (PKCS #11 3.2
-- section 6.43.3-section 6.43.7): sensitivity is required when any input key is
-- sensitive; nonextractability is required when any input key is
-- unextractable. Source values decide through the effective view
-- (per-class defaults), matching the readback seal and the copy
-- guard.
data ByteOpsProtection = ByteOpsProtection
  { bopSensitive :: !Bool
  , bopUnextractable :: !Bool
  } deriving (Eq, Show)

-- | Combine validated byte-operation source protection: the base
-- key plus the auxiliary key where the mechanism takes one
-- (@CKM_CONCATENATE_BASE_AND_KEY@ only; the data/offset rows pass
-- 'Nothing'). Either input can require protection; neither input
-- can waive the other's.
byteOpsProtectionOf
  :: Map AttributeType AttributeValue
  -> Maybe (Map AttributeType AttributeValue)
  -> ByteOpsProtection
byteOpsProtectionOf base mAux = ByteOpsProtection
  { bopSensitive = effectiveSensitive base || maybe False effectiveSensitive mAux
  , bopUnextractable = not (effectiveExtractable base)
      || maybe False (not . effectiveExtractable) mAux
  }

-- | Resolve one validated byte-operation caller template against
-- the required source protection: a template that explicitly
-- downgrades (sensitive true->false or extractable false->true)
-- refuses 'CKR_TEMPLATE_INCONSISTENT' (the copy-guard precedent);
-- otherwise the required flags stamp onto the template (omitted
-- attributes inherit, matching values pass through) and the merged
-- map carries into the pending object. When nothing is required
-- the template stands unchanged here; the derive merge then fills
-- omitted rows from the sources (per section 6.43). Scoped to the five
-- byte-operation mechanisms only: no other derivation family
-- consults this helper.
--
-- History attributes never stamp here: only the protection pair
-- inherits (history derives in the composed derive merge).
-- Templates carrying history refuse inconsistent at the template
-- check, and reads report the effective view.
resolveByteOpsProtection
  :: ByteOpsProtection -> Map AttributeType AttributeValue
  -> Either KeyDeny (Map AttributeType AttributeValue)
resolveByteOpsProtection req attrs
  | bopSensitive req
  , Map.lookup AttrSensitive attrs == Just (ValBool False) =
      Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
        "byte-op derive cannot clear the inherited sensitive flag")
  | bopUnextractable req
  , Map.lookup AttrExtractable attrs == Just (ValBool True) =
      Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
        "byte-op derive cannot set extractable on an inherited unextractable key")
  | otherwise = Right (stamp AttrExtractable (ValBool False) (bopUnextractable req)
      (stamp AttrSensitive (ValBool True) (bopSensitive req) attrs))
  where
    stamp t v True m = Map.insert t v m
    stamp _ _ False m = m

-- | Read the usage policy off a key object: the permitted operations
-- plus the always-authenticate mark. 'Nothing' when the object
-- carries no key attributes at all (a legacy object), in
-- which case callers fall back to the caller-derived 'KeyPolicy'.
-- Absent flags read as false, per the PKCS#11 defaults.
policyFromObject :: ObjectState -> Maybe ([Operation], Bool)
policyFromObject ost
  | not (any (`Map.member` osAttrs ost) keyAttrs) = Nothing
  | otherwise = Just (permits, flag AttrAlwaysAuthenticate)
  where
    keyAttrs =
      [ AttrKeyType
      , AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify
      , AttrSignRecover, AttrVerifyRecover
      , AttrWrap, AttrUnwrap, AttrDerive
      , AttrEncapsulate, AttrDecapsulate
      , AttrAlwaysAuthenticate
      ]
    flag t = Map.lookup t (osAttrs ost) == Just (ValBool True)
    permits =
      [ op
      | (t, op) <-
          [ (AttrEncrypt, OpEncrypt)
          , (AttrDecrypt, OpDecrypt)
          , (AttrSign, OpSign)
          , (AttrVerify, OpVerify)
          , (AttrSignRecover, OpSignRecover)
          , (AttrVerifyRecover, OpVerifyRecover)
          , (AttrWrap, OpWrap)
          , (AttrUnwrap, OpUnwrap)
          , (AttrDerive, OpDerive)
          , (AttrEncapsulate, OpEncapsulate)
          , (AttrDecapsulate, OpDecapsulate)
          ]
      , flag t
      ]

-- | Key-type compatibility for one @(mechanism, operation, key)@:
-- the matrix ('Haskoki.Registry.KeyMatrix.matrixKeyTypes') permits
-- the key's @CKA_KEY_TYPE@, the pair sits outside the reviewed
-- matrix, or the key carries no key type at all (the legacy seam:
-- untyped objects skip the matrix, mirroring the 'policyFromObject'
-- fallback to the caller-derived policy). 'False' only when a
-- present type contradicts a reviewed row.
keyTypeCompatible :: MechanismId -> Operation -> ObjectState -> Bool
keyTypeCompatible mech op ost = case matrixKeyTypes mech op of
  Nothing -> True
  Just tys -> case Map.lookup AttrKeyType (osAttrs ost) of
    Just (ValULong k) -> k `elem` tys
    _ -> True

-- | Class/type coherence for one @(mechanism, operation, key)@ on a
-- reviewed matrix row: an asymmetric key type lives on a
-- public\/private object and a secret key type on a secret object
-- (a secret-class object for an asymmetric mechanism is
-- incoherent, and vice versa). Pairs outside the reviewed matrix,
-- objects without a key class, and objects without a key type
-- skip the check (the same legacy seam as 'keyTypeCompatible'):
-- 'False' only when a present class and a present type contradict
-- each other on a reviewed row.
keyClassCompatible :: MechanismId -> Operation -> ObjectState -> Bool
keyClassCompatible mech op ost = case matrixKeyTypes mech op of
  Nothing -> True
  Just _ -> case (Map.lookup AttrClass (osAttrs ost), Map.lookup AttrKeyType (osAttrs ost)) of
    (Just (ValULong c), Just (ValULong k))
      | isSecretClass c -> not (isAsymmetricKeyType k)
      | c == ckoPublicKey || c == ckoPrivateKey -> isAsymmetricKeyType k
      | otherwise -> True
    _ -> True

-- | Key-role compatibility for the raw PKCS#1 v1.5 cipher route
-- only: RSA PKCS encryption takes a public key and decryption
-- takes a private key (PKCS#11 assigns the operation to the key
-- half), so a role-swapped init is incoherent even when the usage
-- flags would permit it (the sign-key case: a private key with a
-- generation-time default-true @CKA_ENCRYPT@). 'False' only on
-- the (@CKM_RSA_PKCS@, encrypt\/decrypt) route when a present
-- class and a present asymmetric key type contradict the role;
-- every other mechanism (including the dual-function X.509 row),
-- every other operation (sign\/verify\/wrap\/unwrap keep their
-- own checks), and class- or type-less objects (the
-- 'keyClassCompatible' legacy seam) pass.
rsaPkcsKeyRoleOk :: MechanismId -> Operation -> ObjectState -> Bool
rsaPkcsKeyRoleOk mech op ost
  | mech /= rsaPkcsMech = True
  | otherwise = case (op, Map.lookup AttrClass (osAttrs ost), Map.lookup AttrKeyType (osAttrs ost)) of
      (OpEncrypt, Just (ValULong c), Just (ValULong k))
        | isAsymmetricKeyType k -> c == ckoPublicKey
      (OpDecrypt, Just (ValULong c), Just (ValULong k))
        | isAsymmetricKeyType k -> c == ckoPrivateKey
      _ -> True

-- | Allowed-mechanism compatibility for a @(mechanism, key)@: keys
-- without @CKA_ALLOWED_MECHANISMS@ serve every mechanism; keys
-- carrying it serve exactly the listed ids. The stored value is a
-- packed little-endian @CK_MECHANISM_TYPE@ array (the frame wire
-- order); a misaligned value or a wrong shape fails closed (serves
-- nothing), since a list the token cannot parse must not grant.
mechAllowed :: MechanismId -> ObjectState -> Bool
mechAllowed (MechanismId m) ost = case Map.lookup AttrAllowedMechanisms (osAttrs ost) of
  Nothing -> True
  Just (ValBytes bs)
    | BS.length bs `mod` 8 /= 0 -> False
    | otherwise -> m `elem` decodeIds bs
  Just _ -> False
  where
    decodeIds :: ByteString -> [Word64]
    decodeIds rest = case takeW64le rest of
      Nothing -> []
      Just (w, t) -> w : decodeIds t

-- | A key-management denial as a plan outcome: no outputs, no delta.
rejectOf :: KeyDeny -> PlanResult
rejectOf deny = Reject (refusal (kdCode deny) [kdReason deny])

-- | Plan work whose output has a known length: a size query and a short
-- buffer answer the length and run nothing, so they make no key.
withOutputOf :: String -> Int -> OutputIntent -> KeyPlan -> KeyPlan
withOutputOf name len intent plan = case fitOf len intent of
  FitWhole -> plan
  FitQuery -> KeyImmediate (Immediate (success [] [name ++ " length query"])
    { pcOutputs = [lenOut]
    })
  FitShort -> KeyImmediate (Reject (refusal CKR_BUFFER_TOO_SMALL [name ++ " does not fit: short buffer"])
    { rejOutputs = [lenOut]
    })
  where
    lenOut = NativeOutput (RegionBytes name intent) (encodeValue (ValULong (fromIntegral len)))

-- | An internal malfunction: malformed driver answers and
-- publication-arity violations. Zero objects, always.
internal :: String -> PlanResult
internal why = Reject (refusal CKR_GENERAL_ERROR ["internal: " ++ why])

-- | Read stored key material back for the driver resolver. The seal
-- does not apply here: it governs the attribute read path, while
-- crypto use of sealed keys is legal.
keyBytesOf :: ObjectState -> Maybe ByteString
keyBytesOf ost = case Map.lookup AttrValue (osAttrs ost) of
  Just (ValBytes bs) -> Just bs
  _ -> Nothing

-- | Key types that no listed mechanism uses, so none generates
-- them. Objects of these types still create, read and derive, with
-- the lengths that 0.8 generated.
retiredKeyLens :: [(Word64, KeygenLens)]
retiredKeyLens =
  [ (ckkCdmf, KeygenFixed 8)
  , (ckkSkipjack, KeygenFixed 12)
  , (ckkBaton, KeygenFixed 40)
  , (ckkJuniper, KeygenFixed 40)
  , (ckkGost28147, KeygenFixed 32)
  , (ckkSalsa20, KeygenFixed 32)
  , (ckkTwofish, KeygenOneOf Nothing [16, 24, 32])
  , (ckkRc5, KeygenRange 1 255)
  , (ckkSha512THmac, KeygenRange 1 1024)
  ]
