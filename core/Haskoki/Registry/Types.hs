{- | Shared mechanism vocabulary types.

'MechanismId', 'MechanismName' and 'ParameterCodec' live here --
below both 'Haskoki.Registry' and the 'Haskoki.Recipe.*' shape-group
recipes -- so recipes can own their group's canonical codec without
an import cycle (recipes need the codec TYPE; the registry consumes
recipe codecs). Descriptor-domain types ('Family', 'Operation',
'KeySizeUnit', 'SourceRef', 'RoutePolicy', 'Descriptor') live here too,
so the curated tables in 'Haskoki.Registry.Tables' can construct
descriptors without importing the registry shell (which would be a
cycle). 'Haskoki.Registry' re-exports this module, so all existing
imports keep working.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Registry.Types
  ( MechanismId (..)
  , MechanismName
  , ParameterCodec (..)
  , Family (..)
  , familyName
  , Operation (..)
  , operationName
  , KeySizeUnit (..)
  , keyUnitName
  , SourceRef (..)
  , RoutePolicy (..)
  , Descriptor (..)
  ) where

import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoki.Types (Pkcs11Version (..))

-- | Numeric mechanism identifier (@CKM_*@ value).
newtype MechanismId = MechanismId { unMechanismId :: Word64 }
  deriving (Eq, Ord, Show)

-- | Canonical or alias mechanism name (@CKM_*@ symbol).
type MechanismName = Text

-- | Named, versioned parameter codec for a mechanism's @pParameter@.
data ParameterCodec = ParameterCodec
  { codecName :: !Text
  , codecVersion :: !Word32
  } deriving (Eq, Show)

-- | Behavioral family. Family dispatch never overrides a mechanism's
-- own permitted operations. Recipes extend the original set with the
-- name-shape families from @scripts/generate-mechanisms.py@: family is
-- a catalog grouping hint for recipe planning, never a behavior claim.
data Family
  = FamilyDigest
  | FamilyMac
  | FamilyCipher
  | FamilyAead
  | FamilyRsa
  | FamilyEc
  | FamilyDsa
  | FamilyKeyGen
  | FamilyKeyPair
  | FamilyDerive
  | FamilyWrap
  | FamilyKem
  | FamilyOtp
  | FamilyStateful
  | FamilyPqc
  | FamilySpecial
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Canonical family label, shared with @spec/mechanisms.json@.
familyName :: Family -> Text
familyName f = case f of
  FamilyDigest -> "digest"
  FamilyMac -> "mac"
  FamilyCipher -> "cipher"
  FamilyAead -> "aead"
  FamilyRsa -> "rsa"
  FamilyEc -> "ec"
  FamilyDsa -> "dsa"
  FamilyKeyGen -> "keygen"
  FamilyKeyPair -> "keypair"
  FamilyDerive -> "derive"
  FamilyWrap -> "wrap"
  FamilyKem -> "kem"
  FamilyOtp -> "otp"
  FamilyStateful -> "stateful"
  FamilyPqc -> "pqc"
  FamilySpecial -> "special"

-- | PKCS#11 operations a route may permit. Labels match the
-- @spec/mechanisms.json@ route vocabulary.
data Operation
  = OpDigest
  | OpSign
  | OpVerify
  | OpSignRecover
  | OpVerifyRecover
  | OpEncrypt
  | OpDecrypt
  | OpGenerateKey
  | OpGenerateKeyPair
  | OpDerive
  | OpWrap
  | OpUnwrap
  | OpEncapsulate
  | OpDecapsulate
  | OpMessageEncrypt
  | OpMessageDecrypt
  | OpMessageSign
  | OpMessageVerify
  | OpAuthWrap
  | OpAuthUnwrap
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Canonical operation label.
operationName :: Operation -> Text
operationName op = case op of
  OpDigest -> "digest"
  OpSign -> "sign"
  OpVerify -> "verify"
  OpSignRecover -> "sign-recover"
  OpVerifyRecover -> "verify-recover"
  OpEncrypt -> "encrypt"
  OpDecrypt -> "decrypt"
  OpGenerateKey -> "generate-key"
  OpGenerateKeyPair -> "generate-key-pair"
  OpDerive -> "derive"
  OpWrap -> "wrap"
  OpUnwrap -> "unwrap"
  OpEncapsulate -> "encapsulate"
  OpDecapsulate -> "decapsulate"
  OpMessageEncrypt -> "message-encrypt"
  OpMessageDecrypt -> "message-decrypt"
  OpMessageSign -> "message-sign"
  OpMessageVerify -> "message-verify"
  OpAuthWrap -> "authenticated-wrap"
  OpAuthUnwrap -> "authenticated-unwrap"

-- | Key-size unit for mechanism info. Units are mechanism-specific;
-- there is no universal default.
data KeySizeUnit
  = KeyBits
  | KeyBytes
  | NotApplicable
  | MechanismSpecific
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Canonical unit label, shared with @spec/mechanisms.json@.
keyUnitName :: KeySizeUnit -> Text
keyUnitName u = case u of
  KeyBits -> "bits"
  KeyBytes -> "bytes"
  NotApplicable -> "not-applicable"
  MechanismSpecific -> "mechanism-specific"

-- | A source backing a route: a byte-locked source id from
-- @spec/sources.lock.json@ plus the exact section or definition.
data SourceRef = SourceRef
  { srcId :: !Text
  , srcSection :: !Text
  } deriving (Eq, Show)

-- | One permitted operation with its source backing and acceptance
-- evidence. A route without source refs is not source-backed and is
-- rejected at registration.
data RoutePolicy = RoutePolicy
  { routeOperation :: !Operation
  , routeSources :: ![SourceRef]
  , routeAcceptance :: ![Text]
  } deriving (Eq, Show)

-- | A mechanism descriptor. The codec is 'Maybe' so that registration
-- can reject descriptors with no codec ('MissingCodec') instead of
-- trusting partial rows.
data Descriptor = Descriptor
  { descId :: !MechanismId
  , descCanonical :: !MechanismName
  , descAliases :: ![MechanismName]
  , descBaseline :: ![Pkcs11Version]
  , descFamily :: !Family
  , descCodec :: !(Maybe ParameterCodec)
  , descRoutes :: ![RoutePolicy]
  , descKeyUnit :: !KeySizeUnit
  , descMinKey :: !Word64
  , descMaxKey :: !Word64
  } deriving (Eq, Show)
