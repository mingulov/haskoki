{-# LANGUAGE OrPatterns #-}
{- | Planned-crypto currency between planners and drivers (pure).

'CryptoEffect' is one planned unit of crypto, 'CryptoResult' the
driver's answer, 'CryptoError' the typed failure. Split from
'Haskoki.Operation': 'Haskoki.Outcome' carries effects on
'EffectCrypto', and importing the whole planner there would cycle
(@Object -> Outcome -> Operation -> Object@). This leaf imports only
'Haskoki.Operation.State' and 'Haskoki.Registry'; 'Haskoki.Operation'
re-exports it, so existing importers are unaffected.

The denial vocabulary ('StepDeny', 'DenyDetail') and the single edge
interpreter ('TypedError', 'interpretError') live here too:
every planner submodule and the key manager import this leaf, so the
funnel has no import cycle.
-}
module Haskoki.Operation.Effect
  ( CryptoError (..)
  , CryptoCause (..)
  , keptCause
  , functionCName
  , cryptoCode
  , CryptoEffect (..)
  , CryptoResult (..)
  , DenyDetail (..)
  , StepDeny (..)
  , mkDeny
  , prettyDeny
  , sdReason
  , TypedError (..)
  , engineErrorCode
  , interpretError
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS

import Haskoki.Operation.State (CipherDir (..))
import Haskoki.Recipe.Ike (IkeKind (..), ikeRecipeFor, ikKind)
import Haskoki.Registry (MechanismId)
import Haskoki.Request (FunctionId (..))
import Haskoki.Types
  ( EngineResourceId
  , ObjectId
  , ReturnCode (..)
  , redactShown
  )

-- | Why the engine refused or failed, from the backend up to the return
-- code ('interpretError'). The first text names the operation.
data CryptoError
  = CryptoFailed !String
    -- ^ The driver's own refusal, with no better category.
  | CryptoUnsupported !String !String
    -- ^ The backend does not offer it. Never tried again another way.
  | CryptoBadParam !String !String
  | CryptoBadKey !String !String
  | CryptoMechParamInvalid !String !String
    -- ^ Parameters that only the backend can check, such as an ECDH peer
    -- point that is not on the curve.
  | CryptoAuthFailed !String
    -- ^ A signature or a tag that does not match.
  | CryptoSigLenRange !String
    -- ^ The length alone shows that the signature is wrong.
  | CryptoInvalidState !String !String
  | CryptoNative !String !Int !String
    -- ^ The native call failed with this code.
  | CryptoNoMemory !String
    -- ^ An allocation of the native code failed.
  | CryptoResourceGone !String !EngineResourceId
  deriving (Eq, Show)

-- | Return code for a reported crypto failure: the crypto leg of
-- the single edge interpreter ('interpretError'). The 'FunctionId'
-- selects the per-function error cell; behavior differs only
-- where the revised code table says so.
cryptoCode :: FunctionId -> CryptoError -> ReturnCode
cryptoCode _fid e = interpretError _fid (TyCrypto e)

-- | Typed denial detail: the matchable category behind a
-- denial, carrying the diagnostic message. Every producer classifies
-- by its pinned return code ('mkDeny'); the edge matches the
-- constructor instead of parsing English text.
data DenyDetail
  = DenyUnknownMechanism !String
  | DenyBadParams !String
  | DenyKeyBinding !String
  | DenyAuthState !String
  | DenyOpState !String
  | DenyRange !String
  | DenyGeneral !String
  deriving (Eq, Show)

-- | Build a denial: the pinned code plus the category it names. The
-- code is the producer's unchanged choice (see
-- tests/fixtures/error-code-snapshot.txt); the category is a pure
-- function of that code.
mkDeny :: ReturnCode -> String -> StepDeny
mkDeny code why = StepDeny code (detailFor code why)

-- | The single code->category table. Total: codes no producer denies
-- with (including 'CKR_OK') classify as 'DenyGeneral'.
detailFor :: ReturnCode -> String -> DenyDetail
detailFor code why = case code of
  CKR_MECHANISM_INVALID -> DenyUnknownMechanism why
  CKR_MECHANISM_PARAM_INVALID -> DenyBadParams why
  CKR_ARGUMENTS_BAD -> DenyBadParams why
  CKR_TEMPLATE_INCOMPLETE -> DenyBadParams why
  CKR_TEMPLATE_INCONSISTENT -> DenyBadParams why
  CKR_ATTRIBUTE_SENSITIVE -> DenyBadParams why
  CKR_ATTRIBUTE_TYPE_INVALID -> DenyBadParams why
  CKR_ATTRIBUTE_READ_ONLY -> DenyBadParams why
  CKR_ATTRIBUTE_VALUE_INVALID -> DenyBadParams why
  CKR_ACTION_PROHIBITED -> DenyKeyBinding why
  CKR_OBJECT_HANDLE_INVALID -> DenyBadParams why
  CKR_KEY_HANDLE_INVALID -> DenyBadParams why
  CKR_WRAPPING_KEY_HANDLE_INVALID -> DenyBadParams why
  CKR_UNWRAPPING_KEY_HANDLE_INVALID -> DenyBadParams why
  CKR_KEY_FUNCTION_NOT_PERMITTED -> DenyKeyBinding why
  CKR_KEY_UNEXTRACTABLE -> DenyKeyBinding why
  CKR_KEY_NOT_WRAPPABLE -> DenyKeyBinding why
  CKR_KEY_TYPE_INCONSISTENT -> DenyKeyBinding why
  CKR_KEY_INDIGESTIBLE -> DenyKeyBinding why
  CKR_WRAPPING_KEY_TYPE_INCONSISTENT -> DenyKeyBinding why
  CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT -> DenyKeyBinding why
  CKR_CURVE_NOT_SUPPORTED -> DenyKeyBinding why
  CKR_USER_NOT_LOGGED_IN -> DenyAuthState why
  CKR_USER_ALREADY_LOGGED_IN -> DenyAuthState why
  CKR_USER_ANOTHER_ALREADY_LOGGED_IN -> DenyAuthState why
  CKR_PIN_INCORRECT -> DenyAuthState why
  CKR_PIN_LOCKED -> DenyAuthState why
  CKR_SIGNATURE_INVALID -> DenyAuthState why
  CKR_ENCRYPTED_DATA_INVALID -> DenyAuthState why
  CKR_OPERATION_ACTIVE -> DenyOpState why
  CKR_OPERATION_NOT_INITIALIZED -> DenyOpState why
  CKR_SESSION_HANDLE_INVALID -> DenyOpState why
  CKR_SESSION_COUNT -> DenyOpState why
  CKR_SESSION_READ_ONLY_EXISTS -> DenyOpState why
  CKR_SESSION_READ_WRITE_SO_EXISTS -> DenyOpState why
  CKR_SESSION_READ_ONLY -> DenyOpState why
  CKR_TOKEN_WRITE_PROTECTED -> DenyOpState why
  CKR_TOKEN_NOT_PRESENT -> DenyOpState why
  CKR_CRYPTOKI_NOT_INITIALIZED -> DenyOpState why
  CKR_CRYPTOKI_ALREADY_INITIALIZED -> DenyOpState why
  CKR_STATE_UNSAVEABLE -> DenyOpState why
  CKR_SAVED_STATE_INVALID -> DenyOpState why
  CKR_KEY_SIZE_RANGE -> DenyRange why
  CKR_DATA_LEN_RANGE -> DenyRange why
  CKR_SIGNATURE_LEN_RANGE -> DenyRange why
  CKR_ENCRYPTED_DATA_LEN_RANGE -> DenyRange why
  CKR_BUFFER_TOO_SMALL -> DenyRange why
  _ -> DenyGeneral why

-- | Render a typed denial at the boundary. The single renderer:
-- every denial message in reasons text comes from here, and the
-- payload is the producer's unchanged text.
prettyDeny :: DenyDetail -> String
prettyDeny detail = case detail of
  DenyUnknownMechanism m -> m
  DenyBadParams m -> m
  DenyKeyBinding m -> m
  DenyAuthState m -> m
  DenyOpState m -> m
  DenyRange m -> m
  DenyGeneral m -> m

-- | Why a data call was denied: the pinned code plus the typed
-- detail. Render with 'prettyDeny' ('sdReason') at the boundary.
data StepDeny = StepDeny
  { sdCode :: !ReturnCode
  , sdDetail :: !DenyDetail
  } deriving (Eq, Show)

-- | The rendered denial reason: the boundary rendering of the typed
-- detail. Kept so rejection paths keep their exact text.
sdReason :: StepDeny -> String
sdReason = prettyDeny . sdDetail

-- | The unified typed error: every failure the core reports
-- reaches the edge as one of these and is interpreted exactly once.
data TypedError
  = TyDeny !StepDeny
  | TyCrypto !CryptoError
  deriving (Eq, Show)

-- | The single total 'CryptoError' interpreter: the ONLY production
-- mapping from crypto failures to return codes. Denials keep their
-- pinned code by identity ('TyDeny' projects 'sdCode'), including
-- the closings that bypass textually ('rejectDeny', 'rejectOf',
-- 'rejCode'/'StepOutcome' literals - semantic identity by review);
-- crypto failures map here: unsupported stays
-- mechanism-invalid (never a silent substitution); a bytes-shaped
-- authentication failure (rejected KEM ciphertext or wrap tag) is
-- encrypted-data-invalid; a signature disproved by length alone
-- is signature-len-range; bad key, bad param and resource-gone
-- resolve per function ('badKeyCode', 'badParamCode',
-- 'resourceGoneCode'); unclassified driver, invalid-state and
-- native failures keep the general collapse deliberately (see
-- docs/dev/adr/ADR-20.md - the typed failure reaches the trace
-- sink). Verify-shaped calls report authentication as
-- a verdict ('GotValid False'), never through an error. Every crypto-to-code leg
-- routes through here (pinned by the funnel test). Per-function
-- rows are pinned in tests/fixtures/code-snapshot.txt.
-- | A kept-general-error cause: the function whose cell served
-- 'CKR_GENERAL_ERROR' for a deliberately unclassified typed
-- failure. Publishers emit it to the trace sink; 'Nothing'
-- (the common case) emits nothing.
data CryptoCause = CryptoCause
  { ccFunction :: !FunctionId
  , ccError :: !CryptoError
  } deriving (Eq, Show)

-- | The trace cause for a finished crypto result, if the served
-- code keeps a deliberately unclassified failure general: the
-- unclassified driver, invalid-state and native legs. Distinct
-- cells carry no cause (their code already identifies the
-- failure), and neither does any non-error result. The served
-- code gates the cause: if a kept leg ever maps distinctly,
-- its cause stops without a code change here.
keptCause :: FunctionId -> CryptoResult -> ReturnCode -> Maybe CryptoCause
keptCause fid res code
  | code /= CKR_GENERAL_ERROR = Nothing
  | otherwise = case res of
      GotCryptoError e -> case e of
        CryptoFailed _ -> Just (CryptoCause fid e)
        CryptoInvalidState _ _ -> Just (CryptoCause fid e)
        CryptoNative {} -> Just (CryptoCause fid e)
        _ -> Nothing
      _ -> Nothing

-- | The PKCS#11 C entry name for a function identity, for trace
-- rows ('F_SignFinal' -> \"C_SignFinal\"). Every identity mirrors
-- its C entry one-to-one. Names the EXECUTING leg: decomposed
-- calls ('C_DigestKey', the combined updates) trace under their
-- component identities.
functionCName :: FunctionId -> String
functionCName fid = case show fid of
  'F' : '_' : rest -> "C_" ++ rest
  other -> other

-- | The code of an engine error in a call that has no codes of its own,
-- such as random data or the check of a new key.
engineErrorCode :: CryptoError -> ReturnCode
engineErrorCode = interpretError F_GetInfo . TyCrypto

interpretError :: FunctionId -> TypedError -> ReturnCode
interpretError fid terr = case terr of
  TyDeny d -> sdCode d
  TyCrypto e -> case e of
    CryptoFailed _ -> CKR_GENERAL_ERROR
    CryptoUnsupported _ _ -> CKR_MECHANISM_INVALID
    CryptoBadParam _ _ -> badParamCode (failureCodes fid)
    CryptoBadKey _ _ -> badKeyCode (failureCodes fid)
    CryptoMechParamInvalid _ _ -> CKR_MECHANISM_PARAM_INVALID
    CryptoAuthFailed _ -> authFailedCode fid
    CryptoSigLenRange _ -> CKR_SIGNATURE_LEN_RANGE
    CryptoInvalidState _ _ -> CKR_GENERAL_ERROR
    CryptoNative {} -> CKR_GENERAL_ERROR
    CryptoNoMemory _ -> CKR_HOST_MEMORY
    CryptoResourceGone _ _ -> resourceGoneCode (failureCodes fid)

-- | Failed-authentication cell: unwrap legs name the wrapped key,
-- encrypt and sign legs the data (raw RSA input that is not below the
-- modulus), everything else the ciphertext.
authFailedCode :: FunctionId -> ReturnCode
authFailedCode fid = case fid of
  F_UnwrapKey -> CKR_WRAPPED_KEY_INVALID
  F_UnwrapKeyAuthenticated -> CKR_WRAPPED_KEY_INVALID
  _ | fid `elem` [ F_Encrypt, F_EncryptFinal, F_Sign, F_SignFinal, F_SignRecover
                 , F_EncryptMessage, F_SignMessage ] -> CKR_DATA_INVALID
  _ -> CKR_ENCRYPTED_DATA_INVALID

-- | The answers of a function when the engine refuses the key, refuses the
-- input or has lost a resource. The standard lists different codes for
-- each function (5.8 to 5.18). A function that starts no engine work, or
-- whose list has no better code, answers @CKR_GENERAL_ERROR@. So do the
-- dual functions: each part fails under its own name.
data FailureCodes = FailureCodes
  { badKeyCode, badParamCode, resourceGoneCode :: !ReturnCode }

failureCodes :: FunctionId -> FailureCodes
failureCodes fid = case fid of
  (F_Sign; F_SignFinal; F_SignRecover
    ; F_Verify; F_VerifyFinal; F_VerifySignature; F_VerifySignatureFinal
    ; F_Encrypt; F_EncryptUpdate; F_EncryptFinal
    ; F_EncryptMessage; F_EncryptMessageNext; F_SignMessage; F_SignMessageNext
    ; F_VerifyMessage; F_VerifyMessageNext) ->
      FailureCodes CKR_FUNCTION_FAILED CKR_DATA_LEN_RANGE CKR_DEVICE_ERROR
  (F_Decrypt; F_DecryptUpdate; F_DecryptFinal; F_DecryptMessage; F_DecryptMessageNext) ->
      FailureCodes CKR_FUNCTION_FAILED CKR_ENCRYPTED_DATA_LEN_RANGE CKR_DEVICE_ERROR
  F_VerifyRecover ->
      FailureCodes CKR_FUNCTION_FAILED CKR_SIGNATURE_LEN_RANGE CKR_DEVICE_ERROR
  (F_SignUpdate; F_VerifyUpdate; F_VerifySignatureUpdate) ->
      FailureCodes CKR_FUNCTION_FAILED CKR_GENERAL_ERROR CKR_GENERAL_ERROR
  (F_DigestUpdate; F_DigestFinal) ->
      FailureCodes CKR_GENERAL_ERROR CKR_GENERAL_ERROR CKR_DEVICE_ERROR
  F_GenerateKey ->
      FailureCodes CKR_ATTRIBUTE_VALUE_INVALID CKR_ATTRIBUTE_VALUE_INVALID CKR_GENERAL_ERROR
  F_GenerateKeyPair ->
      FailureCodes CKR_DOMAIN_PARAMS_INVALID CKR_ATTRIBUTE_VALUE_INVALID CKR_GENERAL_ERROR
  F_DeriveKey ->
      FailureCodes CKR_KEY_TYPE_INCONSISTENT CKR_GENERAL_ERROR CKR_DEVICE_ERROR
  (F_WrapKey; F_WrapKeyAuthenticated) ->
      FailureCodes CKR_FUNCTION_FAILED CKR_KEY_SIZE_RANGE CKR_DEVICE_ERROR
  (F_UnwrapKey; F_UnwrapKeyAuthenticated; F_DecapsulateKey) ->
      FailureCodes CKR_FUNCTION_FAILED CKR_WRAPPED_KEY_LEN_RANGE CKR_DEVICE_ERROR
  F_EncapsulateKey ->
      FailureCodes CKR_FUNCTION_FAILED CKR_GENERAL_ERROR CKR_DEVICE_ERROR
  _ -> FailureCodes CKR_GENERAL_ERROR CKR_GENERAL_ERROR CKR_GENERAL_ERROR

-- | One planned unit of crypto: the family, mechanism, bound key
-- object, opaque parameters, and the full input the driver executes
-- over. Buffered updates plan no effects; finals and one-shots plan
-- exactly one. Key-management planners likewise plan exactly
-- one effect per call; their finishers publish the pending key
-- objects. Digest multipart streams instead: the init
-- allocates a backend context ('FxDigestInit'), each update feeds
-- it ('FxDigestFeed'), and the final consumes it ('FxDigestConsume').
-- HMAC sign/verify multipart streams the same way, except the stream
-- starts lazily at the first update ('FxHmacStart' combines
-- allocation with the first feed and answers the resource id):
-- later updates feed it ('FxHmacFeed'), and the final consumes it
-- ('FxHmacSign' answers the tag bytes, 'FxHmacVerify' the verdict).
data CryptoEffect
  = FxDigest
      { fxMech :: !MechanismId
      , fxInput :: !ByteString
      }
  | FxDigestInit
      { fxMech :: !MechanismId
      }
  | FxDigestFeed
      { fxResource :: !EngineResourceId
      , fxInput :: !ByteString
      }
  | FxDigestConsume
      { fxResource :: !EngineResourceId
      }
  | FxHmacStart
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxHmacFeed
      { fxResource :: !EngineResourceId
      , fxInput :: !ByteString
      }
  | FxHmacSign
      { fxResource :: !EngineResourceId
      }
  | FxHmacVerify
      { fxResource :: !EngineResourceId
      , fxSig :: !ByteString
      }
  | FxCipher
      { fxDir :: !CipherDir
      , fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxSign
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxVerify
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      , fxSig :: !ByteString
      }
  | FxSignRecover
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      , fxTagLen :: !Int
      }
  | FxVerifyRecover
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxSig :: !ByteString
      , fxTagLen :: !Int
      }
  | FxMessageCipher
      { fxDir :: !CipherDir
      , fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxAad :: !ByteString
      , fxInput :: !ByteString
      }
  | FxMessageSign
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxMessageVerify
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      , fxSig :: !ByteString
      }
  | FxGenerateKey
      { fxMech :: !MechanismId
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxWrap
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxUnwrap
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxAuthWrap
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxAuthUnwrap
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxDerive
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      -- | The aux input key for two-key derives (the IKE
      -- keygxy/prevkey handle resolved by the planner);
      -- 'Nothing' on every single-key row.
      , fxKey2 :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      , fxLen :: !Int
      }
  | FxDeriveMulti
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      -- | The aux input keys for multi-key derives (the
      -- IKEv2 SK array resolved by the planner, in order);
      -- never empty on a planned effect.
      , fxKeys :: ![ObjectId]
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      , fxLen :: !Int
      }
  | FxMuGen
      { fxMech :: !MechanismId
      -- | The ML-DSA public key for the handle leg (resolved
      -- by the planner); 'Nothing' on the TR leg.
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxKemEncaps
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  | FxKemDecaps
      { fxMech :: !MechanismId
      , fxKey :: !(Maybe ObjectId)
      , fxParams :: !ByteString
      , fxInput :: !ByteString
      }
  deriving (Eq)

-- | 'Show' redacts exactly the key-material inputs: 'FxWrap'
-- and 'FxAuthWrap' carry padded target key material in
-- 'fxInput', and 'FxDerive' on IKEv1-PRF carries previous-key
-- material there, so those render kind and length only
-- ('redactShown'). Every other variant carries operation data
-- (plaintext, ciphertexts, signatures, parameters), which
-- renders normally: secrets are distinguished from ordinary
-- data, not blanket hidden. Explicit inspection
-- pattern-matches the exported
-- constructors (never 'Show').
instance Show CryptoEffect where
  show (FxDigest mech input) =
    showFx "FxDigest" [("fxMech", show mech), ("fxInput", show input)]
  show (FxDigestInit mech) =
    showFx "FxDigestInit" [("fxMech", show mech)]
  show (FxDigestFeed res input) =
    showFx "FxDigestFeed" [("fxResource", show res), ("fxInput", show input)]
  show (FxDigestConsume res) =
    showFx "FxDigestConsume" [("fxResource", show res)]
  show (FxHmacStart mech key params input) = showFx "FxHmacStart"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxHmacFeed res input) =
    showFx "FxHmacFeed" [("fxResource", show res), ("fxInput", show input)]
  show (FxHmacSign res) =
    showFx "FxHmacSign" [("fxResource", show res)]
  show (FxHmacVerify res sig) =
    showFx "FxHmacVerify" [("fxResource", show res), ("fxSig", show sig)]
  show (FxCipher dir mech key params input) = showFx "FxCipher"
    [ ("fxDir", show dir), ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxSign mech key params input) = showFx "FxSign"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxVerify mech key params input sig) = showFx "FxVerify"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    , ("fxSig", show sig)
    ]
  show (FxSignRecover mech key params input tagLen) = showFx "FxSignRecover"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    , ("fxTagLen", show tagLen)
    ]
  show (FxVerifyRecover mech key params sig tagLen) = showFx "FxVerifyRecover"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxSig", show sig)
    , ("fxTagLen", show tagLen)
    ]
  show (FxMessageCipher dir mech key params aad input) = showFx "FxMessageCipher"
    [ ("fxDir", show dir), ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxAad", show aad), ("fxInput", show input)
    ]
  show (FxMessageSign mech key params input) = showFx "FxMessageSign"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxMessageVerify mech key params input sig) = showFx "FxMessageVerify"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    , ("fxSig", show sig)
    ]
  show (FxGenerateKey mech params input) = showFx "FxGenerateKey"
    [ ("fxMech", show mech), ("fxParams", show params)
    , ("fxInput", show input)
    ]
  show (FxWrap mech key params input) = showFx "FxWrap"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params)
    , ("fxInput", redactShown "key" (BS.length input))
    ]
  show (FxUnwrap mech key params input) = showFx "FxUnwrap"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxAuthWrap mech key params input) = showFx "FxAuthWrap"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params)
    , ("fxInput", redactShown "key" (BS.length input))
    ]
  show (FxAuthUnwrap mech key params input) = showFx "FxAuthUnwrap"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxDerive mech key key2 params input len) = showFx "FxDerive"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxKey2", show key2)
    , ("fxParams", show params), ("fxInput", showDeriveInput mech input)
    , ("fxLen", show len)
    ]
  show (FxDeriveMulti mech key keys params input len) = showFx "FxDeriveMulti"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxKeys", show keys)
    , ("fxParams", show params), ("fxInput", show input)
    , ("fxLen", show len)
    ]
  show (FxMuGen mech key params input) = showFx "FxMuGen"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxKemEncaps mech key params input) = showFx "FxKemEncaps"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]
  show (FxKemDecaps mech key params input) = showFx "FxKemDecaps"
    [ ("fxMech", show mech), ("fxKey", show key)
    , ("fxParams", show params), ("fxInput", show input)
    ]

-- | IKEv1-PRF carries previous-key material in 'fxInput',
-- so that row renders kind and length only; every other
-- derive carries ordinary info strings, which render normally.
showDeriveInput :: MechanismId -> ByteString -> String
showDeriveInput mech input = case ikeRecipeFor mech of
  Just r | ikKind r == Ike1Prf -> redactShown "prevkey" (BS.length input)
  _ -> show input

-- | Record-style rendering for one effect variant.
showFx :: String -> [(String, String)] -> String
showFx name fields =
  name ++ " {" ++ join ", " [k ++ " = " ++ v | (k, v) <- fields] ++ "}"
  where
    join _ [] = ""
    join _ [x] = x
    join sep (x : xs) = x ++ sep ++ join sep xs

-- | The driver's answer to a planned effect: bytes (none for a step that
-- only feeds a stream), a verdict, a new backend resource or a failure. A
-- finisher that gets an answer of another kind fails its step.
data CryptoResult
  = GotBytes !ByteString
  | GotValid !Bool
  | GotResource !EngineResourceId
  | GotCryptoError !CryptoError
  deriving (Eq)

-- | 'Show' redacts answer bytes: 'GotBytes' carries fresh
-- key material on key-management answers (and operation outputs
-- elsewhere), and the value does not say which, so it renders its
-- kind and length only ('redactShown'). Verdicts, resources, unit
-- acknowledgments, and typed failures render normally. Explicit
-- inspection pattern-matches the exported constructors (never 'Show').
instance Show CryptoResult where
  show (GotBytes bs) = "GotBytes " ++ redactShown "bytes" (BS.length bs)
  show (GotValid b) = "GotValid " ++ show b
  show (GotResource r) = "GotResource " ++ show r
  show (GotCryptoError e) = "GotCryptoError " ++ show e
