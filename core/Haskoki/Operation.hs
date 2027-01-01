{- | Session operation slots and the classic-operation init policy (pure).

Per-session state ('SessionOps' and friends) lives in
'Haskoki.Operation.State' and is re-exported here, so the model can
host it without an import cycle.

Each session holds at most one active operation per 'SlotKind': a
digest/encrypt pair coexists, while a conflicting same-kind init is
rejected with 'CKR_OPERATION_ACTIVE'. Init consumes the
descriptor registry (source-backed operation routes), the engine
capability set, and the object rules (handle resolution plus
session visibility); key-usage permission and the
always-authenticate mark come from the key object wherever key
attributes exist ('policyFromObject'), with the caller-derived
'KeyPolicy' as the fallback for legacy objects (the remaining seam).

Crypto executes outside the pure core: planners emit 'CryptoEffect's
and drivers answer with 'CryptoResult's, so the model suites drive
the synthetic engine while the engine smoke suite answers the same
planned effects with the real engine backend. Final and one-shot bytes
are staged through the output planner ('planOneShot'): a short
buffer keeps the slot for 'retryStaged', any crypto failure or
verdict mismatch terminates it.

Context-specific authentication (the login machine) binds each
grant by uniqueness to the single eligible active marked
key/operation: admission requires exactly one
always-authenticate slot still awaiting its first data call
('hasSingleAuthPendingOp'), a second marked arrival - by init or by
snapshot restore - refuses while a grant is outstanding, and the
grant is consumed only at its
defined point - the first data call of the bound slot
('gateDataCall'). Calls on slots that are not pending run beside a
held grant without consuming it; a pending slot whose first
data call arrives grantless terminates, so a later grant finds
nothing to spend on (late). Cancelling the granted operation, or
terminating it before first use, invalidates the grant
('cancelDropsPendingAuth'), so a grant for one operation never
authorizes the next or another session.
-}
module Haskoki.Operation
  ( -- * Slots and states (see Haskoki.Operation.State)
    module Haskoki.Operation.State
    -- * Effect currency (see Haskoki.Operation.Effect)
  , module Haskoki.Operation.Effect
    -- * Init policy
  , KeyPolicy (..)
  , InitArgs (..)
  , OpEnv (..)
  , InitOutcome (..)
  , paramsServed
  , paramsFitKey
  , limitsOfKey
  , keySizeServed
  , initOperation
  , initMessageOperation
  , grantAdmitsPending
    -- * Data-call planning shared machinery
    -- ('StepDeny', 'DenyDetail', 'TypedError' and the interpreter
    -- live in Haskoki.Operation.Effect and are re-exported above)
  , StepOutcome (..)
  , denyOutcome
  , denyOutcomeR
  , DataGate (..)
  , gateDataCall
  , stageBytes
  , retryStaged
  , isUnframedCipher
  , isRsaPkcsCipherMech
  , isCtsMech
  , isAesStreamMech
  , isDesStreamMech
  , isAesWrapMech
  , isKwpMech
  , isKwPkcs7Mech
  , isXtsMech
  , isRc4Mech
    -- * Buffer bound for the per-kind lifecycles
  , maxBuffered
  , growBuffer
  , appendBuffered
  ) where

import Control.Applicative ((<|>))
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.ByteString (ByteString)
import Haskoki.ByteBuffer (ByteBuffer, appendBytes, bufferLength)
import Haskoki.Bytes (bitsOf)
import Data.Maybe (catMaybes, isJust, isNothing)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model (Model, ObjectState (..), SessionState (..), lookupObject)
import Haskoki.Object (isKeyClass, objectVisible, resolveHandle)
import Haskoki.Outcome (ResourceRelease)
import Haskoki.Operation.Effect
import Haskoki.Operation.KeyManagement (ckkMlDsa, ckoPrivateKey, ckoPublicKey, keyBytesOf, keyClassCompatible, keyTypeCompatible, mechAllowed, policyFromObject, rsaPkcsKeyRoleOk, rsaPkcsMech)
import Haskoki.Operation.State
import Haskoki.Output
  ( OutputPlan (..)
  , planOneShot
  )
import Haskoki.Recipe.Ccm (ccmParamsValid, ccmRecipeFor)
import Haskoki.Recipe.Cipher (BlockCipherRecipe (crName), cipherKeyLenValid, cipherParamsValid, cipherRecipeFor, ctsName, desStreamNames, kwPkcs7Name, kwpNames, rc4Name, streamNames, wrapNames, xtsName)
import Haskoki.Recipe.CbcMac (cbcmacCipher, cbcmacParamsValid, cbcmacRecipeFor)
import Haskoki.Recipe.Cmac (cmacCipher, cmacParamsValid, cmacRecipeFor)
import Haskoki.Recipe.Des3Mac (des3macCipher, des3macParamsValid, des3macRecipeFor)
import Haskoki.Recipe.Gmac (gmacParamsValid, gmacRecipeFor)
import Haskoki.Recipe.MessageAead (isMessageAead)
import Haskoki.Recipe.XcbcMac (xcbcKeyLen, xcbcParamsValid, xcbcRecipeFor)
import Haskoki.Recipe.Digest (digestParamsValid)
import Haskoki.Recipe.Ecdsa (ecdsaParamsValid, ecdsaRecipeFor)
import Haskoki.Recipe.Dsa (dsaParamsValid, dsaRecipeFor)
import Haskoki.Recipe.Eddsa (eddsaParamsFitKey, eddsaParamsValid, eddsaRecipeFor)
import Haskoki.Recipe.Gcm (gcmParamsValid, gcmRecipeFor)
import Haskoki.Recipe.Chacha20 (chachaKeyLen, chachaParamsValid, chachaRecipeFor)
import Haskoki.Recipe.Hmac (hmacParamsValid, hmacRecipeFor)
import Haskoki.Recipe.Kmac
  ( kmacKeyLenValid
  , kmacParamsKey
  , kmacParamsValid
  , kmacRecipeFor
  )
import Haskoki.Recipe.Ssl3
  ( Ssl3Kind (..)
  , Ssl3Recipe (..)
  , ssl3ParamsValid
  , ssl3RecipeFor
  )
import Haskoki.Recipe.PqcSign (pqcSignParamsValid, pqcSignRecipeFor)
import Haskoki.Recipe.MuGen (MuRecipe, decodeMuParams, muParamsValid, muRecipeFor)
import Haskoki.Recipe.Otp (hotpParamsValid, hotpRecipeFor)
import Haskoki.Recipe.RsaOaep (rsaOaepParamsValid, rsaOaepRecipeFor)
import Haskoki.Recipe.RsaPkcs1 (rsaPkcs1KeyFits, rsaPkcs1ParamsValid, rsaPkcs1RecipeFor)
import Haskoki.Recipe.Poly1305 (poly1305KeyLen, poly1305ParamsValid, poly1305RecipeFor)
import Haskoki.Recipe.RsaX509 (rsaX509ParamsValid, rsaX509RecipeFor)
import Haskoki.Recipe.RsaX931 (rsaX931ParamsValid, rsaX931RecipeFor)
import Haskoki.Recipe.RsaPss (rsaPssParamsValid, rsaPssRecipeFor, rsaPssSaltFits)
import Haskoki.Registry
  ( EngineCapabilities
  , MechanismId (..)
  , Operation (..)
  , Registry
  , lookupBehavior
  , routeOperation
  , descRoutes
  , supports
  )
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (OutputIntent (..))
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( Consumption (..)
  , ExternalHandle (..)
  , ObjectId
  , OpState (..)
  , ReturnCode (..)
  )

-- ---------------------------------------------------------------------------
-- Init policy
-- ---------------------------------------------------------------------------

-- | Caller-derived key policy for one init: the handle to resolve,
-- the operations this key may serve, and whether every use needs a
-- context-specific grant.
data KeyPolicy = KeyPolicy
  { kpHandle :: !ExternalHandle
  , kpPermits :: ![Operation]
  , kpAlwaysAuth :: !Bool
  } deriving (Eq, Show)

-- | Init arguments: operation, mechanism, opaque parameters, the key
-- policy for keyed ops, and the shape specs for cipher/recovery ops.
data InitArgs = InitArgs
  { iaOp :: !Operation
  , iaMech :: !MechanismId
  , iaParams :: !ByteString
  , iaKey :: !(Maybe KeyPolicy)
  , iaCipher :: !(Maybe CipherSpec)
  , iaRecover :: !(Maybe RecoverSpec)
  } deriving (Eq, Show)

-- | What init plans against: the descriptor registry, the engine
-- capability set, and the object model for handle resolution.
data OpEnv = OpEnv
  { oeRegistry :: !Registry
  , oeCaps :: !EngineCapabilities
  , oeModel :: !Model
  } deriving (Eq, Show)

-- | Init outcome: the return code plus diagnostic reasons. Init plans
-- no crypto, so there are no effects and no output plan. A rejection
-- carries the typed denial detail ('ioDeny'); success carries none.
data InitOutcome = InitOutcome
  { ioCode :: !ReturnCode
  , ioReasons :: ![String]
  , ioDeny :: !(Maybe DenyDetail)
  } deriving (Eq, Show)

-- | A validated init shape: plain, cipher, or recovery. Internal:
-- allocation only ever observes a shape that passed 'checkShape'.
data InitShape
  = ShapePlain
  | ShapeCipher !CipherSpec
  | ShapeRecover !RecoverSpec
  deriving (Eq, Show)

-- | Whether an operation is keyed. Only digest is unkeyed.
opKeyed :: Operation -> Bool
opKeyed OpDigest = False
opKeyed _ = True

-- | One validated init: the slot, the checked shape, the resolved
-- key object, and the auth marking. Internal: allocation only ever
-- observes validated inits.
data ValidInit = ValidInit
  { viKind :: !SlotKind
  , viShape :: !InitShape
  , viKey :: !(Maybe ObjectId)
  , viAuth :: !OpAuth
  } deriving (Eq, Show)

-- | Validate init arguments without allocating: operation-set
-- membership, source legality, engine capability, init shape, and
-- the key binding (resolution, visibility, usage permission, login
-- for always-authenticate keys). Shared by all inits.
validateInit :: OpEnv -> SessionState -> InitArgs -> Either StepDeny ValidInit
validateInit = validateInitWith checkMechParams

-- | 'validateInit' with the parameter rule of the caller.
validateInitWith
  :: (InitArgs -> Either StepDeny ())
  -> OpEnv -> SessionState -> InitArgs -> Either StepDeny ValidInit
validateInitWith checkParams env st args =
  case slotOf (iaOp args) of
    Nothing -> Left (mkDeny CKR_MECHANISM_INVALID "not a classic operation")
    Just kind -> case lookupBehavior (oeRegistry env) (iaMech args) of
      Nothing -> Left (mkDeny CKR_MECHANISM_INVALID "unknown mechanism")
      Just desc
        | iaOp args `notElem` map routeOperation (descRoutes desc) ->
            Left (mkDeny CKR_MECHANISM_INVALID
              "no source-backed route for this operation")
        | not (supports (oeCaps env) (iaMech args) (iaOp args)) ->
            Left (mkDeny CKR_MECHANISM_INVALID
              "engine lacks this (mechanism, operation)")
        | otherwise -> case checkShape args of
            Left deny -> Left deny
            Right shape -> case checkParams args of
              Left deny -> Left deny
              Right () -> case checkKeyBinding env st args of
                Left deny -> Left deny
                Right (mkey, auth) -> Right (ValidInit kind shape mkey auth)

-- | Cipher and recovery shapes are fixed at init; anything else
-- carrying a shape is malformed.
checkShape :: InitArgs -> Either StepDeny InitShape
checkShape args = case (cipherDirOf (iaOp args), iaCipher args) of
  (Just _, Nothing) ->
    Left (mkDeny CKR_ARGUMENTS_BAD "cipher operation requires a cipher spec")
  (Just _, Just spec)
    | not (validCipherSpec spec) ->
        Left (mkDeny CKR_ARGUMENTS_BAD (cipherSpecWhy spec))
    -- The planner's PKCS#7 framing must never cover an
    -- asymmetric operation (the block width is vestigial for RSA
    -- rows; the length bound lives in the backend).
    | csPad spec && isJust (rsaOaepRecipeFor (iaMech args)) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "asymmetric cipher operation takes no padding spec")
    | csPad spec && isJust (rsaX509RecipeFor (iaMech args)) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "asymmetric cipher operation takes no padding spec")
    | csPad spec && isRsaPkcsCipherMech (iaMech args) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "asymmetric cipher operation takes no padding spec")
    | csPad spec && isJust (gcmRecipeFor (iaMech args)) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "AEAD cipher operation takes no padding spec")
    | csPad spec && isJust (ccmRecipeFor (iaMech args)) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "AEAD cipher operation takes no padding spec")
    | csPad spec && isJust (chachaRecipeFor (iaMech args)) ->
        Left (mkDeny CKR_ARGUMENTS_BAD
          "ChaCha20 cipher operation takes no padding spec")
    | otherwise -> checkRecover args (ShapeCipher spec)
  (Nothing, Just _) ->
    Left (mkDeny CKR_ARGUMENTS_BAD "non-cipher operation takes no cipher spec")
  (Nothing, Nothing) -> checkRecover args ShapePlain

-- | The init complaint for an ill-formed cipher shape: the block
-- range first, then the PKCS#7 byte range for padded shapes.
cipherSpecWhy :: CipherSpec -> String
cipherSpecWhy spec
  | csBlock spec < 1 || csBlock spec > 1024 = "cipher block width out of range"
  | otherwise = "padded cipher block escapes the PKCS#7 byte range"

-- | The raw PKCS#1 v1.5 row: the only v1.5 mechanism that
-- serves cipher (the digest rows are signature-only). Single-part
-- only: one-shots plan one raw effect, multipart updates, finals,
-- and message begins refuse
-- 'CKR_MECHANISM_INVALID' (see 'Haskoki.Operation.Cipher' and
-- 'Haskoki.Operation.Message').
isRsaPkcsCipherMech :: MechanismId -> Bool
isRsaPkcsCipherMech m = m == rsaPkcsMech

-- | Asymmetric cipher rows skip block framing: an OAEP input is
-- length-bounded by the backend (@k-2*hLen-2@), an X.509 input by
-- the modulus width (@k@), a raw v1.5 input by @k-11@, never
-- block-aligned, and answers stage raw. 'checkShape' already
-- refuses padded specs for these rows; the planners and finishers
-- consult this so the vestigial cipher width never gates bytes.
isUnframedCipher :: MechanismId -> Bool
isUnframedCipher m = isJust (rsaOaepRecipeFor m) || isJust (rsaX509RecipeFor m) || isRsaPkcsCipherMech m || isJust (gcmRecipeFor m) || isJust (ccmRecipeFor m) || isJust (chachaRecipeFor m)

-- | Ciphertext-stealing rows: @CKM_AES_CTS@ keeps the 16-byte shape
-- but replaces block alignment with a length floor (input must
-- cover >= 1 block; output length equals input length) and never
-- streams multipart updates (the steal pair intertwines the last
-- two blocks, so only the final sees the whole buffer). The
-- planners consult this alongside 'isUnframedCipher'.
isCtsMech :: MechanismId -> Bool
isCtsMech m = case cipherRecipeFor m of
  Just r -> crName r == ctsName
  Nothing -> False

-- | Length-preserving AES stream rows (@CKM_AES_CFB128@,
-- @CKM_AES_CFB8@, @CKM_AES_CFB1@, @CKM_AES_OFB@): any input length
-- round-trips length-preserved, including empty. The planners
-- accept unaligned input for these rows, and updates give out every
-- byte ('Haskoki.Operation.Cipher.cipherUpdateSplit').
isAesStreamMech :: MechanismId -> Bool
isAesStreamMech m = case cipherRecipeFor m of
  Just r -> crName r `elem` streamNames
  Nothing -> False

-- | Length-preserving single-DES stream rows (@CKM_DES_CFB64@,
-- @CKM_DES_CFB8@, @CKM_DES_OFB64@): same contract as the AES
-- stream rows.
isDesStreamMech :: MechanismId -> Bool
isDesStreamMech m = case cipherRecipeFor m of
  Just r -> crName r `elem` desStreamNames
  Nothing -> False

-- | AES key-wrap rows (@CKM_AES_KEY_WRAP@, @CKM_AES_KEY_WRAP_PAD@,
-- @CKM_AES_KEY_WRAP_KWP@): one-shot integrity over the whole
-- buffer, so multipart updates never stream (only the final runs
-- the effect) and output expands by the wrap framing. KW takes
-- multiple-of-8 input >= 16 bytes; KWP takes any length >= 1
-- (see 'isKwpMech').
isAesWrapMech :: MechanismId -> Bool
isAesWrapMech m = case cipherRecipeFor m of
  Just r -> crName r `elem` wrapNames
  Nothing -> False

-- | The KWP rows (@CKM_AES_KEY_WRAP_KWP@ plus the PAD alias the
-- oracle equates with KWP): RFC 5649 padding accepts any input
-- length >= 1, unlike KW's multiple-of-8 floor.
isKwpMech :: MechanismId -> Bool
isKwpMech m = case cipherRecipeFor m of
  Just r -> crName r `elem` kwpNames
  Nothing -> False

-- | The KW-PKCS7 row (@CKM_AES_KEY_WRAP_PKCS7@): PKCS#7-pad to the
-- 8-byte wrap quantum (always padding) then RFC 3394 section 6.2 over
-- the plain KW specs. Raw input needs >= 8 bytes (shorter pads
-- below the 16-byte KW minimum); like the KW rows it never
-- streams (one-shot integrity over the whole padded buffer).
isKwPkcs7Mech :: MechanismId -> Bool
isKwPkcs7Mech m = case cipherRecipeFor m of
  Just r -> crName r == kwPkcs7Name
  Nothing -> False

-- | The XTS row (@CKM_AES_XTS@): IEEE 1619 tweakable encryption
-- over data units of >= 16 bytes (any length above; stealing
-- covers ragged tails). Multipart updates never stream (only the
-- final runs the effect): within-call tweak evolution is GF
-- doubling per block, which the planner cannot advance from the
-- answer tail, so the whole unit buffers to the final.
isXtsMech :: MechanismId -> Bool
isXtsMech m = case cipherRecipeFor m of
  Just r -> crName r == xtsName
  Nothing -> False

-- | RC4 (@CKM_RC4@): its state is no parameter an effect could start
-- from, so multipart updates never stream (only the final runs the
-- whole buffer one-shot, like XTS). The planners consult this
-- alongside 'isUnframedCipher'.
isRc4Mech :: MechanismId -> Bool
isRc4Mech m = case cipherRecipeFor m of
  Just r -> crName r == rc4Name
  Nothing -> False

-- | Whether the mechanism takes these parameters. The recipe of a
-- mechanism owns its rule; this is the one list of recipes, for Init and
-- for the parameters that come with a message.
paramsServed :: MechanismId -> ByteString -> Bool
paramsServed mech params = all ($ params) $ catMaybes
  [ hmacParamsValid <$> hmacRecipeFor mech
  , kmacParamsValid <$> kmacRecipeFor mech
  , ssl3ParamsValid <$> ssl3MacRecipe
  , cipherParamsValid <$> cipherRecipeFor mech
  , rsaPkcs1ParamsValid <$> rsaPkcs1RecipeFor mech
  , rsaPssParamsValid <$> rsaPssRecipeFor mech
  , rsaOaepParamsValid <$> rsaOaepRecipeFor mech
  , rsaX509ParamsValid <$> rsaX509RecipeFor mech
  , rsaX931ParamsValid <$> rsaX931RecipeFor mech
  , poly1305ParamsValid <$> poly1305RecipeFor mech
  , ecdsaParamsValid <$> ecdsaRecipeFor mech
  , dsaParamsValid <$> dsaRecipeFor mech
  , eddsaParamsValid <$> eddsaRecipeFor mech
  , pqcSignParamsValid <$> pqcSignRecipeFor mech
  , cmacParamsValid <$> cmacRecipeFor mech
  , des3macParamsValid <$> des3macRecipeFor mech
  , cbcmacParamsValid <$> cbcmacRecipeFor mech
  , xcbcParamsValid <$> xcbcRecipeFor mech
  , gmacParamsValid <$> gmacRecipeFor mech
  , hotpParamsValid <$> hotpRecipeFor mech
  , gcmParamsValid <$> gcmRecipeFor mech
  , ccmParamsValid <$> ccmRecipeFor mech
  , chachaParamsValid <$> chachaRecipeFor mech
  ]
  where
    ssl3MacRecipe = case ssl3RecipeFor mech of
      Just r | ssl3Kind r == Ssl3Md5Mac || ssl3Kind r == Ssl3Sha1Mac -> Just r
      _ -> Nothing

-- | The parameters of an Init. Every refusal judges only
-- @pMechanism->pParameter@, so each is 'CKR_MECHANISM_PARAM_INVALID';
-- the faults of other arguments have their codes elsewhere. Runs after the
-- shape checks and before the key binding.
checkMechParams :: InitArgs -> Either StepDeny ()
checkMechParams args
  | iaOp args == OpDigest =
      if maybe digestParamsValid muParamsValid (muRecipeFor mech) params then Right () else refused
  | not (paramsServed mech params) = refused
  -- A KMAC frame names the key too, and only Init knows both handles.
  | isJust (kmacRecipeFor mech)
  , kmacParamsKey params /= (fromIntegral . unExternalHandle . kpHandle <$> iaKey args) =
      Left (mkDeny CKR_MECHANISM_PARAM_INVALID
        "the KMAC parameters name another key than the call")
  | otherwise = Right ()
  where
    mech = iaMech args
    params = iaParams args
    refused = Left (mkDeny CKR_MECHANISM_PARAM_INVALID
      "mechanism parameters rejected by the recipe")

-- | Recovery shape check, preserving whatever the cipher check
-- validated when no recovery shape is requested.
checkRecover :: InitArgs -> InitShape -> Either StepDeny InitShape
checkRecover args incoming = case (recoverRoleOf (iaOp args), iaRecover args) of
  (Just _, Nothing) ->
    Left (mkDeny CKR_ARGUMENTS_BAD "recovery operation requires a recover spec")
  (Just _, Just spec)
    | not (validRecoverSpec spec) ->
        Left (mkDeny CKR_ARGUMENTS_BAD "recover spec out of range")
    | otherwise -> Right (ShapeRecover spec)
  (Nothing, Just _) ->
    Left (mkDeny CKR_ARGUMENTS_BAD "non-recovery operation takes no recover spec")
  (Nothing, Nothing) -> Right incoming

-- | Whether a fresh always-authenticate operation may join the session:
-- a held context grant already binds by uniqueness to the pending
-- operation, so a second pending arrival refuses - whether it arrives
-- by init ('checkKeyBinding') or by snapshot restore, which routes
-- through this same guard.
grantAdmitsPending :: SessionState -> Bool
grantAdmitsPending st =
  not (ssLogin st == LoginContextUser && hasAuthPendingOp (ssOps st))

-- | Why the P-04 key-role check refused: encryption takes the
-- public half, decryption the private half. Total: the role
-- check only fails on encrypt/decrypt.
rsaPkcsRoleWhy :: Operation -> String
rsaPkcsRoleWhy OpEncrypt = "RSA PKCS encryption takes a public key"
rsaPkcsRoleWhy _ = "RSA PKCS decryption takes a private key"

-- | Key-shape and key-binding checks: keyed ops need a key, unkeyed
-- ops take none, and a bound key must resolve and be visible (an
-- unknown, stale or invisible handle refuses 'CKR_KEY_HANDLE_INVALID':
-- PKCS#11 v3.1 section 5.1.6, and the init return lists in 5.8.1,
-- 5.10.1, 5.13.1, 5.14.1 and 5.15.1 carry it, never
-- 'CKR_OBJECT_HANDLE_INVALID'; one code for all three, so the refusal
-- is no existence oracle, as on the derive path; this covers
-- operation init, C_DigestKey and recover init: wrap, unwrap and
-- KEM calls have key handle codes of their own), carry a
-- compatible key type, permit the operation, and (for
-- always-authenticate keys) sit under a user login. Success carries
-- the resolved object id and the auth marking. A second
-- always-authenticate arrival while a context grant is outstanding
-- refuses ('grantAdmitsPending', shared with snapshot restore): the
-- grant binds by uniqueness to the already-pending operation, so no
-- later operation can steal it. Usage permission
-- and the always-authenticate mark come from the key OBJECT
-- ('policyFromObject') wherever key attributes exist; legacy
-- objects without them still honor the caller-derived 'KeyPolicy'
-- (the remaining seam). The key-type check ('keyTypeCompatible')
-- runs before the usage check: a type contradiction is the deeper
-- mismatch, and the oracle's wrong-key-type fixtures carry usage
-- flags (they must surface @KEY_TYPE_INCONSISTENT@, not a usage
-- refusal). The class check ('keyClassCompatible') rides with it:
-- on a reviewed row the class must fit the operation (a
-- secret-class object for an asymmetric mechanism, or the
-- reverse, is incoherent). The P-04 key-role check
-- ('rsaPkcsKeyRoleOk') rides with the class check: RSA PKCS
-- encryption takes a public key and decryption a private key, so
-- a role-swapped init refuses @KEY_TYPE_INCONSISTENT@ even when
-- the usage flags would permit it. The allowed-mechanism check
-- ('mechAllowed') sits between them: a key that names its
-- mechanisms refuses unlisted ones with
-- @KEY_FUNCTION_NOT_PERMITTED@.
checkKeyBinding
  :: OpEnv -> SessionState -> InitArgs -> Either StepDeny (Maybe ObjectId, OpAuth)
checkKeyBinding env st args = case (opKeyed (iaOp args), iaKey args) of
  (True, Nothing) -> Left (mkDeny CKR_ARGUMENTS_BAD "operation requires a key")
  (False, Just _) -> Left (mkDeny CKR_ARGUMENTS_BAD "operation takes no key")
  (False, Nothing)
    | iaOp args == OpDigest
    , Just r <- muRecipeFor (iaMech args) -> muDigestBinding env st args r
    | otherwise -> Right (Nothing, AuthNone)
  (True, Just kp) -> case resolveHandle (oeModel env) (kpHandle kp) of
    Nothing -> Left (mkDeny CKR_KEY_HANDLE_INVALID "unknown key handle")
    Just ost
      | not (objectVisible st ost) ->
          Left (mkDeny CKR_KEY_HANDLE_INVALID
            "key not visible in this session")
      | not (isKeyClass (osAttrs ost)) ->
          Left (mkDeny CKR_KEY_HANDLE_INVALID
            "object is not a key")
      | not (keyTypeCompatible (iaMech args) (iaOp args) ost) ->
          Left (mkDeny CKR_KEY_TYPE_INCONSISTENT
            "key type does not serve this mechanism")
      | not (keyClassCompatible (iaMech args) (iaOp args) ost) ->
          Left (mkDeny CKR_KEY_TYPE_INCONSISTENT
            "key class does not fit this mechanism")
      | not (rsaPkcsKeyRoleOk (iaMech args) (iaOp args) ost) ->
          Left (mkDeny CKR_KEY_TYPE_INCONSISTENT
            (rsaPkcsRoleWhy (iaOp args)))
      | not (mechAllowed (iaMech args) ost) ->
          Left (mkDeny CKR_KEY_FUNCTION_NOT_PERMITTED
            "mechanism is not in the key's allowed list")
      | not (paramsFitKey (iaMech args) (iaParams args) (keyLimits ost)) ->
          Left (mkDeny CKR_MECHANISM_PARAM_INVALID
            "mechanism parameters do not fit the key")
      | not (keySizeServed (iaMech args) ost) ->
          Left (mkDeny CKR_KEY_SIZE_RANGE
            "key length is not served by this mechanism")
      | otherwise ->
          let (permits, alwaysAuth) = case policyFromObject ost of
                Just (p, a) -> (p, a)
                Nothing -> (kpPermits kp, kpAlwaysAuth kp)
          in if iaOp args `notElem` permits
            then Left (mkDeny CKR_KEY_FUNCTION_NOT_PERMITTED
              "key does not permit this operation")
            else if alwaysAuth && ssLogin st `notElem` [LoginUser, LoginContextUser]
              then Left (mkDeny CKR_USER_NOT_LOGGED_IN
                "always-authenticate key needs a user login")
              else if alwaysAuth && not (grantAdmitsPending st)
              then Left (mkDeny CKR_OPERATION_ACTIVE
                "a context grant is already bound to another operation")
              else Right (Just (osId ost),
                if alwaysAuth then AuthPending else AuthNone)

-- | The external-mu digest key binding: the frame carries the
-- key handle (0 = the TR leg, which binds nothing). A handle
-- binds a visible ML-DSA key with material, public or private
-- (the frozen proposal names both: the private half carries
-- @TR@ at bytes 64..127 of its expanded key). No usage marks:
-- @TR@ is public either way, so the binding carries
-- 'AuthNone'. Runs after 'checkMechParams', so the frame
-- parses; a decode failure is typed, never a crash.
muDigestBinding
  :: OpEnv -> SessionState -> InitArgs -> MuRecipe
  -> Either StepDeny (Maybe ObjectId, OpAuth)
muDigestBinding env st args _ = case decodeMuParams (iaParams args) of
  Nothing -> Left (mkDeny CKR_GENERAL_ERROR
    "mu frame rejected after validation")
  Just (hKey, _, _)
    | hKey == 0 -> Right (Nothing, AuthNone)
    | otherwise -> case resolveHandle (oeModel env) (ExternalHandle (fromIntegral hKey)) of
        Nothing -> Left (mkDeny CKR_KEY_HANDLE_INVALID "unknown key handle")
        Just ost
          | not (objectVisible st ost) ->
              Left (mkDeny CKR_KEY_HANDLE_INVALID
                "key not visible in this session")
          | Map.lookup AttrKeyType (osAttrs ost) /= Just (ValULong ckkMlDsa) ->
              Left (mkDeny CKR_KEY_TYPE_INCONSISTENT
                "mu takes an ML-DSA key handle")
          | Map.lookup AttrClass (osAttrs ost) `notElem`
              [Just (ValULong ckoPublicKey), Just (ValULong ckoPrivateKey)] ->
              Left (mkDeny CKR_KEY_FUNCTION_NOT_PERMITTED
                "mu takes a public or private key handle")
          | isNothing (keyBytesOf ost) ->
              Left (mkDeny CKR_ARGUMENTS_BAD "key has no key material")
          | not (mechAllowed (iaMech args) ost) ->
              Left (mkDeny CKR_KEY_FUNCTION_NOT_PERMITTED
                "mechanism is not in the key's allowed list")
          | otherwise -> Right (Just (osId ost), AuthNone)

-- | Whether the key takes these parameters. Init asks for its own, and a
-- message for those that it brings.
paramsFitKey :: MechanismId -> ByteString -> KeyLimits -> Bool
paramsFitKey mech params limits = saltFits && curveFits
  where
    saltFits = case (rsaPssRecipeFor mech, klModulusBits limits) of
      (Just _, Just bits) -> rsaPssSaltFits bits params
      _ -> True
    curveFits = case eddsaRecipeFor mech of
      Just _ -> eddsaParamsFitKey (klEcParams limits) params
      Nothing -> True

-- | The limits that a key sets, read once when its operation starts.
keyLimits :: ObjectState -> KeyLimits
keyLimits ost = KeyLimits
  { klModulusBits = fromIntegral . bitsOf <$> bytesOf AttrModulus
  , klEcParams = bytesOf AttrEcParams
  }
  where
    bytesOf name = case Map.lookup name (osAttrs ost) of
      Just (ValBytes bs) -> Just bs
      _ -> Nothing

-- | The same for the key of an operation, if it has one.
limitsOfKey :: Model -> Maybe ObjectId -> KeyLimits
limitsOfKey model key =
  maybe (KeyLimits Nothing Nothing) keyLimits (key >>= lookupObject model)

-- | Whether a mechanism takes a key of this length; refused here so the
-- backend never meets one it cannot run.
keySizeServed :: MechanismId -> ObjectState -> Bool
keySizeServed mech ost = valueFits && modulusFits
  where
    valueFits = case Map.lookup AttrValue (osAttrs ost) of
      Just (ValBytes v) -> all ($ BS.length v) $ catMaybes
        [ cipherKeyLenValid <$> (cipherRecipeFor mech <|> macCipherFor mech)
        , kmacKeyLenValid <$ kmacRecipeFor mech
        , (== xcbcKeyLen) <$ xcbcRecipeFor mech
        , (== poly1305KeyLen) <$ poly1305RecipeFor mech
        , (== chachaKeyLen) <$ chachaRecipeFor mech
        ]
      _ -> True
    modulusFits = case (rsaPkcs1RecipeFor mech, klModulusBits (keyLimits ost)) of
      (Just r, Just bits) -> rsaPkcs1KeyFits r bits
      _ -> True

-- | The CBC cipher that a MAC runs on, which owns the lengths of its keys.
macCipherFor :: MechanismId -> Maybe BlockCipherRecipe
macCipherFor mech = cipherRecipeFor . MechanismId . mustGeneratedId =<<
  (cmacCipher <$> cmacRecipeFor mech)
  <|> (cbcmacCipher <$> cbcmacRecipeFor mech)
  <|> (des3macCipher <$ des3macRecipeFor mech)

-- | Allocate a single slot from validated init arguments.
allocateSingle
  :: SessionOps -> InitArgs -> ValidInit -> (SessionOps, InitOutcome)
allocateSingle ops args vi =
  let common = mkSlotCommon (iaMech args) (iaOp args) (viKey vi)
            (iaParams args) (viAuth vi)
      active = case viShape vi of
        ShapeCipher spec -> case cipherDirOf (iaOp args) of
          Just dir -> mkActiveCipher dir common spec
          Nothing -> mkActiveDigest common
        ShapeRecover spec -> case recoverRoleOf (iaOp args) of
          Just role -> mkActiveRecover role common spec
          Nothing -> mkActiveDigest common
        ShapePlain -> case viKind vi of
          SlotDigest -> mkActiveDigest common
          SlotSign -> mkActiveSign common
          SlotVerify -> mkActiveVerify common
          SlotEncrypt -> mkActiveCipher DirEncrypt common (CipherSpec 16 False)
          SlotDecrypt -> mkActiveCipher DirDecrypt common (CipherSpec 16 False)
  in ( insertOp active ops
     , InitOutcome CKR_OK ["initialized " ++ show (iaOp args)] Nothing
     )

-- | Initialize one classic operation. Check order (documented,
-- tested): operation-set membership, then the slot conflict (a doomed
-- call fails before touching keys), then the shared validation.
initOperation
  :: OpEnv -> SessionOps -> SessionState -> InitArgs -> (SessionOps, InitOutcome)
initOperation env ops st args =
  case slotOf (iaOp args) of
    Nothing -> reject CKR_MECHANISM_INVALID "not a classic operation"
    Just kind
      | kindOccupied ops kind ->
          reject CKR_OPERATION_ACTIVE "an operation is already active in this slot"
      | otherwise -> case validateInit env st args of
          Left deny -> rejectDeny deny
          Right vi -> allocateSingle ops args vi
  where
    reject :: ReturnCode -> String -> (SessionOps, InitOutcome)
    reject code why = rejectDeny (mkDeny code why)
    rejectDeny deny = (ops, InitOutcome (sdCode deny) [sdReason deny] (Just (sdDetail deny)))

-- | Initialize one outer message context. Check order: the args op
-- must name the family's classic counterpart (a mismatched bundle
-- is malformed), then the slot conflict (a doomed call fails before
-- touching keys), then the mechanism's own @message-*@ route (a
-- classic-only mechanism refuses @CKR_MECHANISM_INVALID@ instead of
-- opening a context no data call can serve), then the shared
-- validation against the classic counterpart ('msgFamilyOp'). The
-- context records the message operation tag and starts idle with
-- zero delivered messages.
initMessageOperation
  :: MsgFamily -> OpEnv -> SessionOps -> SessionState -> InitArgs
  -> (SessionOps, InitOutcome)
initMessageOperation fam env ops st args
  | iaOp args /= msgFamilyOp fam =
      reject CKR_ARGUMENTS_BAD "init args op mismatches the message family"
  | kindOccupied ops kind =
      reject CKR_OPERATION_ACTIVE "an operation is already active in this slot"
  | Just desc <- lookupBehavior (oeRegistry env) (iaMech args)
  , msgOperation fam `notElem` map routeOperation (descRoutes desc) =
      reject CKR_MECHANISM_INVALID "no source-backed message route for this mechanism"
  | otherwise = case validateInitWith checkMessageParams env st args of
      Left deny -> rejectDeny deny
      Right vi -> allocateMessage ops args fam vi
  where
    kind = msgFamilyKind fam
    -- Every AEAD message brings its own parameters, so the init has none
    -- to keep. The C boundary checks the structure that came with it.
    checkMessageParams a
      | isMessageAead (iaMech a), BS.null (iaParams a) = Right ()
      | otherwise = checkMechParams a
    reject :: ReturnCode -> String -> (SessionOps, InitOutcome)
    reject code why = rejectDeny (mkDeny code why)
    rejectDeny deny = (ops, InitOutcome (sdCode deny) [sdReason deny] (Just (sdDetail deny)))
    allocateMessage o a f vi =
      let common = mkSlotCommon (iaMech a) (msgOperation f) (viKey vi)
            (iaParams a) (viAuth vi)
          spec = case viShape vi of
            ShapeCipher cs -> Just cs
            _ -> Nothing
          ms = MsgState f common MsgIdle spec 0 Nothing (limitsOfKey (oeModel env) (viKey vi))
      in ( insertOp (mkActiveMessage ms) o
         , InitOutcome CKR_OK ["initialized message " ++ show f] Nothing
         )

-- ---------------------------------------------------------------------------
-- Data-call planning shared machinery
-- ---------------------------------------------------------------------------

-- | One step's outcome: the return code, the crypto the driver must
-- run (empty once bytes are ready or the step was denied), the output
-- plan once bytes are staged, backend resources the commit must
-- release, diagnostic reasons, and the typed denial detail for
-- denied steps ('Nothing' otherwise).
data StepOutcome = StepOutcome
  { soCode :: !ReturnCode
  , soEffects :: ![CryptoEffect]
  , soPlan :: !(Maybe OutputPlan)
  , soReasons :: ![String]
  , soReleases :: ![ResourceRelease]
  , soDeny :: !(Maybe DenyDetail)
  } deriving (Eq, Show)

-- | Unwrap a pre-decided denial code. Denials decide their code at
-- construction ('mkDeny' with the caller's per-function
-- interpretation); the edge only unwraps, never re-interprets, so
-- this takes no 'FunctionId' by design.
denyCode :: StepDeny -> ReturnCode
denyCode = sdCode

-- | A denied step: no effects, no output plan, no releases. Carries
-- the typed denial detail to the edge.
denyOutcome :: StepDeny -> StepOutcome
denyOutcome d =
  StepOutcome (denyCode d) [] Nothing [sdReason d] [] (Just (sdDetail d))

-- | A denied step that also releases backend resources (crypto
-- failures on streaming slots): the denial detail plus the releases
-- the commit must drain.
denyOutcomeR :: StepDeny -> [ResourceRelease] -> StepOutcome
denyOutcomeR d rel = (denyOutcome d) { soReleases = rel }

-- | The context-auth gate verdict: proceed (possibly with the grant
-- consumed), or deny. A denial is a grantless first data call on a
-- pending slot, and the slot must terminate.
data DataGate
  = GateOk !SessionState !SlotCommon
  | GateDeny !StepDeny
  deriving (Eq, Show)

-- | Gate one data call on a slot's auth state against the session
-- login. Consumption happens here and nowhere else: the first data
-- call of a pending slot spends a held context grant and returns the
-- session to a plain user login. Slots that are not pending never
-- touch the grant: they run beside it (the combined calls run their
-- unmarked side under a grant held for the other one).
gateDataCall :: SessionState -> SlotCommon -> DataGate
gateDataCall st sc = case commonAuth sc of
  AuthPending
    | ssLogin st == LoginContextUser ->
        GateOk (st { ssLogin = LoginUser }) (setCommonAuth AuthSatisfied sc)
    | otherwise ->
        GateDeny (mkDeny CKR_USER_NOT_LOGGED_IN
          "context-specific login required before first use")
  _ -> GateOk st sc

-- | Stage final bytes through the output planner: success frees the
-- slot (no staged output is retained), a short buffer retains the
-- full bytes with their planner liveness for 'retryStaged'. A size
-- query ('IntentNull') always stages - even an empty output, which
-- would otherwise "fit" and free the slot before the recall.
stageBytes
  :: String -> ByteString -> OutputIntent
  -> (Maybe StagedOutput, OutputPlan, Bool)
stageBytes name out intent =
  let (st', plan) = planOneShot (OpLive (Consumption 0)) name out intent
  in case (intent, opCode plan) of
    (IntentNull, _) -> (Just (StagedOutput name out st' Nothing), plan, False)
    (_, CKR_OK) -> (Nothing, plan, True)
    _ -> (Just (StagedOutput name out st' Nothing), plan, False)

-- | Retry a staged final output with a fresh intent. Success frees
-- the slot; a still-short buffer keeps the full staged bytes again;
-- a re-query ('IntentNull') re-reports the staged length and keeps
-- the slot. Unstaged, unknown, or kind-mismatched slots deny
-- without mutation.
retryStaged :: SessionOps -> SlotKind -> OutputIntent -> (SessionOps, StepOutcome)
retryStaged ops kind intent = case lookupSingle ops kind of
  Nothing -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
    "no operation is active in this slot"))
  Just active | isJust (activeMessage active) ->
    (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
      "the slot holds a message operation"))
  Just active ->
    let sc = commonOf active
    in case stagedOf sc of
      Nothing -> (ops, denyOutcome (mkDeny CKR_OPERATION_NOT_INITIALIZED
        "slot holds no staged output"))
      Just staged ->
        let (st', plan) = planOneShot (stState staged)
              (stName staged) (stBytes staged) intent
        in case (intent, opCode plan) of
          -- A re-query re-reports the staged length and keeps the
          -- slot; only a fitting buffer completes the retry.
          (IntentNull, _) ->
            let sc' = setStaged (Just (staged { stState = st' })) sc
            in ( insertOp (setCommon active sc') ops
               , StepOutcome CKR_BUFFER_TOO_SMALL [] (Just plan)
                   ["re-query re-reports the staged length"] [] Nothing
               )
          (_, CKR_OK) ->
            ( removeSingle kind ops
            , StepOutcome CKR_OK [] (Just plan) ["retry complete"] [] Nothing
            )
          _ ->
            let sc' = setStaged (Just (staged { stState = st' })) sc
            in ( insertOp (setCommon active sc') ops
               , StepOutcome (opCode plan) [] (Just plan)
                   ["retry still short; staged output retained"] [] Nothing
               )

-- | Bound on multipart accumulation per slot: the output planner's
-- single-output bound, so a staged slot can always stage what it
-- buffered. Message inner buffers share this bound.
maxBuffered :: Int
maxBuffered = 16 * 1024 * 1024

-- | Grow a multipart buffer by a part, unless the bytes together pass
-- the buffer bound: then nothing is copied. The bound is one for all
-- operations; the refusal code is the caller's: the length code that
-- PKCS#11 lists for the function, and the argument code for a digest.
growBuffer :: ReturnCode -> ByteBuffer -> ByteString -> Either StepDeny ByteBuffer
growBuffer rv buffer part
  | BS.length part > maxBuffered - bufferLength buffer =
      Left (mkDeny rv "multipart input exceeds the buffer bound")
  | otherwise = Right (appendBytes buffer part)

-- | 'growBuffer' on a slot. Callers terminate the slot on denial.
appendBuffered :: ReturnCode -> SlotCommon -> ByteString -> Either StepDeny SlotCommon
appendBuffered rv sc part = flip setBuffer sc <$> growBuffer rv (bufferOf sc) part
