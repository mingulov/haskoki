{- | Native boundary: the standard-surface instance behind the
routed PKCS#11 function tables.

The C side (@cbits\/standard_surface.c@) holds one @StablePtr
StdInstance@ per init interval: opened from @C_Initialize@ (fresh
'Env', provider init, token seating, live OpenSSL4 backend, empty
find cursors, optional SQLite store), closed from @C_Finalize@
(backend and store close, handle freed). No top-level mutable
Haskell state: the instance handle crosses as an explicit pointer
and every export re-validates it.

Engine policy (documented, no silent substitution):

* The crypto backend is always OpenSSL4. The advertised mechanism catalog is therefore exactly
  the @support.real == \"tested\"@ projection of
  @spec\/mechanisms.json@ (see @cbits\/mech_catalog.inc@).
* Tokens are provisioned at open from the @[tokens]@ catalog
  (slot = catalog index; 'effectiveCatalog'): every catalog slot
  is seated through the 'seatToken' admission (an absent section
  serves exactly one, the 'homeTokenLabel' token, with the 'provisionedUserPin'\/'provisionedSoPin' PINs),
  and each catalog entry carries its own label plus user\/SO
  PINs (example-grade fixture material). Stable identities come
  from the optional @token_ids@ key ('identityCatalog') or the
  legacy positional reading; a SQLite open reconciles the
  catalog against the durable identities and refuses drift
  loudly instead of migrating silently. Provisioning rides the
  routed @C_InitToken@/@C_InitPIN@/@C_SetPIN@ entries
  (re-initialization checks the caller PIN against the existing
  SO PIN); the flow is documented in
  @docs\/demo-walkthrough.md@ and the identity rules in
  @docs\/operations-notes.md@.
* Template arguments cross as template frames (see
  'parseTemplateFrame'): @count:u64le@ then @count@ records of
  @type:u64le, len:u64le, value:len bytes@. The C side packs them
  from caller @CK_ATTRIBUTE@ arrays
  (@cbits\/standard_surface.c@ @haskoki_std_pack_template@); all
  integers are native-order u64. Attribute-type ids resolve
  through the generated inventory ('Haskoki.Attribute.Generated')
  by numeric id -- no hand-typed @CKA_*@ numerics anywhere.
* Scalar projections ('sessionScalars', 'tokenScalars',
  'policyScalars') return plain words; every @CK_STATE@\/@CKF_*@
  spelling lives in C, resolved from the pinned headers. The
  policy projection is the same effective policy admission
  enforces, so metadata and the gate cannot drift.
* Persistence: @storage.kind=sqlite@ (with its required explicit
  path) opens the process store at open, reloads token state, and
  commits token-affecting publishes; @memory@ stays transient.
  The store is single-writer (a second concurrent open fails the
  @C_Initialize@ loudly -- never a silent fork of token state).

Blocking behavior: none of these exports block; the C state lock
serializes table calls. No Haskell-side threads are ever spawned
here.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard
  ( -- * Instance
    StdStore (..)
  , StdInstance (..)
    -- * IV counters (durable per-key AEAD reservation)
  , reserveIvCounter
    -- * Durability ledger (T-C02 observation seam; production stays 'Nothing')
  , LedgerEvent (..)
  , renderLedgerEvent
  , StdAsyncBinding (..)
  , StdStoreError (..)
  , StdAcquisition (..)
  , stdAcquisition
  , haskokiStdOpen
  , openStdInstance
  , openStdInstanceWith
  , openStdInstanceWithSlots
  , openStdInstanceWithNotify
  , openStdStore
  , openStdStoreWith
  , renderInitRefusal
  , publishRejectionE
  , NativeNotify, SessionNotify (..), NotifyDecision (..), NotifyInvoker
  , invokeNativeNotify, dispatchSessionNotifyWith
  , registerSessionNotify, retireSessionNotify, surrenderDigest
  , withDigestSurrender
  , SessionOpenPoint (..)
  , haskokiStdOpenSessionWithNotify
  , haskokiStdOpenSessionWithNotifyWith
  , haskokiStdOpenSessionWithNotifyWithKey
  , haskokiStdClose
  , withStdCtx
  , stdRvOf
  , prepareStdRemoval
  , setStdTokenPresence
  , setStdTokenPresenceWith
    -- * Provisioning constants
  , homeTokenId
  , homeTokenLabel
  , provisionedUserPin
  , provisionedSoPin
  , tokenIdForSlot
  , ServingCredential (..)
  , servingFor
    -- * Template frames (pure; tested by StandardSurfaceSpec)
  , FrameError (..)
  , maxTemplateAttrs
  , parseTemplateFrame
  , decodeFrameRecords
  , decodeNativeValue
    -- * Wire mappings (pure)
  , ecParamsFromWire
  , ecParamsToWire
  , checkImportedKey
    -- * Scalar projections (pure)
  , sessionScalars
  , tokenScalars
  , policyScalars
    -- * PIN comparison (pure)
  , pinsMatch
    -- * Async binding lookup (pure)
  , lookupStdAsyncBinding
  , haskokiStdAsyncComplete
  , haskokiStdAsyncGetId
  , haskokiStdAsyncJoin
  , cancelStdAsyncDetached
  , haskokiStdTerminateSlot
  , terminateSlotDelta
    -- * slot list, sessions, session info, token liveness
  , haskokiStdGetSlotList
  , haskokiStdGetSlotFlags
  , haskokiStdOpenSession
  , haskokiStdOpenSessionWithAsync
  , haskokiStdCloseSession
  , haskokiStdCloseAllSessions
  , haskokiStdSessionCancel
  , haskokiStdTerminateOperation
  , haskokiStdGetOperationState
  , haskokiStdSetOperationState
  , haskokiStdGetSessionInfo
  , haskokiStdGetSessionInfoWithAsync
  , haskokiStdTokenLive
  , haskokiStdTokenPolicy
  , haskokiStdTokenLabel
  , haskokiStdTokenSerial
  , haskokiStdSlotPresent
    -- * objects (pure helpers + exports)
  , nativeEncodeAttr
  , nativeFromCanonical
  , frameErrorRV
  , beWord64
  , ObjectProjection (..)
  , buildObjectProjection
  , projectAuthPuts
  , authPutsOf
  , haskokiStdCreateObject
  , haskokiStdCopyObject
  , haskokiStdSetAttributeValue
  , haskokiStdDestroyObject
  , haskokiStdCheckGetAttr
  , haskokiStdGetOneAttr
  , haskokiStdGetObjectSize
  , haskokiStdFindInit
  , haskokiStdFind
  , haskokiStdFindFinal
    -- * login/logout
  , haskokiStdLogin
  , haskokiStdLoginUser
  , haskokiStdLogout
    -- * provisioning (init-token/init-pin/set-pin)
  , haskokiStdInitToken
  , haskokiStdInitPin
  , haskokiStdSetPin
  , haskokiStdTokenUserInit
    -- * crypto pipeline (shared) + digest
  , runCryptoPlan
  , runCryptoSilent
  , runCryptoSilentDecoded
  , runCryptoBuffered
  , runCryptoQuery
  , haskokiStdDigestInit
  , haskokiStdDigest
  , haskokiStdDigestUpdate
  , haskokiStdDigestKey
  , haskokiStdDigestFinal
    -- * key generation
  , runKeyPlan
  , haskokiStdGenerateKey
  , haskokiStdGenerateKeyPair
    -- * sign/verify
  , haskokiStdSignInit
  , haskokiStdSign
  , haskokiStdSignUpdate
  , haskokiStdSignFinal
  , haskokiStdVerifyInit
  , haskokiStdVerifySignatureInit
  , haskokiStdVerifySignature
  , haskokiStdVerifySignatureUpdate
  , haskokiStdVerifySignatureFinal
  , haskokiStdVerify
  , haskokiStdVerifyUpdate
  , haskokiStdVerifyFinal
    -- * sign/verify recovery
  , haskokiStdSignRecoverInit
  , haskokiStdSignRecover
  , haskokiStdVerifyRecoverInit
  , haskokiStdVerifyRecover
    -- * message operations
  , haskokiStdMessageEncryptInit
  , haskokiStdMessageEncrypt
  , haskokiStdMessageEncryptBegin
  , haskokiStdMessageEncryptNext
  , haskokiStdMessageEncryptFinal
  , haskokiStdMessageDecryptInit
  , haskokiStdMessageDecrypt
  , haskokiStdMessageDecryptBegin
  , haskokiStdMessageDecryptNext
  , haskokiStdMessageDecryptFinal
  , haskokiStdMessageSignInit
  , haskokiStdMessageSign
  , haskokiStdMessageSignBegin
  , haskokiStdMessageSignNext
  , haskokiStdMessageSignFinal
  , haskokiStdMessageVerifyInit
  , haskokiStdMessageVerify
  , haskokiStdMessageVerifyBegin
  , haskokiStdMessageVerifyNext
  , haskokiStdMessageVerifyFinal
  , haskokiStdMessageAbortNext
    -- * encrypt/decrypt
  , runCryptoUpdateBuffered
  , runCryptoUpdateQuery
  , haskokiStdEncryptInit
  , haskokiStdEncrypt
  , haskokiStdEncryptUpdate
  , haskokiStdEncryptFinal
  , haskokiStdDecryptInit
  , haskokiStdDecrypt
  , haskokiStdDecryptUpdate
  , haskokiStdDecryptFinal
    -- * random
  , haskokiStdGenerateRandom
    -- * wrap/unwrap/derive
  , runWrapPlan
  , haskokiStdWrapKey
  , haskokiStdUnwrapKey
  , haskokiStdDeriveHkdf
  , haskokiStdDeriveOpaque
  ) where

import Control.Exception
  ( AsyncException
  , Exception (displayException, fromException)
  , SomeAsyncException
  , SomeException
  , bracket
  , bracketOnError
  , catch
  , evaluate
  , finally
  , mask
  , mask_
  , onException
  , throwIO
  , try
  , uninterruptibleMask_
  )
import Control.Concurrent (MVar, forkIO, forkIOWithUnmask, newEmptyMVar, putMVar, takeMVar)
import Control.Concurrent.STM (atomically, catchSTM, readTVarIO, throwSTM)
import System.Timeout (timeout)
import System.IO (hFlush, hPutStrLn, stderr)
import Control.Monad (foldM, forM, forM_, unless, void, when, zipWithM_)
import Data.Foldable (for_)
import Data.Bifunctor (bimap)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.Char (ord)
import qualified Data.ByteString.Unsafe as BSU
import Data.Either (fromRight, isRight)
import Data.List (find, intercalate, isPrefixOf)
import Data.IORef (IORef, atomicModifyIORef', modifyIORef', newIORef, readIORef, writeIORef)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Control.Applicative ((<|>))
import Data.Maybe (catMaybes, fromMaybe, isJust, isNothing, mapMaybe)
import qualified Data.Set as Set
import Data.Int (Int64)
import Data.Word (Word32, Word64, Word8)
import Foreign.C.String (CString)
import Foreign.C.Types (CInt (..), CULong (..))
import Foreign.Ptr (FunPtr, Ptr, castPtr, nullFunPtr, nullPtr, plusPtr, ptrToWordPtr)
import Foreign.StablePtr
  ( StablePtr
  , castPtrToStablePtr
  , castStablePtrToPtr
  , deRefStablePtr
  , freeStablePtr
  , newStablePtr
  )
import Text.Read (readMaybe)
import Foreign.Marshal.Array (pokeArray)
import Foreign.Marshal.Alloc (alloca, allocaBytes, allocaBytesAligned)
import Foreign.Marshal.Utils (copyBytes, fillBytes)
import Foreign.Storable (alignment, sizeOf, peek, poke, peekByteOff, pokeByteOff)
import Numeric (showHex)

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , attributeTypeByName
  , maxAttributeBytes
  , shapeMatches
  , templateAttrs
  )
import Haskoki.Attribute.Experimental.Generated (experimentalAttributeNameById, experimentalAttributes)
import Haskoki.Attribute.Generated (attributeNameById, generatedAttributes)
import Haskoki.Der
  ( RsaCrt (..)
  , curveTable
  , ecParamsNameOfOid
  , edwardsTable
  , montgomeryTable
  , parseRsaPrivate
  , parseRsaPublic
  , primeCurveBits
  )
import Haskoki.Engine.Backend
  ( BackendEnv
  , DigestAlg (..)
  , MacSpec (..)
  , BackendError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyHalf (..)
  , KeyMaterial (..)
  , generateRandomMaxBytes
  , seedRandomMaxBytes
  )
import Haskoki.Engine.Computed (computedAttrs, fillComputed, settleComputed)
import Haskoki.Engine.Driver (KeyResolver, digestAlgFor, drainReleases, encodeResult, runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4, digestExport, digestImport)
import Haskoki.FFI.Async
  ( AsyncCtx (..)
  , AsyncData
  , JobHandle
  , canonicalAsyncFunctionName
  , haskokiAsyncAbandon
  , haskokiAsyncCancel
  , haskokiAsyncComplete
  , haskokiAsyncGetIdEffect
  , haskokiAsyncJoin
  , haskokiAsyncPoll
  , haskokiAsyncStart
  , jobFunctionCode
  , matchAsyncFunctionFamily
  , readAsyncFunctionName
  , registerBorrowedCtx
  , releaseBorrowedView
  , resolveJobHandle
  )
import Haskoki.FFI.Decode (DecodeError (..), decodeInputBytes, maxInputBytes)
import Haskoki.FFI.Encode
  ( BoundBuffer (..)
  , EncodeReport (..)
  , encodeLength
  , encodeWrites
  , nativeToWrite
  )
import Haskoki.FFI.Exports (returnCodeToRV)
import Haskoki.FFI.Instance (Instance (..), InstanceCell, readLiveInstance)
import Haskoki.FFI.Notify
import Haskoki.Runtime.Catalog (catalogCredential, desiredTokens, effectiveCatalog, homeCatalogEntry, identityCatalog, isDemoCredential, renderDemoPinWarning, tokenSerial)
import Haskoki.Runtime.SlotEvents
  ( SlotEvents, SlotDefinition (..), SlotSnapshot (..), PresenceError (..), newSlotEvents
  , PresenceChange (..), NotificationPoint (RemovalPrepublication)
  , snapshotSlots, closeSlotEvents, publishPresenceSTM, observeSlotEvents
  )
import Haskoki.FFI.MessageParams
  ( decodeMessageInitFrame
  , decodeMessageBeginFrame
  , decodeMessageCipherFrame
  , decodeMessageSignFrame
  , decodeMessageVerifyFrame
  , decodeMessageCipherNextFrame
  , decodeMessageSignNextFrame
  , decodeMessageVerifyNextFrame
  , AeadCall (..)
  , AeadUse (..)
  , CounterUse (..)
  , MsgParamError (MsgInitBare)
  , readAeadParams
  )
import Haskoki.FFI.NativeParams (DerivedKeySlot (..), KeyMatSlots (..), ckAttrSize, expandTemplates, masterVersionSlot, normalizeByteOpsConcatKeyParams, normalizeByteOpsExtractParams, normalizeByteOpsStringDataParams, normalizeDhPkcsParams, normalizeDhX942Params, normalizeEcdhParams, normalizeEncryptDataCbcParams, normalizeEncryptDataEcbParams, normalizeIke1ExtParams, normalizeIke1PrfParams, normalizeIkePrfParams, normalizeIkePrfPlusParams, normalizeIke2MultiParams, normalizeIke2ResumeParams, normalizeMechParams, normalizeSshKdfParams, normalizePbkd2Params2, normalizeSp800KdfParams, normalizeTlsKdfExtParams, normalizeTlsKdfFreeParams, normalizeTlsKdfMasterParams, normalizeTlsKdfTls12MasterParams, normalizeTlsKeyMatParams, normalizeTls12KeyMatParams, normalizeTls12KeySafeParams, normalizeSsl3MasterParams, normalizeSsl3KeyMatParams, normalizeTlsPrfParams, normalizePbeParamsMaybeIv)
import Haskoki.Model
  ( Model (..)
  , HandleBinding (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupSession
  , lookupTokenAuth
  , Switches (..)
  , liveRules
  , noSwitches
  , tokenProtected
  , tokenSwitches
  , firstSessionObjectId
  , sessionsOnSlot
  )
import Haskoki.Snapshot
  ( PendingStream (..)
  , SaveTarget (..)
  , SnapshotQuotas (..)
  , attachStream
  , defaultQuotas
  , KeyMac
  , keyMaterial
  , restoreCode
  , restoreKeysFor
  , restoreStreaming
  , saveCode
  , saveStreaming
  , sealSnapshot
  , unsealSnapshot
  )
import Haskoki.Object (ImportCheck (..), encodeTemplate, importCheck, maxTemplateEntries, objectVisible, parseTemplate, resolveHandle)
import Haskoki.Object.Mechanisms (mechanismOfHandle)
import Haskoki.Operation
  ( CryptoEffect (..)
  , dualOf
  , commonKey
  , commonMech
  , DigestStream (..)
  , DualState (..)
  , MsgFamily (..)
  , MsgState (..)
  , RecoverSpec (..)
  , SessionOps
  , SlotKind (..)
  , StagedOutput (..)
  , activeCipher
  , activeDigest
  , activeSign
  , activeSlots
  , activeVerify
  , commonOf
  , dualLinkOf
  , emptySessionOps
  , hasAuthPendingOp
  , hasDual
  , insertOp
  , liveResourceOf
  , lookupSingle
  , msgFamilyKind
  , removeSingle
  , setCommon
  , setDualLink
  , setHoldsKey
  , signatureOf
  , slotLinkFresh
  , stagedOf
  , streamOf
  )
import Haskoki.Operation.Cipher (cipherUpdateLength)
import Haskoki.Operation.Codec (decodeInitInput, decodeMsgNext, encodeCancelInput, encodeMsgBegin, encodeMsgNext, encodeMsgOneShot, encodeVerifyInput)
import Haskoki.Operation.Message (MsgBegin (..), MsgNext (..), MsgOneShot (..), aeadMessageLength, endOpenMessage, lookupMessage)
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , encodeHkdfInfo
  , hkdfDataMech
  , hkdfDeriveMech
  , planDerive
  )
import Haskoki.Recipe.Dh (DhRecipe (..), dhRecipeFor)
import Haskoki.Recipe.Digest (DigestRecipe (drOutLen), digestRecipeFor)
import Haskoki.Recipe.Ecdh (ecdhRecipeFor)
import Haskoki.Recipe.EncryptData (EncryptDataRecipe (..), encryptDataRecipeFor)
import Haskoki.Recipe.Kdf (KdfRecipe (..), kdfRecipeFor)
import Haskoki.Recipe.MessageAead (AeadMessage (..), IvSource (..), IvState (ivsLast), decodeAeadMessage, encodeAeadMessage, isMessageAead, oneShotIv)
import Haskoki.Recipe.MuGen (muRecipeFor)
import Haskoki.Recipe.Sp800108 (Sp800Recipe (..), sp800RecipeFor)
import Haskoki.Recipe.TlsKdf (TlsKdfKind (..), TlsKdfRecipe (..), tlsKdfRecipeFor)
import Haskoki.Recipe.ByteOps (ByteOpsKind (..), ByteOpsRecipe (..), byteOpsRecipeFor)
import Haskoki.Recipe.Ssl3 (Ssl3Kind (..), Ssl3Recipe (ssl3Kind), ssl3RecipeFor)
import Haskoki.Recipe.TlsKeyMat (TlsKeyMatKind (..), TlsKeyMatRecipe (tkmKind), tlsKeyMatRecipeFor)
import Haskoki.Recipe.Pbe (PbeRecipe (pbeKind), pbeIvLen, pbeRecipeFor)
import Haskoki.Recipe.Otp (hotpRecipeFor)
import Haskoki.Recipe.Ike (IkeKind (..), IkeRecipe (..), ikeRecipeFor)
import Haskoki.Recipe.Ike2 (Ike2Kind (..), Ike2Recipe (..), ike2RecipeFor)
import Haskoki.Recipe.SshKdf (sshRecipeFor)
import Haskoki.Recipe.TlsPrf (tlsPrfRecipeFor)
import Haskoki.Recipe.PubPriv (pubPrivRecipeFor)
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingWork
  , admitPending
  , ckoSecretKey
  , ecKeyPairGenMech
  , finishWork
  , keyBytesOf
  , keyPairCompatible
  , pendingWantsToken
  , planAuthUnwrapKey
  , planAuthWrapKey
  , planGenerateKey
  , planGenerateKeyPair
  , planUnwrapKey
  , planWrapKey
  , rsaKeyPairGenMech
  , workFunction
  )
import Haskoki.Operation.KeyManagement.KeyTemplate (obeyWrapTemplate, withKeyTemplate, wrapTemplateNames)
import Haskoki.Operation.Kem
  ( kemAlgOfKey
  , planKemDecaps
  , planKemEncaps
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , ModelFault (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , ResourceRelease (..)
  , StateDelta (..)
  )
import Haskoki.Output (TypedWrite (..), maxOutputBytes)
import Haskoki.Registry
  ( Descriptor (..)
  , MechanismId (..)
  , Operation (..)
  , Registry
  , RoutePolicy (..)
  , lookupBehavior
  )
import Haskoki.Registry.Generated (ckm_SHA256_HMAC, ckm_SHA256_RSA_PKCS)
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  , initFunctionId
  , initOperation
  )
import Haskoki.Registry.Experimental (experimentalEnabled)
import Haskoki.Rules (Rules (..), defaultRules)
import Haskoki.Runtime.Async
  ( AsyncTable
  , JobFunction (..)
  , disableAsyncSession
  , enableAsyncSession
  , isAsyncSession
  , newAsyncTable
  , JobSnapState (..), TerminalState (TermCanceled)
  , sessionJobs, snapshotJob, jobSnapshotState
  )
import Haskoki.Runtime.Attach (Attachment (..), JobExecState (..))
import Haskoki.Runtime.Detached (DetachCtx, claimSettledCancel, detachSlot, openDetached, retireLiveTable)
import Haskoki.Runtime.Detached.Context (dcStore, lookupAttachment)
import Haskoki.Runtime.Detached.JoinComplete (markStateCancel)
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , ControlCfg (..)
  , slotsRemovable
  )
import Haskoki.Runtime.Live
  ( AttrAnswer (..)
  , LiveSettings (..)
  , News (..)
  , Effect (..)
  , FiredRule (..)
  , FlipWait (..)
  , Output (..)
  , Watch
  , attributeAnswer
  , attributeFired
  , checkFile
  , countCall
  , currentSettings
  , firedText
  , forSlot
  , mechanismFired
  , mechanismHidden
  , mechanismRefusalRow
  , mechanismRefused
  , newWatch
  , noEffects
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , applyOpenLimitOverrides
  , defaultInitArgs
  , drainEnvTracer
  , envTracer
  , emitEnvRejectionCause
  , envRules
  , initialize
  , newEnv
  , publish
  , publishPresence
  , restoreStoreState
  , rulesFromConfig
  , seatToken
  , setSwitches
  , setEnvTracer
  , snapshotModel
  , snapshotPresence
  , withHeldModel
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , JobRecord (..)
  , ObjectPut (..)
  , ObjectRecord (orId, orToken)
  , Reconcile (..)
  , ReconcilePlan (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , StoreNews (..)
  , applyNews
  , counterRows
  , raiseCounters
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , noFaults
  , objectToRecord
  , reconcileCredentialsReload
  , reconcileIdentities
  , reconcileJobsReload
  , reconcileReload
  , renderIdentityRefusal
  , tokensWithoutCredentials
  )
import Haskoki.Runtime.Storage.Preflight (aboutStore, renderDemoPinRefusal, renderStoreRefusal, tooManyObjects)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStoreWith, resolveStorePath)
import Haskoki.Runtime.Trace (TraceEvent (..), Tracer, emitTrace, initRefusal, isFsEncodingUtf8, noteTraceDropped, tellUser, tracerFilePath, tracerSkipsStoreWith)
import Haskoki.Runtime.Usdt (Disposition (..), OpMode (..), UsdtOpId, UsdtRetainMap, UsdtStagedMeta (..), dropRetainedMeta, emitOperationEnd, emitPkRecord, emitPolicyReject, functionCode, isVerdictRv, keyFactsOf, newUsdtOpId, noPkFacts, policyReasonOfRv, purgeRetainSession, resolvePk, retainStagedMeta, routeOfFunc, slotKindOfFunc, takeRetainedMeta, usdtLiveMeta, usdtSlotStaged)
import Haskoki.Session
  ( AdmitDeny (..)
  , EffectivePolicy (..)
  , SessionLogin (..)
  , TokenAuth (..)
  , authDurableChanged
  , checkPinLength
  , clearTransientAuth
  , effectivePolicy
  , locksAt
  )
import Haskoki.Transition (AbortInput (..), finishEffect, planCall, planDecoded, planMessageAbort, planTerminate, publishDelta)
import Haskoki.Types
  ( EngineResourceId
  , ExternalHandle (..)
  , Generation (..)
  , Outcome (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  , padLabel32
  , redactShown
  )

-- ---------------------------------------------------------------------------
-- Provisioning constants
-- ---------------------------------------------------------------------------

-- | Home token id in the process store (the detached-path
-- convention; store files are single-provider).
homeTokenId :: TokenId
homeTokenId = TokenId 1

-- | Provisioned token label. The model carries no label (token
-- metadata lives outside 'TokenAuth'), so the C token-info record
-- and fresh-store token rows both use exactly this string.
homeTokenLabel :: String
homeTokenLabel = let (label, _, _) = homeCatalogEntry in label

-- | Provisioned user PIN. The home token's INITIAL user PIN,
-- served until the token is provisioned in-band ('C_InitPIN'
-- or 'C_SetPIN' persist a durable credential that wins from
-- then on); every process seeding this token from configuration
-- agrees on it.
provisionedUserPin :: ByteString
provisionedUserPin = let (_, _, pin) = homeCatalogEntry in BC8.pack pin

-- | Provisioned security-officer PIN. The home token's INITIAL
-- SO PIN, served until in-band provisioning ('C_InitToken' or
-- 'C_SetPIN') persists a durable credential.
provisionedSoPin :: ByteString
provisionedSoPin = let (_, pin, _) = homeCatalogEntry in BC8.pack pin

-- | The legacy positional store identity for a catalog slot:
-- slot @i@ owns @TokenId (i+1)@, so slot 0 keeps 'homeTokenId'
-- and every slot is unique by construction. Configs without
-- pinned @token_ids@ read through this mapping
-- ('Haskoki.Runtime.Catalog.identityCatalog'); pinned configs
-- override it per entry, and the reconciled instance layout
-- ('stdTokenIds') is what the publish path resolves.
tokenIdForSlot :: SlotId -> TokenId
tokenIdForSlot (SlotId n) = TokenId (n + 1)

-- | One slot's LIVE serving credential: the effective label
-- plus the effective PINs. On a SQLite store the durable
-- credential row is the only authority (a stored token without
-- one serves no login); memory mode seeds from the catalog. Every
-- granted provisioning call rewrites exactly its slot's entry
-- after its commit lands, so the view tracks durable truth
-- under the single-writer invariant (the store admits one
-- owner, and every credential write in this process rides the
-- gate-held publish that updates this view next).
data ServingCredential = ServingCredential
  { scLabel :: !String
  , scSoPin :: !ByteString
  , scUserPin :: !(Maybe ByteString)
  } deriving (Eq)

-- | A token that C_InitToken has not made ready yet: it has no label.
scBlank :: ServingCredential -> Bool
scBlank = null . scLabel

-- | 'Show' redacts both PINs (kind and length only); the label
-- renders normally. Explicit inspection reads the exported
-- fields (never 'Show').
instance Show ServingCredential where
  show s = "ServingCredential {scLabel = " ++ show (scLabel s)
    ++ ", scSoPin = " ++ redactShown "pin" (BS.length (scSoPin s))
    ++ ", scUserPin = " ++ showPin (scUserPin s) ++ "}"
    where
      showPin Nothing = "Nothing"
      showPin (Just bs) = "Just " ++ redactShown "pin" (BS.length bs)

-- | The home serving credential: the home catalog entry with
-- both PINs set. The fallback for slots without serving data
-- (manually seated test instances) and for the moot verdict
-- behind an unknown session (the plan refuses those anyway).
homeServing :: ServingCredential
homeServing =
  let (label, so, user) = homeCatalogEntry
  in ServingCredential label (BC8.pack so) (Just (BC8.pack user))

-- | Look up a slot's serving credential, falling back to
-- 'homeServing' for instances without serving data.
servingFor :: Map SlotId ServingCredential -> SlotId -> ServingCredential
servingFor serving slot = Map.findWithDefault homeServing slot serving

-- ---------------------------------------------------------------------------
-- Instance
-- ---------------------------------------------------------------------------

-- | The open process store behind a SQLite-backed instance:
-- the store, the home token the detached context borrows, and
-- the reconciled slot-to-identity layout (durable slots for
-- restored tokens plus seed slots for new ones). The object
-- projection resolves serving slots through this map, so a
-- token moved by the explicit slot-move operation keeps its
-- objects under its durable identity instead of the slot's
-- legacy positional id.
data StdStore = StdStore
  { stdStore :: !Store
  , stdToken :: !TokenId
  , stdTokenIds :: !(Map SlotId TokenId)
  }

-- | The owned standard-surface instance: model environment, live
-- OpenSSL4 backend, per-session find cursors, the optional process
-- store, the effective serving catalog (per-slot labels/PINs as
-- configured), the seated slot-to-identity layout (the reconciled
-- 'stdTokenIds' for SQLite, the pinned 'identityCatalog' for
-- memory; an empty map reads positionally), the live
-- serving-credential view (per-slot
-- effective labels/PINs: catalog-seeded, durable-winning,
-- rewritten by granted provisioning calls), and the dirty slots
-- (serving entries whose authority is unknown after a failed
-- provisioning write: authentication consults them only after a
-- successful re-sync).
data StdInstance = StdInstance
  { siEnv :: !Env
  , siBackend :: !(BackendEnv OpenSSL4)
  , siFind :: !(IORef (Map SessionId [ExternalHandle]))
  , siStore :: !(Maybe StdStore)
  , siCatalog :: !(Map SlotId (String, String, String))
  , siTokenIds :: !(Map SlotId TokenId)
  , siServing :: !(IORef (Map SlotId ServingCredential))
  , siDirty :: !(IORef [SlotId])
  , siSlots :: !SlotEvents
  , siReleaseResources :: !(IO ())
  , siAsyncTable :: !AsyncTable
  , siDetach :: !(Map TokenId DetachCtx)
  , siAsyncViews :: !(IORef (Map SessionId (StablePtr AsyncCtx)))
  , siAsyncBindings :: !(IORef (Map (SessionId, JobFunction) StdAsyncBinding))
  , siAsyncDetached :: !(IORef (Map (SessionId, JobFunction) [Word64]))
  , siNotify :: !(IORef (Map SessionId SessionNotify))
  , siNotifyInvoker :: !NotifyInvoker
  , siLedger :: !(Maybe (IORef [LedgerEvent]))
  , siUsdtRetain :: !(IORef UsdtRetainMap)
    -- | Keys the MAC that names keys in saved operation states.
  , siStateSecret :: !ByteString
  , siLive :: !(Maybe LiveControl)
  -- | Per-key IV counters by key material fingerprint, backing the
  -- AEAD counter generators (memory backend; the store path keeps
  -- its own rows).
  , siIvCounters :: !(IORef (Map ByteString KeyCounter))
  }

-- | The control file's watch, and the configured switches that apply
-- while the file does not say.
data LiveControl = LiveControl !Watch !Switches

-- | Gate-held durable-publication observations, in emission order.
-- Production instances carry 'Nothing' (zero overhead, zero behavior
-- change); engine fixtures inject @Just ref@ through an 'saAssemble'
-- probe override via record update and print the event list for the
-- restart-ledger checker.
data LedgerEvent
  = EvProjectOk
  | EvProjectFault
  | EvBypass
  | EvIssued !Int !Int !Int
  | EvCommitted
  | EvNotCommitted
  | EvUnknown
  | EvReconciled !Bool
  | EvPublished
  deriving (Eq, Show)

-- | The checker's event strings: @project-ok | project-fault |
-- bypass | issued{puts,drops,meta} | committed | not-committed |
-- commit-unknown | reconciled{landed} | published@.
renderLedgerEvent :: LedgerEvent -> String
renderLedgerEvent e = case e of
  EvProjectOk -> "project-ok"
  EvProjectFault -> "project-fault"
  EvBypass -> "bypass"
  EvIssued puts drops meta ->
    "issued{" ++ show puts ++ "," ++ show drops ++ "," ++ show meta ++ "}"
  EvCommitted -> "committed"
  EvNotCommitted -> "not-committed"
  EvUnknown -> "commit-unknown"
  EvReconciled True -> "reconciled{true}"
  EvReconciled False -> "reconciled{false}"
  EvPublished -> "published"

-- | One caller-owned output allocation. Input bytes are copied by the worker;
-- neither its input pointer nor the caller's length-word address is retained.
-- A submit-time live report or flip waits here for the terminal
-- completion: the submit must stay pending while the job owns the
-- caller's buffer.
data StdAsyncBinding = StdAsyncBinding
  { sabFunction :: !JobFunction
  , sabHandle :: !(StablePtr JobHandle)
  , sabOutput :: !(Ptr Word8)
  , sabCapacity :: !Word64
  , sabReport :: !(Maybe CULong)
  , sabFlip :: !Bool
  , sabFlipRule :: !(Maybe FlipWait)
  }

foreign export ccall "haskoki_std_open" haskokiStdOpen
  :: StablePtr InstanceCell -> IO (StablePtr StdInstance)
foreign export ccall "haskoki_std_close" haskokiStdClose
  :: StablePtr StdInstance -> IO ()

-- | The null instance: open failures report NULL, never dangling.
nullStable :: StablePtr StdInstance
nullStable = castPtrToStablePtr nullPtr

-- | Exception boundary for instance-returning exports: failure is NULL.
guardedPtr :: IO (StablePtr StdInstance) -> IO (StablePtr StdInstance)
guardedPtr body = do
  r <- try body
  case r of
    Right p -> pure p
    Left (_ :: SomeException) -> pure nullStable

-- | Sync-failure boundary for the inner opens: an unexpected SYNC
-- exception becomes NULL (explicit sync failures already return
-- NULL directly); ASYNC exceptions propagate after the bracket
-- unwind, so a kill aborts the open instead of being swallowed
-- The @foreign export@ boundary ('haskokiStdOpen') keeps
-- its catch-all: no Haskell exception crosses into C.
guardedSyncPtr :: IO (StablePtr StdInstance) -> IO (StablePtr StdInstance)
guardedSyncPtr body = catch body $ \e ->
  case (fromException e :: Maybe AsyncException) of
    Just ae -> throwIO ae
    Nothing -> pure nullStable

-- | Exception boundary for unit exports: failure is silent (close
-- has no error channel left).
guardedUnit :: IO () -> IO ()
guardedUnit body = do
  r <- try body
  case r of
    Right () -> pure ()
    Left (_ :: SomeException) -> pure ()

-- | Mandatory top-level exception boundary for CK_RV exports: no
-- Haskell exception may cross into C. Ordinary failure surfaces as
-- 'CKR_GENERAL_ERROR'.
guardedRV :: IO CULong -> IO CULong
guardedRV body = do
  r <- try body
  case r of
    Right rv -> pure rv
    Left (_ :: SomeException) -> pure (stdRvOf CKR_GENERAL_ERROR)

-- | Core return code to @CK_RV@.
stdRvOf :: ReturnCode -> CULong
stdRvOf = CULong . fromIntegral . returnCodeToRV

-- | Run against a live instance or report @CKR_GENERAL_ERROR@ on a
-- null or dead one. No Haskell exception crosses into C. The call works
-- on the token as other processes left it ('hearNews').
withStdCtx :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withStdCtx ctx k = guardedRV $ do
  if castStablePtrToPtr ctx == nullPtr
    then pure (stdRvOf CKR_GENERAL_ERROR)
    else do
      inst <- deRefStablePtr ctx
      heard <- hearNews inst
      if heard then k inst else pure (stdRvOf CKR_FUNCTION_FAILED)

-- | 'withStdCtx' for a call that may change the token.
withStdWrite :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withStdWrite ctx k = withStdCtx ctx $ \inst -> withWriteLock inst id (k inst)

-- | Hold the store's write lock from the look at the token to the
-- commit, so that no other process changes it in between. Failing that,
-- the call answers @CKR_FUNCTION_FAILED@. Without a store there is
-- nothing to lock.
withWriteLock :: StdInstance -> (CULong -> a) -> IO a -> IO a
withWriteLock inst refuse act = case stdStore <$> siStore inst of
  Nothing -> act
  Just store -> bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \locked -> do
    heard <- either (const (pure False)) (const (hearNews inst)) locked
    if heard then act else pure (refuse (stdRvOf CKR_FUNCTION_FAILED))

-- | Take over what other processes changed on the token since our last
-- look: its objects, PINs, PIN counters and labels. 'False' when the
-- store cannot be read.
hearNews :: StdInstance -> IO Bool
hearNews inst = case stdStore <$> siStore inst of
  Nothing -> pure True
  Just store -> do
    eNews <- storeNews store
    case eNews of
      Left _ -> pure False
      Right Nothing -> pure True
      Right (Just news) -> do
        applied <- withHeldModel (siEnv inst)
          (pure . bimap (FaultInternal . show) Just . applyNews (siTokenIds inst) news) (pure ())
        let entries = Map.fromList
              [ (slot, ServingCredential (trLabel t) (crSoPin c) (crUserPin c))
              | (slot, tid) <- Map.toList (siTokenIds inst)
              , (t, _) <- snTokens news, trId t == tid
              , c <- snCredentials news, crToken c == tid
              ]
        atomicModifyIORef' (siServing inst) (\m -> (Map.union entries m, ()))
        atomicModifyIORef' (siDirty inst) (\s -> (filter (`Map.notMember` entries) s, ()))
        pure (isRight applied)

-- | Show other processes on which tokens this one has sessions:
-- C_InitToken must refuse for the sessions of any application. The first
-- session on a token opens under the write lock, so it cannot meet a
-- C_InitToken half way.
syncSessionMarks :: StdInstance -> IO ()
syncSessionMarks inst = forM_ (stdStore <$> siStore inst) $ \store -> do
  m <- snapshotModel (siEnv inst)
  forM_ (Map.toList (siTokenIds inst)) $ \(slot, tid) ->
    (if null (sessionsOnSlot m slot) then storeUnmark else storeMark) store (SessionsOn tid)

-- | Production acquisition borrows the already resolved config and hub from
-- the unpublished cell.
haskokiStdOpen :: StablePtr InstanceCell -> IO (StablePtr StdInstance)
haskokiStdOpen cell = guardedPtr $ do
  live <- readLiveInstance cell
  case live of
    Nothing -> pure nullStable
    Just ops -> openStdInstanceWithSlots
      stdAcquisition { saTracer = Just (instTracer ops) }
      (instConfig ops) (instSlots ops)

-- | Injectable acquisition steps for the standard-surface open
-- The production open threads 'stdAcquisition'; probes
-- override steps to fail or count. Every failure arm releases what
-- was acquired through the bracket pairing in 'openStdInstanceWith'
-- (structural: a future step adds its release at its own acquire
-- site instead of relying on far-apart hand pairing).
data StdAcquisition = StdAcquisition
  { saInit :: !(Env -> IO (Outcome ()))
  , saOpenStore :: !(Env -> Config -> IO (Either StdStoreError (Maybe StdStore)))
  , saCloseStore :: !(Maybe StdStore -> IO ())
  , saOpenBackend :: !(IO (EngineResult (BackendEnv OpenSSL4)))
  , saCloseBackend :: !(BackendEnv OpenSSL4 -> IO ())
  , saAssemble :: !(StdInstance -> IO (StablePtr StdInstance))
  , saTracer :: !(Maybe Tracer)
  }

-- | Production acquisition steps.
stdAcquisition :: StdAcquisition
stdAcquisition = StdAcquisition
  { saInit = (`initialize` defaultInitArgs)
  , saOpenStore = openStdStore
  , saCloseStore = closeStdStore
  , saOpenBackend = openBackend "provider=default"
  , saCloseBackend = closeBackend
  , saAssemble = newStablePtr
  , saTracer = Nothing
  }

-- | Open an owned instance from a RESOLVED config: fresh 'Env',
-- provider initialization, catalog provisioning (seat-all, or
-- store reload plus seat-and-commit of missing catalog slots), a
-- live OpenSSL4 backend, and empty find cursors. Any sync failure
-- closes what it opened and reports NULL (the C layer then fails
-- @C_Initialize@ loudly). Exported for catalog-driven
-- test opens.
openStdInstance :: Config -> IO (StablePtr StdInstance)
openStdInstance = openStdInstanceWith stdAcquisition

-- | 'openStdInstance' over injected acquisition steps. The skeleton
-- runs masked with each step restored; every acquired resource
-- carries its release on exactly the region where it is held but
-- unowned (sequential brackets, never nested-double): a throwing
-- backend acquire releases the store, an explicit backend refusal
-- closes the store under mask, and a throwing finish releases
-- backend plus store. Sync failures report NULL; async exceptions
-- unwind through the releases and propagate (the @foreign export@
-- boundary above still maps them to NULL for C).
openStdInstanceWith
  :: StdAcquisition -> Config -> IO (StablePtr StdInstance)
openStdInstanceWith sa cfg = guardedSyncPtr $ mask_ $ do
  let catalog = effectiveCatalog cfg
  when (Map.size catalog > rulesMaxTokens defaultRules) $
    ioError (userError "more tokens than a module serves")
  slots <- newSlotEvents
    [SlotDefinition slot (slotsRemovable cfg) | slot <- Map.keys catalog]
    >>= either (ioError . userError . show) pure
  openStdInstanceWithSlots sa cfg slots

-- | Acquire over an explicit service. Failed acquisition closes that service;
-- successful ownership carries the matching injected releases through close.
-- Each acquired resource has exactly one unwind region.
openStdInstanceWithSlots
  :: StdAcquisition -> Config -> SlotEvents -> IO (StablePtr StdInstance)
openStdInstanceWithSlots sa cfg slots =
  openStdInstanceWithNotify sa cfg slots invokeNativeNotify

-- | The production invoker is explicit ownership, never a global registry or
-- public fault switch. Typed Haskell fixtures may inject a failing action.
openStdInstanceWithNotify
  :: StdAcquisition -> Config -> SlotEvents -> NotifyInvoker -> IO (StablePtr StdInstance)
openStdInstanceWithNotify sa cfg slots invoker = guardedSyncPtr $ mask $ \restore -> do
  let acquire = do
        env <- newEnv (rulesFromConfig cfg)
        case saTracer sa of
          Just tr -> setEnvTracer env tr
          Nothing -> pure ()
        ini <- restore (saInit sa env)
        case ini of
          OutcomeErr _ -> pure nullStable
          OutcomeOk () -> do
            -- The store open runs under the outer mask, NOT restored:
            -- a kill pending at the inner open's unmask point would
            -- otherwise land in the return suffix - after the seed
            -- commit, before this caller installs its release
            -- handler below - stranding the guard while reporting
            -- NULL. Under the mask the handoff (return, match,
            -- handler install) is atomic; the open's own
            -- interruptible waits stay cancellable, and a kill
            -- during them unwinds through the open's own cleanup.
            eStore <- saOpenStore sa env cfg
            case eStore of
              Left err -> refused (renderInitRefusal err)
              Right mStore -> do
                r <- restore (saOpenBackend sa)
                  `onException` saCloseStore sa mStore
                case r of
                  EngineFail err -> saCloseStore sa mStore >> refused (renderCryptoFailure err)
                  EngineOk be -> do
                    let release = saCloseBackend sa be `finally` saCloseStore sa mStore
                    (do
                      inst <- assembleStdInstance env be mStore cfg slots release invoker
                      ptr <- saAssemble sa inst
                      if castStablePtrToPtr ptr == nullPtr
                        then ioError (userError "standard assembly refused")
                        else pure ptr)
                      `onException` release
      -- C_Initialize can only answer CKR_GENERAL_ERROR, so the reason
      -- goes to stderr and, as @<tag>: <reason>@, to the trace.
      refused (tag, why) = do
        tellUser ("C_Initialize fails: " ++ told)
        forM_ (saTracer sa) $ \tr -> do
          -- A file tracer aimed at the store (or its journal, sidecars,
          -- or lock) would corrupt it on drain: skip the row and count
          -- the drop instead of emitting (fail closed).
          skip <- case (scPath (cfgStorage cfg), tracerFilePath tr) of
            (Just db, Just _) -> tracerSkipsStoreWith isFsEncodingUtf8 resolveStorePath tr db
            _ -> pure False
          if skip then noteTraceDropped tr
            else () <$ emitTrace tr (initRefusal tag told) (returnCodeToRV CKR_GENERAL_ERROR)
        pure nullStable
        where
          told = case scPath (cfgStorage cfg) of
            Just db | "store-" `isPrefixOf` tag -> snd (aboutStore db (tag, why))
            _ -> why
  ptr <- (acquire `catch` \e -> case fromException e of
      Just (stop :: SomeAsyncException) -> throwIO stop
      Nothing -> refused ("start-failed", displayException e))
    `onException` closeSlotEvents slots
  when (castStablePtrToPtr ptr == nullPtr) (closeSlotEvents slots)
  pure ptr

-- | Assemble under the acquisition mask. The detached context borrows the
-- existing store; its refusal unwinds in the caller's resource bracket.
assembleStdInstance
  :: Env -> BackendEnv OpenSSL4 -> Maybe StdStore -> Config -> SlotEvents
  -> IO () -> NotifyInvoker -> IO StdInstance
assembleStdInstance env be opened cfg slots release invoker = do
  let mStore = protectStore env <$> opened
  cursors <- newIORef mempty
  table <- newAsyncTable 8
  -- One detach view per seated token (#124): every token's sessions
  -- save and resume that token's jobs. Memory mode serves no
  -- contexts. Any refusal fails the open loudly, as the single
  -- home-token open did before.
  detach <- case mStore of
    Nothing -> pure Map.empty
    Just ss -> do
      let tids = Set.toList (Set.fromList (Map.elems (stdTokenIds ss)))
      fmap Map.fromList $ forM tids $ \tid -> do
        eDetach <- openDetached (stdStore ss) tid
        case eDetach of
          Left deny -> ioError (userError ("standard detached context: " ++ show deny))
          Right dc -> pure (tid, dc)
  (serving, unbacked) <- newServingView mStore cfg
  dirty <- newIORef unbacked
  views <- newIORef Map.empty
  bindings <- newIORef Map.empty
  detached <- newIORef Map.empty
  notify <- newIORef Map.empty
  usdtRetain <- newIORef Map.empty
  secret <- randomBytes be 32 >>= \case
    EngineOk bytes -> pure bytes
    EngineFail err -> ioError (userError ("saved state secret: " ++ show err))
  let switches = noSwitches
        { swWriteProtected = cfgWriteProtected cfg
        , swPinChangeRequired = cfgPinChangeRequired cfg
        , swProtectedAuth = cfgProtectedAuth cfg
        }
  setSwitches env switches Map.empty
  when (isJust mStore) (separateSessionObjects env be)
  live <- forM (ccFile (cfgControl cfg)) $ \path ->
    (`LiveControl` switches)
      <$> newWatch path (map unSlotId (Map.keys (effectiveCatalog cfg)))
  ivCounters <- newIORef Map.empty
  pure (StdInstance env be cursors mStore (effectiveCatalog cfg)
    (seatedIdentities mStore cfg)
    serving dirty slots release table detach views bindings detached notify invoker Nothing usdtRetain secret live ivCounters)

-- | With a store, session objects take their ids from a range that
-- starts at a random place, so that one that becomes a token object
-- does not meet an object of another process ('nextObjectIds').
separateSessionObjects :: Env -> BackendEnv OpenSSL4 -> IO ()
separateSessionObjects env be = do
  r <- randomBytes be 4
  case r of
    EngineOk bs | BS.length bs == 4 -> do
      let place = BS.foldl' (\n b -> n * 256 + fromIntegral b) 0 bs `mod` 2 ^ (30 :: Int)
          start = firstSessionObjectId + place * 2 ^ (32 :: Int)
      _ <- withHeldModel env
        (\m -> pure (Right (Just m { mNextSessionObject = Just start }))) (pure ())
      pure ()
    _ -> ioError (userError "no random bytes for the session object ids")

-- | The serving view of the store: no write for a write-protected
-- token goes through, whichever path asks. The planners refuse
-- first with their own code; this also covers what has no caller to
-- answer to (the close-time counters, the end state of a joined job).
-- What names no token is refused when every token is protected.
protectStore :: Env -> StdStore -> StdStore
protectStore env ss = ss { stdStore = store
  { storeCommit = \delta -> orRefuse NotCommitted (touched delta) (storeCommit store delta)
  , storeResetToken = \tid gen rec ->
      orRefuse NotCommitted [tid] (storeResetToken store tid gen rec)
  , storeReserveJobId = orRefuse Left [] (storeReserveJobId store)
  } }
  where
    store = stdStore ss
    orRefuse :: (StoreError -> a) -> [TokenId] -> IO a -> IO a
    orRefuse refuse tids write = do
      m <- snapshotModel env
      let protected = protectedTokens (stdTokenIds ss) m
      if any (`elem` protected) tids || all (`elem` protected) (Map.elems (stdTokenIds ss))
        then pure (refuse (StoreIO "the token is write-protected"))
        else write
    touched d = map trId (sdPutTokens d) ++ sdDropTokens d
      ++ map (orToken . opRecord) (sdPutObjects d) ++ map jrToken (sdPutJobs d)
      ++ map crToken (sdPutCredentials d) ++ sdDropCredentials d

-- | The tokens that are write-protected right now.
protectedTokens :: Map SlotId TokenId -> Model -> [TokenId]
protectedTokens ids m = [tid | (slot, tid) <- Map.toList ids, tokenProtected m slot]

-- | The instance's slot-to-identity layout: the reconciled store
-- layout where a store is open (restored slots plus seeds), else
-- the configured identity catalog, so pinned @token_ids@ hold for
-- memory instances too (never a positional guess for a pinned
-- slot).
seatedIdentities :: Maybe StdStore -> Config -> Map SlotId TokenId
seatedIdentities mStore cfg = case mStore of
  Just ss -> stdTokenIds ss
  Nothing -> Map.map fst (identityCatalog cfg)

-- | Seed the live serving-credential view. Without a store
-- (memory mode) every catalog slot serves its catalog label and
-- PINs. With a store the token's row has the label, and the durable
-- credential row is the only authority for the PINs: a token's row serves both halves, and a token with
-- no row (a legacy store the open should have refused) is
-- returned as unbacked, so the instance starts with it dirty and
-- authentication against it fails closed instead of falling back
-- to the catalog PINs. A credential load failure fails the whole
-- open loudly, exactly like the detached refusal above: serving
-- must never start on an unknown credential.
newServingView
  :: Maybe StdStore -> Config
  -> IO (IORef (Map SlotId ServingCredential), [SlotId])
newServingView mStore cfg = do
  eRows <- case mStore of
    Nothing -> pure (Right ([], []))
    Just ss -> do
      eTokens <- storeLoadTokens (stdStore ss)
      eCreds <- storeLoadCredentials (stdStore ss)
      pure ((,) <$> (map fst <$> eTokens) <*> eCreds)
  case eRows of
    Left err -> ioError (userError ("standard credential view: " ++ show err))
    Right (tokens, creds) -> do
      ref <- newIORef (Map.fromList
        [ (slot, entry slot triple)
        | (slot, triple) <- Map.toAscList (effectiveCatalog cfg)
        ])
      pure (ref, unbacked)
      where
        ids = case mStore of
          Nothing -> Map.empty
          Just ss -> stdTokenIds ss
        tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
        rowOf slot = find ((== tokenOf slot) . crToken) creds
        labelOf slot configured = maybe configured trLabel
          (find ((== tokenOf slot) . trId) tokens)
        entry slot (configured, so, user) = let label = labelOf slot configured in case (mStore, rowOf slot) of
          (_, Just c) -> ServingCredential label (crSoPin c) (crUserPin c)
          (Nothing, Nothing) ->
            ServingCredential label (BC8.pack so)
              (if null label then Nothing else Just (BC8.pack user))
          -- Store-backed and no row: the entry keeps the label only
          -- and is never read for authentication (the slot starts
          -- dirty and its re-sync refuses).
          (Just _, Nothing) -> ServingCredential label BS.empty Nothing
        unbacked = case mStore of
          Nothing -> []
          Just _ ->
            [ slot | slot <- Map.keys (effectiveCatalog cfg)
            , Nothing <- [rowOf slot] ]

-- | Seat every catalog slot in index order. The first refusal
-- (past the seating bound) fails the whole open loudly - catalogs
-- are never truncated silently.
seatAll :: Env -> [SlotId] -> IO (Either AdmitDeny ())
seatAll _ [] = pure (Right ())
seatAll env (slot : rest) = do
  eSeat <- seatToken env slot
  case eSeat of
    Left deny -> pure (Left deny)
    Right () -> seatAll env rest

-- | Resolve the process store from the configuration: memory stays
-- transient (seat every catalog slot); SQLite opens the store
-- file, reloads token state, reconciles the configured catalog
-- against the durable token identities
-- ('Haskoki.Runtime.Storage.reconcileIdentities'), and seats
-- plus commits each seed the reconciler accepts. The config
-- arrives resolved (the open resolves once, up front); an
-- unopenable store, a refused seating, or a refused
-- reconciliation fails the whole open loudly. Pre-seed refusals
-- of a rollback-journal store that perform no recovery writes
-- leave the database bytes unchanged; completed rollback replays
-- first, and past the seed an unknown commit outcome can leave
-- durable rows, while WAL header switches and fresh schema
-- initialization write before later refusals are decided (full
-- accounting on 'openStdStoreWith').
--
-- The store-open failure is TYPED (settling the untyped edge):
-- every consumer maps failures to NULL uniformly, and the
-- typed cases keep any future dispatch honest instead of matching
-- on message strings. The C initialization path still reports every
-- store-open failure generically (NULL, hence CKR_GENERAL_ERROR),
-- and since R-09c it also best-effort emits one JSONL cause row
-- through the acquisition tracer ('renderInitRefusal'); the rollback
-- close drains once, and disabled tracing, overflow, or sink failure
-- loses the row. Haskell callers receive the typed refusal itself
-- through 'openStdStore'.
data StdStoreError
  = StdStoreSeating !AdmitDeny
  | StdStoreNoPath
  | StdStoreSQLite !StoreError
  | StdStoreReload !AdmitDeny
  | StdStoreCommit
  | StdStoreIdentityRefusal !String
  -- | Stored tokens with no durable credential row in a schema-3
  -- store. Lists every such token, ascending; the refusal returns
  -- before the seed commit and never invents a credential from the
  -- catalog PINs (an earlier WAL-to-rollback switch still rewrites
  -- the header, as for any refusal past connection setup).
  -- (An old-schema store never gets this far: it refuses as
  -- @StdStoreSQLite (StoreNeedsMigration n 3)@ before identity.)
  | StdStoreMigrationRequired ![TokenId]
  -- | @refuse_example_pins@ refuses to seed example PINs onto a
  -- persistent store. Lists every affected token, ascending; the
  -- refusal returns before the seed commit, so no rows land.
  | StdStoreDemoPinsRefused ![TokenId]
  deriving (Eq, Show)

-- | Tag and reason for a refused open, in the words of @store check@
-- where it finds the same thing. The tags are listed in
-- @docs/operations-notes.md@.
renderInitRefusal :: StdStoreError -> (String, String)
renderInitRefusal e = case e of
  StdStoreSeating deny -> ("store-seating-refused", "the configured tokens do not fit (" ++ show deny ++ ")")
  StdStoreNoPath -> ("store-no-path", "storage.kind = \"sqlite\" needs storage.path, the file of the store")
  StdStoreSQLite se -> renderStoreRefusal se
  StdStoreReload AdmitObjectsFull -> tooManyObjects
  StdStoreReload deny -> ("store-reload-refused", "the stored tokens do not fit (" ++ show deny ++ ")")
  StdStoreCommit -> ("store-commit-failed"
    , "the new tokens cannot be written: check the disk space and run haskoki-ctl store check")
  StdStoreIdentityRefusal why -> ("store-identity-refused", why)
  StdStoreMigrationRequired tids -> ("store-migration-required"
    , "no PINs are stored for " ++ intercalate ", " ["token " ++ show (unTokenId t) | t <- tids]
      ++ ": run haskoki-ctl store migrate")
  StdStoreDemoPinsRefused tids -> renderDemoPinRefusal tids

-- | The same for the cryptographic part. The usual cause is a module
-- that was copied out of its bundle alone.
renderCryptoFailure :: BackendError -> (String, String)
renderCryptoFailure err = ("crypto-failed", "OpenSSL does not start: " ++ case err of
  BackendNative { beWhy = why } -> why
  _ -> show err)

openStdStore :: Env -> Config -> IO (Either StdStoreError (Maybe StdStore))
openStdStore env cfg =
  openStdStoreWith
    (\p -> openSQLiteStoreWith p defaultLimits noFaults)
    env
    cfg

-- | 'openStdStore' over an injected store opener: production
-- passes 'openSQLiteStoreWith' with default limits and no faults;
-- fault-injection fixtures pass a scripted opener (custom limits and
-- faults). Load, seat and seed hold the write lock together, so two
-- processes that start on a new store do not both seed it.
-- The reconcile\/seat\/seed flow is identical either way, so injected
-- faults exercise the production open path.
-- The seed commit is the open's only write of store rows to an
-- existing store, and every pre-seed refusal (an old schema first,
-- as @StdStoreSQLite (StoreNeedsMigration n 3)@, then identity, then
-- missing credentials, then a restricted-profile demo seed)
-- returns before it. A pre-seed refusal of a
-- rollback-journal store that performs no recovery writes leaves
-- the database bytes unchanged. Completed hot-journal rollback
-- replays the journal before later refusals are decided; a failed
-- recovery can leave partial replay bytes behind. Ownership and
-- foreign-sidecar refusals precede SQLite: they roll back nothing,
-- and a refused -wal/-shm checkpoints nothing. Past the seed the
-- guarantee ends: a rejected
-- seed ('NotCommitted') writes no seed rows, but an unknown outcome
-- ('CommitUnknown') can leave durable seed rows. And creating a
-- fresh store writes its schema
-- rows - while a refusal before the schema statements, or a failed
-- creation, leaves the created empty file behind, which the next open
-- fills. Configuring the connection additionally
-- switches a WAL-format database to rollback-journal mode, rewriting
-- its header version bytes on success (SQLITE_FULL there surfaces as
-- @StoreFull@).
openStdStoreWith
  :: (FilePath -> IO (Either StoreError Store))
  -> Env
  -> Config
  -> IO (Either StdStoreError (Maybe StdStore))
-- Masked throughout: async exceptions are deferred except at
-- interruptible waits (which stay cancellable, so a stuck open can
-- still be killed), and the whole continuation runs under the
-- cleanup handler below. No case-match gap exists for a kill to
-- slip through between acquiring the store and installing the
-- handler.
openStdStoreWith openPath env cfg = mask_ $ case scKind (cfgStorage cfg) of
      StorageMemory -> do
        eSeat <- seatAll env (Map.keys catalog)
        case eSeat of
          Left deny -> pure (Left (StdStoreSeating deny))
          Right () -> pure (Right Nothing)
      StorageSQLite -> case scPath (cfgStorage cfg) of
        Nothing -> pure (Left StdStoreNoPath)
        Just path -> do
          eStore <- openPath path
          case eStore of
            Left err -> pure (Left (StdStoreSQLite err))
            -- An async exception anywhere below (each 'Left' already
            -- closes) must not strand the open store: close it and
            -- rethrow, so a cancelled open never leaks the lock. The
            -- whole body runs masked (see above), so no handoff gap
            -- exists between acquiring the store and installing this
            -- handler.
            Right store ->
              (do
                eLocked <- storeBeginWrite store
                eLoaded <- either (pure . Left) (const (storeLoadTokens store)) eLocked
                case eLoaded of
                  Left err -> do
                    storeClose store
                    pure (Left (StdStoreSQLite err))
                  Right loaded -> do
                    applyOpenLimitOverrides env cfg
                    eRestored <- restoreStoreState env loaded
                    case eRestored of
                      Left deny -> do
                        storeClose store
                        pure (Left (StdStoreReload deny))
                      Right () -> do
                        eReserved <- reserveDurableCounters env store
                        case eReserved of
                          Left err -> do
                            storeClose store
                            pure (Left (StdStoreSQLite err))
                          Right () ->
                            -- Durable identity reconciliation: the
                            -- configured catalog must name every
                            -- stored token at its durable slot (the
                            -- durable label serves). A shrunk
                            -- catalog, a reorder of pinned ids, or an
                            -- insertion that shifts slots
                            -- REFUSES here (never prunes or moves
                            -- silently), failing the
                            -- whole open with the reconciler's
                            -- actionable message; accepted seeds
                            -- seat and commit below.
                            case reconcileIdentities desired [t | (t, _) <- loaded] of
                              Left refusal -> do
                                storeClose store
                                pure (Left (StdStoreIdentityRefusal (renderIdentityRefusal refusal)))
                              Right plan -> do
                                -- Every stored token must carry its
                                -- durable credential row. A token
                                -- written before credentials were
                                -- seeded refuses as migration-required,
                                -- after the identity check so drift
                                -- reports first; the catalog PINs never
                                -- stand in for a missing row.
                                eCreds <- storeLoadCredentials store
                                case eCreds of
                                  Left err -> do
                                    storeClose store
                                    pure (Left (StdStoreSQLite err))
                                  Right creds ->
                                    case tokensWithoutCredentials [t | (t, _) <- loaded] (map crToken creds) of
                                      legacy@(_ : _) -> do
                                        storeClose store
                                        pure (Left (StdStoreMigrationRequired legacy))
                                      [] -> seatAndSeed store loaded plan
              -- A close that fails during cancellation (e.g. an
              -- injected FaultClose) must not replace the original
              -- exception: the primary failure wins. Retry once: the
              -- backend marks a failed close for a real retry, so a
              -- one-shot fault clears here; a persistently failing
              -- close is swallowed after the retry (nothing is left
              -- to retry it, and the original exception must stand).
              -- (On the sync paths above, closes are direct and
              -- their errors return normally; this handler fires
              -- only on exception.)
              <* storeEndWrite store) `onException` closeQuietly store
  where
    catalog = effectiveCatalog cfg
    -- Best-effort close for cancellation cleanup with a SINGLE
    -- deadline across both attempts: a supervisor thread owns one
    -- 10s timeout over up-to-two sequential closes (a slow failure
    -- no longer buys a fresh budget the way per-attempt timeouts
    -- did - worst case is 10s total, never ~20s). The supervisor
    -- publishes completion in 'finally' and the parent waits
    -- uninterruptibly, so a concurrent async kill cannot supersede
    -- the original exception mid-join: the kill stays pending until
    -- the bounded wait completes, and the original keeps unwinding
    -- afterwards. The attempt thread runs explicitly unmasked, so
    -- its own waits stay cancellable; a wedged attempt is abandoned
    -- by the supervisor's timeout (the waiter is abandoned, never
    -- the release). A close that fails outright is retried once (a
    -- one-shot injected fault clears); then we move on.
    -- Residual: the bound covers every Haskell-level wait. A kernel
    -- stall inside an UNSAFE foreign call in the close path (this
    -- module's own 'removeLink', external sqlite bindings) under
    -- a single capability - which the shipped provider pins (see
    -- cbits/rts_bootstrap.c) - occupies the sole capability, so
    -- even the supervisor's timer cannot fire. That is a platform
    -- limit (Haskell timeouts cannot preempt unsafe FFI), not a
    -- closable gap: no Haskell-level restructuring survives it.
    closeQuietly s = do
      done <- newEmptyMVar :: IO (MVar ())
      _ <- forkIOWithUnmask (\unmask -> unmask (supervise done))
      uninterruptibleMask_ (takeMVar done)
      where
        supervise doneM =
          (do att <- newEmptyMVar :: IO (MVar ())
              _ <- forkIO (tryTwice >> putMVar att ())
              _ <- timeout (10 * 1000000) (takeMVar att)
              pure ())
          `finally` putMVar doneM ()
        tryTwice = do
          e1 <- try (storeClose s) :: IO (Either SomeException ())
          case e1 of
            Right () -> pure ()
            Left (_ :: SomeException) -> do
              e2 <- try (storeClose s) :: IO (Either SomeException ())
              case e2 of
                Right () -> pure ()
                Left (_ :: SomeException) -> pure ()
    seatAndSeed store loaded plan = do
      let seeds = planSeeds plan
      eSeat <- seatAll env [trSlot t | t <- seeds]
      case eSeat of
        Left deny -> do
          storeClose store
          pure (Left (StdStoreSeating deny))
        Right () -> do
          -- A fresh durable token carries its catalog PINs as its
          -- credential from the start, in the same transaction: a
          -- later catalog PIN edit never rebinds a token that already
          -- exists.
          let seedCreds =
                [c | t <- seeds, Just c <- [catalogCredential cfg (trId t)]]
              demoSeeds = [crToken c | c <- seedCreds, isDemoCredential c]
          if cfgRefuseExamplePins cfg && not (null demoSeeds)
            then do
              storeClose store
              pure (Left (StdStoreDemoPinsRefused demoSeeds))
            else do
              -- Warn before the commit (a failed commit leaves a
              -- spurious line in the log, never a silent seed).
              unless (null demoSeeds) $ do
                hPutStrLn stderr (renderDemoPinWarning demoSeeds)
                hFlush stderr
              res <- if null seeds
                then pure Committed
                else storeCommit store emptyDelta
                  { sdPutTokens = seeds, sdPutCredentials = seedCreds }
              case res of
                Committed ->
                  let slotIds = Map.fromList
                        ([(trSlot t, trId t) | (t, _) <- loaded]
                          ++ [(trSlot t, trId t) | t <- seeds])
                  in pure (Right (Just (StdStore store homeTokenId slotIds)))
                _ -> do
                  storeClose store
                  pure (Left StdStoreCommit)
    desired = desiredTokens cfg

-- | Raise the counters of a freshly loaded model past the stored ones
-- ('raiseCounters'). A meta load failure or an unreadable counter
-- refuses the open.
reserveDurableCounters :: Env -> Store -> IO (Either StoreError ())
reserveDurableCounters env store = do
  eMeta <- storeLoadMeta store
  m <- snapshotModel env
  case eMeta >>= (`raiseCounters` m) of
    Left err -> pure (Left err)
    Right raised -> do
      _ <- withHeldModel env (\_ -> pure (Right (Just raised))) (pure ())
      pure (Right ())

-- | Close the process store, if any. Always succeeds (the close
-- path has no error channel).
closeStdStore :: Maybe StdStore -> IO ()
closeStdStore Nothing = pure ()
closeStdStore (Just ss) = storeClose (stdStore ss)

-- | Best-effort close flush: persist the final handle/object-revision
-- high-waters as a meta-only delta so the next open's reservation
-- observes this generation's high-waters (consecutive read-only
-- open/find/close cycles thus never alias handles). The delta
-- commits ONLY when an in-memory high-water advanced past the
-- persisted counter, so session-ephemeral burns and byte-neutral
-- closes leave the durable image untouched. Memory instances flush
-- nothing; store failures and exceptions are swallowed (the close
-- path has no error channel). A meta LOAD failure falls back to
-- the unconditional write attempt (the close path cannot refuse).
flushDurableCounters :: StdInstance -> IO ()
flushDurableCounters inst = case siStore inst of
  Nothing -> pure ()
  Just (StdStore store _ _) -> do
    r <- try $ (`finally` storeEndWrite store) $ do
      _ <- storeBeginWrite store
      m <- snapshotModel (siEnv inst)
      eMeta <- storeLoadMeta store
      -- Never below the counter of another process.
      let ahead = filter (exceeds (fromRight [] eMeta))
            [ ("handle_counter", mNextHandle m)
            , ("revision_counter", mObjectRevHW m)
            ]
      unless (null ahead) $ do
        _ <- storeCommit store emptyDelta
          { sdPutMeta = [(key, show cur) | (key, cur) <- ahead] }
        pure ()
    case r of
      Left (_ :: SomeException) -> pure ()
      Right () -> pure ()
  where
    exceeds :: [(String, String)] -> (String, Int) -> Bool
    exceeds meta (key, cur) = case lookup key meta >>= readMaybe of
      Just n -> cur > n
      Nothing -> True

-- | Close: shut the backend and the process store, then release
-- the handle. Idempotent on NULL, silent on failure.
haskokiStdClose :: StablePtr StdInstance -> IO ()
haskokiStdClose ctx = guardedUnit $
  if castStablePtrToPtr ctx == nullPtr
    then pure ()
    else mask_ $ do
      inst <- deRefStablePtr ctx
      flushDurableCounters inst
      let closeOwned = siReleaseResources inst `finally` freeStablePtr ctx
      (do
        -- Retire associations even if cancellation/native release later fails.
        writeIORef (siNotify inst) Map.empty
        views <- readIORef (siAsyncViews inst)
        (do
          finishAll (map (cancelStdAsyncJobs inst) (Map.keys views))
          forM_ (Map.elems (siDetach inst)) $ \dc -> do
            _ <- retireLiveTable dc
            pure ()) `finally` forM_ (Map.keys views) (freeStdAsyncView inst))
        `finally` closeOwned

-- | Borrowed views own only their StablePtr and live job handles. Their backend
-- and detached context are owned by Standard, so the proof close is never used.
cancelStdAsyncJobs :: StdInstance -> SessionId -> IO ()
cancelStdAsyncJobs inst sid = mask_ $ do
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view -> do
    c <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive c)
    forM_ handles $ \ptr -> do
      _ <- haskokiAsyncCancel view (castPtrToStablePtr ptr)
      pure ()
  dropStdAsyncBindings inst sid

-- | Abandon a closing session's async jobs: held joins relinquish
-- back to idle with their rows live and joinable, then the local
-- jobs go terminal-canceled, so close cannot strand a claimed job
-- behind a dead owner (#97 for joined jobs). A failed unlock
-- propagates with the session and its bindings preserved for
-- retry.
abandonStdAsyncJobs :: StdInstance -> SessionId -> IO ()
abandonStdAsyncJobs inst sid = mask_ $ do
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view -> do
    c <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive c)
    forM_ handles $ \ptr ->
      haskokiAsyncAbandon view (castPtrToStablePtr ptr)
  dropStdAsyncBindings inst sid

dropStdAsyncBindings :: StdInstance -> SessionId -> IO ()
dropStdAsyncBindings inst sid = mask_ $ do
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) bindings, ())
  -- Detached ids are forgotten, never resolved: closing must not
  -- cancel durable records (#97).
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) m, ())

freeStdAsyncView :: StdInstance -> SessionId -> IO ()
freeStdAsyncView inst sid = mask_ $ do
  view <- atomicModifyIORef' (siAsyncViews inst) $ \views ->
    (Map.delete sid views, Map.lookup sid views)
  -- Retire strictly before free, and defer the free behind the
  -- entry's borrow count: a caller resuming after the release
  -- meets the tombstone and refuses instead of dereferencing a
  -- freed pointer, a caller admitted before it holds its borrow
  -- across its dereference, and the next owner of a recycled
  -- index re-registers over the tombstone.
  forM_ view releaseBorrowedView

-- ---------------------------------------------------------------------------
-- Template frames (pure)
-- ---------------------------------------------------------------------------

-- | Bound on attributes per frame (alias of the pinned single
-- source of truth 'maxTemplateEntries' in core, which the in-process
-- codec enforces too; ConfigSpec pins the value).
-- Caller templates are small; the C packer enforces the same bound,
-- and this re-check closes the loop for any frame source.
-- @limits.attribute_entries@ does NOT drive this bound (reserved
-- key, disclosed in the capabilities report).
maxTemplateAttrs :: Word64
maxTemplateAttrs = fromIntegral maxTemplateEntries

-- | Template-frame faults: truncation (short header, short record,
-- value overrun, trailing bytes), count past 'maxTemplateAttrs',
-- an unknown attribute-type id, a value that misses its owning
-- type's shape, or an attribute that only the token assigns. Callers map truncation to @CKR_ARGUMENTS_BAD@,
-- unknown types to @CKR_ATTRIBUTE_TYPE_INVALID@, and bad values to
-- @CKR_ATTRIBUTE_VALUE_INVALID@.
data FrameError
  = FrameTruncated
  | FrameTooManyAttrs
  | FrameUnknownType !Word64
  | FrameBadValue !AttributeType
  | FrameReadOnly !AttributeType
  deriving (Eq, Show)

-- | Parse one template frame: @count:u64le@ then @count@ records of
-- @type:u64le, len:u64le, value:len bytes@. Consumption must be
-- exact (trailing bytes fail closed). Type ids resolve through
-- the generated inventory to names and then to the model
-- inventory; values decode in caller-native order (little-endian
-- @CK_ULONG@, one-byte @CK_BBOOL@, raw bytes).
parseTemplateFrame :: ByteString -> Either FrameError [(AttributeType, AttributeValue)]
parseTemplateFrame bs = frameRecords bs >>= decodeFrameRecords

frameRecords :: ByteString -> Either FrameError [(Word64, ByteString)]
frameRecords bs = case takeU64le bs of
  Nothing -> Left FrameTruncated
  Just (n, rest)
    | n > maxTemplateAttrs -> Left FrameTooManyAttrs
    | otherwise -> case takeRecords (fromIntegral n) rest of
        Nothing -> Left FrameTruncated
        Just (entries, trailing)
          | BS.null trailing -> Right entries
          | otherwise -> Left FrameTruncated
  where
    takeRecords :: Int -> ByteString -> Maybe ([(Word64, ByteString)], ByteString)
    takeRecords 0 rest = Just ([], rest)
    takeRecords k rest = do
      (t, r1) <- takeU64le rest
      (len64, r2) <- takeU64le r1
      let len = fromIntegral len64
      if BS.length r2 < len
        then Nothing
        else do
          let (val, r3) = BS.splitAt len r2
          (more, r4) <- takeRecords (k - 1) r3
          pure ((t, val) : more, r4)

-- | Decode the records of a template that creates an object. The token
-- assigns @CKA_UNIQUE_ID@ itself (PKCS#11 v3.2 section 4.4.1).
decodeCreationRecords :: [(Word64, ByteString)] -> Either FrameError [(AttributeType, AttributeValue)]
decodeCreationRecords recs = do
  entries <- decodeFrameRecords recs
  if any ((== AttrUniqueId) . fst) entries
    then Left (FrameReadOnly AttrUniqueId)
    else Right entries

-- | Decode raw template records (native type id, value bytes) in
-- order: the one value decoder for every caller template, shared
-- by the primary frame ('parseTemplateFrame') and the
-- params-embedded templates (SP 800-108 additional keys), so both
-- admit the same encodings and refuse the same malformed ones with
-- the same 'FrameError' (and so the same @CK_RV@ via
-- 'frameErrorRV'). Unknown ids are 'FrameUnknownType'; values off
-- their type's shape are 'FrameBadValue'.
decodeFrameRecords :: [(Word64, ByteString)] -> Either FrameError [(AttributeType, AttributeValue)]
decodeFrameRecords = mapM decodeEntry
  where
    decodeEntry :: (Word64, ByteString) -> Either FrameError (AttributeType, AttributeValue)
    decodeEntry (t, val) = case attributeTypeById t of
      Nothing -> Left (FrameUnknownType t)
      Just at -> case decodeNativeValue at val of
        Nothing -> Left (FrameBadValue at)
        Just v -> Right (at, v)

-- | Take one little-endian u64.
takeU64le :: ByteString -> Maybe (Word64, ByteString)
takeU64le bs
  | BS.length bs < 8 = Nothing
  | otherwise =
      let (h, rest) = BS.splitAt 8 bs
      in Just (foldr step 0 (BS.unpack h), rest)
  where
    step :: Word8 -> Word64 -> Word64
    step b acc = acc `shiftL` 8 .|. fromIntegral b

-- | Decode one caller-native attribute value against its owning
-- type's shape: booleans are one byte of 0x00\/0x01, unsigned
-- longs are 8-byte little-endian over the whole 'Word64' domain,
-- byte arrays are raw bytes bounded by 'maxAttributeBytes'.
-- 'AttrEcParams' additionally maps DER curve OIDs to engine curve
-- names ('ecParamsFromWire'), and a template arrives as a frame of its
-- own ('expandTemplates').
decodeNativeValue :: AttributeType -> ByteString -> Maybe AttributeValue
decodeNativeValue t bs
  | t `elem` templateAttrs = if BS.null bs then Just (ValBytes bs) else
      case parseTemplateFrame bs of
        Right entries
          | m <- Map.fromList entries, Map.size m == length entries ->
              Just (ValBytes (encodeTemplate (Map.toAscList m)))
        _ -> Nothing
  | shapeMatches t (ValBool False) = case BS.unpack bs of
      [0] -> Just (ValBool False)
      [1] -> Just (ValBool True)
      _ -> Nothing
  | shapeMatches t (ValULong 0) = ValULong <$> decodeULongLE bs
  | BS.length bs > maxAttributeBytes = Nothing
  | t == AttrEcParams = Just (ValBytes (ecParamsFromWire bs))
  | otherwise = Just (ValBytes bs)

-- | 8-byte little-endian decoding; total over 8-byte inputs
-- (only wrong lengths reject). Platform-width conversions guard
-- at their own site (e.g. 'Haskoki.Object.decodeHandle').
decodeULongLE :: ByteString -> Maybe Word64
decodeULongLE bs
  | BS.length bs /= 8 = Nothing
  | otherwise = Just (foldr (\b acc -> acc `shiftL` 8 .|. fromIntegral b) 0 (BS.unpack bs))

-- ---------------------------------------------------------------------------
-- Wire mappings (pure)
-- ---------------------------------------------------------------------------

-- | Map @CKA_EC_PARAMS@ wire bytes to the engine curve name: the
-- DER object identifiers for the covered curves (RFC 5480 section
-- 2.1.1 for the SEC curves, RFC 5639 for brainpool, RFC 8410 for
-- the Edwards and Montgomery curves) become engine names; anything
-- else passes through for the engine to refuse. The single shared
-- OID-to-name source ('Haskoki.Der.ecParamsNameOfOid'), also used
-- by the core read view (pinned both ways by KeyImportSpec).
ecParamsFromWire :: ByteString -> ByteString
ecParamsFromWire bs = case ecParamsNameOfOid bs of
  Just name -> name
  Nothing -> bs

-- | Map an engine curve name back to @CKA_EC_PARAMS@ wire bytes
-- (the inverse of 'ecParamsFromWire' on the known curves;
-- anything else passes through).
ecParamsToWire :: ByteString -> ByteString
ecParamsToWire bs = case lookup bs nameToOid of
  Just oid -> oid
  Nothing -> bs
  where
    nameToOid = [(name, oid) | (name, oid, _, _) <- curveTable]
      ++ [(name, oid) | (name, oid, _, _) <- edwardsTable]
      ++ [(name, oid) | (name, oid, _) <- montgomeryTable]

-- ---------------------------------------------------------------------------
-- Scalar projections (pure)
-- ---------------------------------------------------------------------------

-- | Project a session onto C scalars: @(slot, readOnly, login,
-- deviceError)@. Login codes are provider-local (0 public, 1
-- user, 2 SO, 3 context grant); the C side maps them onto
-- @CK_STATE@. The device error is always zero (no device).
sessionScalars :: SessionState -> (Word64, Word64, Word64, Word64)
sessionScalars st =
  ( fromIntegral (unSlotId (ssSlot st))
  , if ssReadOnly st then 1 else 0
  , loginCode (ssLogin st)
  , 0
  )
  where
    loginCode LoginPublic = 0
    loginCode LoginUser = 1
    loginCode LoginSO = 2
    loginCode LoginContextUser = 3

-- | Project a slot's token liveness onto C scalars:
-- @(sessionCount, rwSessionCount, userLocked, soLocked,
-- userPinState, soPinState)@. A slot without a token projects all
-- zeros. The state words add up: 1 a wrong PIN since the last
-- success, 2 one more locks, 4 the PIN must be changed, 8 the token
-- has its own PIN pad (user word only). The C side maps them onto
-- @CKF_*@ flags.
tokenScalars :: Rules -> Model -> SlotId -> (Word64, Word64, Word64, Word64, Word64, Word64)
tokenScalars rules m slot = case lookupTokenAuth m slot of
  Nothing -> (0, 0, 0, 0, 0, 0)
  Just auth ->
    let ss = sessionsOnSlot m slot
        limit = epMaxPinAttempts (effectivePolicy rules)
        state n =
          (if n > 0 then 1 else 0) + (if locksAt limit (n + 1) then 2 else 0)
        sw = tokenSwitches m slot
        userExtra =
          (if swPinChangeRequired sw && not (taPinChanged auth) then 4 else 0)
            + (if swProtectedAuth sw then 8 else 0)
    in ( fromIntegral (length ss)
       , fromIntegral (length (filter (not . ssReadOnly) ss))
       , if taUserLocked auth then 1 else 0
       , if taSoLocked auth then 1 else 0
       , state (taUserAttempts auth) + userExtra
       , state (taSoAttempts auth))

-- | Project the ONE effective session/PIN policy onto C scalars:
-- @(providerMaxSessions, tokenMaxSessions, tokenMaxRwSessions,
-- pinMinLen, pinMaxLen, maxPinAttempts)@. This is the same
-- 'effectivePolicy' admission reads, so native metadata and the
-- session gate cannot drift apart. Provider capacity and the
-- per-token maxima are separate scalars even though they are
-- equal while the gate is global; live counts ride 'tokenScalars'.
policyScalars :: Rules -> (Word64, Word64, Word64, Word64, Word64, Word64)
policyScalars rules =
  let p = effectivePolicy rules
  in ( fromIntegral (epProviderMaxSessions p)
     , fromIntegral (epTokenMaxSessions p)
     , fromIntegral (epTokenMaxRwSessions p)
     , fromIntegral (epPinMinLen p)
     , fromIntegral (epPinMaxLen p)
     , fromIntegral (epMaxPinAttempts p)
     )

-- ---------------------------------------------------------------------------
-- PIN comparison (pure)
-- ---------------------------------------------------------------------------

-- | PIN equality. Lengths must agree - checked first, so a
-- length mismatch short-circuits - and every byte must agree
-- (the fold touches all paired bytes regardless of where a
-- content mismatch sits, so mismatch POSITION never leaks).
-- PIN-compare ruling (accepted, not full constant-time): the length
-- check leaks at most length-equality per attempt; attempts are
-- lockout-limited (wrong guesses count down to CKR_PIN_LOCKED),
-- the nanosecond delta sits at the end of a millisecond login
-- path, and a Haskell rewrite could not honestly promise machine
-- constant-time (laziness/GC). The old "Constant-time" label
-- overstated this; the code is unchanged.
pinsMatch :: ByteString -> ByteString -> Bool
pinsMatch a b =
  BS.length a == BS.length b
    && foldl' (\acc (x, y) -> acc .|. (x `xor` y)) 0 (BS.zip a b) == 0

-- | Select only the requested session and function, without invoking a worker.
lookupStdAsyncBinding
  :: SessionId -> JobFunction -> Map (SessionId, JobFunction) a -> Maybe a
lookupStdAsyncBinding sid function = Map.lookup (sid, function)

foreign export ccall "haskoki_std_async_complete" haskokiStdAsyncComplete
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr AsyncData -> IO CULong
foreign export ccall "haskoki_std_async_get_id" haskokiStdAsyncGetId
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_async_join" haskokiStdAsyncJoin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong

-- The C state lock serializes these transactions. Resolve the authoritative
-- session before reading the bounded selector; never infer a function from a
-- different binding or persistent record. The raw selector travels with
-- its family so name-selected calls can match it exactly.
withStdAsyncFunction
  :: StablePtr StdInstance -> CULong -> Ptr Word8
  -> (StdInstance -> SessionId -> ByteString -> JobFunction -> IO CULong) -> IO CULong
withStdAsyncFunction ctx h name action =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eName <- readAsyncFunctionName name
    case eName of
      Left code -> pure (stdRvOf code)
      Right nameBytes -> case matchAsyncFunctionFamily nameBytes of
        Left code -> pure (stdRvOf code)
        Right function -> action inst sid nameBytes function

withStdAsyncBinding
  :: StdInstance -> SessionId -> JobFunction
  -> (StablePtr AsyncCtx -> StdAsyncBinding -> IO CULong) -> IO CULong
withStdAsyncBinding inst sid function action = do
  bindings <- readIORef (siAsyncBindings inst)
  case lookupStdAsyncBinding sid function bindings of
    Nothing -> pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)
    Just binding -> do
      views <- readIORef (siAsyncViews inst)
      maybe (pure ckrGeneralError) (`action` binding) (Map.lookup sid views)

removeStdAsyncBinding :: StdInstance -> SessionId -> JobFunction -> IO ()
removeStdAsyncBinding inst sid function =
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.delete (sid, function) bindings, ())

-- A worker may already have freed its opaque token. Membership is the only
-- permitted liveness test; cancellation goes through the worker (including
-- cancelJoined), never a native-token dereference in this adapter.
cancelStdAsyncHandle :: StablePtr AsyncCtx -> StablePtr JobHandle -> IO CULong
cancelStdAsyncHandle view handle = do
  c <- deRefStablePtr view
  live <- readIORef (acLive c)
  if Set.member (castStablePtrToPtr handle) live
    then haskokiAsyncCancel view handle
    else pure ckrOk

-- | Cancel a session's live async binding, keeping it when the
-- cancel could not take effect (its durable mark failed): the
-- retry re-drives the mark instead of answering OK over a live
-- durable row. Any other outcome drops the binding and answers
-- OK, as before.
cancelStdAsyncBinding :: StdInstance -> SessionId -> JobFunction -> IO CULong
cancelStdAsyncBinding inst sid function = mask_ $ do
  bindings <- readIORef (siAsyncBindings inst)
  case lookupStdAsyncBinding sid function bindings of
    Nothing -> pure ckrOk
    Just binding -> do
      views <- readIORef (siAsyncViews inst)
      case Map.lookup sid views of
        Nothing -> do
          removeStdAsyncBinding inst sid function
          pure ckrOk
        Just view -> do
          rv <- cancelStdAsyncHandle view (sabHandle binding)
          if rv == stdRvOf CKR_OPERATION_CANCEL_FAILED
            then pure rv
            else do
              removeStdAsyncBinding inst sid function
              pure ckrOk

-- | Remember one GetID-issued persistent id under its detaching
-- session, so a later matching C_SessionCancel can resolve the
-- idle record (#97). Entries are consumed by cancel and dropped
-- by close (which never resolves records itself).
recordStdAsyncDetached :: StdInstance -> SessionId -> JobFunction -> Word64 -> IO ()
recordStdAsyncDetached inst sid function pid =
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.insertWith (++) (sid, function) [pid] m, ())

-- | Cancel a session's detached (GetID-issued, still idle) jobs
-- (#97). Jobs already attached elsewhere stay intact, terminal
-- records stay terminal; idle records resolve canceled, durably,
-- so a later join reports CKR_SAVED_STATE_INVALID instead of
-- delivering (#112). Answers CKR_OK when nothing needed canceling; a
-- failed store write is reported so cancel never claims an effect
-- it did not take. Jobs another process holds are skipped
-- without a write, and a refused cancel keeps the ids queued so
-- the retry refuses again (#97 follow-up).
cancelStdAsyncDetached :: StdInstance -> SessionId -> JobFunction -> IO CULong
cancelStdAsyncDetached inst sid function = mask_ $ do
  model <- snapshotModel (siEnv inst)
  -- The session's own token owns its detached ids (#124). No
  -- session or no context for its token means no durable records
  -- exist: drop any tracked ids, as before.
  let mDc = do
        st <- lookupSession model sid
        Map.lookup (slotTokenId inst (ssSlot st)) (siDetach inst)
  case mDc of
    Nothing -> do
      _ <- atomicModifyIORef' (siAsyncDetached inst) $ \m ->
        (Map.delete (sid, function) m, ())
      pure ckrOk
    Just dc -> do
      -- Taken before any writability check: a GetID racing this
      -- cancel must land either in this batch or in the next cancel,
      -- never in a dropped entry. A session-only cancel carries no
      -- ids and touches memory only, so write protection must not
      -- block it; a refused cancel requeues the ids instead, so the
      -- retry refuses again instead of answering OK with nothing
      -- canceled. Each id's state and attachment are read first: an
      -- id that needs no write drops silently even under write
      -- protection, and only ids whose cancellation still needs a
      -- write meet the writability gate.
      pids <- atomicModifyIORef' (siAsyncDetached inst) $ \m ->
        (Map.delete (sid, function) m, Map.findWithDefault [] (sid, function) m)
      case pids of
        [] -> pure ckrOk
        _ -> cancelRecords dc pids
  where
    cancelRecords dc pids = do
      -- Each id takes the store's write lock itself, like join: one
      -- commit consumes the held transaction ('beginTxn'), so a
      -- batch-wide lock would leave every id after the first
      -- unprotected. A refused lock fails the id, which requeues
      -- for the retry like any other failed write (#97 follow-up).
      -- Probing and writing stay under the same per-id lock, so a
      -- job another process completes mid-batch is seen terminal
      -- instead of canceled.
      protected <- storeWriteProtected inst sid
      blocked <- newIORef False
      failed <- fmap catMaybes $ forM pids $ \pid ->
        withWriteLock inst (const (Just pid)) (cancelOne dc protected blocked pid)
      unless (null failed) (requeue failed)
      refused <- readIORef blocked
      -- Cancel's published list (v3.2 5.6.5) carries the
      -- cancel-failed code for a cancel that cannot land, not
      -- the protection code.
      pure (if refused then stdRvOf CKR_OPERATION_CANCEL_FAILED
            else if null failed then ckrOk else ckrGeneralError)
    cancelOne dc protected blocked pid = do
      eJobs <- storeLoadJobs (dcStore dc)
      case eJobs of
        Left _ -> pure (Just pid)
        Right jobs ->
          case [r | r <- jobs, jrPersistentId r == pid] of
            [] -> pure Nothing
            (rec : _) -> case jrState rec of
              JobQueued -> cancelIfIdle dc protected blocked pid rec
              JobReady -> cancelIfIdle dc protected blocked pid rec
              _ -> pure Nothing
    cancelIfIdle dc protected blocked pid rec = do
      mAtt <- lookupAttachment dc pid
      case mAtt of
        Just (AttActive _ _) -> pure Nothing
        Just (AttTerminal _) -> pure Nothing
        Just (AttClaim {}) -> pure Nothing
        _ -> do
          -- Idle here says nothing about other processes (the join
          -- gate already says so): a job marked WorkingOn elsewhere
          -- belongs to them, and canceling it would steal their
          -- live job, so it is skipped without a write.
          elsewhere <- storeMarkedElsewhere (dcStore dc) (WorkingOn pid)
          if elsewhere
            then pure Nothing
            else if protected
              then writeIORef blocked True >> pure (Just pid)
              else do
                merr <- markStateCancel dc pid rec JobCanceled
                pure (pid <$ merr)
    requeue pids = atomicModifyIORef' (siAsyncDetached inst) $ \m ->
      (Map.insertWith (++) (sid, function) pids m, ())

foreign export ccall "haskoki_std_async_remember" haskokiStdAsyncRemember
  :: StablePtr StdInstance -> CString -> CULong -> CInt -> CULong -> CInt
  -> CString -> Int64 -> Int64 -> CString -> Int64 -> Int64 -> Int64 -> IO ()

-- | A submit answered pending under a live report or flip rule: the
-- rule waits on the just-installed binding for the terminal
-- completion. Unknown submitters and missing bindings are not ours
-- and stay untouched; exceptions never cross into C.
haskokiStdAsyncRemember
  :: StablePtr StdInstance -> CString -> CULong -> CInt -> CULong -> CInt
  -> CString -> Int64 -> Int64 -> CString -> Int64 -> Int64 -> Int64 -> IO ()
haskokiStdAsyncRemember ctx pName (CULong h) (CInt reports) (CULong report) (CInt doFlip)
    pRule cSlot cOrigin pSelector cOrdinal cIndex cRev = do
  r <- try remember
  pure $ case r of
    Right () -> ()
    Left (_ :: SomeException) -> ()
  where
    -- Only a terminal code waits: a reported retry code would
    -- answer pending (the submit already says pending) or short
    -- buffer for a retired job, stranding the client's retry at
    -- not-initialized, so both are dropped and the completion
    -- keeps the real status.
    wantReport = reports /= 0 && CULong report /= stdRvOf CKR_PENDING
      && CULong report /= ckrBufferTooSmall
    remember = do
      inst <- deRefStablePtr ctx
      if pName == nullPtr then pure () else do
        name <- BS.packCString pName
        let mFunc
              | name == canonicalAsyncFunctionName JobSign = Just JobSign
              | name == canonicalAsyncFunctionName JobDigest = Just JobDigest
              | otherwise = Nothing
        case mFunc of
          Nothing -> pure ()
          Just func -> do
            m <- snapshotModel (siEnv inst)
            case ssId <$> lookupSession m (SessionId (fromIntegral h)) of
              Nothing -> pure ()
              -- Atomic: a submitting sibling installs its binding
              -- between our read and write otherwise, and the stale
              -- write drops it (the submitter answered pending for a
              -- binding that no longer exists).
              Just sid -> do
                mWait <- if doFlip /= 0
                  then do
                    text <- BC8.unpack <$> BS.packCString pRule
                    selector <- BC8.unpack <$> BS.packCString pSelector
                    let slot = if cSlot < 0 then Nothing else Just (fromIntegral cSlot)
                        fr = FiredRule "output" text selector
                          (if cIndex < 0 then Nothing else Just (fromIntegral cIndex)) (fromIntegral cOrdinal)
                          (if cOrigin == 1 then "slot" else "global") (fromIntegral cRev) (fromIntegral cRev)
                    pure (Just (FlipWait slot fr))
                  else pure Nothing
                atomicModifyIORef' (siAsyncBindings inst) $ \binds ->
                  (Map.adjust (\b -> b { sabReport = if wantReport then Just (CULong report) else sabReport b
                                      , sabFlip = sabFlip b || doFlip /= 0
                                      , sabFlipRule = sabFlipRule b <|> mWait }) (sid, func) binds, ())

haskokiStdAsyncComplete
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr AsyncData -> IO CULong
haskokiStdAsyncComplete ctx h name result =
  withStdAsyncFunction ctx h name $ \inst sid nameBytes function ->
    -- The name is the only selector: a valid spelling of another
    -- entry point names no pending job, so it answers
    -- not-initialized instead of completing the family's live job
    -- (#111 follow-up).
    if nameBytes /= canonicalAsyncFunctionName function
      then pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)
      else withStdAsyncBinding inst sid function $ \view binding -> mask_ $
      if result == nullPtr then pure ckrArgsBad else
      allocaBytesAligned 40 (alignment (undefined :: CULong)) $ \private -> do
        fillBytes private 0 40
        pokeByteOff private 8 (sabOutput binding)
        pokeByteOff private 16 (CULong (sabCapacity binding))
        let handle = sabHandle binding
            code = CULong (jobFunctionCode (sabFunction binding))
            retire = do
              cancelStdAsyncHandle view handle
              removeStdAsyncBinding inst sid function
            -- A terminal failure retires the operation too, or the
            -- slot strands: the next init would see it active.
            retireOp = case sabFunction binding of
              JobSign -> () <$ terminateOperation inst sid OpSign
              JobDigest -> () <$ terminateOperation inst sid OpDigest
              _ -> pure ()
            -- A submit-time live report waited for this delivery:
            -- the completion answers it instead of the real code.
            reported rv = pure (fromMaybe rv (sabReport binding))
            terminal rv = do
              retire
              retireOp
              pokeByteOff result 8 (sabOutput binding)
              reported rv
        polled <- haskokiAsyncPoll view handle code
        if polled == stdRvOf CKR_PENDING then pure polled
        else if polled /= ckrOk then terminal polled
        else do
          -- Under the store's write lock, like join: the delivery
          -- mark lands atomically against a racing cancel, which
          -- then sees the terminal row and skips it (#97 follow-up).
          completed <- withWriteLock inst id $
            haskokiAsyncComplete view handle code private
          if completed == ckrOk then do
            -- Every public field is output-only. The private worker's version
            -- one is deliberately translated to the public ABI version zero.
            copyBytes result private 40
            pokeByteOff result 0 (0 :: CULong)
            -- A submit-time flip lands on the delivered bytes, like
            -- the submit-time output rule it defers; the trace row
            -- fires with it, so a cancel or a zero-length
            -- delivery leaves no row.
            when (sabFlip binding) $ do
              CULong len <- peekByteOff result 16
              when (len > 0) $ do
                b <- peekByteOff (sabOutput binding) (fromIntegral len - 1) :: IO Word8
                pokeByteOff (sabOutput binding) (fromIntegral len - 1) (b `xor` 1)
                forM_ (sabFlipRule binding) $ \(FlipWait mslot fr) ->
                  liveRuleRow inst (BC8.unpack nameBytes) mslot 0 fr
            removeStdAsyncBinding inst sid function
            reported ckrOk
          else if completed == ckrBufferTooSmall then do
            need <- peekByteOff private 16 :: IO CULong
            pokeByteOff result 8 (sabOutput binding)
            pokeByteOff result 16 need
            pure completed
          else if completed == stdRvOf CKR_PENDING then pure completed
          else terminal completed

-- | Detaching and joining a job keep its record in the token's store,
-- so a write-protected stored token refuses both.
-- | Whether the session's token refuses record writes.
storeWriteProtected :: StdInstance -> SessionId -> IO Bool
storeWriteProtected inst sid = do
  m <- snapshotModel (siEnv inst)
  pure (maybe False (tokenProtected m . ssSlot) (lookupSession m sid) && isJust (siStore inst))

jobRecordWritable :: StdInstance -> SessionId -> IO CULong -> IO CULong
jobRecordWritable inst sid action = do
  protected <- storeWriteProtected inst sid
  -- GetID's published list (v3.2 5.21.2) carries the state
  -- refusal, not the protection code.
  if protected
    then pure (stdRvOf CKR_STATE_UNSAVEABLE)
    else action

-- | Join's writability check. Join must record its claim in the
-- store, so a write-protected stored token refuses; the published
-- C_AsyncJoin list (v3.2 section 5.21.3) carries no
-- CKR_TOKEN_WRITE_PROTECTED, so this answers the listed
-- CKR_GENERAL_ERROR, like other durable-mark failures (#112).
joinRecordWritable :: StdInstance -> SessionId -> IO CULong -> IO CULong
joinRecordWritable inst sid action = do
  protected <- storeWriteProtected inst sid
  if protected
    then pure ckrGeneralError
    else action

-- | Public 3.2 translation of internal join refusals (#112). The
-- published C_AsyncJoin list (v3.2 section 5.21.3) carries neither
-- CKR_SESSION_ASYNC_NOT_SUPPORTED (ordinary target),
-- CKR_OPERATION_ACTIVE (competing join), CKR_USER_NOT_LOGGED_IN
-- (login-gated job from a public session),
-- CKR_OPERATION_NOT_INITIALIZED (recipe replay mismatch) nor
-- CKR_FUNCTION_CANCELED (canceled record), and each arises on this
-- path only from its named outcome. Retryable refusals answer the
-- listed CKR_ARGUMENTS_BAD; a canceled record answers the listed
-- CKR_SAVED_STATE_INVALID, since its saved state can never be
-- restored. Every other internal code already belongs to the list
-- and passes through.
joinPublicCode :: CULong -> CULong
joinPublicCode rv
  | rv == stdRvOf CKR_SESSION_ASYNC_NOT_SUPPORTED = stdRvOf CKR_ARGUMENTS_BAD
  | rv == stdRvOf CKR_OPERATION_ACTIVE = stdRvOf CKR_ARGUMENTS_BAD
  | rv == stdRvOf CKR_USER_NOT_LOGGED_IN = stdRvOf CKR_ARGUMENTS_BAD
  | rv == stdRvOf CKR_OPERATION_NOT_INITIALIZED = stdRvOf CKR_ARGUMENTS_BAD
  | rv == stdRvOf CKR_FUNCTION_CANCELED = stdRvOf CKR_SAVED_STATE_INVALID
  | otherwise = rv

haskokiStdAsyncGetId
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdAsyncGetId ctx h name pId =
  withStdAsyncFunction ctx h name $ \inst sid nameBytes function ->
    -- The name is the only selector: a valid spelling of another
    -- entry point names no pending job, so it answers
    -- not-initialized instead of detaching the family's live job
    -- (#111 follow-up).
    if nameBytes /= canonicalAsyncFunctionName function
      then pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)
      else withStdAsyncBinding inst sid function $ \view binding -> mask_ $
      -- Sign jobs are attached-only: saveability precedes
      -- writability, since no write could ever happen. The id word
      -- still zeroes, as on any refused detach.
      if sabFunction binding == JobSign
        then do
          poke pId 0
          pure (stdRvOf CKR_STATE_UNSAVEABLE)
        -- Past resolution the id word zeroes on every refusal, as
        -- on a drive refusal; the drive overwrites it on success.
        else do
          poke pId 0
          -- A settled cancel needs no writability (V3's rule): it
          -- reports without writing, so it bypasses the gate and
          -- protection cannot mask its verdict. Anything else
          -- (including an unresolvable handle) stays gated.
          c <- deRefStablePtr view
          mJid <- resolveJobHandle c (sabHandle binding)
          settled <- case (acDetach c, mJid) of
            (Just dc, Just jid) -> claimSettledCancel dc (acTable c) jid
            _ -> pure False
          let run = if settled then id else jobRecordWritable inst sid
          run $
            -- Supported ABI is LP64; never silently narrow a persistent scalar id.
            if sizeOf (undefined :: CULong) /= sizeOf (undefined :: Word64)
              then pure ckrGeneralError
              else do
                -- The binding's submit-time live effect rides the
                -- record, so whoever completes the job answers it.
                let mRep = (\(CULong w) -> fromIntegral w) <$> sabReport binding
                rv <- haskokiAsyncGetIdEffect view (sabHandle binding)
                  (CULong (jobFunctionCode (sabFunction binding))) (castPtr pId)
                  mRep (sabFlip binding) (sabFlipRule binding)
                when (rv == ckrOk) $ do
                  removeStdAsyncBinding inst sid function
                  pid <- peek pId
                  recordStdAsyncDetached inst sid function (fromIntegral pid)
                -- GetID's listed codes carry no canceled: a settled
                -- cancellation answers not-initialized (no operation
                -- is active), while completion still reports the
                -- verdict.
                if rv == stdRvOf CKR_FUNCTION_CANCELED
                  then pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)
                  else pure rv

haskokiStdAsyncJoin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
haskokiStdAsyncJoin ctx h name pid output capacity =
  -- The (id, name) pair selects the job: a valid spelling of
  -- another entry point mismatches the saved name, so it
  -- answers arguments-bad instead of joining the family's live
  -- job (join's listed codes have no not-initialized, unlike
  -- the name-only GetID and Complete selectors).
  withStdAsyncFunction ctx h name $ \inst sid nameBytes function ->
   if nameBytes /= canonicalAsyncFunctionName function
     then pure (stdRvOf CKR_ARGUMENTS_BAD)
     else joinRecordWritable inst sid $ withWriteLock inst id $ mask_ $ do
    bindings <- readIORef (siAsyncBindings inst)
    -- Any live binding occupies the target, not just the joined
    -- family's: completing the other job first would advance the
    -- session past the joined job's reservation and lose it.
    if any ((== sid) . fst) (Map.keys bindings)
      then pure (stdRvOf CKR_ARGUMENTS_BAD)
      else do
        views <- readIORef (siAsyncViews inst)
        case Map.lookup sid views of
          Nothing -> pure ckrGeneralError
          Just view -> alloca $ \pHandle -> alloca $ \pNeed -> do
            poke pHandle (castPtrToStablePtr nullPtr)
            poke pNeed (0 :: Word64)
            rv <- haskokiAsyncJoin view pid (CULong (jobFunctionCode function)) h capacity pHandle pNeed
            handle <- peek pHandle
            c <- deRefStablePtr view
            live <- readIORef (acLive c)
            let isLive = Set.member (castStablePtrToPtr handle) live
                cancel = cancelStdAsyncHandle view handle
            if rv /= stdRvOf CKR_PENDING then cancel >> pure (joinPublicCode rv)
            else if not isLive then pure ckrGeneralError
            else (do
              -- Reread after the worker: installation itself may fail. A
              -- failed handoff must not leave an untracked live attachment.
              -- The record's submit-time live effect (if any) belongs
              -- to the fresh binding, so whoever completes the job
              -- answers it. A vanished record means there is no
              -- completion to apply it to, so a miss reads as none.
              (mRep, flip_, mRule) <- case acDetach c of
                Nothing -> pure (Nothing, False, Nothing)
                Just dc -> do
                  eJobs <- storeLoadJobs (dcStore dc)
                  case eJobs of
                    Left _ -> pure (Nothing, False, Nothing)
                    Right jobs ->
                      case [rec | rec <- jobs, jrPersistentId rec == fromIntegral pid] of
                        (rec : _) -> pure (CULong . fromIntegral <$> jrReport rec, jrFlip rec, jrFlipRule rec)
                        [] -> pure (Nothing, False, Nothing)
              -- Atomic like the submit install: a stale
              -- write-back drops a sibling binding or effect.
              atomicModifyIORef' (siAsyncBindings inst) $ \current ->
                (Map.insert (sid, function)
                  (StdAsyncBinding function handle output (fromIntegral capacity) mRep flip_ mRule) current, ())
              pure ckrOk) `onException` cancel

-- ---------------------------------------------------------------------------
-- Publication
-- ---------------------------------------------------------------------------

-- | Compose the existing close plans against successively validated models.
-- Capture bindings from the original model, before session-object destruction
-- erases their slot identity. Token objects/auth metadata stay parked.
prepareStdRemoval :: Rules -> Model -> SlotId
  -> Either ModelFault (StateDelta, [SessionId], [ResourceRelease])
prepareStdRemoval rules model slot = do
  case lookupTokenAuth model slot of
    Nothing -> Left (FaultUnknownSlot slot)
    Just _ -> Right ()
  let sessions = map ssId (sessionsOnSlot model slot)
      handles = [handle | (handle, binding) <- Map.toAscList (mHandles model)
        , Just object <- [Map.lookup (hbObject binding) (mObjects model)]
        , osSlot object == slot]
  (_, operations, releases) <- foldM close (model, [], []) sessions
  let delta = StateDelta (operations ++ map DeltaUnbindHandle handles)
  _ <- publishDelta model delta
  pure (delta, sessions, releases)
  where
    close (current, operations, releases) sid =
      case planCall rules current (Request Pkcs11_3_2 F_CloseSession (Just sid) Nothing BS.empty []) of
        Immediate pc | pcCode pc == CKR_OK -> do
          next <- publishDelta current (pcDelta pc)
          pure (next, operations ++ unStateDelta (pcDelta pc), releases ++ pcReleases pc)
        _ -> Left (FaultInternal "presence retirement close plan refused")

-- A speculative STM branch always rolls back, including on success. Reuse the
-- leaf's exact closed/unknown/fixed/epoch precedence without publishing a flag
-- or adding a second mutable validation API to the leaf.
newtype PresencePreview = PresencePreview (Either PresenceError PresenceChange)
  deriving (Show)
instance Exception PresencePreview

previewPresence :: SlotEvents -> SlotId -> Bool -> IO (Either PresenceError PresenceChange)
previewPresence slots slot present = atomically $
  (publishPresenceSTM slots slot present >>= throwSTM . PresencePreview)
    `catchSTM` (\(PresencePreview result) -> pure result)

-- | Called under the serving C state lock. Cancellation uses Standard's
-- existing attached/joined workers and their leases outside the model gate.
setStdTokenPresence :: StdInstance -> SlotId -> Bool
  -> IO (Either PresenceError (PresenceChange, Int))
setStdTokenPresence inst = setStdTokenPresenceWith
  (\release -> drainReleases (siBackend inst) [release]) inst

foreign export ccall "haskoki_std_live_on" haskokiStdLiveOn
  :: StablePtr StdInstance -> IO CInt

-- | Whether this instance has a control file (1 or 0).
haskokiStdLiveOn :: StablePtr StdInstance -> IO CInt
haskokiStdLiveOn ctx = do
  inst <- deRefStablePtr ctx
  pure (if isJust (siLive inst) then 1 else 0)

foreign export ccall "haskoki_std_live_enter" haskokiStdLiveEnter
  :: StablePtr StdInstance -> CString -> CInt -> CULong -> Ptr CULong -> Ptr CULong -> CString -> IO CULong

-- | The live-control step before a call, under the C state lock: look
-- at the file, apply what changed, then count the call. Answers the code
-- the call must fail with (or OK) and writes the rest of its effect, the
-- words of @live_effect@ in cbits/exports.c. The call names the module
-- (0), a slot (1) or a session (2), and the mechanism that it takes.
-- A call that must fail ends its operation, as any error does. A call
-- with a refused mechanism does no work even when the report says that
-- it succeeded.
-- A NULL name only looks: a waiting call does that between its polls.
-- Trouble in here never fails the client's call.
haskokiStdLiveEnter
  :: StablePtr StdInstance -> CString -> CInt -> CULong -> Ptr CULong -> Ptr CULong -> CString -> IO CULong
haskokiStdLiveEnter ctx pName kind (CULong handle) pMechanism pEffect pSelector = do
  r <- try enter
  pure $ case r of
    Right rv -> rv
    Left (_ :: SomeException) -> ckrOk
  where
    enter = do
      inst <- deRefStablePtr ctx
      case siLive inst of
        Nothing -> pure ckrOk
        Just (LiveControl watch switches) -> do
          news <- checkFile watch
          case news of
            SameFile -> pure ()
            BadFile why -> liveTrace inst
              ("control file ignored, the previous state stays: " ++ why)
            NewSettings old new -> applyLive ctx inst switches old new
          if pName == nullPtr then pure ckrOk else do
            name <- BC8.unpack <$> BS.packCString pName
            m <- snapshotModel (siEnv inst)
            let slot = case kind of
                  1 -> Just (fromIntegral handle)
                  2 -> unSlotId . ssSlot <$> lookupSession m (SessionId (fromIntegral handle))
                  _ -> Nothing
            -- Without a session there is no token to refuse the mechanism.
            mech <- if pMechanism == nullPtr || isNothing slot then pure Nothing
              else (\(CULong w) -> Just w) <$> peek pMechanism
            effect <- countCall watch slot name mech
            let code = CULong (maybe 0 fromIntegral (efFail effect))
                (output, amount) = case efOutput effect of
                  Nothing -> (0, 0)
                  Just (Longer n, _) -> (1, n)
                  Just (Length n, _) -> (2, n)
                  Just (Flip, _) -> (3, 0)
            pokeArray pEffect
              [ fromIntegral (efDelay effect), if efCrash effect then 1 else 0
              , maybe 0 (const 1) (efReport effect), maybe 0 fromIntegral (efReport effect)
              , output, fromIntegral amount, if efRefused effect then 1 else 0 ]
            -- live_effect rule fields after the seven words and fired[96];
            -- offsets match cbits/exports.c (asserted there).
            forM_ (efOutput effect) $ \(_, fr) -> do
              let sel = take 63 (frSelector fr) ++ "\0"
              pokeArray (castPtr pEffect `plusPtr` 56)
                (map (fromIntegral . ord) (take 95 (frText fr) ++ "\0") :: [Word8])
              pokeByteOff (castPtr pEffect) 152 (maybe (-1) fromIntegral slot :: Int64)
              pokeByteOff (castPtr pEffect) 160 ((if frOrigin fr == "slot" then 1 else 0) :: Int64)
              pokeArray (castPtr pEffect `plusPtr` 168)
                (map (fromIntegral . ord) sel :: [Word8])
              fillBytes ((castPtr pEffect `plusPtr` 168) `plusPtr` length sel) 0 (64 - length sel)
              pokeByteOff (castPtr pEffect) 232 (fromIntegral (frOrdinal fr) :: Int64)
              pokeByteOff (castPtr pEffect) 240 (maybe (-1) fromIntegral (frIndex fr) :: Int64)
              pokeByteOff (castPtr pEffect) 248 (fromIntegral (frRevision fr) :: Int64)
            -- Every call numbers itself at entry for the trace
            -- callbacks, which run after the delay.
            pokeByteOff (castPtr pEffect) 256 (fromIntegral (efEntryHide effect) :: Int64)
            pokeByteOff (castPtr pEffect) 264 (fromIntegral (efEntryAttr effect) :: Int64)
            pokeByteOff (castPtr pEffect) 272 (fromIntegral (efEntryMech effect) :: Int64)
            pokeByteOff (castPtr pEffect) 280 (fromIntegral (efEntryRevision effect) :: Int64)
            forM_ (efFired effect) $ \fr -> liveRuleRow inst name slot
              (fromMaybe (if efCrash effect then 0 else fromMaybe 0 (efReport effect)) (efFail effect))
              fr
            -- A refusal ends the operation even when the report hides its
            -- code: the state follows the refusal, only the code is replaced.
            when (kind == 2 && (efRefused effect
              || code `notElem` [ckrOk, ckrBufferTooSmall, stdRvOf CKR_PENDING])) $
              endAfterError inst (SessionId (fromIntegral handle)) name pSelector
            pure code

-- | End what an error of the named function ends (PKCS#11 v3.2 sections
-- 5.7 to 5.17). A combined function ends its cipher; the other operation
-- got no data and goes on.
endAfterError :: StdInstance -> SessionId -> String -> CString -> IO ()
endAfterError inst sid name pSelector = do
  m <- snapshotModel (siEnv inst)
  forM_ (lookupSession m sid) $ \st -> case name of
    "C_FindObjectsFinal" -> clearCursor inst sid
    -- A failed completion ends the selected job's operation, like
    -- the handler: the selector must spell the family's canonical
    -- call exactly, and its binding must pend. The selector reads
    -- here, after the session resolved and bounded like the
    -- handler's own read, so an invalid session never touches the
    -- pointer; anything else ends nothing.
    "C_AsyncComplete" -> do
      mOp <- asyncCompleteOp pSelector
      forM_ mOp $ \op -> () <$ terminateOperation inst sid op
    _ | Just op <- lookup name operations -> () <$ terminateOperation inst sid op
      | Just fam <- lookup name messages -> do
          let ops = endOpenMessage fam (ssOps st)
          when (ops /= ssOps st) $ do
            _ <- publishStd inst (StateDelta [DeltaSetSessionOps sid ops])
            mPost <- snapshotModel (siEnv inst)
            usdtFlushAbandoned inst m mPost sid
      | otherwise -> pure ()
  where
    asyncCompleteOp sel
      | sel == nullPtr = pure Nothing
      | otherwise = do
          eName <- readAsyncFunctionName (castPtr sel)
          case eName of
            Right nameBytes
              | nameBytes == canonicalAsyncFunctionName JobSign ->
                  checkBinding JobSign OpSign
              | nameBytes == canonicalAsyncFunctionName JobDigest ->
                  checkBinding JobDigest OpDigest
            _ -> pure Nothing
    checkBinding func op = do
      bindings <- readIORef (siAsyncBindings inst)
      pure $ if Map.member (sid, func) bindings then Just op else Nothing
    operations = [(f, op) | (op, fs) <- operationCalls, f <- fs]
    messages = [(f, fam) | (fam, fs) <- messageCalls, f <- fs]
    operationCalls =
      [ (OpEncrypt, ["C_Encrypt", "C_EncryptUpdate", "C_EncryptFinal"
          , "C_DigestEncryptUpdate", "C_SignEncryptUpdate"])
      , (OpDecrypt, ["C_Decrypt", "C_DecryptUpdate", "C_DecryptFinal"
          , "C_DecryptDigestUpdate", "C_DecryptVerifyUpdate"])
      , (OpDigest, ["C_Digest", "C_DigestUpdate", "C_DigestKey", "C_DigestFinal"])
          -- C_AsyncComplete is routed by its selector above, not here.
      , (OpSign, ["C_Sign", "C_SignUpdate", "C_SignFinal"])
      , (OpSignRecover, ["C_SignRecover"])
      , (OpVerify, ["C_Verify", "C_VerifyUpdate", "C_VerifyFinal"
          , "C_VerifySignature", "C_VerifySignatureUpdate", "C_VerifySignatureFinal"])
      , (OpVerifyRecover, ["C_VerifyRecover"])
      , (OpMessageEncrypt, ["C_MessageEncryptFinal"])
      , (OpMessageDecrypt, ["C_MessageDecryptFinal"])
      , (OpMessageSign, ["C_MessageSignFinal"])
      , (OpMessageVerify, ["C_MessageVerifyFinal"])
      ]
    messageCalls =
      [ (MsgEncrypt, ["C_EncryptMessage", "C_EncryptMessageNext"])
      , (MsgDecrypt, ["C_DecryptMessage", "C_DecryptMessageNext"])
      , (MsgSign, ["C_SignMessage", "C_SignMessageNext"])
      , (MsgVerify, ["C_VerifyMessage", "C_VerifyMessageNext"])
      ]

-- | The live settings for one slot; without a control file there are none.
liveSettings :: StdInstance -> Maybe SlotId -> IO LiveSettings
liveSettings inst slot = case siLive inst of
  Nothing -> pure noEffects
  Just (LiveControl watch _) -> currentSettings watch (unSlotId <$> slot)

foreign export ccall "haskoki_std_live_fired" haskokiStdLiveFired
  :: StablePtr StdInstance -> CString -> CString -> Int64 -> Int64 -> CString
  -> Int64 -> Int64 -> Int64 -> IO ()

-- | The trace row of an @output@ rule, once the call has given out bytes.
-- The match was decided before the call ran; the C side carries the rule
-- as written plus the match through.
haskokiStdLiveFired :: StablePtr StdInstance -> CString -> CString -> Int64 -> Int64 -> CString
  -> Int64 -> Int64 -> Int64 -> IO ()
haskokiStdLiveFired ctx pName pRule cSlot cOrigin pSelector cOrdinal cIndex cRev = do
  r <- try $ do
    inst <- deRefStablePtr ctx
    name <- BC8.unpack <$> BS.packCString pName
    text <- BC8.unpack <$> BS.packCString pRule
    selector <- BC8.unpack <$> BS.packCString pSelector
    let slot = if cSlot < 0 then Nothing else Just (fromIntegral cSlot)
        fr = FiredRule "output" text selector
          (if cIndex < 0 then Nothing else Just (fromIntegral cIndex)) (fromIntegral cOrdinal)
          (if cOrigin == 1 then "slot" else "global") (fromIntegral cRev) (fromIntegral cRev)
    liveRuleRow inst name slot 0 fr
  either (\(_ :: SomeException) -> pure ()) pure r

foreign export ccall "haskoki_std_live_hidden" haskokiStdLiveHidden
  :: StablePtr StdInstance -> CULong -> CULong -> CString -> Int64 -> Int64 -> Int64 -> IO CInt

foreign export ccall "haskoki_std_experimental" haskokiStdExperimental
  :: StablePtr StdInstance -> IO CInt

-- | Whether the control file hides a mechanism of a slot (1 or 0). With
-- the name of the function that asks, the trace tells which rule did it.
-- | Whether the instance serves experimental behavior (1 or 0).
-- The C discovery gate asks once per call; the answer derives from
-- the instance rules, never from config directly.
haskokiStdExperimental :: StablePtr StdInstance -> IO CInt
haskokiStdExperimental ctx = do
  inst <- deRefStablePtr ctx
  pure (if experimentalEnabled (rulesRegistry (envRules (siEnv inst))) then 1 else 0)

-- The ordinals and the revision are the calling call's numbers,
-- captured at entry.
haskokiStdLiveHidden :: StablePtr StdInstance -> CULong -> CULong -> CString -> Int64 -> Int64 -> Int64 -> IO CInt
haskokiStdLiveHidden ctx (CULong slot) (CULong mech) pName cHide cMech cEntryRev = do
  inst <- deRefStablePtr ctx
  settings <- liveSettings inst (Just (SlotId (fromIntegral slot)))
  let hides = mechanismHidden settings mech
  when (hides && pName /= nullPtr) $ forM_ (siLive inst) $ \(LiveControl watch _) -> do
    name <- BC8.unpack <$> BS.packCString pName
    fr <- mechanismFired watch (Just (fromIntegral slot)) name mech (fromIntegral cHide) (fromIntegral cMech)
      (fromIntegral cEntryRev)
    forM_ fr (liveRuleRow inst name (Just (fromIntegral slot))
      (if name == "C_GetMechanismInfo" then 0x70 else 0))
  pure (if hides then 1 else 0)

-- | The narrowed discovery bounds of a slot for the pair
-- generation mechanisms with an allowlist (#127): the minimum and
-- maximum of the list in the mechanism's native units (bits for
-- both). 'Nothing' leaves the catalog row alone.
genBounds :: LiveSettings -> Word64 -> Maybe (Int, Int)
genBounds s mech
  | MechanismId mech == rsaKeyPairGenMech
  , Just sizes <- lsGenRsaSizes s = Just (minimum (map snd sizes), maximum (map snd sizes))
  | MechanismId mech == ecKeyPairGenMech
  , Just curves <- lsGenEcCurves s
  , bits <- [b | (_, name) <- curves, Just b <- [lookup name primeCurveBits]]
  , not (null bits) = Just (minimum bits, maximum bits)
  | otherwise = Nothing

-- | The generation allowance of a slot for a pair generation call
-- that planned cleanly (#127): the template's actual RSA size or
-- curve must be listed. A malformed template never reaches here -
-- the planner refused it first - so an exclusion answers the code
-- for a well-formed but unserved choice.
genAllowance :: LiveSettings -> MechanismId -> [(AttributeType, AttributeValue)] -> Maybe ReturnCode
genAllowance s mech pubT
  | mech == rsaKeyPairGenMech
  , Just sizes <- lsGenRsaSizes s
  , Just (ValULong bits) <- lookup AttrModulusBits pubT
  , fromIntegral bits `notElem` map snd sizes = Just CKR_KEY_SIZE_RANGE
  | mech == ecKeyPairGenMech
  , Just curves <- lsGenEcCurves s
  , Just (ValBytes params) <- lookup AttrEcParams pubT
  , params `notElem` map snd curves = Just CKR_CURVE_NOT_SUPPORTED
  | otherwise = Nothing

foreign export ccall "haskoki_std_live_gen_bounds" haskokiStdLiveGenBounds
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong -> IO CInt

-- | Whether the control file narrows the discovery bounds of a
-- mechanism on a slot (1 or 0): with the narrowed minimum and
-- maximum, in bits, through the out-pointers. Only the two pair
-- generation mechanisms with an allowlist narrow.
haskokiStdLiveGenBounds
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong -> IO CInt
haskokiStdLiveGenBounds ctx (CULong slot) (CULong mech) pMin pMax = do
  inst <- deRefStablePtr ctx
  settings <- liveSettings inst (Just (SlotId (fromIntegral slot)))
  case genBounds settings mech of
    Nothing -> pure 0
    Just (lo, hi) -> do
      poke pMin (CULong (fromIntegral lo))
      poke pMax (CULong (fromIntegral hi))
      pure 1

-- | Bring sessions, slots and switches in line with a new version of
-- the control file, each slot with the settings that hold for it.
applyLive
  :: StablePtr StdInstance -> StdInstance -> Switches -> LiveSettings -> LiveSettings -> IO ()
applyLive ctx inst configured old new = do
  slots <- map ssSlotId <$> snapshotSlots (siSlots inst)
  let present = fromMaybe True . lsTokenPresent
      drops = fromMaybe 0 . lsDropSessions
      both slot = (at old slot, at new slot)
      at settings slot = forSlot (Just (unSlotId slot)) settings
  forM_ slots $ \slot -> do
    let (before, now) = both slot
    when (drops now /= 0 && drops now /= drops before) $
      () <$ haskokiStdCloseAllSessions ctx (fromIntegral (unSlotId slot))
  forM_ slots $ \slot -> do
    let (before, now) = both slot
    when (present now /= present before) $ do
      moved <- setStdTokenPresence inst slot (present now)
      case moved of
        Left err -> liveTrace inst ("control file: token_present failed: " ++ show err)
        Right _ -> pure ()
  setSwitches (siEnv inst) (switches new) $ Map.fromList
    [(slot, switches (at new slot)) | slot <- map SlotId (Map.keys (lsSlots new))]
  where
    switches s = Switches
      { swWriteProtected = fromMaybe (swWriteProtected configured) (lsWriteProtected s)
      , swPinChangeRequired =
          fromMaybe (swPinChangeRequired configured) (lsPinChangeRequired s)
      , swProtectedAuth = fromMaybe (swProtectedAuth configured) (lsProtectedAuth s)
      , swMaxSessions = lsMaxSessions s
      , swMaxObjects = lsMaxObjects s
      }

-- | One trace row about the control file, written out at once: whoever
-- edits the file is looking for it now.
liveTrace :: StdInstance -> String -> IO ()
liveTrace inst = liveRow inst "control.file" (returnCodeToRV CKR_OK) "rejected"

-- | Function, return code, disposition and reason of such a row.
liveRow :: StdInstance -> String -> Word32 -> String -> String -> IO ()
liveRow inst name code disposition why = do
  tracer <- readTVarIO (envTracer (siEnv inst))
  forM_ tracer $ \tr -> do
    _ <- emitTrace tr TraceEvent
      { teFunction = name
      , teMode = "sync"
      , teJob = Nothing
      , teCkr = code
      , teDisposition = disposition
      , teReason = why
      , teSlot = Nothing
      , teRuleOrigin = Nothing
      , teRuleKind = Nothing
      , teRuleSelector = Nothing
      , teRuleOrdinal = Nothing
      , teRuleIndex = Nothing
      , teRuleRevision = Nothing
      , teRuleEntryRevision = Nothing
      } code
    drainEnvTracer (siEnv inst)

-- | The trace row of a rule that fired: the called function, the actual
-- slot and the match, decided before the call ran.
liveRuleRow :: StdInstance -> String -> Maybe Int -> Word32 -> FiredRule -> IO ()
liveRuleRow inst name slot code fr = do
  tracer <- readTVarIO (envTracer (siEnv inst))
  forM_ tracer $ \tr -> do
    _ <- emitTrace tr TraceEvent
      { teFunction = name
      , teMode = "sync"
      , teJob = Nothing
      , teCkr = code
      , teDisposition = "rule"
      , teReason = firedText fr
      , teSlot = slot
      , teRuleOrigin = Just (frOrigin fr)
      , teRuleKind = Just (frKind fr)
      , teRuleSelector = Just (frSelector fr)
      , teRuleOrdinal = Just (frOrdinal fr)
      , teRuleIndex = frIndex fr
      , teRuleRevision = Just (frRevision fr)
      , teRuleEntryRevision = Just (frEntryRevision fr)
      } code
    drainEnvTracer (siEnv inst)

-- | Internal Haskell release-interpreter seam. Production uses the backend
-- above; fixtures can fail one release and verify the remaining obligations.
-- No new C surface or stored state is involved.
setStdTokenPresenceWith :: (ResourceRelease -> IO ()) -> StdInstance -> SlotId -> Bool
  -> IO (Either PresenceError (PresenceChange, Int))
setStdTokenPresenceWith release inst slot present = mask_ $ do
  preview <- previewPresence (siSlots inst) slot present
  case preview of
    Left err -> pure (Left err)
    Right unchanged@(PresenceUnchanged _) -> pure (Right (unchanged, 0))
    Right (PresenceChanged _) -> do
      model <- snapshotModel (siEnv inst)
      let prepared = if present then Right (StateDelta [], [], [])
                     else prepareStdRemoval (envRules (siEnv inst)) model slot
      case prepared of
        Left fault -> pure (Left (PresenceModelFault fault))
        Right (delta, sessions, releases) -> do
          -- Resolve all borrowed views before canceling any job. A corrupted
          -- ownership graph is a preflight failure, never permission to orphan
          -- a native binding. The normal C lock keeps these maps stable.
          views <- readIORef (siAsyncViews inst)
          bindings <- readIORef (siAsyncBindings inst)
          let missing = [sid | sid <- sessions, Map.notMember sid views
                , any ((== sid) . fst) (Map.keys bindings)]
          if not (null missing)
            then pure (Left (PresenceModelFault (FaultInternal "presence binding has no borrowed view")))
            else do
              committed <- newIORef False
              let cleanup = do
                    published <- readIORef committed
                    when published $ finishAll
                      (map (retireSessionNotify inst) sessions ++ map (clearCursor inst) sessions
                        ++ map (freeStdAsyncView inst) sessions
                        ++ map (disableAsyncSession (siAsyncTable inst)) sessions
                        ++ map release releases ++ [syncSessionMarks inst])
              (do
                canceled <- sum <$> mapM (cancelPresenceSession inst) sessions
                _ <- evaluate canceled
                when (not present) (observeSlotEvents (siSlots inst) RemovalPrepublication)
                result <- publishPresence (siEnv inst) (siSlots inst) delta slot present
                case result of
                  Left err -> pure (Left err)
                  Right change -> do
                    writeIORef committed True
                    pure (Right (change, canceled))) `finally` cleanup

-- Each action owns its own finally tail: one throwing release cannot strand
-- another retired view/cursor/native stream. Nothing is drained precommit.
finishAll :: [IO ()] -> IO ()
finishAll [] = pure ()
finishAll (action : rest) = action `finally` finishAll rest

cancelPresenceSession :: StdInstance -> SessionId -> IO Int
cancelPresenceSession inst sid = do
  -- Compare live -> canceled states around the actual worker, not all jobs or
  -- tombstones on a session. A joined attachment is an ordinary live table job;
  -- an idle detached record has no live native handle here and is untouched.
  jobs <- sessionJobs (siAsyncTable inst) sid
  before <- forM jobs $ \jid -> do
    snapshot <- snapshotJob (siAsyncTable inst) jid
    pure (jid, case jobSnapshotState <$> snapshot of
      Just (SnapTerminal _) -> False
      Nothing -> False
      _ -> True)
  views <- readIORef (siAsyncViews inst)
  forM_ (Map.lookup sid views) $ \view -> do
    context <- deRefStablePtr view
    handles <- Set.toList <$> readIORef (acLive context)
    forM_ handles $ \handle -> do
      rv <- haskokiAsyncCancel view (castPtrToStablePtr handle)
      live <- readIORef (acLive context)
      -- The worker frees terminal handles too (possibly returning the existing
      -- terminal code). Refusal/exception that retains ownership aborts removal.
      when (Set.member handle live) $
        ioError (userError ("presence cancellation retained a handle: " ++ show rv))
  atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) bindings, ())
  atomicModifyIORef' (siAsyncDetached inst) $ \m ->
    (Map.filterWithKey (\(owner, _) _ -> owner /= sid) m, ())
  counts <- forM before $ \(jid, wasLive) -> do
    snapshot <- snapshotJob (siAsyncTable inst) jid
    pure (if wasLive && fmap jobSnapshotState snapshot == Just (SnapTerminal TermCanceled) then 1 else 0)
  pure (sum counts)

-- | The store half of a gate-held publication: the projected
-- delta plus its put/drop/meta-row counts (the @issued@ ledger
-- payload).
data ObjectProjection = ObjectProjection
  { projDelta :: !StoreDelta
  , projPuts :: !Int
  , projDrops :: !Int
  , projMeta :: !Int
  }

-- | Project a published delta onto its durable store half
-- (@m@ = pre model, @m'@ = projected model):
--
-- * @DeltaCreateObjectFull@ with a token owner in @m'@ (session
--   creates excluded) becomes an unguarded initial put.
-- * @DeltaSetAttributes@ on a token-owned @m'@ object becomes a
--   guarded put: the expected revision is the PRE model @m@'s
--   @osRevision@ (what the store still holds); a session->token
--   promotion (or a same-delta creation) becomes an unguarded
--   initial put instead.
-- * @DeltaDestroyObject@ on a token-owned @m@ object becomes a
--   drop (the schema carries no drop revisions).
-- * Session-owned throughout, handle binds, and cursor, session,
--   and login ops project to nothing.
--
-- Every puts/drops-carrying commit also upserts the projected
-- counters ('counterRows').
--
-- Serving slots resolve to token identities through the
-- instance's reconciled layout (see 'StdStore'): a token that
-- reached its slot through the explicit slot-move operation
-- keeps its objects under its durable identity. Every seated
-- slot is covered (the open reconciles the catalog against the
-- durable layout before anything publishes, and seating is
-- fixed within the interval); an uncovered slot falls back to
-- the legacy positional id.
buildObjectProjection :: Map SlotId TokenId -> Model -> Model -> StateDelta -> ObjectProjection
buildObjectProjection ids m m' (StateDelta ops) = ObjectProjection
  { projDelta = emptyDelta
      { sdPutObjects = puts, sdDropObjects = drops, sdPutMeta = meta }
  , projPuts = length puts
  , projDrops = length drops
  , projMeta = length meta
  }
  where
    puts = concatMap putOf ops
    drops = concatMap dropOf ops
    meta
      | null puts && null drops = []
      | otherwise = counterRows m'
    tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
    putOf (DeltaCreateObjectFull oid _ _ _) =
      case Map.lookup oid (mObjects m') of
        Just ost' | isNothing (osOwner ost') ->
          [ObjectPut Nothing (objectToRecord (tokenOf (osSlot ost')) ost')]
        _ -> []
    putOf (DeltaSetAttributes oid _) =
      case Map.lookup oid (mObjects m') of
        Just ost' | isNothing (osOwner ost') ->
          let rec' = objectToRecord (tokenOf (osSlot ost')) ost'
              expected = case Map.lookup oid (mObjects m) of
                Just ost | isNothing (osOwner ost) -> Just (osRevision ost)
                _ -> Nothing
          in [ObjectPut expected rec']
        _ -> []
    putOf _ = []
    dropOf (DeltaDestroyObject oid)
      | destroyedTokenOwned oid = [oid]
      | otherwise = []
    dropOf _ = []
    destroyedTokenOwned oid = case Map.lookup oid (mObjects m) of
      Just ost -> isNothing (osOwner ost)
      Nothing -> False

-- | A projection with no puts, drops, or meta rows bypasses the
-- store (session/cursor activity publishes straight through).
nullProjection :: ObjectProjection -> Bool
nullProjection p = projPuts p == 0 && projDrops p == 0 && projMeta p == 0

-- | Project a published model step onto its durable
-- authentication half (@loaded@ = current stored token rows,
-- @m@ = pre model, @m'@ = projected model): every seated slot
-- whose durable half moved ('authDurableChanged' between @m@
-- and @m'@) becomes a token put - the stored row with its auth
-- replaced by the cleared 'clearTransientAuth' post-state.
-- Transient-only moves (grants on settled counters, logouts,
-- last-session-close logouts, no-op denials) project to
-- nothing: no write, no commit.
--
-- The comparison is over the pre\/post model maps directly, not
-- over delta-op shapes, so no delta arm - present or future -
-- can move durable auth past the projection silently. The puts
-- are scrubbed before issuing, so ambiguous-commit
-- reconciliation compares scrubbed against scrubbed.
--
-- 'Nothing' fails closed: a moved slot whose token row (or
-- pre-model auth) is missing is an internal inconsistency, and
-- the publish refuses instead of fabricating a row.
projectAuthPuts
  :: Map SlotId TokenId
  -> [(TokenRecord, [ObjectRecord])]
  -> Model
  -> Model
  -> Maybe [TokenRecord]
projectAuthPuts ids loaded m m' =
  fmap concat (mapM putOf (Map.keys (mTokenAuth m')))
  where
    tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
    putOf slot = do
      before <- Map.lookup slot (mTokenAuth m)
      after <- Map.lookup slot (mTokenAuth m')
      if not (authDurableChanged before after)
        then Just []
        else do
          (row, _) <- find ((== tokenOf slot) . trId . fst) loaded
          Just [row { trAuth = clearTransientAuth after }]

-- | Gate-held caller reconciliation after 'CommitUnknown': re-read
-- tokens plus meta, jobs, and credentials, and compare every
-- projected row against the reread state, token puts included
-- (both sides scrubbed, so an auth-only write reconciles like
-- any other). All match means the commit landed (publish @m'@);
-- any mismatch means it did not (keep @m@); a reread failure
-- fails closed (model unchanged, fault returned). Never calls
-- 'restoreStoreState' (it would deadlock on the non-reentrant
-- gate) and never reissues the commit. Empty job and credential
-- lists reconcile trivially, so paths that never write them
-- observe exactly the old verdict.
reconcileUnderGate :: Store -> StoreDelta -> IO Bool
reconcileUnderGate store proj = do
  eToks <- storeLoadTokens store
  eMeta <- storeLoadMeta store
  eJobs <- storeLoadJobs store
  eCreds <- storeLoadCredentials store
  case (eToks, eMeta, eJobs, eCreds) of
    (Right loaded, Right meta, Right jobs, Right creds) ->
      pure (reconcileReload proj loaded == ReconciledPresent
        && metaPresent (sdPutMeta proj) meta
        && reconcileJobsReload proj jobs == ReconciledPresent
        && reconcileCredentialsReload proj creds == ReconciledPresent)
    _ -> pure False
  where
    metaPresent expected loaded =
      all (\(k, v) -> lookup k loaded == Just v) expected

-- | Publish a delta through the instance environment. Memory stays
-- the plain gate publication; a stored instance commits the
-- projected store half store-FIRST under the gate (masked, so no
-- async exception can land between durable success and the model
-- write): only 'Committed' -- or an unknown commit that
-- reconciles landed -- publishes @m'@; anything else keeps @m@
-- and reports the store fault. The store half merges the object
-- projection ('buildObjectProjection') with the durable
-- authentication projection ('projectAuthPuts', loaded only when
-- durable auth moved): an auth-only change is a real write, and
-- a transient-only change bypasses the store. A landed unknown
-- commit reloads authoritatively inline (clearing the backend
-- quarantine) and publishes the reconciled model; even a failed
-- reload still publishes, because the reload just proved durable
-- holds this delta, so @m'@ is the authority-matching state -
-- while a surviving quarantine fails the NEXT write closed
-- rather than this one. An unlanded commit keeps the model and
-- stays quarantined until close/reopen.
publishStd :: StdInstance -> StateDelta -> IO (Either ModelFault ())
publishStd inst delta = publishStdWithCred inst Nothing delta

-- | One gate-held credential rewrite: the home token, the seed
-- used only when no durable row exists (catalog-derived; a store
-- opened through 'openStdStore' always has a row for every
-- token, because the open refuses rowless tokens), and the pure
-- modification producing the committed row. The
-- read-modify-put runs inside the gate-held publish section,
-- so concurrent provisioning calls linearize instead of losing
-- each other's halves.
data CredentialUpdate = CredentialUpdate
  { cuToken :: !TokenId
  , cuSeed :: !CredentialRecord
  , cuModify :: !(CredentialRecord -> CredentialRecord)
  }

-- | 'publishStd' with an optional credential rewrite joining
-- the committed store half. 'Nothing' is exactly 'publishStd'
-- (same projections, same bypass rule, same ledger); 'Just'
-- loads the current credential row under the gate, applies the
-- modification, and commits the row with the model step - so a
-- granted InitPIN\/SetPIN persists its new PIN atomically with
-- its auth half, and a refused one persists nothing. The
-- issued event stays object-focused (a credential-only write
-- reports @issued{0,0,0}@: the counts name object puts, drops,
-- and meta rows, as before).
publishStdWithCred :: StdInstance -> Maybe CredentialUpdate -> StateDelta -> IO (Either ModelFault ())
publishStdWithCred inst mCred delta = case siStore inst of
  Nothing -> publish (siEnv inst) delta
  Just (StdStore store _ ids) -> mask_ $ do
    r <- withHeldModel (siEnv inst)
      (\m -> case publishDelta m delta of
        Left fault -> emit EvProjectFault >> pure (Left fault)
        Right m' -> do
          emit EvProjectOk
          let proj = buildObjectProjection ids m m' delta
          eAuthPuts <- authPutsOf store ids m m'
          case eAuthPuts of
            Left fault -> pure (Left fault)
            Right allAuthPuts -> do
              -- Only session state and the PIN attempt counters still
              -- move on a write-protected token: they stay in memory.
              let authPuts = filter ((`notElem` protectedTokens ids m) . trId) allAuthPuts
              eCredPuts <- credPutsOf store mCred
              case eCredPuts of
                Left fault -> pure (Left fault)
                Right credPuts ->
                  let full = (projDelta proj)
                        { sdPutTokens = authPuts, sdPutCredentials = credPuts }
                  in if nullProjection proj && null authPuts && null credPuts
                    then emit EvBypass >> pure (Right (Just m'))
                    else do
                      emit (EvIssued (projPuts proj) (projDrops proj) (projMeta proj))
                      res <- storeCommit store full
                      case res of
                        Committed -> emit EvCommitted >> pure (Right (Just m'))
                        NotCommitted _ -> emit EvNotCommitted >> pure (Left (storeFault res))
                        CommitUnknown _ -> do
                          emit EvUnknown
                          landed <- reconcileUnderGate store full
                          emit (EvReconciled landed)
                          if landed
                            then do
                              _ <- storeReload store
                              pure (Right (Just m'))
                            else do
                              reloadAfterFull store res
                              pure (Left (storeFault res)))
      (emit EvPublished)
    pure (fmap (const ()) r)
  where
    emit e = forM_ (siLedger inst) (`modifyIORef'` (++ [e]))
    storeFault = commitFault "object store commit: "

-- | The fault of a store commit that did not land. A store limit and a
-- full disk stay apart from malfunctions: the caller can free room.
commitFault :: String -> CommitResult -> ModelFault
commitFault what res = case res of
  NotCommitted (StoreLimit m) -> FaultStoreFull m
  NotCommitted (StoreFull m) -> FaultStoreFull m
  -- SQLite mostly finds the disk full at COMMIT, where the outcome
  -- counts as unknown. The caller has looked, and nothing landed.
  CommitUnknown (StoreFull m) -> FaultStoreFull m
  _ -> FaultInternal (what ++ show res)

-- | A full disk refuses the COMMIT before anything lands, but leaves
-- the token quarantined. Reload, so that the caller can destroy objects
-- to free space.
reloadAfterFull :: Store -> CommitResult -> IO ()
reloadAfterFull store res = case res of
  CommitUnknown (StoreFull _) -> () <$ storeReload store
  _ -> pure ()

-- | The return code of a publish that did not land.
faultRv :: ModelFault -> CULong
faultRv fault = case fault of
  FaultStoreFull _ -> stdRvOf CKR_DEVICE_MEMORY
  FaultAttributeValue _ -> stdRvOf CKR_ATTRIBUTE_VALUE_INVALID
  _ -> ckrGeneralError

-- | Load the current credential row and project the rewrite:
-- the stored row when present, else the catalog-derived seed.
-- A load failure fails the publish closed (the auth-projection
-- precedent: never fabricate, never skip silently).
credPutsOf :: Store -> Maybe CredentialUpdate -> IO (Either ModelFault [CredentialRecord])
credPutsOf _ Nothing = pure (Right [])
credPutsOf store (Just upd) = do
  eCreds <- storeLoadCredentials store
  case eCreds of
    Left err -> pure (Left (FaultInternal ("credential projection reload: " ++ show err)))
    Right creds ->
      let base = fromMaybe (cuSeed upd) (find ((== cuToken upd) . crToken) creds)
      in pure (Right [cuModify upd base])

-- | Load the current token rows and project the model step's
-- durable authentication half. Steps whose durable auth is
-- unchanged skip the load and project to no puts (a pure
-- pre-check, so the common session\/cursor\/object path pays no
-- read); a load failure or a missing moved row fails the
-- publish closed.
authPutsOf
  :: Store -> Map SlotId TokenId -> Model -> Model
  -> IO (Either ModelFault [TokenRecord])
authPutsOf store ids m m'
  | not (authMoved m m') = pure (Right [])
  | otherwise = do
      eLoaded <- storeLoadTokens store
      case eLoaded of
        Left err -> pure (Left (FaultInternal ("auth projection reload: " ++ show err)))
        Right loaded -> case projectAuthPuts ids loaded m m' of
          Nothing -> pure (Left (FaultInternal "auth projection: moved token row missing"))
          Just puts -> pure (Right puts)
  where
    authMoved a b = any (moved a b) (Map.keys (mTokenAuth b))
    moved a b slot = case (Map.lookup slot (mTokenAuth a), Map.lookup slot (mTokenAuth b)) of
      (Just before, Just after) -> authDurableChanged before after
      -- A post-model slot with no pre-model auth is
      -- inconsistent; the projection fails closed after the
      -- load instead of skipping silently.
      (Nothing, Just _) -> True
      _ -> False

-- | Publish a prepared commit, then drain its releases through the
-- instance backend (every commit-application site routes
-- here, so releases are impossible to forget). A faulted
-- publish still drains (drain-then-report) - releases free engine
-- resources that exist independent of the model commit.
publishCommit :: StdInstance -> PreparedCommit -> IO (Either ModelFault ())
publishCommit inst pc = publishCommitWithCred inst Nothing pc

-- | 'publishCommit' with an optional credential rewrite joining
-- the committed store half (the granted provisioning shape).
publishCommitWithCred :: StdInstance -> Maybe CredentialUpdate -> PreparedCommit -> IO (Either ModelFault ())
publishCommitWithCred inst mCred pc = do
  settled <- settleComputed (siBackend inst) (pcDelta pc)
  pr <- case settled of
    Nothing -> pure (Left (FaultAttributeValue "a supplied value is not the computed one"))
    Just delta -> publishStdWithCred inst mCred delta
  case pr of
    -- Drain-then-report - a faulted publish still drains
    -- (same orphan analysis as 'commitAndTryDeliver''s fault arm:
    -- releases free resources that exist independent of the
    -- commit; frees are idempotent takes).
    Left fault -> do
      drainReleases (siBackend inst) (pcReleases pc)
      pure (Left fault)
    Right () -> do
      drainReleases (siBackend inst) (pcReleases pc)
      pure (Right ())

-- | Publish a rejection's termination, then drain its releases
-- through the instance backend (stale-alloc orphans ride
-- rejections). Plan-time rejections carry none.
publishRejection :: StdInstance -> Rejection -> IO ()
publishRejection inst rej = do
  _ <- publishRejectionE inst rej
  pure ()

-- | 'publishRejection' reporting the publish outcome. A faulted
-- publish still drains (drain-then-report); the caller decides
-- the code. Login denials use this to fail closed: a retry/lock
-- write that does not land must not answer with the denial code
-- as if the attempt had counted.
publishRejectionE :: StdInstance -> Rejection -> IO (Either ModelFault ())
publishRejectionE inst rej = do
  pr <- publishStd inst (rejDelta rej)
  drainReleases (siBackend inst) (rejReleases rej)
  emitEnvRejectionCause (siEnv inst) rej
  pure pr

-- | The InitToken publish outcome: committed, refused for a
-- session that appeared under the gate, or faulted.
data InitTokenOutcome
  = InitTokenDone
  | InitTokenBusy
  | InitTokenFault !ModelFault

-- | Publish an InitToken delta: the model step plus the token
-- reinitialization half, store-first under the gate (masked).
-- The sessions-empty precondition re-checks on the CURRENT
-- model inside the gate, so a session opened between the
-- snapshot and the commit refuses with 'InitTokenBusy' (the
-- caller answers @CKR_SESSION_EXISTS@) instead of racing the
-- reinitialization: concurrent open-vs-init linearizes here,
-- and concurrent login-vs-PIN-change linearizes on the same
-- gate behind the C state lock. Memory instances take the same
-- gate-held path with no store half. Only 'Committed' - or an
-- unknown commit that reconciles landed - publishes @m'@.
publishStdInitToken
  :: StdInstance -> SlotId -> TokenId -> String -> ByteString
  -> StateDelta -> IO InitTokenOutcome
publishStdInitToken inst slot tid newLabel newSoPin delta = mask_ $ do
  busyVar <- newIORef False
  r <- withHeldModel (siEnv inst)
    (\m ->
      if (not . null) (sessionsOnSlot m slot)
        then writeIORef busyVar True >> pure (Right Nothing)
        else case publishDelta m delta of
          Left fault -> pure (Left fault)
          Right m' -> case siStore inst of
            Nothing -> pure (Right (Just m'))
            Just (StdStore store _ _) -> do
              eLoaded <- storeLoadTokens store
              eJobs <- storeLoadJobs store
              case (eLoaded, eJobs) of
                (Right loaded, Right jobs) ->
                  case buildInitTokenDelta slot tid newLabel newSoPin loaded jobs m' of
                    Nothing -> pure (Left (FaultInternal "init-token projection: token row missing"))
                    Just full -> do
                      res <- storeCommit store full
                      case res of
                        Committed -> pure (Right (Just m'))
                        NotCommitted _ -> pure (Left (initTokenStoreFault res))
                        CommitUnknown _ -> do
                          landed <- reconcileUnderGate store full
                          if landed
                            then do
                              _ <- storeReload store
                              pure (Right (Just m'))
                            else do
                              reloadAfterFull store res
                              pure (Left (initTokenStoreFault res))
                _ -> pure (Left (FaultInternal "init-token projection reload failed")))
    (pure ())
  busy <- readIORef busyVar
  pure (if busy then InitTokenBusy else either InitTokenFault (const InitTokenDone) r)
  where
    initTokenStoreFault = commitFault "init-token store commit: "

-- | Build the InitToken durable half: the token-row
-- replacement (same identity and slot, generation bumped, new
-- label, cleared post-state auth), the drops of every object
-- and job the token owns, the fresh SO credential with the
-- user PIN uninitialized, and the id/revision high-water marks
-- (the object-projection precedent). Scoped to exactly this
-- token: no other token's rows are named. 'Nothing' fails
-- closed: a missing token row or post-model auth is an
-- internal inconsistency, and the publish refuses instead of
-- fabricating a row.
buildInitTokenDelta
  :: SlotId -> TokenId -> String -> ByteString
  -> [(TokenRecord, [ObjectRecord])] -> [JobRecord] -> Model
  -> Maybe StoreDelta
buildInitTokenDelta slot tid newLabel newSoPin loaded jobs m' = do
  (row, _) <- find ((== tid) . trId . fst) loaded
  after <- Map.lookup slot (mTokenAuth m')
  let Generation g = trGeneration row
      replacement = row
        { trGeneration = Generation (g + 1)
        , trLabel = newLabel
        , trAuth = clearTransientAuth after
        }
      objDrops = [orId o | (t, os) <- loaded, trId t == tid, o <- os]
      jobDrops = [jrPersistentId j | j <- jobs, jrToken j == tid]
      cred = CredentialRecord tid newSoPin Nothing
  pure emptyDelta
    { sdPutTokens = [replacement]
    , sdDropObjects = objDrops
    , sdDropJobs = jobDrops
    , sdPutCredentials = [cred]
    , sdPutMeta = counterRows m'
    }

-- | Drop one session's find cursor (close/logout paths).
clearCursor :: StdInstance -> SessionId -> IO ()
clearCursor inst sid =
  atomicModifyIORef' (siFind inst) (\m -> (Map.delete sid m, ()))

-- | Drop every find cursor on a slot (logout paths): the
-- engine's logout transition destroys private session objects
-- slot-wide and stale-marks private handles slot-wide, so every
-- cached cursor on the slot would serve dead handles. The
-- session set comes from a pre-commit snapshot (login/logout
-- never add or drop sessions).
clearSlotCursors :: StdInstance -> Model -> SlotId -> IO ()
clearSlotCursors inst m slot =
  let sids = map ssId (sessionsOnSlot m slot)
  in atomicModifyIORef' (siFind inst) (\c -> (foldr Map.delete c sids, ()))

-- | A login rejection carrying the full logout transition: a
-- context-PIN lockout while the user is logged in returns every
-- session on the slot to public (the only login denial that
-- relabels sessions - ordinary denials only move counters), so
-- its cursors retire like a logout even when no private session
-- object existed to destroy.
rejectionLoggedOut :: Rejection -> Bool
rejectionLoggedOut rej = any isPublic (unStateDelta (rejDelta rej))
  where
    isPublic (DeltaSetSessionLogin _ LoginPublic) = True
    isPublic _ = False

-- | Resolve a session for the object paths (create, copy, destroy,
-- set-attributes): unknown sessions report @SESSION_HANDLE_INVALID@
-- (exactly what planning would say). Read/write enforcement is
-- owner-aware and lives in the planners ('admitWritable'), which
-- see the target owner; this is transport only.
requireSession :: StdInstance -> SessionId -> IO (Either CULong ())
requireSession inst sid = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure (Left (stdRvOf CKR_SESSION_HANDLE_INVALID))
    Just _ -> pure (Right ())

-- | Resolve the session and object for an attribute read over a
-- snapshot (pure): unknown sessions report
-- @SESSION_HANDLE_INVALID@, unresolvable or invisible objects
-- report @OBJECT_HANDLE_INVALID@ - exactly what planning the
-- read would say. Shared by the whole-call precheck and the
-- per-attribute unknown-type arm.
checkGetAttrHandles :: Model -> SessionId -> ExternalHandle -> Either CULong ()
checkGetAttrHandles m sid h = case lookupSession m sid of
  Nothing -> Left (stdRvOf CKR_SESSION_HANDLE_INVALID)
  Just st -> case resolveHandle m h of
    Nothing -> Left (stdRvOf CKR_OBJECT_HANDLE_INVALID)
    Just ost
      | objectVisible st ost -> Right ()
      | otherwise -> Left (stdRvOf CKR_OBJECT_HANDLE_INVALID)

-- ---------------------------------------------------------------------------
-- FFI-only CK_RV values (pinned by spec/vendor/pkcs11.h).
-- Boundary CK_RV aliases over the generated mapping (the pure core
-- types every served code; these names keep call sites readable).
-- ---------------------------------------------------------------------------

-- | @CKR_SLOT_ID_INVALID@ (0x03).
ckrSlotIdInvalid :: CULong
ckrSlotIdInvalid = stdRvOf CKR_SLOT_ID_INVALID

-- | @CKR_ARGUMENTS_BAD@ (0x07).
ckrArgsBad :: CULong
ckrArgsBad = stdRvOf CKR_ARGUMENTS_BAD

-- | @CKR_BUFFER_TOO_SMALL@ (0x150).
ckrBufferTooSmall :: CULong
ckrBufferTooSmall = stdRvOf CKR_BUFFER_TOO_SMALL

-- | @CKR_GENERAL_ERROR@ (0x05).
ckrGeneralError :: CULong
ckrGeneralError = stdRvOf CKR_GENERAL_ERROR

-- | @CKR_OK@ (0x00).
ckrOk :: CULong
ckrOk = stdRvOf CKR_OK

-- | @CKR_ATTRIBUTE_TYPE_INVALID@ (0x12).
ckrAttrTypeInvalid :: CULong
ckrAttrTypeInvalid = stdRvOf CKR_ATTRIBUTE_TYPE_INVALID

-- | @CKR_ATTRIBUTE_SENSITIVE@ (0x11).
ckrAttrSensitive :: CULong
ckrAttrSensitive = stdRvOf CKR_ATTRIBUTE_SENSITIVE

-- | @CKR_USER_TYPE_INVALID@ (0x103).
ckrUserTypeInvalid :: CULong
ckrUserTypeInvalid = stdRvOf CKR_USER_TYPE_INVALID

-- | @CKR_SESSION_EXISTS@ (0xB6).
ckrSessionExists :: CULong
ckrSessionExists = stdRvOf CKR_SESSION_EXISTS

-- | @CKR_PIN_LEN_RANGE@ (0xA2).
ckrPinLenRange :: CULong
ckrPinLenRange = stdRvOf CKR_PIN_LEN_RANGE

-- | @CKR_TOKEN_NOT_INITIALIZED@, a code of the control layer only.
ckrTokenNotInitialized :: CULong
ckrTokenNotInitialized = 0x208

-- | @CKR_USER_PIN_NOT_INITIALIZED@ (0x102).
ckrUserPinNotInitialized :: CULong
ckrUserPinNotInitialized = stdRvOf CKR_USER_PIN_NOT_INITIALIZED

-- ---------------------------------------------------------------------------
-- slot list, sessions, session info, token liveness
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_get_slot_flags" haskokiStdGetSlotFlags
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_get_slot_list" haskokiStdGetSlotList
  :: StablePtr StdInstance -> Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_open_session" haskokiStdOpenSessionWithNotify
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_close_session" haskokiStdCloseSession
  :: StablePtr StdInstance -> CULong -> IO CULong
foreign export ccall "haskoki_std_close_all_sessions" haskokiStdCloseAllSessions
  :: StablePtr StdInstance -> CULong -> IO CULong
foreign export ccall "haskoki_std_session_cancel" haskokiStdSessionCancel
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_terminate_operation" haskokiStdTerminateOperation
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_get_operation_state" haskokiStdGetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_set_operation_state" haskokiStdSetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_get_session_info" haskokiStdGetSessionInfoWithAsync
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_token_live" haskokiStdTokenLive
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_token_policy" haskokiStdTokenPolicy
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong

-- | Public slot/token calls hold the C state lock from owner resolution through
-- output publication. Reject closure before inspecting the retained snapshot.
-- Reuse the existing rollback-only preview; it never publishes or acknowledges,
-- even when the chosen slot is present, absent, fixed, or missing.
withLiveStdCtx :: StablePtr StdInstance -> (StdInstance -> IO CULong) -> IO CULong
withLiveStdCtx ctx k = withStdCtx ctx $ \inst -> do
  live <- previewPresence (siSlots inst) (SlotId 0) True
  case live of
    Left PresenceClosed -> pure (stdRvOf CKR_CRYPTOKI_NOT_INITIALIZED)
    _ -> k inst

-- Native-width comparison before converting a caller's slot to the core ID.
-- Existence is independent of presence and parked token auth metadata.
slotSnapshot :: [SlotSnapshot] -> CULong -> Either CULong SlotSnapshot
slotSnapshot snapshots native = case
    [entry | entry <- snapshots, fromIntegral (unSlotId (ssSlotId entry)) == native] of
  entry : _ -> Right entry
  [] -> Left ckrSlotIdInvalid

tokenSlot :: [SlotSnapshot] -> CULong -> Either CULong SlotId
tokenSlot snapshots native = do
  entry <- slotSnapshot snapshots native
  if ssPresent entry then Right (ssSlotId entry) else Left (stdRvOf CKR_TOKEN_NOT_PRESENT)

-- | Ascending configured slots, optionally filtered by current serving presence.
-- Queries and short buffers publish only the count; no query acknowledges flags.
haskokiStdGetSlotList
  :: StablePtr StdInstance -> Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdGetSlotList ctx tokenPresent pSlotList pCount =
  withLiveStdCtx ctx $ \inst ->
    if pCount == nullPtr
      then pure ckrArgsBad
      else do
        slots <- snapshotSlots (siSlots inst)
        let outIds = [fromIntegral (unSlotId (ssSlotId entry))
                     | entry <- slots, tokenPresent == 0 || ssPresent entry]
            want = fromIntegral (length outIds) :: CULong
        if pSlotList == nullPtr
          then poke pCount want >> pure ckrOk
          else do
            cap <- peek pCount
            if cap < want
              then poke pCount want >> pure ckrBufferTooSmall
              else do
                pokeArray pSlotList outIds
                poke pCount want
                pure ckrOk

-- | A configured empty slot is valid: TOKEN_PRESENT=1, REMOVABLE_DEVICE=2,
-- HW_SLOT clear. Slot validity precedes null output; refusals write nothing.
haskokiStdGetSlotFlags :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdGetSlotFlags ctx native pFlags = withLiveStdCtx ctx $ \inst -> do
  slots <- snapshotSlots (siSlots inst)
  case slotSnapshot slots native of
    Left rv -> pure rv
    Right entry
      | pFlags == nullPtr -> pure ckrArgsBad
      | otherwise -> do
          poke pFlags ((if ssPresent entry then 1 else 0) + (if ssRemovable entry then 2 else 0))
          pure ckrOk

-- | Open a session on a seated slot (unseated slots refuse with
-- @SLOT_ID_INVALID@), read-only flag from the caller (the C side
-- owns @CKF_*@ spellings and enforces the serial mark). The new
-- handle allocates deterministically from the model counter.
haskokiStdOpenSession
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> IO CULong
haskokiStdOpenSession ctx slot ro = haskokiStdOpenSessionWithAsync ctx slot ro 0

-- | Existing proof wrapper: no callback, regardless of explicit async intent.
haskokiStdOpenSessionWithAsync
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithAsync ctx slot ro async =
  haskokiStdOpenSessionWithNotify ctx slot ro async nullPtr nullFunPtr

-- | Each association borrows its pointers for exactly the model session's
-- lifetime. Serving callers serialize map access with the C state lock.
registerSessionNotify :: StdInstance -> SessionId -> SessionNotify -> IO ()
registerSessionNotify inst sid notification = do
  current <- readIORef (siNotify inst)
  updated <- evaluate (Map.insert sid notification current)
  writeIORef (siNotify inst) updated

retireSessionNotify :: StdInstance -> SessionId -> IO ()
retireSessionNotify inst sid =
  atomicModifyIORef' (siNotify inst) (\pairs -> (Map.delete sid pairs, ()))

-- | Dispatcher only: T-N06 has no production caller. Reading the IORef takes
-- no registry lock; no model gate, store lock or async lease is held here.
surrenderDigest :: StdInstance -> SessionId -> IO NotifyDecision
surrenderDigest inst sid = do
  notification <- Map.lookup sid <$> readIORef (siNotify inst)
  maybe (pure NotifyContinue) (dispatchSessionNotifyWith (siNotifyInvoker inst) sid) notification

-- | Internal, typed failure-observation seam. Production supplies no-op IO;
-- observers run outside model gates/STM, before output ownership transfers.
data SessionOpenPoint
  = BeforeModelAdmission | AfterModelAdmission
  | BeforeNotifyRegistration | AfterNotifyRegistration
  | BeforeBorrowedViewInstall | AfterBorrowedViewInstall
  deriving (Eq, Show)

haskokiStdOpenSessionWithNotify
  :: StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotify = haskokiStdOpenSessionWithNotifyWith (const (pure ()))

haskokiStdOpenSessionWithNotifyWith
  :: (SessionOpenPoint -> IO ()) -> StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotifyWith observe =
  haskokiStdOpenSessionWithNotifyWithKey (\point _key -> observe point)

-- | TEST-ONLY key-carrying seam over the same open: the observer
-- also receives the borrowed view's key at the two view-install
-- points ('Just' there, 'Nothing' elsewhere), so a test can hold
-- the view's entry across the rollback the seam injects. The
-- plain seam above ignores the key and behaves identically.
--
-- A blank token has no session, so no login and no object: "C_InitToken
-- needs to be called before any other token related operations can be
-- completed" (PKCS#11 v3.2 section 5.1.3).
haskokiStdOpenSessionWithNotifyWithKey
  :: (SessionOpenPoint -> Maybe (StablePtr AsyncCtx) -> IO ())
  -> StablePtr StdInstance -> CULong -> CULong -> CULong
  -> Ptr () -> FunPtr NativeNotify -> Ptr CULong -> IO CULong
haskokiStdOpenSessionWithNotifyWithKey observe ctx slot (CULong ro) (CULong async) application callback phSession =
  withLiveStdCtx ctx $ \inst ->
    if phSession == nullPtr
      then pure ckrArgsBad
      else firstUnderLock inst $ do
        (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
        case tokenSlot slots slot of
          Left rv -> pure rv
          Right slotId -> refuseBlank inst slotId $ do
            let sid = SessionId (mNextSession m0)
                req = Request Pkcs11_3_2 F_OpenSession Nothing Nothing
                  (BC8.pack ("slot=" ++ show slot ++ if ro == 0 then ",rw" else ",ro")) []
            case planCall (envRules (siEnv inst)) m0 req of
              Immediate pc
                | pcCode pc == CKR_OK -> mask_ $ do
                    live <- newIORef Set.empty
                    -- The session borrows its own slot's token view
                    -- (#124); without one the session stays
                    -- attached-only, as non-home sessions did before.
                    let detached = case Map.lookup (slotTokenId inst slotId) (siDetach inst) of
                          Just dc | detachSlot dc == slotId -> Just dc
                          _ -> Nothing
                        rollbackModel = do
                          m <- snapshotModel (siEnv inst)
                          case lookupSession m sid of
                            Nothing -> pure ()
                            Just _ -> case planCall (envRules (siEnv inst)) m
                                (Request Pkcs11_3_2 F_CloseSession (Just sid) Nothing BS.empty []) of
                              Immediate close -> do
                                pr <- publishCommit inst close
                                either (ioError . userError . show) pure pr
                              _ -> ioError (userError "session rollback refused")
                        rollback = finishAll
                          [ retireSessionNotify inst sid
                          , atomicModifyIORef' (siAsyncViews inst) (\views -> (Map.delete sid views, ()))
                          , rollbackModel
                          ]
                    -- The bracket owns the StablePtr until successful output.
                    -- Rollback only removes its map entry; it never frees twice.
                    -- The view registers borrowed (admit-only, no teardown
                    -- authority) with its allocation, before it can escape;
                    -- every error path retires before it frees, and defers
                    -- the free behind the entry's borrow count, so a recycled
                    -- index never carries a stale entry into its next owner.
                    bracketOnError
                      (do view <- newStablePtr (AsyncCtx (siEnv inst) (siBackend inst)
                                sid (siAsyncTable inst) live detached)
                          registerBorrowedCtx view (siAsyncTable inst)
                          pure view)
                      releaseBorrowedView $ \view ->
                      (do
                        views <- readIORef (siAsyncViews inst)
                        installed <- evaluate (Map.insert sid view views)
                        observe BeforeModelAdmission Nothing
                        pr <- publishCommit inst pc
                        either (ioError . userError . show) pure pr
                        observe AfterModelAdmission Nothing
                        observe BeforeNotifyRegistration Nothing
                        registerSessionNotify inst sid (SessionNotify callback application)
                        observe AfterNotifyRegistration Nothing
                        observe BeforeBorrowedViewInstall (Just view)
                        writeIORef (siAsyncViews inst) installed
                        observe AfterBorrowedViewInstall (Just view)
                        -- No interruptible/test hook remains after async enable.
                        when (async /= 0) (enableAsyncSession (siAsyncTable inst) sid)
                        poke phSession (CULong (fromIntegral (unSessionId sid)))
                        pure ckrOk) `onException` rollback
                | otherwise -> do
                    pr <- publishCommit inst pc
                    pure $ either (const ckrGeneralError) (const (stdRvOf (pcCode pc))) pr
              Reject rej -> do
                publishRejection inst rej
                pure (stdRvOf (rejCode rej))
              Execute _ _ -> pure ckrGeneralError
  where
    firstUnderLock inst act = do
      m <- snapshotModel (siEnv inst)
      if null (sessionsOnSlot m (SlotId (fromIntegral slot)))
        then withWriteLock inst id (act `finally` syncSessionMarks inst)
        else act

-- | Release failures after model close cannot retain a callable association or
-- borrowed view. A failed publication with a still-live session retains both.
-- Async enablement retires here too, under the same guard: only a
-- session the model no longer holds is disabled, so rollback (a
-- faulted close publish) leaves the enabled set intact.
retireClosedSession :: StdInstance -> SessionId -> IO ()
retireClosedSession inst sid = do
  model <- snapshotModel (siEnv inst)
  when (isNothing (lookupSession model sid)) $ finishAll
    [ retireSessionNotify inst sid
    , clearCursor inst sid
    , freeStdAsyncView inst sid
    , disableAsyncSession (siAsyncTable inst) sid
    ]

-- | Close one session (unknown handles refuse; the engine also
-- destroys the session's objects and applies last-close logout).
haskokiStdCloseSession :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdCloseSession ctx (CULong h) =
  withStdCtx ctx $ \inst -> mask_ $ (`finally` syncSessionMarks inst) $ do
    m0 <- snapshotModel (siEnv inst)
    let req = Request Pkcs11_3_2 F_CloseSession (Just (SessionId (fromIntegral h)))
          Nothing BS.empty []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        when (pcCode pc == CKR_OK) $
          abandonStdAsyncJobs inst (SessionId (fromIntegral h))
        pr <- publishCommit inst pc `finally` retireClosedSession inst (SessionId (fromIntegral h))
        case pr of
          Left fault -> pure (faultRv fault)
          Right ()
            | pcCode pc == CKR_OK -> do
                mPost <- snapshotModel (siEnv inst)
                let sid = SessionId (fromIntegral h)
                usdtFlushAbandoned inst m0 mPost sid
                usdtPurgeSession inst sid
                pure ckrOk
            | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError

-- | Close every session on a seated slot (unseated slots refuse).
-- Each close plans against a fresh snapshot so last-close logout
-- fires exactly once, on the final close.
haskokiStdCloseAllSessions :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdCloseAllSessions ctx slot =
  withLiveStdCtx ctx $ \inst -> do
    (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case slotSnapshot slots slot of
      Left rv -> pure rv
      Right entry -> do
        let slotId = ssSlotId entry
            sids = map ssId (sessionsOnSlot m0 slotId)
        results <- forM sids $ \sid ->
          haskokiStdCloseSession ctx (fromIntegral (unSessionId sid))
        pure $ fromMaybe ckrOk (find (/= ckrOk) results)

-- | Cancel a session's active operations under its CKF_* selector
-- mask (unknown handles refuse; the planner clears the selected
-- slots and drains a cancelled live digest stream). The
-- CKF_FIND_OBJECTS bit (0x40, pinned header) drops the session's
-- find cursor. No flags, no change.
haskokiStdSessionCancel
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdSessionCancel ctx (CULong h) (CULong flags) =
  withStdCtx ctx $ \inst -> do
    m0 <- snapshotModel (siEnv inst)
    let sid = SessionId (fromIntegral h)
        req = Request Pkcs11_3_2 F_SessionCancel (Just sid)
          -- CK_FLAGS is wider than the planner's mask. No bit above 31
          -- names an operation, so those are dropped like other unknown
          -- bits, without disturbing the low ones.
          Nothing (encodeCancelInput (fromIntegral (flags .&. 0xFFFFFFFF))) []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        -- CKF_DIGEST is 0x400 in the pinned header. Detached records
        -- resolve before the live binding: a failed durable write
        -- refuses the cancel with nothing else touched (#97).
        -- CKF_SIGN is 0x800; sign jobs are attached-only (#123),
        -- so only the live binding cancels, never a record. A live
        -- binding whose cancel could not take effect (its durable
        -- mark failed) refuses the same way: the op stays active
        -- and the retry re-drives the mark.
        dRv <- if pcCode pc == CKR_OK && flags .&. 0x400 /= 0
          then cancelStdAsyncDetached inst sid JobDigest
          else pure ckrOk
        bRv <- if dRv /= ckrOk
          then pure dRv
          else if pcCode pc == CKR_OK && flags .&. 0x400 /= 0
            then cancelStdAsyncBinding inst sid JobDigest
            else pure ckrOk
        sRv <- if bRv /= ckrOk
          then pure bRv
          else if pcCode pc == CKR_OK && flags .&. 0x800 /= 0
            then cancelStdAsyncBinding inst sid JobSign
            else pure ckrOk
        if sRv /= ckrOk
          then pure sRv
          else do
            pr <- publishCommit inst pc
            case pr of
              Left fault -> pure (faultRv fault)
              Right ()
                | pcCode pc == CKR_OK -> do
                    -- CKF_FIND_OBJECTS is 0x40 in the pinned header.
                    when (flags .&. 0x40 /= 0) $
                      clearCursor inst sid
                    mPost <- snapshotModel (siEnv inst)
                    usdtFlushAbandoned inst m0 mPost sid
                    pure ckrOk
                | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError

-- | An Init call with a NULL mechanism: end that function's active
-- operation, leaving every other one. With none active this is OK.
haskokiStdTerminateOperation
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdTerminateOperation ctx (CULong h) (CULong code) =
  withStdCtx ctx $ \inst -> case decodeOperationCode (fromIntegral code) of
    Nothing -> pure ckrGeneralError
    Just op -> terminateOperation inst (SessionId (fromIntegral h)) op

terminateOperation :: StdInstance -> SessionId -> Operation -> IO CULong
terminateOperation inst sid op = do
  m0 <- snapshotModel (siEnv inst)
  case planTerminate m0 sid op of
    Immediate pc -> do
      bRv <- case op of
        OpDigest -> cancelStdAsyncBinding inst sid JobDigest
        OpSign -> cancelStdAsyncBinding inst sid JobSign
        _ -> pure ckrOk
      if bRv /= ckrOk
        then pure bRv
        else do
          pr <- publishCommit inst pc
          case pr of
            Left fault -> pure (faultRv fault)
            Right () -> do
              mPost <- snapshotModel (siEnv inst)
              usdtFlushAbandoned inst m0 mPost sid
              pure ckrOk
    Reject rej -> do
      publishRejection inst rej
      pure (stdRvOf (rejCode rej))
    Execute _ _ -> pure ckrGeneralError

-- | Operation codes shared with cbits/standard_surface.c (HSK_OP_*).
decodeOperationCode :: Word64 -> Maybe Operation
decodeOperationCode code = lookup code (zip [0 ..]
  [ OpDigest, OpSign, OpVerify, OpEncrypt, OpDecrypt, OpSignRecover
  , OpVerifyRecover, OpMessageEncrypt, OpMessageDecrypt, OpMessageSign
  , OpMessageVerify ])

-- | C_GetOperationState under the two-call length convention. The
-- session's operations are not touched.
haskokiStdGetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdGetOperationState ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    withStdAsyncIdle inst sid $ do
      m <- snapshotModel (siEnv inst)
      case lookupSession m sid of
        Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
        Just st -> saveSessionOps inst m st >>= \case
          Left code -> pure (stdRvOf code)
          Right blob -> do
            let need = fromIntegral (BS.length blob)
            if pOut == nullPtr
              then poke pLen need >> pure ckrOk
              else do
                cap <- peek pLen
                poke pLen need
                if cap < need
                  then pure ckrBufferTooSmall
                  else BS.useAsCStringLen blob $ \(p, n) -> do
                    copyBytes pOut (castPtr p) n
                    pure ckrOk

-- | Serialize the session's one operation (or its dual). Several
-- independent operations do not fit one saved state.
saveSessionOps
  :: StdInstance -> Model -> SessionState -> IO (Either ReturnCode ByteString)
saveSessionOps inst m st = do
  mac <- keyMacFor inst
    [ ost
    | common <- map commonOf (mapMaybe (lookupSingle ops) (activeSlots ops))
        ++ maybe [] (\du -> [duDigest du, duCipher du]) (dualOf ops)
    , Just oid <- [commonKey common]
    , Just ost <- [Map.lookup oid (mObjects m)]
    ]
  let save state target = either (Left . saveCode) (Right . sealSnapshot)
        (saveStreaming mac defaultQuotas m st Pkcs11_3_2 state target)
  case activeSlots ops of
    [] -> pure (Left CKR_OPERATION_NOT_INITIALIZED)
    [_, _] | hasDual ops -> pure (save Nothing SaveDual)
    [kind] -> case liveStream kind of
      Nothing -> pure (save Nothing (SaveSlot kind))
      Just rid -> digestExport (siBackend inst) rid >>= \case
        Nothing -> pure (Left CKR_STATE_UNSAVEABLE)
        Just state -> pure (save (Just state) (SaveSlot kind))
    _ -> pure (Left CKR_STATE_UNSAVEABLE)
  where
    ops = ssOps st
    liveStream kind =
      lookupSingle ops kind >>= activeDigest >>= fmap dsResource . streamOf

-- | The key MAC of this instance (HMAC-SHA-256, cut to 8 bytes),
-- computed ahead for the keys one call can name.
keyMacFor :: StdInstance -> [ObjectState] -> IO KeyMac
keyMacFor inst objects = do
  macs <- forM (mapMaybe keyMaterial objects) $ \material ->
    macSign (siBackend inst) (MacHMAC D_SHA256 Nothing)
      (KeyBytes (siStateSecret inst)) material >>= \case
        EngineOk tag -> pure [(material, BS.foldl' step 0 (BS.take 8 tag))]
        EngineFail _ -> pure []
  pure (`Map.lookup` Map.fromList (concat macs))
  where
    step n byte = n * 256 + fromIntegral byte

-- | C_SetOperationState: a successful restore replaces whatever the
-- session was doing; a refused one changes nothing.
haskokiStdSetOperationState
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> CULong -> CULong
  -> IO CULong
haskokiStdSetOperationState ctx h pState (CULong len) (CULong enc) (CULong auth) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    m <- snapshotModel (siEnv inst)
    case lookupSession m sid of
      Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
      Just st
        | len > fromIntegral (sqMaxTotal defaultQuotas + 8) ->
            pure (stdRvOf CKR_SAVED_STATE_INVALID)
        | otherwise -> do
            sealed <- BS.packCStringLen (castPtr pState, fromIntegral len)
            mac <- keyMacFor inst
              [ ost
              | w <- [enc, auth], w /= 0
              , Just ost <- [resolveHandle m (ExternalHandle (fromIntegral w))]
              ]
            let -- The grant belonged to an operation being replaced.
                cleared = st
                  { ssOps = emptySessionOps
                  , ssLogin = if ssLogin st == LoginContextUser
                      then LoginUser else ssLogin st
                  }
                handleOf w
                  | w == 0 = Nothing
                  | otherwise = Just (ExternalHandle (fromIntegral w))
                restored = do
                  body <- unsealSnapshot sealed
                  keys <- restoreKeysFor body (handleOf enc) (handleOf auth)
                  restoreStreaming mac defaultQuotas m cleared Pkcs11_3_2 keys body
            case restored of
              Left e -> pure (stdRvOf (restoreCode e))
              Right (st', Nothing)
                | restoredServed inst st' -> commitRestore inst sid m st st'
                | otherwise -> pure (stdRvOf CKR_SAVED_STATE_INVALID)
              Right (st', Just pending)
                | not (restoredServed inst st') ->
                    pure (stdRvOf CKR_SAVED_STATE_INVALID)
                | otherwise -> allocateStream inst pending >>= \case
                    Nothing -> pure (stdRvOf CKR_SAVED_STATE_INVALID)
                    Just rid -> commitRestore inst sid m st
                      (attachStream rid pending st')

-- | Whether the destination registry serves every restored
-- operation's mechanism: a snapshot saved with experimental rows
-- enabled refuses against an opted-out instance instead of
-- smuggling the operation past the opt-out.
restoredServed :: StdInstance -> SessionState -> Bool
restoredServed inst st = all served (singles ++ duals)
  where
    reg = rulesRegistry (envRules (siEnv inst))
    served mech = isJust (lookupBehavior reg mech)
    ops = ssOps st
    singles =
      [commonMech (commonOf a) | k <- activeSlots ops, Just a <- [lookupSingle ops k]]
    duals = case dualOf ops of
      Nothing -> []
      Just d -> [commonMech (duDigest d), commonMech (duCipher d)]

-- | A backend context holding a saved digest's state.
allocateStream :: StdInstance -> PendingStream -> IO (Maybe EngineResourceId)
allocateStream inst pending = case digestAlgFor (psMech pending) of
  Nothing -> pure Nothing
  Just alg -> digestInit (siBackend inst) alg >>= \case
    EngineFail _ -> pure Nothing
    EngineOk rid -> do
      loaded <- digestImport (siBackend inst) rid (psState pending)
      if loaded
        then pure (Just rid)
        else releaseResource (siBackend inst) rid >> pure Nothing

-- | Publish a restored session over the old one, ending what it
-- replaces.
commitRestore
  :: StdInstance -> SessionId -> Model -> SessionState -> SessionState
  -> IO CULong
commitRestore inst sid m0 old new = do
  cancelStdAsyncBinding inst sid JobDigest
  cancelStdAsyncBinding inst sid JobSign
  -- The restore replaces every slot: every live backend context
  -- the old ops held, digest or HMAC, drains with the commit.
  let replaced =
        [ rid
        | kind <- activeSlots (ssOps old)
        , Just rid <- [lookupSingle (ssOps old) kind >>= liveResourceOf . commonOf]
        ]
  published <- publishCommit inst PreparedCommit
    { pcCode = CKR_OK
    , pcDelta = StateDelta
        (DeltaSetSessionOps sid (ssOps new)
          : [ DeltaSetSessionLogin sid (ssLogin new)
            | ssLogin new /= ssLogin old ])
    , pcPersist = []
    , pcOutputs = []
    , pcReleases = [ReleaseEngineResource rid | rid <- replaced]
    , pcReasons = ["restored saved operation state"]
    }
  case published of
    Left _ -> pure ckrGeneralError
    Right () -> do
      clearCursor inst sid
      mPost <- snapshotModel (siEnv inst)
      usdtFlushAbandoned inst m0 mPost sid
      pure ckrOk

-- | Project one session onto the C scalars (see 'sessionScalars').
haskokiStdGetSessionInfo
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdGetSessionInfo ctx h pSlot pRO pLogin pDevErr = alloca $ \pAsync ->
  haskokiStdGetSessionInfoWithAsync ctx h pSlot pRO pLogin pDevErr pAsync

haskokiStdGetSessionInfoWithAsync
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> IO CULong
haskokiStdGetSessionInfoWithAsync ctx (CULong h) pSlot pRO pLogin pDevErr pAsync =
  withStdCtx ctx $ \inst ->
    if pSlot == nullPtr || pRO == nullPtr || pLogin == nullPtr || pDevErr == nullPtr || pAsync == nullPtr
      then pure ckrArgsBad
      else do
        m <- snapshotModel (siEnv inst)
        case lookupSession m (SessionId (fromIntegral h)) of
          Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
          Just st -> do
            let (slot, ro, login, devErr) = sessionScalars st
            poke pSlot (CULong slot)
            poke pRO (CULong ro)
            poke pLogin (CULong login)
            poke pDevErr (CULong devErr)
            async <- isAsyncSession (siAsyncTable inst) (ssId st)
            poke pAsync (if async then 1 else 0)
            pure ckrOk

-- | Project a seated slot's token liveness onto the C scalars
-- (see 'tokenScalars'; unseated slots refuse, checked before the
-- buffers).
haskokiStdTokenLive
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdTokenLive ctx slot
    pSess pRw pUserLock pSoLock pUserState pSoState =
  withLiveStdCtx ctx $ \inst -> do
    (m, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right slotId
        | pSess == nullPtr || pRw == nullPtr || pUserLock == nullPtr
          || pSoLock == nullPtr || pUserState == nullPtr || pSoState == nullPtr ->
            pure ckrArgsBad
        | otherwise -> do
            let (ns, nrw, ul, sl, ur, sr) =
                  tokenScalars (envRules (siEnv inst)) m slotId
            poke pSess (CULong ns)
            poke pRw (CULong nrw)
            poke pUserLock (CULong ul)
            poke pSoLock (CULong sl)
            poke pUserState (CULong ur)
            poke pSoState (CULong sr)
            pure ckrOk

-- | Project the effective session/PIN policy for a seated slot
-- onto the C scalars (see 'policyScalars'). The policy is
-- instance-wide, but the slot rides along for call-shape
-- symmetry with 'haskokiStdTokenLive', and unseated slots refuse
-- before the buffers under the same "bad slots rejected first"
-- discipline. Any null out-pointer refuses with
-- @ARGUMENTS_BAD@ and writes nothing.
haskokiStdTokenPolicy
  :: StablePtr StdInstance -> CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong
  -> Ptr CULong -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdTokenPolicy ctx slot
    pProvMax pTokMax pRwMax pPinMin pPinMax pAttempts =
  withLiveStdCtx ctx $ \inst -> do
    (m, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right _slotId
        | pProvMax == nullPtr || pTokMax == nullPtr || pRwMax == nullPtr
          || pPinMin == nullPtr || pPinMax == nullPtr || pAttempts == nullPtr ->
            pure ckrArgsBad
        | otherwise -> do
            let (prov, tok, rw, pmin, pmax, att) =
                  policyScalars (liveRules m (envRules (siEnv inst)))
            poke pProvMax (CULong prov)
            poke pTokMax (CULong tok)
            poke pRwMax (CULong rw)
            poke pPinMin (CULong pmin)
            poke pPinMax (CULong pmax)
            poke pAttempts (CULong att)
            pure ckrOk

foreign export ccall "haskoki_std_token_label" haskokiStdTokenLabel
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
foreign export ccall "haskoki_std_token_serial" haskokiStdTokenSerial
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
foreign export ccall "haskoki_std_slot_present" haskokiStdSlotPresent
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Project a seated slot's token label onto the 32-byte
-- blank-padded @CK_TOKEN_INFO@ label field (the C side copies the
-- bytes verbatim). The label comes from the serving view, so an
-- in-band relabel ('C_InitToken') reports immediately; a dirty
-- entry that would not re-sync fails closed instead of
-- reporting a possibly stale label. Unseated slots refuse
-- with @SLOT_ID_INVALID@, checked before the buffer (the "bad
-- slots rejected first" discipline).
haskokiStdTokenLabel :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
haskokiStdTokenLabel ctx slot pOut =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pOut == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            clean <- refreshServing inst sid
            if not clean
              then pure ckrGeneralError
              else do
                serving <- readIORef (siServing inst)
                pokeArray pOut (padLabel32 (scLabel (servingFor serving sid)))
                pure ckrOk

-- | Project a seated slot's durable identity onto the 16-byte
-- @CK_TOKEN_INFO@ serial field ('tokenSerial': canonical
-- lowercase hex, the C side copies the bytes verbatim). The
-- identity comes from the seated layout ('slotTokenId'), so the
-- serial follows the token across slot moves and is independent
-- of the label; identities are fixed for the instance's
-- lifetime, so no serving re-sync is consulted. Unseated slots
-- refuse with @SLOT_ID_INVALID@ and a null buffer with
-- @ARGUMENTS_BAD@, both before any byte is written.
haskokiStdTokenSerial :: StablePtr StdInstance -> CULong -> Ptr Word8 -> IO CULong
haskokiStdTokenSerial ctx slot pOut =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pOut == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            pokeArray pOut (map (fromIntegral . ord) (tokenSerial (slotTokenId inst sid)))
            pure ckrOk

-- | Token-required check for mechanism callers. Empty configured slots refuse
-- TOKEN_NOT_PRESENT; only the slot-info adapter uses existence alone.
haskokiStdSlotPresent :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdSlotPresent ctx slot =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    pure (either id (const ckrOk) (tokenSlot slots slot))

foreign export ccall "haskoki_std_write_protected" haskokiStdWriteProtected
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong

-- | Whether the token in a slot is write-protected right now (1 or 0),
-- for the @CKF_WRITE_PROTECTED@ token flag.
haskokiStdWriteProtected :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdWriteProtected ctx (CULong slot) pOut = withLiveStdCtx ctx $ \inst ->
  if pOut == nullPtr then pure ckrArgsBad else do
    m <- snapshotModel (siEnv inst)
    poke pOut (if tokenProtected m (SlotId (fromIntegral slot)) then 1 else 0)
    pure ckrOk

foreign export ccall "haskoki_std_token_user_init" haskokiStdTokenUserInit
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong

-- | Project a seated slot's user-PIN-initialized bit (1 set, 0
-- unset) for the @CKF_USER_PIN_INITIALIZED@ token flag; 2 is a blank
-- token, which has no @CKF_TOKEN_INITIALIZED@ either. The bit
-- comes from the serving view, so an 'C_InitToken' clears it
-- and an SO 'C_InitPIN' sets it immediately; a dirty entry
-- that would not re-sync fails closed. Bad slots refuse
-- before the buffer (the "bad slots rejected first"
-- discipline); a null buffer refuses with @ARGUMENTS_BAD@ and
-- writes nothing.
haskokiStdTokenUserInit
  :: StablePtr StdInstance -> CULong -> Ptr CULong -> IO CULong
haskokiStdTokenUserInit ctx slot pInit =
  withLiveStdCtx ctx $ \inst -> do
    slots <- snapshotSlots (siSlots inst)
    case tokenSlot slots slot of
      Left rv -> pure rv
      Right sid
        | pInit == nullPtr -> pure ckrArgsBad
        | otherwise -> do
            clean <- refreshServing inst sid
            if not clean
              then pure ckrGeneralError
              else do
                serving <- readIORef (siServing inst)
                let entry = servingFor serving sid
                poke pInit (if scBlank entry then 2 else if isJust (scUserPin entry) then 1 else 0)
                pure ckrOk

-- ---------------------------------------------------------------------------
-- objects
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_create_object" haskokiStdCreateObject
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr CULong
  -> IO CULong
foreign export ccall "haskoki_std_copy_object" haskokiStdCopyObject
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_set_attribute_value" haskokiStdSetAttributeValue
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_destroy_object" haskokiStdDestroyObject
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_check_get_attr" haskokiStdCheckGetAttr
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
foreign export ccall "haskoki_std_get_one_attr" haskokiStdGetOneAttr
  :: StablePtr StdInstance -> CULong -> CULong -> CULong -> Ptr Word8
  -> Ptr CULong -> Int64 -> Int64 -> IO CULong
foreign export ccall "haskoki_std_get_object_size" haskokiStdGetObjectSize
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_find_init" haskokiStdFindInit
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_find" haskokiStdFind
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong
  -> IO CULong
foreign export ccall "haskoki_std_find_final" haskokiStdFindFinal
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Encode a model attribute value in caller-native order
-- (little-endian @CK_ULONG@, one-byte @CK_BBOOL@, raw bytes;
-- @CKA_EC_PARAMS@ maps engine curve names back to DER OIDs). The
-- inverse of 'decodeNativeValue' on well-typed inputs.
nativeEncodeAttr :: AttributeType -> AttributeValue -> ByteString
nativeEncodeAttr t v = case v of
  ValBool b -> BS.singleton (if b then 1 else 0)
  ValULong w -> BS.pack (map (\s -> fromIntegral ((w `shiftR` (8 * s)) .&. 0xFF))
    ([0 .. 7] :: [Int]))
  ValBytes bs ->
    if t == AttrEcParams then ecParamsToWire bs else bs

-- | The attribute type of a native id, stable or
-- enabled-experimental (absent from the pinned 3.2 header).
attributeTypeById :: Word64 -> Maybe AttributeType
attributeTypeById w =
  (attributeNameById w <|> experimentalAttributeNameById w) >>= attributeTypeByName

-- | The number of each attribute in the header, plus the enabled
-- experimental attributes (absent from the pinned 3.2 header).
attributeIds :: Map AttributeType Word64
attributeIds = Map.fromList $
  [(t, w) | (w, name, _) <- generatedAttributes, Just t <- [attributeTypeByName name]]
  ++ [(t, w) | (w, name) <- experimentalAttributes, Just t <- [attributeTypeByName name]]

-- | Convert one canonical engine output value (big-endian
-- @CK_ULONG@, one-byte booleans, raw bytes) to caller-native
-- order for its owning type. Anything off-shape fails closed.
nativeFromCanonical :: AttributeType -> ByteString -> Maybe ByteString
nativeFromCanonical t bs
  | shapeMatches t (ValBool False) =
      if BS.length bs == 1 then Just bs else Nothing
  | shapeMatches t (ValULong 0) =
      if BS.length bs == 8 then Just (BS.reverse bs) else Nothing
  | t == AttrEcParams = Just (ecParamsToWire bs)
  | otherwise = Just bs

-- | Map a template-frame fault onto its documented @CK_RV@:
-- truncation and count bounds are caller-memory faults
-- (@ARGUMENTS_BAD@), unknown type ids are
-- @ATTRIBUTE_TYPE_INVALID@, and wrongly shaped values are
-- @ATTRIBUTE_VALUE_INVALID@.
frameErrorRV :: FrameError -> CULong
frameErrorRV FrameTruncated = ckrArgsBad
frameErrorRV FrameTooManyAttrs = ckrArgsBad
frameErrorRV (FrameUnknownType _) = ckrAttrTypeInvalid
frameErrorRV (FrameBadValue _) = stdRvOf CKR_ATTRIBUTE_VALUE_INVALID
frameErrorRV (FrameReadOnly _) = stdRvOf CKR_ATTRIBUTE_READ_ONLY

-- | Decode one 8-byte big-endian word (engine handle/length
-- outputs); anything else fails closed.
beWord64 :: ByteString -> Maybe Word64
beWord64 bs
  | BS.length bs /= 8 = Nothing
  | otherwise = Just (BS.foldl' (\acc b -> acc * 256 + fromIntegral b) 0 bs)

-- | Bound on frame bytes read from C (the packer caps its output
-- at 16 MiB plus record headers; anything past that from any
-- frame source fails closed before a single byte is read).
maxFrameBytes :: Word64
maxFrameBytes = 16777216 + 8 + 16 * 64

-- | Read and parse one template frame from C.
readFrame :: Ptr Word8 -> CULong -> IO (Either FrameError [(AttributeType, AttributeValue)])
readFrame = readFrameWith decodeFrameRecords

-- | 'readFrame' for a template that creates an object.
readCreationFrame :: Ptr Word8 -> CULong -> IO (Either FrameError [(AttributeType, AttributeValue)])
readCreationFrame = readFrameWith decodeCreationRecords

readFrameWith
  :: ([(Word64, ByteString)] -> Either FrameError a) -> Ptr Word8 -> CULong -> IO (Either FrameError a)
readFrameWith decode p (CULong len)
  | p == nullPtr && len /= 0 = pure (Left FrameTruncated)
  | len > maxFrameBytes = pure (Left FrameTruncated)
  | otherwise = do
      bs <- BS.packCStringLen (castPtr p, fromIntegral len)
      case frameRecords bs of
        Left ferr -> pure (Left ferr)
        Right records -> maybe (Left (FrameBadValue AttrWrapTemplate)) decode
          <$> expandTemplates records

-- | Decode the single handle output of a create/copy plan.
decodeOneHandle :: [NativeOutput] -> Maybe Word64
decodeOneHandle [NativeOutput _ bs] = beWord64 bs
decodeOneHandle _ = Nothing

-- | Decode the handle outputs of a find plan, in order.
decodeHandles :: [NativeOutput] -> Maybe [Word64]
decodeHandles = mapM $ \(NativeOutput _ bs) -> beWord64 bs

-- | Ask the engine what a creation template's key needs answered
-- ('importCheck') and return the template to plan. 'Left' carries
-- the rejection.
checkImportedKey
  :: CryptoBackend b
  => BackendEnv b -> [(AttributeType, AttributeValue)]
  -> IO (Either Rejection [(AttributeType, AttributeValue)])
checkImportedKey be entries = case importCheck entries of
  Nothing -> pure (Right entries)
  Just ic -> do
    r <- checkKey be (if icPrivate ic then KeyHalfPrivate else KeyHalfPublic) (icDer ic)
    pure $ case r of
      EngineOk enc -> icResume ic (Just enc)
      EngineFail (BackendBadKey _ _) -> icResume ic Nothing
      EngineFail err -> Left Rejection
        { rejCode = CKR_GENERAL_ERROR
        , rejOutputs = []
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = ["key check failed: " ++ show err]
        , rejCause = Nothing
        }

-- | The model with the computed attributes among the named ones filled
-- into the object of the handle, or into every object.
withComputed :: StdInstance -> [AttributeType] -> Maybe CULong -> Model -> IO Model
withComputed inst names mh m
  | not (any (`elem` computedAttrs) names) = pure m
  | otherwise = do
      objects <- case mh of
        Nothing -> traverse fill (mObjects m)
        Just (CULong h) -> case resolveHandle m (ExternalHandle (fromIntegral h)) of
          Nothing -> pure (mObjects m)
          Just ost -> (\o -> Map.insert (osId ost) o (mObjects m)) <$> fill ost
      pure m { mObjects = objects }
  where fill = fillComputed (siBackend inst) names

-- | Create an object from a template frame.
haskokiStdCreateObject
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr CULong
  -> IO CULong
haskokiStdCreateObject ctx (CULong h) pFrame (CULong frameLen) phObj =
  withStdWrite ctx $ \inst -> do
    usdtRv <- do
      if phObj == nullPtr
        then pure ckrArgsBad
        else do
          eW <- requireSession inst (SessionId (fromIntegral h))
          case eW of
            Left rv -> pure rv
            Right () -> do
              eTmpl <- readCreationFrame pFrame (CULong frameLen)
              eChecked <- traverse (checkImportedKey (siBackend inst)) eTmpl
              case eChecked of
                Left ferr -> pure (frameErrorRV ferr)
                Right (Left rej) -> do
                  publishRejection inst rej
                  pure (stdRvOf (rejCode rej))
                Right (Right entries) -> do
                  m0 <- snapshotModel (siEnv inst)
                  -- The decoded frame goes straight to the
                  -- planner - no re-encode into 'reqInput', no
                  -- re-parse on the plan path.
                  let dreq = DRCreateObject (SessionId (fromIntegral h)) entries
                  case planDecoded (envRules (siEnv inst)) m0 dreq of
                    Immediate pc -> case decodeOneHandle (pcOutputs pc) of
                      Nothing -> pure ckrGeneralError
                      Just oh -> do
                        pr <- publishCommit inst pc
                        case pr of
                          Left fault -> pure (faultRv fault)
                          Right ()
                            | pcCode pc == CKR_OK -> do
                                poke phObj (CULong oh)
                                pure ckrOk
                            | otherwise -> pure (stdRvOf (pcCode pc))
                    Reject rej -> do
                      publishRejection inst rej
                      pure (stdRvOf (rejCode rej))
                    Execute _ _ -> pure ckrGeneralError
    usdtPolicyOnly F_CreateObject usdtRv

-- | Copy an object under a modifier frame.
haskokiStdCopyObject
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr CULong -> IO CULong
haskokiStdCopyObject ctx (CULong h) (CULong o) pFrame (CULong frameLen) phNew =
  withStdWrite ctx $ \inst -> do
    usdtRv <- do
      if phNew == nullPtr
        then pure ckrArgsBad
        else do
          eW <- requireSession inst (SessionId (fromIntegral h))
          case eW of
            Left rv -> pure rv
            Right () -> do
              eTmpl <- readCreationFrame pFrame (CULong frameLen)
              case eTmpl of
                Left ferr -> pure (frameErrorRV ferr)
                Right entries -> do
                  m0 <- snapshotModel (siEnv inst)
                    >>= withComputed inst (map fst entries) (Just (CULong o))
                  -- Decoded frame straight to the planner.
                  let dreq = DRCopyObject (SessionId (fromIntegral h))
                        (ExternalHandle (fromIntegral o)) entries
                  case planDecoded (envRules (siEnv inst)) m0 dreq of
                    Immediate pc -> case decodeOneHandle (pcOutputs pc) of
                      Nothing -> pure ckrGeneralError
                      Just oh -> do
                        pr <- publishCommit inst pc
                        case pr of
                          Left fault -> pure (faultRv fault)
                          Right ()
                            | pcCode pc == CKR_OK -> do
                                poke phNew (CULong oh)
                                pure ckrOk
                            | otherwise -> pure (stdRvOf (pcCode pc))
                    Reject rej -> do
                      publishRejection inst rej
                      pure (stdRvOf (rejCode rej))
                    Execute _ _ -> pure ckrGeneralError
    usdtPolicyOnly F_CopyObject usdtRv

-- | Set attributes on an object from a template frame. The plan
-- carries no outputs: success is the commit itself.
haskokiStdSetAttributeValue
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdSetAttributeValue ctx (CULong h) (CULong o) pFrame (CULong frameLen) =
  withStdWrite ctx $ \inst -> do
    usdtRv <- do
      eW <- requireSession inst (SessionId (fromIntegral h))
      case eW of
        Left rv -> pure rv
        Right () -> do
          eTmpl <- readFrame pFrame (CULong frameLen)
          case eTmpl of
            Left ferr -> pure (frameErrorRV ferr)
            Right entries -> do
              m0 <- snapshotModel (siEnv inst)
                >>= withComputed inst (map fst entries) (Just (CULong o))
              -- Decoded frame straight to the planner.
              let dreq = DRSetAttributeValue (SessionId (fromIntegral h))
                    (ExternalHandle (fromIntegral o)) entries
              case planDecoded (envRules (siEnv inst)) m0 dreq of
                Immediate pc
                  | not (null (pcOutputs pc)) -> pure ckrGeneralError
                  | otherwise -> do
                      pr <- publishCommit inst pc
                      case pr of
                        Left fault -> pure (faultRv fault)
                        Right ()
                          | pcCode pc == CKR_OK -> pure ckrOk
                          | otherwise -> pure (stdRvOf (pcCode pc))
                Reject rej -> do
                  publishRejection inst rej
                  pure (stdRvOf (rejCode rej))
                Execute _ _ -> pure ckrGeneralError
    usdtPolicyOnly F_SetAttributeValue usdtRv

-- | Destroy an object.
haskokiStdDestroyObject :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdDestroyObject ctx (CULong h) (CULong o) =
  withStdWrite ctx $ \inst -> do
    eW <- requireSession inst (SessionId (fromIntegral h))
    case eW of
      Left rv -> pure rv
      Right () -> do
        m0 <- snapshotModel (siEnv inst)
        let req = Request Pkcs11_3_2 F_DestroyObject
              (Just (SessionId (fromIntegral h)))
              (Just (ExternalHandle (fromIntegral o))) BS.empty []
        case planCall (envRules (siEnv inst)) m0 req of
          Immediate pc -> do
            pr <- publishCommit inst pc
            case pr of
              Left fault -> pure (faultRv fault)
              Right ()
                | pcCode pc == CKR_OK -> pure ckrOk
                | otherwise -> pure (stdRvOf (pcCode pc))
          Reject rej -> do
            publishRejection inst rej
            pure (stdRvOf (rejCode rej))
          Execute _ _ -> pure ckrGeneralError

-- | Whole-call precheck for @C_GetAttributeValue@: validate the
-- session and the object before the list runs (this also covers
-- the zero-count call, which never reaches the per-attribute
-- entry). Read-only: no commit, no rejection publish.
haskokiStdCheckGetAttr :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdCheckGetAttr ctx (CULong h) (CULong o) =
  withStdCtx ctx $ \inst -> do
    m0 <- snapshotModel (siEnv inst)
    pure (either id (const ckrOk)
      (checkGetAttrHandles m0 (SessionId (fromIntegral h))
        (ExternalHandle (fromIntegral o))))

-- | Serve one attribute read: unknown type ids report
-- @ATTRIBUTE_TYPE_INVALID@ with length @-1@; sensitive and
-- object-missing attributes report their engine code with length
-- @-1@; otherwise size-query, exact-write, and short-buffer
-- semantics apply (short buffers report @BUFFER_TOO_SMALL@ with
-- the @CK_UNAVAILABLE_INFORMATION@ length sentinel, never the
-- needed length). Whole-call failures (bad session\/object)
-- leave the length word untouched. The control file can change the
-- answer for an attribute; storage, search and use see the real value.
haskokiStdGetOneAttr
  :: StablePtr StdInstance -> CULong -> CULong -> CULong -> Ptr Word8
  -> Ptr CULong -> Int64 -> Int64 -> IO CULong
haskokiStdGetOneAttr ctx (CULong h) (CULong o) (CULong ckaId) pValue pLen cAttr cEntryRev =
  withStdCtx ctx $ \inst ->
    if pLen == nullPtr
      then pure ckrArgsBad
      else do
        m0 <- snapshotModel (siEnv inst)
        let slot = ssSlot <$> lookupSession m0 sid
        found <- (`attributeAnswer` ckaId) <$> liveSettings inst slot
        let rule = fst <$> found
        real <- case known of
          Just t -> do
            m <- withComputed inst [t] (Just (CULong o)) m0
            readAttr inst m t
          Nothing -> case rule of
            -- The object still has to be there.
            Just (AnswerValue _) -> readAttr inst m0 AttrClass
            -- Unknown ids never reach the planner, so the
            -- handles validate here; whole-call failures leave
            -- the length word untouched.
            _ -> pure (either Left (const (Right (Left ckrAttrTypeInvalid)))
              (checkGetAttrHandles m0 sid (ExternalHandle (fromIntegral o))))
        let changed = case (real, rule) of
              (Right (Left _), Just (AnswerLength _)) -> False
              (Right _, Just _) -> True
              _ -> False
        when changed $ forM_ ((,) <$> found <*> siLive inst) $ \((_, text), LiveControl watch _) ->
          attributeFired watch (unSlotId <$> slot) text (fromIntegral cAttr) (fromIntegral cEntryRev)
            >>= liveRuleRow inst "C_GetAttributeValue" (unSlotId <$> slot) 0
        case (real, rule) of
          (Left rv, _) -> pure rv
          (Right _, Just AnswerMissing) -> unavailable ckrAttrTypeInvalid
          (Right _, Just AnswerStop) -> unavailable attrStop
          (Right _, Just (AnswerValue v)) -> writeAttrBytes pValue pLen v
          (Right (Right v), Just (AnswerLength n)) ->
            writeAttrBytes pValue pLen (stretch n v)
          (Right (Right v), Nothing)
            | Just t <- known, t `elem` templateAttrs -> writeTemplate pValue pLen v
            | otherwise -> writeAttrBytes pValue pLen v
          (Right (Left code), _) -> unavailable code
  where
    sid = SessionId (fromIntegral h)
    known = attributeTypeById ckaId
    unavailable code = poke pLen (CULong maxBound) >> pure code
    -- Tells std_GetAttributeValue to leave the rest of the template alone.
    attrStop = CULong maxBound
    stretch n v = BS.take n (BS.concat (replicate (n `div` BS.length bytes + 1) bytes))
      where bytes = if BS.null v then BS.singleton 0x78 else v
    -- The value, the code of this attribute alone, or (left) the code
    -- that fails the whole call.
    readAttr :: StdInstance -> Model -> AttributeType -> IO (Either CULong (Either CULong ByteString))
    readAttr inst m0 t = do
      -- Decoded wanted list straight to the planner.
      let dreq = DRGetAttributeValue sid (ExternalHandle (fromIntegral o)) [t]
      case planDecoded (envRules (siEnv inst)) m0 dreq of
        -- Immediate reads always carry OK plus exactly the
        -- one value (the engine rejects every other outcome).
        Immediate pc -> case (pcCode pc, pcOutputs pc) of
          (CKR_OK, [NativeOutput _ outBytes]) ->
            case nativeFromCanonical t outBytes of
              Nothing -> pure (Left ckrGeneralError)
              Just native ->
                either (Left . faultRv) (const (Right (Right native))) <$> publishCommit inst pc
          (code, _) -> do
            _ <- publishCommit inst pc
            pure (Left (stdRvOf code))
        -- The engine reports per-attribute faults (sensitive,
        -- object-missing) as rejections carrying the code: those
        -- write the @-1@ length. Whole-call failures (bad
        -- session/object) leave the length word untouched.
        Reject rej -> do
          publishRejection inst rej
          pure $ case rejCode rej of
            CKR_ATTRIBUTE_SENSITIVE -> Right (Left ckrAttrSensitive)
            CKR_ATTRIBUTE_TYPE_INVALID -> Right (Left ckrAttrTypeInvalid)
            code -> Left (stdRvOf code)
        Execute _ _ -> pure (Left ckrGeneralError)
    -- A template goes into an array of CK_ATTRIBUTE. The caller has set
    -- the pointer and the length of each element, as for the call itself.
    writeTemplate :: Ptr Word8 -> Ptr CULong -> ByteString -> IO CULong
    writeTemplate pv pl bytes = case parseTemplate bytes of
      Nothing -> pure ckrGeneralError
      Just entries -> do
        let need = fromIntegral (length entries * ckAttrSize)
        CULong cap <- peek pl
        if pv == nullPtr
          then poke pl (CULong need) >> pure ckrOk
          else if cap < need
            then poke pl (CULong maxBound) >> pure ckrBufferTooSmall
            else do
              poke pl (CULong need)
              rvs <- forM (zip [0 ..] entries) $ \(i, (t, v)) -> do
                let el = pv `plusPtr` (i * ckAttrSize)
                pokeByteOff el 0 (CULong (Map.findWithDefault maxBound t attributeIds))
                inner <- peekByteOff el 8
                let innerLen = el `plusPtr` 16
                case v of
                  ValBytes b | t `elem` templateAttrs -> writeTemplate inner innerLen b
                  _ -> writeAttrBytes inner innerLen (nativeEncodeAttr t v)
              pure (if all (== ckrOk) rvs then ckrOk else ckrBufferTooSmall)
    writeAttrBytes :: Ptr Word8 -> Ptr CULong -> ByteString -> IO CULong
    writeAttrBytes pv pl native = do
      let need = fromIntegral (BS.length native) :: Word64
      if pv == nullPtr
        then do
          poke pl (CULong need)
          pure ckrOk
        else do
          CULong cap <- peek pl
          if cap < need
            then do
              -- Short attribute buffers report CK_UNAVAILABLE_INFORMATION
              -- (-1), not the needed length (PKCS#11 size-guard rule).
              poke pl (CULong maxBound)
              pure ckrBufferTooSmall
            else do
              pokeArray pv (BS.unpack native)
              poke pl (CULong need)
              pure ckrOk

-- | Serve an object-size query: unknown sessions and
-- unresolvable or invisible objects refuse (the length word stays
-- untouched); otherwise the planner's single 8-byte size commits
-- and lands in @pSize@. A NULL out-pointer refuses up front.
haskokiStdGetObjectSize
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> IO CULong
haskokiStdGetObjectSize ctx (CULong h) (CULong o) pSize =
  withStdCtx ctx $ \inst ->
    if pSize == nullPtr
      then pure ckrArgsBad
      else do
        m0 <- snapshotModel (siEnv inst)
        -- Decoded handle straight to the planner.
        let dreq = DRGetObjectSize (SessionId (fromIntegral h))
              (ExternalHandle (fromIntegral o))
        case planDecoded (envRules (siEnv inst)) m0 dreq of
          -- Immediate sizes always carry OK plus exactly the one
          -- scalar (the engine rejects every other outcome).
          Immediate pc -> case (pcCode pc, pcOutputs pc) of
            (CKR_OK, [NativeOutput _ outBytes]) ->
              case beWord64 outBytes of
                Nothing -> pure ckrGeneralError
                Just size -> do
                  pr <- publishCommit inst pc
                  case pr of
                    Left fault -> pure (faultRv fault)
                    Right () -> do
                      poke pSize (CULong size)
                      pure ckrOk
            (code, _) -> do
              _ <- publishCommit inst pc
              pure (stdRvOf code)
          Reject rej -> do
            publishRejection inst rej
            pure (stdRvOf (rejCode rej))
          Execute _ _ -> pure ckrGeneralError

-- | Open a find cursor: a live cursor refuses re-init, then the
-- template plans a one-shot engine find whose handles are
-- | Drop found handles the live discovery rules hide: mechanism
-- objects obey the same per-slot 'mechanismHidden' predicate as
-- 'C_GetMechanismList', so a find never offers a mechanism the
-- list withholds. Handles are positional, so filtering outputs
-- keeps every surviving assignment stable.
filterFindHandles :: StdInstance -> Model -> SessionId -> [Word64] -> IO [Word64]
filterFindHandles inst model sid hs = case lookupSession model sid of
  Nothing -> pure hs
  Just st -> do
    settings <- liveSettings inst (Just (ssSlot st))
    let (page, _) = takeShownFindHandles settings model (length hs)
                      (map (ExternalHandle . fromIntegral) hs)
    pure (map (fromIntegral . unExternalHandle) page)

-- | The pure core: walk the raw cursor, collecting shown
-- handles until the page is full, and return the untouched
-- tail. Ordinary handles and unhidden mechanism objects pass;
-- each page evaluates each walked handle once, so paging
-- stays linear.
takeShownFindHandles :: LiveSettings -> Model -> Int -> [ExternalHandle] -> ([ExternalHandle], [ExternalHandle])
takeShownFindHandles _ _ n hs | n <= 0 = ([], hs)
takeShownFindHandles _ _ _ [] = ([], [])
takeShownFindHandles settings model n (h : hs)
  | shown h =
      let (page, rest) = takeShownFindHandles settings model (n - 1) hs
      in (h : page, rest)
  | otherwise = takeShownFindHandles settings model n hs
  where
    shown h0 =
      case mechanismOfHandle model h0 of
        Nothing -> True
        Just ost -> case Map.lookup AttrMechanismType (osAttrs ost) of
          Just (ValULong code) -> not (mechanismHidden settings code)
          _ -> True

-- stashed for 'haskokiStdFind'.
haskokiStdFindInit
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdFindInit ctx (CULong h) pFrame (CULong frameLen) =
  withStdCtx ctx $ \inst -> do
    let sid = SessionId (fromIntegral h)
    cursors <- readIORef (siFind inst)
    case Map.lookup sid cursors of
      Just _ -> pure (stdRvOf CKR_OPERATION_ACTIVE)
      Nothing -> do
        eTmpl <- readFrame pFrame (CULong frameLen)
        case eTmpl of
          Left ferr -> pure (frameErrorRV ferr)
          Right entries -> do
            m0 <- snapshotModel (siEnv inst) >>= withComputed inst (map fst entries) Nothing
            -- Decoded frame straight to the planner.
            let dreq = DRFindObjects sid entries
            case planDecoded (envRules (siEnv inst)) m0 dreq of
              Immediate pc -> case decodeHandles (pcOutputs pc) of
                Nothing -> pure ckrGeneralError
                Just hs -> do
                  pr <- publishCommit inst pc
                  case pr of
                    Left fault -> pure (faultRv fault)
                    Right ()
                      | pcCode pc == CKR_OK -> do
                          shown <- filterFindHandles inst m0 sid hs
                          atomicModifyIORef' (siFind inst)
                            (\m -> (Map.insert sid (map (ExternalHandle . fromIntegral) shown) m, ()))
                          pure ckrOk
                      | otherwise -> pure (stdRvOf (pcCode pc))
              Reject rej -> do
                publishRejection inst rej
                pure (stdRvOf (rejCode rej))
              Execute _ _ -> pure ckrGeneralError

-- | Serve the next page of a find cursor.
haskokiStdFind
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr CULong -> Ptr CULong
  -> IO CULong
haskokiStdFind ctx (CULong h) (CULong maxCount) pHandles pCount =
  withStdCtx ctx $ \inst ->
    if pCount == nullPtr
      then pure ckrArgsBad
      else
        if pHandles == nullPtr && maxCount /= 0
          then pure ckrArgsBad
          else withStdSession inst (CULong h) $ \sid -> do
            m <- snapshotModel (siEnv inst)
            settings <- liveSettings inst (ssSlot <$> lookupSession m sid)
            -- Walk the raw cursor until the page is full: a page
            -- of only hidden handles must not read as exhaustion
            -- while a visible match is still queued, and the saved
            -- tail stays untouched (filtering the whole cursor per
            -- page nests a predicate per page and scans
            -- quadratically). One snapshot per call, one atomic
            -- cursor step.
            mHandles <- atomicModifyIORef' (siFind inst) $ \cursors ->
              case Map.lookup sid cursors of
                Nothing -> (cursors, Nothing)
                Just hs ->
                  let (page, rest) = takeShownFindHandles settings m
                                       (fromIntegral maxCount) hs
                  in (Map.insert sid rest cursors, Just page)
            case mHandles of
              Nothing -> pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)
              Just page -> do
                let out = map (CULong . fromIntegral . unExternalHandle) page
                pokeArray pHandles out
                poke pCount (CULong (fromIntegral (length out)))
                pure ckrOk

-- | Close a find cursor (closing a non-open search refuses).
haskokiStdFindFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdFindFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    wasOpen <- atomicModifyIORef' (siFind inst) $ \m ->
      case Map.lookup sid m of
        Nothing -> (m, False)
        Just _ -> (Map.delete sid m, True)
    if wasOpen
      then pure ckrOk
      else pure (stdRvOf CKR_OPERATION_NOT_INITIALIZED)

-- ---------------------------------------------------------------------------
-- login/logout
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_login_user" haskokiStdLoginUser
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_logout" haskokiStdLogout
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Bound on PIN bytes read from C (provisioned PINs are 4 bytes;
-- anything past this bound fails closed before a byte is read).
maxPinBytes :: Word64
maxPinBytes = 65536

-- | Log in: the caller @CKU_*@ word selects the role (0 SO, 1
-- user, 2 context-specific acting for the user - anything else
-- is @USER_TYPE_INVALID@), the caller PIN is compared with a
-- position-constant xor fold with length short-circuit against
-- the session slot's serving PIN (catalog-seeded, durable-
-- winning; accepted per the PIN-compare ruling, not machine
-- constant-time), and the verdict feeds the engine's attempt
-- counting, lockout, and session relabeling. A user or context
-- login against an uninitialized user PIN (no SO 'C_InitPIN'
-- yet) refuses with @CKR_USER_PIN_NOT_INITIALIZED@ before
-- planning, consuming no attempt. Denials publish their
-- counter moves; a context-PIN lockout denial carries the full
-- logout transition and retires every find cursor on the slot
-- like a logout. Durable retry/lock moves commit store-first
-- before the return code is observed ('authDurableChanged');
-- transient-only outcomes (grants on settled counters, logouts)
-- bypass the store, and a reopen never restores the granted
-- session. A durable write that does not land fails the call
-- with @CKR_GENERAL_ERROR@ instead of the denial code.
haskokiStdLogin
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdLogin ctx h userType pPin pinLen =
  haskokiStdLoginUser ctx h userType pPin pinLen nullPtr 0

-- | 'haskokiStdLogin' with a user name. A token has one SO and one
-- user, so the names are fixed: "so" for the SO, "user" for the user
-- (also in a context-specific login). No name is 'haskokiStdLogin'.
-- Any other name fails like a wrong PIN and counts like one: the
-- return list (section 5.6.9) has no code for a wrong name.
haskokiStdLoginUser
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
haskokiStdLoginUser ctx (CULong h) (CULong userType) pPin (CULong pinLen)
    pName (CULong nameLen) =
  withStdWrite ctx $ \inst -> do
    usdtRv <- case userType of
      0 -> loginAs inst "so" "so" (Just . scSoPin)
      1 -> loginAs inst "user" "user" scUserPin
      2 -> loginAs inst "context" "user" scUserPin
      _ -> pure ckrUserTypeInvalid
    usdtPolicyOnly F_Login usdtRv
  where
    -- The length decides first, so no unbounded name is read.
    nameMatches :: ByteString -> IO Bool
    nameMatches name
      | nameLen == 0 = pure True
      | nameLen /= fromIntegral (BS.length name) = pure False
      | otherwise = (== name) <$> BS.packCStringLen (castPtr pName, BS.length name)
    loginAs
      :: StdInstance -> ByteString -> ByteString
      -> (ServingCredential -> Maybe ByteString) -> IO CULong
    loginAs inst who name pick
      | pPin == nullPtr && pinLen /= 0 = pure ckrArgsBad
      | pName == nullPtr && nameLen /= 0 = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          pin <- if pinLen == 0
            then pure BS.empty
            else BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
          nameOk <- nameMatches name
          m0 <- snapshotModel (siEnv inst)
          mExpected <- case lookupSession m0 (SessionId (fromIntegral h)) of
            -- Unknown session: the plan refuses below, so the
            -- verdict is moot; compare against home.
            Nothing -> pure (Right (Just (fromMaybe BS.empty (pick homeServing))))
            Just st -> do
              -- The view re-reads after the refresh: a re-sync
              -- may have replaced the entry (never read the
              -- pre-refresh snapshot once dirty).
              clean <- refreshServing inst (ssSlot st)
              if not clean
                then pure (Left ckrGeneralError)
                else do
                  serving <- readIORef (siServing inst)
                  pure (Right (pick (servingFor serving (ssSlot st))))
          case mExpected of
            -- Dirty view that would not re-sync: fail closed
            -- rather than authenticate against it.
            Left rv -> pure rv
            -- Uninitialized user PIN: nothing to attempt
            -- against, so no attempt is consumed.
            Right Nothing -> pure ckrUserPinNotInitialized
            Right (Just expected) -> do
              -- A token with its own PIN pad takes no PIN here.
              let onPad = pPin == nullPtr
                    && maybe False (swProtectedAuth . tokenSwitches m0 . ssSlot)
                      (lookupSession m0 (SessionId (fromIntegral h)))
                  verdict
                    | (onPad || pinsMatch pin expected) && nameOk = "ok"
                    | otherwise = "bad"
                  req = Request Pkcs11_3_2 F_Login
                    (Just (SessionId (fromIntegral h))) Nothing
                    (who <> ":" <> verdict) []
              case planCall (envRules (siEnv inst)) m0 req of
                Immediate pc -> do
                  pr <- publishCommit inst pc
                  case pr of
                    Left fault -> pure (faultRv fault)
                    Right ()
                      | pcCode pc == CKR_OK -> pure ckrOk
                      | otherwise -> pure (stdRvOf (pcCode pc))
                Reject rej -> do
                  pr <- publishRejectionE inst rej
                  case pr of
                    -- Fail closed: the counters did not move, so the
                    -- denial code (with its remaining-attempts
                    -- implication) must not answer.
                    Left fault -> pure (faultRv fault)
                    Right () -> do
                      when (rejectionLoggedOut rej) $
                        forM_ (lookupSession m0 (SessionId (fromIntegral h))) $ \st -> do
                          clearSlotCursors inst m0 (ssSlot st)
                          -- The lockout runs the logout transition:
                          -- flush every touched session like Logout.
                          mPost <- snapshotModel (siEnv inst)
                          forM_ (sessionsOnSlot m0 (ssSlot st)) $
                            usdtFlushAbandoned inst m0 mPost . ssId
                      pure (stdRvOf (rejCode rej))
                Execute _ _ -> pure ckrGeneralError

-- | Log out (refused without a login): publishes the engine's
-- logout delta (session relabeling, private-handle
-- stale-marking, private session-object destruction) and drops
-- every find cursor on the slot, whose cached handles the
-- logout may have killed.
haskokiStdLogout :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdLogout ctx (CULong h) =
  withStdCtx ctx $ \inst -> do
    m0 <- snapshotModel (siEnv inst)
    let sid = SessionId (fromIntegral h)
        req = Request Pkcs11_3_2 F_Logout (Just sid) Nothing BS.empty []
    case planCall (envRules (siEnv inst)) m0 req of
      Immediate pc -> do
        pr <- publishCommit inst pc
        case pr of
          Left fault -> pure (faultRv fault)
          Right ()
            | pcCode pc == CKR_OK -> do
                case lookupSession m0 sid of
                  Nothing -> clearCursor inst sid
                  Just st -> clearSlotCursors inst m0 (ssSlot st)
                mPost <- snapshotModel (siEnv inst)
                -- Logout retires private-key ops on EVERY session of
                -- the slot: flush each, or abandoned ends drop and
                -- retained metadata goes stale behind later records.
                case lookupSession m0 sid of
                  Nothing -> usdtFlushAbandoned inst m0 mPost sid
                  Just st -> forM_ (sessionsOnSlot m0 (ssSlot st)) $
                    usdtFlushAbandoned inst m0 mPost . ssId
                pure ckrOk
            | otherwise -> pure (stdRvOf (pcCode pc))
      Reject rej -> do
        publishRejection inst rej
        pure (stdRvOf (rejCode rej))
      Execute _ _ -> pure ckrGeneralError

-- ---------------------------------------------------------------------------
-- provisioning (init-token/init-pin/set-pin)
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_init_token" haskokiStdInitToken
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> IO CULong
foreign export ccall "haskoki_std_init_pin" haskokiStdInitPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_set_pin" haskokiStdSetPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong

-- | Resolve a serving slot to its durable token identity: the
-- instance's seated layout ('siTokenIds': the reconciled store
-- layout for SQLite, the pinned identity catalog for memory),
-- else the legacy positional reading (manually seated instances,
-- the auth-projection precedent).
slotTokenId :: StdInstance -> SlotId -> TokenId
slotTokenId inst slot =
  Map.findWithDefault (tokenIdForSlot slot) slot (siTokenIds inst)

-- | Rewrite one slot's serving credential after its commit
-- lands (the cursor-clearing precedent: the serving view
-- updates post-commit, never speculatively).
updateServingCredential :: StdInstance -> SlotId -> (ServingCredential -> ServingCredential) -> IO ()
updateServingCredential inst slot f =
  atomicModifyIORef' (siServing inst) (\m -> (Map.insert slot (f (servingFor m slot)) m, ()))

-- | Mark one slot's serving entry dirty: its authority is
-- unknown (a provisioning write failed, so the commit may or
-- may not have landed). Authentication consults a dirty entry
-- only after 'refreshServing' re-syncs it.
markServingDirty :: StdInstance -> SlotId -> IO ()
markServingDirty inst slot =
  atomicModifyIORef' (siDirty inst) (\s -> (if slot `elem` s then s else slot : s, ()))

-- | Re-sync one slot's serving entry from the store: the token
-- row carries the authoritative label and the credential row
-- the authoritative PINs. The durable row is the only
-- authority: a missing token or credential row never falls
-- back to the catalog PINs. 'True' means the entry is
-- authoritative again (the slot clears); 'False' means the
-- re-read failed or found no row, and the caller must fail
-- closed without consulting the view. Memory instances have no durable half,
-- so the view is trivially authoritative there.
resyncServing :: StdInstance -> SlotId -> IO Bool
resyncServing inst slot = case siStore inst of
  Nothing -> pure True
  Just (StdStore store _ ids) -> do
    eToks <- storeLoadTokens store
    eCreds <- storeLoadCredentials store
    case (eToks, eCreds) of
      (Right loaded, Right creds) ->
        let tid = Map.findWithDefault (tokenIdForSlot slot) slot ids
        in case (find ((== tid) . trId . fst) loaded, find ((== tid) . crToken) creds) of
          -- The durable row is the only authority for a stored
          -- token: no row means no credential to serve, never a
          -- fallback to the configured PINs.
          (Just (row, _), Just cred) -> do
            let entry = ServingCredential
                  { scLabel = trLabel row
                  , scSoPin = crSoPin cred
                  , scUserPin = crUserPin cred
                  }
            atomicModifyIORef' (siServing inst) (\m -> (Map.insert slot entry m, ()))
            atomicModifyIORef' (siDirty inst) (\s -> (filter (/= slot) s, ()))
            pure True
          _ -> pure False
      _ -> pure False

-- | Settle one slot's serving entry before use: clean entries
-- answer immediately, dirty ones re-sync first. 'False' means
-- the view is unusable and the caller fails closed.
refreshServing :: StdInstance -> SlotId -> IO Bool
refreshServing inst slot = do
  dirty <- readIORef (siDirty inst)
  if slot `elem` dirty then resyncServing inst slot else pure True

-- | Settle one slot after a failed provisioning write: a
-- successful re-sync restores authority (the write either
-- landed, and the view picks it up, or did not, and the view
-- is confirmed); a failed re-sync marks the slot dirty so
-- later authentication fails closed instead of consulting a
-- possibly stale view.
settleServingAfterFailure :: StdInstance -> SlotId -> IO ()
settleServingAfterFailure inst slot = do
  ok <- resyncServing inst slot
  if ok then pure () else markServingDirty inst slot

-- | Go on, unless the token is blank. One whose credentials cannot be read
-- goes on too: the login refuses.
refuseBlank :: StdInstance -> SlotId -> IO CULong -> IO CULong
refuseBlank inst slot act = do
  _ <- refreshServing inst slot
  blank <- scBlank . (`servingFor` slot) <$> readIORef (siServing inst)
  if blank then pure ckrTokenNotInitialized else act

-- | Decode the fixed 32-byte InitToken label: trailing spaces
-- and NULs strip, and 1..32 remaining bytes become the stored
-- label (byte-preserving). An all-blank label refuses.
parseInitLabel :: ByteString -> Maybe String
parseInitLabel raw =
  let stripped = BS.dropWhileEnd (\w -> w == 0x20 || w == 0x00) raw
  in if BS.null stripped || BS.length stripped > 32
    then Nothing
    else Just (BC8.unpack stripped)

-- | Resolve the SetPIN role from a snapshot: the session's
-- slot plus whether the session is an SO session (the role
-- comes from the session state: read/write SO sessions
-- change the SO PIN, every other read/write session the user
-- PIN). 'Nothing' when the session is unknown or read-only
-- (the plan refuses both; this resolves the granted shape
-- only).
setPinRole :: Model -> SessionId -> Maybe (SlotId, Bool)
setPinRole m sid = do
  st <- lookupSession m sid
  if ssReadOnly st
    then Nothing
    else Just (ssSlot st, ssLogin st == LoginSO)

-- | Reinitialize the token in a slot: the SO PIN becomes the
-- caller bytes, the label becomes the caller label, every
-- object and detached job on the token is destroyed, the
-- generation bumps (stale job references refuse), the auth
-- state goes fresh, and the user PIN becomes uninitialized
-- (the SO sets it with 'C_InitPIN'). Every seated token
-- carries an SO PIN (on SQLite its durable credential row,
-- seeded with the token; in memory mode the catalog's), so this call always
-- takes the reinitialization path: the caller PIN is checked
-- against the token's existing SO PIN with the
-- position-constant 'pinsMatch' fold, and a mismatch consumes
-- one SO strike - the refusal carries the bumped counter and
-- locks deterministically at the policy limit (objects, jobs,
-- and credentials stay as they were; a locked SO denies with
-- @CKR_PIN_LOCKED@, consuming nothing). The SO PIN becomes
-- the caller bytes, which equal the existing SO PIN on this
-- path - rotate the SO PIN itself with 'C_SetPIN' from a
-- read/write SO session. The label pointer must offer 32 readable bytes
-- (NULL refuses); the PIN pointer must be non-null and offer
-- the passed length. Check order: bad slot first (the
-- universal discipline), then the SO-PIN length
-- (@CKR_PIN_LEN_RANGE@ outside the effective policy), then
-- the label shape and cross-token uniqueness (clients choose a
-- token by its label),
-- then the sessions-empty precondition
-- (@CKR_SESSION_EXISTS@, re-checked under the gate; sessions of other
-- processes count: "any application has an open session"), and
-- last the existing-PIN check (a state conflict refuses
-- before PIN evaluation, the login check-order precedent).
-- Only this token's rows commit; a refused call persists
-- its strike alone, and a durable write that does not land
-- fails with @CKR_GENERAL_ERROR@ (fail-closed: the denial
-- code never answers for an uncounted attempt).
-- A blank token ('scBlank') has no SO PIN yet: it takes the
-- caller's, and has @CKF_TOKEN_INITIALIZED@ from then on.
-- The new label is durable: later opens serve it whatever
-- @tokens.labels@ says.
haskokiStdInitToken
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> IO CULong
haskokiStdInitToken ctx slot pPin (CULong pinLen) pLabel =
  withLiveStdCtx ctx (\inst -> withWriteLock inst id (initTokenAs inst))
  where
    initTokenAs inst
      | pPin == nullPtr = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          (m0, slots) <- snapshotPresence (siEnv inst) (siSlots inst)
          case tokenSlot slots slot of
            Left rv -> pure rv
            Right slotId
              -- Bad slots refuse first (the token-info
              -- discipline); the NULL label refuses next.
              | pLabel == nullPtr -> pure ckrArgsBad
              | otherwise -> do
              soPin <- BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
              labelRaw <- BS.packCStringLen (castPtr pLabel, 32)
              let policy = effectivePolicy (envRules (siEnv inst))
              case checkPinLength policy (BS.length soPin) of
                Just _ -> pure ckrPinLenRange
                Nothing -> case parseInitLabel labelRaw of
                  Nothing -> pure ckrArgsBad
                  Just newLabel -> do
                    -- The uniqueness check needs an
                    -- authoritative view; a dirty entry that
                    -- would not re-sync fails the call.
                    clean <- refreshServing inst slotId
                    if not clean
                      then pure ckrGeneralError
                      else do
                        serving <- readIORef (siServing inst)
                        elsewhere <- maybe (pure False)
                          (\ss -> storeMarkedElsewhere (stdStore ss) (SessionsOn (slotTokenId inst slotId)))
                          (siStore inst)
                        if newLabel `elem` [scLabel e | (sl, e) <- Map.toList serving, sl /= slotId]
                          then pure ckrArgsBad
                          else if elsewhere || (not . null) (sessionsOnSlot m0 slotId)
                            then pure ckrSessionExists
                            else do
                              -- The reinit authorization: the
                              -- caller PIN must match the
                              -- token's existing SO PIN (the
                              -- post-refresh serving view, so
                              -- a dirty entry never
                              -- authorizes). The verdict rides
                              -- the request (the SetPIN
                              -- precedent); a bad verdict
                              -- consumes one SO strike (the
                              -- refusal persists its counter
                              -- delta, fail-closed).
                              -- A blank token takes any PIN.
                              let entry = servingFor serving slotId
                                  verdict
                                    | scBlank entry = ""
                                    | pinsMatch soPin (scSoPin entry) = ",so:ok"
                                    | otherwise = ",so:bad"
                              let req = Request Pkcs11_3_2 F_InitToken Nothing Nothing
                                    (BC8.pack ("slot=" ++ show (unSlotId slotId) ++ verdict)) []
                              case planCall (envRules (siEnv inst)) m0 req of
                                Immediate pc
                                  | pcCode pc == CKR_OK -> do
                                      out <- publishStdInitToken inst slotId
                                        (slotTokenId inst slotId) newLabel soPin (pcDelta pc)
                                      case out of
                                        InitTokenDone -> do
                                          updateServingCredential inst slotId
                                            (\e -> e { scLabel = newLabel
                                                     , scSoPin = soPin
                                                     , scUserPin = Nothing
                                                     })
                                          pure ckrOk
                                        InitTokenBusy -> pure ckrSessionExists
                                        InitTokenFault fault -> do
                                          settleServingAfterFailure inst slotId
                                          pure (faultRv fault)
                                  | otherwise -> pure ckrGeneralError
                                Reject rej -> do
                                  pr <- publishRejectionE inst rej
                                  case pr of
                                    -- Fail closed: the counter
                                    -- did not move, so the
                                    -- denial code (with its
                                    -- remaining-attempts
                                    -- implication) must not
                                    -- answer (the SetPIN shape).
                                    Left fault -> pure (faultRv fault)
                                    Right () -> pure (stdRvOf (rejCode rej))
                                Execute _ _ -> pure ckrGeneralError

-- | Set the user PIN from a read/write SO session (the SO
-- recovery shape: it also resets the user attempt counter
-- and clears a user lock). The PIN pointer must be non-null.
-- Check order: the new-PIN length (@CKR_PIN_LEN_RANGE@)
-- first, then the session (@CKR_SESSION_HANDLE_INVALID@ for
-- unknown sessions, @CKR_USER_NOT_LOGGED_IN@ unless the
-- session is a read/write SO session). The grant commits the
-- new user PIN with its auth half store-first
-- ('publishStdWithCred'); a durable write that does not land
-- fails with @CKR_GENERAL_ERROR@, and a refused call persists
-- nothing.
haskokiStdInitPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdInitPin ctx (CULong h) pPin (CULong pinLen) =
  withStdWrite ctx $ \inst -> initPinAs inst >>= usdtPolicyOnly F_InitPIN
  where
    initPinAs inst
      | pPin == nullPtr = pure ckrArgsBad
      | pinLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          newPin <- BS.packCStringLen (castPtr pPin, fromIntegral pinLen)
          m0 <- snapshotModel (siEnv inst)
          let policy = effectivePolicy (envRules (siEnv inst))
          case checkPinLength policy (BS.length newPin) of
            Just _ -> pure ckrPinLenRange
            Nothing ->
              let sid = SessionId (fromIntegral h)
                  req = Request Pkcs11_3_2 F_InitPIN (Just sid) Nothing BS.empty []
              in case planCall (envRules (siEnv inst)) m0 req of
                Immediate pc
                  | pcCode pc == CKR_OK ->
                      case lookupSession m0 sid of
                        Nothing -> pure ckrGeneralError
                        Just st -> do
                          -- The seed must come from an
                          -- authoritative view: refuse rather
                          -- than seed from a dirty entry.
                          clean <- refreshServing inst (ssSlot st)
                          if not clean
                            then pure ckrGeneralError
                            else do
                              serving <- readIORef (siServing inst)
                              let slot = ssSlot st
                                  tid = slotTokenId inst slot
                                  cur = servingFor serving slot
                                  upd = CredentialUpdate tid
                                    (CredentialRecord tid (scSoPin cur) (scUserPin cur))
                                    (\c -> c { crUserPin = Just newPin })
                              pr <- publishCommitWithCred inst (Just upd) pc
                              case pr of
                                Left fault -> do
                                  settleServingAfterFailure inst slot
                                  pure (faultRv fault)
                                Right () -> do
                                  updateServingCredential inst slot
                                    (\e -> e { scUserPin = Just newPin })
                                  pure ckrOk
                  | otherwise -> pure ckrGeneralError
                Reject rej -> do
                  publishRejection inst rej
                  pure (stdRvOf (rejCode rej))
                Execute _ _ -> pure ckrGeneralError

-- | Change the session role's own PIN: a read/write SO
-- session changes the SO PIN, while a read/write public,
-- user, or context-acting-for-user session changes the user
-- PIN (the old PIN authenticates, so no login is required -
-- the reference session-state rule). Both PIN pointers must
-- be non-null. Check order: the new-PIN length
-- (@CKR_PIN_LEN_RANGE@) first, then the session
-- (@CKR_SESSION_HANDLE_INVALID@ for unknown sessions,
-- @CKR_SESSION_READ_ONLY@ for read-only ones), then the
-- old-PIN verdict. A locked role denies with @CKR_PIN_LOCKED@
-- before the verdict, consuming nothing; a wrong old PIN
-- consumes one role attempt and locks deterministically at
-- the policy limit (a SetPIN strike counts exactly like a
-- login strike). The grant commits the new PIN with its auth
-- half store-first; a durable write that does not land fails
-- with @CKR_GENERAL_ERROR@ instead of the denial code, and a
-- refused call persists nothing. Sessions stay logged in
-- across a PIN change, granted or denied.
haskokiStdSetPin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong
haskokiStdSetPin ctx (CULong h) pOld (CULong oldLen) pNew (CULong newLen) =
  withStdWrite ctx $ \inst -> setPinAs inst >>= usdtPolicyOnly F_SetPIN
  where
    setPinAs inst
      | pOld == nullPtr || pNew == nullPtr = pure ckrArgsBad
      | oldLen > maxPinBytes || newLen > maxPinBytes = pure ckrArgsBad
      | otherwise = do
          oldPin <- BS.packCStringLen (castPtr pOld, fromIntegral oldLen)
          newPin <- BS.packCStringLen (castPtr pNew, fromIntegral newLen)
          m0 <- snapshotModel (siEnv inst)
          let policy = effectivePolicy (envRules (siEnv inst))
          case checkPinLength policy (BS.length newPin) of
            Just _ -> pure ckrPinLenRange
            Nothing -> do
              let sid = SessionId (fromIntegral h)
              mRole <- case lookupSession m0 sid of
                -- Unknown or read-only session: the plan
                -- refuses below, so the verdict is moot;
                -- compare against home (read-only and
                -- write-protected refuse before the kind
                -- check, so any kind agrees here).
                Nothing ->
                  pure (Right (Just ("user", fromMaybe BS.empty (scUserPin homeServing))))
                Just st
                  | ssReadOnly st || tokenProtected m0 (ssSlot st) ->
                      pure (Right (Just ("user", fromMaybe BS.empty (scUserPin homeServing))))
                  | otherwise -> do
                      -- The view re-reads after the refresh (a
                      -- re-sync may have replaced the entry).
                      clean <- refreshServing inst (ssSlot st)
                      if not clean
                        then pure (Left ckrGeneralError)
                        else do
                          serving <- readIORef (siServing inst)
                          let entry = servingFor serving (ssSlot st)
                          pure (if ssLogin st == LoginSO
                            then Right (Just ("so", scSoPin entry))
                            else case scUserPin entry of
                              -- Uninitialized user PIN: nothing
                              -- to change, so no attempt is
                              -- consumed.
                              Nothing -> Right Nothing
                              Just userPin -> Right (Just ("user", userPin)))
              case mRole of
                -- Dirty view that would not re-sync: fail
                -- closed rather than verify against it.
                Left rv -> pure rv
                Right Nothing -> pure ckrUserPinNotInitialized
                Right (Just (who, current)) -> do
                  let verdict
                        | pinsMatch oldPin current = "ok"
                        | otherwise = "bad"
                      req = Request Pkcs11_3_2 F_SetPIN (Just sid) Nothing
                        (who <> ":" <> verdict) []
                  case planCall (envRules (siEnv inst)) m0 req of
                    Immediate pc
                      | pcCode pc == CKR_OK ->
                          case setPinRole m0 sid of
                            Nothing -> pure ckrGeneralError
                            Just (slot, isSO) -> do
                              -- The seed must come from an
                              -- authoritative view (re-check:
                              -- the verdict read it above, but
                              -- authority is per-use).
                              clean <- refreshServing inst slot
                              if not clean
                                then pure ckrGeneralError
                                else do
                                  serving <- readIORef (siServing inst)
                                  let tid = slotTokenId inst slot
                                      cur = servingFor serving slot
                                      upd = CredentialUpdate tid
                                        (CredentialRecord tid (scSoPin cur) (scUserPin cur))
                                        (if isSO
                                          then \c -> c { crSoPin = newPin }
                                          else \c -> c { crUserPin = Just newPin })
                                  pr <- publishCommitWithCred inst (Just upd) pc
                                  case pr of
                                    Left fault -> do
                                      settleServingAfterFailure inst slot
                                      pure (faultRv fault)
                                    Right () -> do
                                      updateServingCredential inst slot
                                        (if isSO
                                          then \e -> e { scSoPin = newPin }
                                          else \e -> e { scUserPin = Just newPin })
                                      pure ckrOk
                      | otherwise -> pure ckrGeneralError
                    Reject rej -> do
                      pr <- publishRejectionE inst rej
                      case pr of
                        -- Fail closed: the counter did not move,
                        -- so the denial code (with its
                        -- remaining-attempts implication) must not
                        -- answer.
                        Left fault -> pure (faultRv fault)
                        Right () -> pure (stdRvOf (rejCode rej))
                    Execute _ _ -> pure ckrGeneralError

-- ---------------------------------------------------------------------------
-- shared crypto pipeline (the crypto dialogue, generalized over slots)
-- ---------------------------------------------------------------------------

-- | Resolve object key material from a snapshot (keys as raw
-- bytes; the driver interprets per recipe).
stdResolver :: Model -> KeyResolver
stdResolver m oid = KeyBytes <$> (keyBytesOf =<< Map.lookup oid (mObjects m))

-- | The staged output length for a classic slot, from live model
-- state (the recall length when a short buffer keeps the slot).
stagedLenFor :: SlotKind -> Model -> SessionId -> Maybe Word64
stagedLenFor kind m sid = do
  st <- lookupSession m sid
  active <- lookupSingle (ssOps st) kind
  staged <- stagedOf (commonOf active)
  pure (fromIntegral (BS.length (stBytes staged)))

-- ---------------------------------------------------------------------------
-- USDT delivery accounting (see Haskoki.Runtime.Usdt for the contract)
-- ---------------------------------------------------------------------------
--
-- Every helper returns its input code unchanged: USDT emission never
-- alters a PKCS#11 result. Emission is the last step of each path.

rvWord :: CULong -> Word32
rvWord (CULong w) = fromIntegral w

-- | Peek retained-or-live delivery metadata (recall prefers
-- retained facts, resolved while the key was alive; same-call
-- delivery and in-window recalls resolve live).
usdtPeekMeta :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> IO (Maybe UsdtStagedMeta)
usdtPeekMeta inst m sid kind func = do
  mp <- readIORef (siUsdtRetain inst)
  case Map.lookup (sid, kind) mp of
    Just meta -> pure (Just meta)
    Nothing -> pure (usdtLiveMeta m sid kind func)

-- | Retain delivery metadata after staging (the key is alive: it
-- just executed). Overwrites any older entry for the slot.
usdtRetainFor :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> IO ()
usdtRetainFor inst m sid kind func =
  case usdtLiveMeta m sid kind func of
    Nothing -> pure ()
    Just meta -> atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
      (retainStagedMeta sid kind meta mp, ())

-- | Drop retained metadata after it was consumed by a delivery.
usdtDropRetained :: StdInstance -> SessionId -> SlotKind -> IO ()
usdtDropRetained inst sid kind =
  atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
    (dropRetainedMeta sid kind mp, ())

-- | Uniform terminal-call accounting: exactly one end per
-- terminal call, plus the pk record on deliveries (including
-- committed negative verdicts) and policy_reject on denials.
-- Left-plan outcomes never deliver verdicts (finishers commit
-- verdicts through Right commits; rejections carry no verdict),
-- so the path decides verdict eligibility.
data UsdtTerminalPath = PathReject | PathCommit | PathWriteback
  deriving (Eq)

usdtTerminalRV :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> OpMode -> UsdtTerminalPath -> Maybe MechanismId -> CULong -> IO CULong
usdtTerminalRV inst mPre sid kind func mode path mArgMech rv = do
  mPost <- snapshotModel (siEnv inst)
  let w = rvWord rv
      ok = rv == ckrOk
      verdict = path == PathCommit && isVerdictRv w
  if ok || verdict
    then do
      mMeta <- usdtDeliveryMeta inst mPre sid kind func mArgMech
      usdtDropRetained inst sid kind
      usdtEmit mMeta func mode DispDelivered rv
    else do
      let abandoned = usdtSlotStaged mPre sid kind
            && not (usdtSlotStaged mPost sid kind)
      mMeta <- if abandoned
        then do
          mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
            let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
          case mret of
            Just meta -> pure (Just meta)
            Nothing -> pure (usdtLiveMeta mPre sid kind func)
        else pure (usdtLiveMeta mPre sid kind func)
      let disp
            | abandoned = DispAbandoned
            | path == PathWriteback = DispFailedWriteback
            | otherwise = DispFailedPublish
      usdtEmit mMeta func mode disp rv

-- | Delivery metadata: retained facts first (recall), else the live
-- slot from the PRE-call model (delivery frees it), else the
-- caller-provided args mechanism (slotless one-shots).
usdtDeliveryMeta :: StdInstance -> Model -> SessionId -> SlotKind -> FunctionId
  -> Maybe MechanismId -> IO (Maybe UsdtStagedMeta)
usdtDeliveryMeta inst mPre sid kind func mArgMech = do
  mMeta <- usdtPeekMeta inst mPre sid kind func
  case mMeta of
    Just meta -> pure (Just meta)
    Nothing -> pure $ case mArgMech of
      Just (MechanismId w) ->
        Just (UsdtStagedMeta (functionCode func) w Nothing)
      Nothing -> Nothing

-- | Slotless terminal accounting for key management
-- (generate/derive/wrap/unwrap/encapsulate/decapsulate): mechanism
-- from the caller, key facts from the given handle in the post
-- model. The pk record fires on delivered outcomes with eligible
-- route+key only.
usdtTerminalKey :: StdInstance -> FunctionId -> MechanismId -> ByteString
  -> Maybe ExternalHandle -> CULong -> IO CULong
usdtTerminalKey inst func mech params mHandle rv = do
  mOp <- newUsdtOpId
  case mOp of
    Nothing -> pure rv
    Just op -> do
      mPost <- snapshotModel (siEnv inst)
      let w = rvWord rv
          ok = rv == ckrOk
          facts = case mHandle of
            Nothing -> noPkFacts
            Just h -> case resolveHandle mPost h of
              Nothing -> noPkFacts
              Just os -> keyFactsOf os
          mrec = if ok
            then routeOfFunc func >>= \r -> resolvePk r mech facts params
            else Nothing
      case mrec of
        Just rec -> emitPkRecord op rec
        Nothing -> pure ()
      case policyReasonOfRv w of
        Just reason -> emitPolicyReject op True (functionCode func)
          (unMechanismId mech) True reason w
        Nothing -> pure ()
      emitOperationEnd op (functionCode func) (unMechanismId mech) True
        w (if ok then DispDelivered else DispFailedPublish) ModeSync
      pure rv

-- | Flush abandoned ends for slots whose staged bytes vanish
-- across a teardown (cancel/close/logout/finalize/guard): one
-- abandoned end per slot with retained facts, then drop. Slots
-- without staged bytes stay silent. Call with pre/post models.
usdtFlushAbandoned :: StdInstance -> Model -> Model -> SessionId -> IO ()
usdtFlushAbandoned inst mPre mPost sid =
  mapM_ flushOne [minBound .. maxBound]
  where
    flushOne kind =
      when (usdtSlotStaged mPre sid kind
        && not (usdtSlotStaged mPost sid kind)) $ do
        mOp <- newUsdtOpId
        case mOp of
          Nothing -> pure ()
          Just op -> do
            mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
              let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
            case mret of
              Just meta -> do
                emitOperationEnd op (usmFunc meta) (usmMech meta) True
                  (returnCodeToRV CKR_OPERATION_NOT_INITIALIZED)
                  DispAbandoned ModeSync
                pure ()
              Nothing -> pure ()

-- | Purge retained metadata for a closed session.
usdtPurgeSession :: StdInstance -> SessionId -> IO ()
usdtPurgeSession inst sid =
  atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
    (purgeRetainSession sid mp, ())

-- | Emission core: exactly one end, the pk record on delivered
-- outcomes with eligible metadata, policy_reject on denials.
usdtEmit :: Maybe UsdtStagedMeta -> FunctionId -> OpMode -> Disposition
  -> CULong -> IO CULong
usdtEmit mMeta func mode disp ckr = do
  mOp <- newUsdtOpId
  case mOp of
    Nothing -> pure ckr
    Just op -> do
      case (disp == DispDelivered, mMeta) of
        (True, Just meta) -> case usmPk meta of
          Just rec -> emitPkRecord op rec
          Nothing -> pure ()
        _ -> pure ()
      usdtEmitPolicy op True mMeta func (rvWord ckr)
      let (funcCode, mech, mechPresent) = usdtMetaFields mMeta func
          -- Abandoned ends always carry OPERATION_NOT_INITIALIZED
          -- (the slot is gone), matching teardown flushes; the
          -- policy half above still sees the call's own code.
          endCkr = if disp == DispAbandoned
            then returnCodeToRV CKR_OPERATION_NOT_INITIALIZED
            else rvWord ckr
      emitOperationEnd op funcCode mech mechPresent endCkr
        disp mode
      pure ckr

-- | Shared metadata projection: op metadata when present, bare
-- function identity otherwise.
usdtMetaFields :: Maybe UsdtStagedMeta -> FunctionId
  -> (Word32, Word64, Bool)
usdtMetaFields mMeta func = case mMeta of
  Just mt -> (usmFunc mt, usmMech mt, True)
  Nothing -> (functionCode func, 0, False)

-- | Policy half of 'usdtEmit', shared with non-terminal paths.
-- 'opValid' answers "is an 'operation_end' with this op id emitted
-- for this call": true on terminal paths (the end always follows),
-- 'abandoned && isJust mMeta' on non-terminal ones (the end fires
-- exactly then).
usdtEmitPolicy :: UsdtOpId -> Bool -> Maybe UsdtStagedMeta -> FunctionId
  -> Word32 -> IO ()
usdtEmitPolicy op opValid mMeta func w =
  case policyReasonOfRv w of
    Just reason ->
      let (funcCode, mech, mechPresent) = usdtMetaFields mMeta func
      in emitPolicyReject op opValid funcCode mech mechPresent
        reason w
    Nothing -> pure ()

-- | Management calls (login, PIN changes, object CRUD): slotless,
-- with no staged bytes and no pk record. The policy half fires on
-- denials; the end claim carries the bare function identity. Callers
-- wrap the whole handler body and pass its return code through.
usdtPolicyOnly :: FunctionId -> CULong -> IO CULong
usdtPolicyOnly func rv = usdtEmit Nothing func ModeSync disp rv
  where
    disp
      | rv == ckrOk = DispDelivered
      | otherwise = DispFailedPublish

-- | Non-terminal calls (inits, updates, begins): silent on success;
-- on failure, policy_reject when policy plus an abandoned end only
-- when staged bytes die here (silent-phase work otherwise leaves no
-- claim; the terminal will report).
usdtNonTerminalRV :: StdInstance -> Model -> SessionId -> SlotKind
  -> FunctionId -> Maybe MechanismId -> CULong -> IO CULong
usdtNonTerminalRV inst mPre sid kind func mReqMech rv
  | rv == ckrOk = pure rv
  | otherwise = do
      mOp <- newUsdtOpId
      case mOp of
        Nothing -> pure rv
        Just op -> do
          mPost <- snapshotModel (siEnv inst)
          let w = rvWord rv
              abandoned = usdtSlotStaged mPre sid kind
                && not (usdtSlotStaged mPost sid kind)
          -- Meta prefers the call's entry state: refusal paths
          -- terminate the slot BEFORE this hook runs, so the post
          -- snapshot shows a dead slot (zeros) while the op the
          -- failed call found is the truthful context. Abandoned
          -- ends likewise prefer retained, then pre-state: staged
          -- bytes that die without retention still wear the slot
          -- identity they died in, never zeros.
          let preMeta = usdtLiveMeta mPre sid kind func
              postMeta = usdtLiveMeta mPost sid kind func
          mMeta <- if abandoned
            then do
              mret <- atomicModifyIORef' (siUsdtRetain inst) $ \mp ->
                let (hit, mp') = takeRetainedMeta sid kind mp in (mp', hit)
              pure (mret <|> preMeta <|> postMeta)
            else pure (preMeta <|> postMeta)
          -- Inits report the REQUESTED mechanism (the live slot, if
          -- any, holds the incumbent op's): a refused SignInit(ECDSA)
          -- must not wear the active RSA slot's identity.
          let pMeta = case mReqMech of
                Just rm -> Just (UsdtStagedMeta (functionCode func)
                  (unMechanismId rm) Nothing)
                Nothing -> mMeta
          usdtEmitPolicy op (abandoned && isJust mMeta) pMeta func w
          case (abandoned, mMeta) of
            (True, Just meta) ->
              -- Abandoned ends always carry OPERATION_NOT_INITIALIZED
              -- (the slot is gone), matching the teardown flush.
              emitOperationEnd op (usmFunc meta) (usmMech meta) True
                (returnCodeToRV CKR_OPERATION_NOT_INITIALIZED)
                DispAbandoned ModeSync
            _ -> pure ()
          pure rv

-- | Plan-then-publish pipeline shared by every crypto call:
-- rejections publish their termination and report; Immediate
-- commits publish; Execute commits run the effect through the
-- instance backend with snapshot keys, finish against a fresh
-- snapshot, and publish. Returns the commit for output encoding,
-- or the CK_RV when there is nothing to encode.
runCryptoPlan :: StdInstance -> Model -> Request -> IO (Either CULong PreparedCommit)
runCryptoPlan inst m req = runCryptoPlanOn inst m (planCall (envRules (siEnv inst)) m req)

-- | The shared pipeline over an already-computed plan:
-- byte-carrying callers plan via 'planCall', decoded callers via
-- 'planDecoded'; everything downstream is identical.
runCryptoPlanOn :: StdInstance -> Model -> PlanResult -> IO (Either CULong PreparedCommit)
runCryptoPlanOn inst m planned = case planned of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    pr <- publishCommit inst pc
    case pr of
      Left fault -> pure (Left (faultRv fault))
      Right () -> pure (Right pc)
  Execute res (EffectCrypto fx) -> do
    crypto <- runEffect (siBackend inst) (stdResolver m) fx
    m2 <- snapshotModel (siEnv inst)
    case finishEffect (envRules (siEnv inst)) m2 res (encodeResult crypto) of
      Left rej -> do
        publishRejection inst rej
        pure (Left (stdRvOf (rejCode rej)))
      Right pc -> do
        pr <- publishCommit inst pc
        case pr of
          Left fault -> pure (Left (faultRv fault))
          Right () -> pure (Right pc)

-- | Silent crypto dialogue (inits, updates): plan, publish, code.
-- Successful commits must be output-free (anything else fails
-- closed: these calls never produce bytes).
runCryptoSilent :: StdInstance -> Request -> IO CULong
runCryptoSilent inst req = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlan inst m req
  rv <- encodeSilent epc
  -- Silent verdict legs (one-shot/final verify) are terminal and
  -- report through the code; other silent legs are inits/updates.
  case (reqSession req, slotKindOfFunc (reqFunction req)) of
    (Just sid, Just kind)
      | reqFunction req == F_Verify
        || reqFunction req == F_VerifyFinal
        || reqFunction req == F_VerifySignature
        || reqFunction req == F_VerifySignatureFinal
        || reqFunction req == F_VerifyMessage ->
          usdtTerminalRV inst m sid kind (reqFunction req) ModeSync
            PathCommit Nothing rv
      | otherwise -> do
          -- Successful message inits supersede the slot (classic
          -- inits drop via hookInit): clear any stale retention.
          when (rv == ckrOk && reqFunction req `elem`
                  [F_MessageEncryptInit, F_MessageDecryptInit,
                   F_MessageSignInit, F_MessageVerifyInit]) $
            usdtDropRetained inst sid kind
          -- Message-init denials report the requested mechanism
          -- (decoded like planMessageInit does), not the incumbent
          -- slot's: a refused MessageSignInit(ECDSA) must not wear
          -- an active RSA slot's identity.
          let mReqMech = case reqFunction req of
                f | f `elem` [F_MessageEncryptInit, F_MessageDecryptInit,
                              F_MessageSignInit, F_MessageVerifyInit] ->
                  case decodeInitInput (reqInput req) of
                    Just (mech, _, _, _) -> Just mech
                    Nothing -> Nothing
                _ -> Nothing
          usdtNonTerminalRV inst m sid kind (reqFunction req)
            mReqMech rv
    _ -> pure rv

-- | Silent verify-next dialogue: non-final parts are updates,
-- while a final part (candidate signature present) reports its
-- verdict terminally, exactly like a classic verify final.
runCryptoSilentVerifyNext :: StdInstance -> Request -> Bool -> IO CULong
runCryptoSilentVerifyNext inst req isFinal = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlan inst m req
  rv <- encodeSilent epc
  case (reqSession req, slotKindOfFunc (reqFunction req)) of
    (Just sid, Just kind)
      | isFinal -> usdtTerminalRV inst m sid kind (reqFunction req)
          ModeSync PathCommit Nothing rv
      | otherwise -> usdtNonTerminalRV inst m sid kind (reqFunction req)
          Nothing rv
    _ -> pure rv

-- | Silent crypto dialogue over a decoded request:
-- identical to 'runCryptoSilent' past the plan step.
runCryptoSilentDecoded :: StdInstance -> DecodedRequest -> IO CULong
runCryptoSilentDecoded inst dreq = do
  m <- snapshotModel (siEnv inst)
  epc <- runCryptoPlanOn inst m (planDecoded (envRules (siEnv inst)) m dreq)
  rv <- encodeSilent epc
  -- Decoded inits are non-terminal; other decoded legs have no slot.
  case dreq of
    DRInit sid ifunc _ mech _ _ _ -> hookInit m rv sid ifunc mech
    DRInitRecover sid ifunc _ mech _ _ _ _ -> hookInit m rv sid ifunc mech
    DRInitVerifySignature sid _ mech _ _ _ _ -> hookFunc m rv sid F_VerifySignatureInit mech
    _ -> pure rv
  where
    hookInit m0 rv0 sid ifunc mech =
      hookFunc m0 rv0 sid (initFunctionId ifunc) mech
    hookFunc m0 rv0 sid func mech =
      case slotKindOfFunc func of
        Just kind -> do
          -- A successful init supersedes the slot: drop any
          -- retention (normally empty - inits are refused on staged
          -- slots - so this only ever clears stale entries).
          when (rv0 == ckrOk) $ usdtDropRetained inst sid kind
          usdtNonTerminalRV inst m0 sid kind func
            (Just mech) rv0
        Nothing -> pure rv0

-- | Encode one silent dialogue outcome: byte-carrying and decoded
-- callers share this tail, so their codes agree by construction.
encodeSilent :: Either CULong PreparedCommit -> IO CULong
encodeSilent epc = case epc of
  Left rv -> pure rv
  Right pc
    | pcCode pc == CKR_OK && null (pcOutputs pc) -> pure ckrOk
    | pcCode pc == CKR_OK -> pure ckrGeneralError
    | otherwise -> pure (stdRvOf (pcCode pc))

-- | Encode a buffered one-shot/final commit: BUFFER_TOO_SMALL
-- with no outputs reports the staged length from live model
-- state (the slot stays for the recall); OK encodes the value
-- bytes into the caller buffer with their length; anything else
-- reports the code with caller buffers untouched.
-- | Encode accounting mode: terminal calls (one-shot, final,
-- recall) emit ends; framed updates stay silent on success (the
-- Final reports the op once) and report failures without ends
-- unless the slot dies.
data UsdtEncodeMode = EncodeTerminal | EncodeUpdate
  deriving (Eq)

encodeCryptoCommit
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> Model
  -> UsdtEncodeMode -> Maybe MechanismId -> Ptr Word8 -> Ptr CULong
  -> Word64 -> PreparedCommit -> IO CULong
encodeCryptoCommit inst sid kind func mPre mode mArgMech pOut pLen cap pc
  | pcCode pc == CKR_BUFFER_TOO_SMALL = case pcOutputs pc of
      [] -> do
        m <- snapshotModel (siEnv inst)
        case stagedLenFor kind m sid of
          Nothing -> pure ckrGeneralError
          Just n -> do
            _ <- encodeLength pLen n
            case mode of
              EncodeTerminal -> usdtRetainFor inst m sid kind func
              EncodeUpdate -> pure ()
            pure ckrBufferTooSmall
      _ -> pure ckrGeneralError
  | pcCode pc /= CKR_OK = case mode of
      EncodeTerminal ->
        usdtTerminalRV inst mPre sid kind func ModeSync PathCommit
          mArgMech (stdRvOf (pcCode pc))
      EncodeUpdate ->
        usdtNonTerminalRV inst mPre sid kind func Nothing (stdRvOf (pcCode pc))
  | otherwise = case traverse nativeToWrite (pcOutputs pc) of
      Nothing -> emitWritebackFailure
      Just [] -> emitWritebackFailure
      Just writes -> do
        let bufs = [BoundBuffer (twPath w) pOut cap | w <- writes]
        reps <- encodeWrites bufs writes
        if all ((== CKR_OK) . erCode) reps
          then do
            _ <- encodeLength pLen (sum (map erWritten reps))
            case mode of
              EncodeTerminal ->
                usdtTerminalRV inst mPre sid kind func ModeSync
                  PathCommit mArgMech ckrOk
              EncodeUpdate -> pure ckrOk
          else emitWritebackFailure
  where
    emitWritebackFailure = case mode of
      EncodeTerminal ->
        usdtTerminalRV inst mPre sid kind func ModeSync PathWriteback
          mArgMech ckrGeneralError
      EncodeUpdate ->
        usdtNonTerminalRV inst mPre sid kind func Nothing ckrGeneralError

-- | Report a size query: return the staged length with the slot
-- kept for the recall (a successful query does not terminate the
-- one-shot/final).
reportCryptoQuery :: StdInstance -> SessionId -> SlotKind -> Ptr CULong -> IO CULong
reportCryptoQuery inst sid kind pLen = do
  m <- snapshotModel (siEnv inst)
  case stagedLenFor kind m sid of
    Nothing -> pure ckrGeneralError
    Just n -> do
      _ <- encodeLength pLen n
      pure ckrOk

-- | Report a plan-level short buffer: re-read the staged length
-- from live model state (a short retry keeps the slot). No staging
-- means no retry was possible: fail closed.
reportShortLength :: StdInstance -> SessionId -> SlotKind -> Ptr CULong -> IO CULong
reportShortLength inst sid kind pLen = do
  m <- snapshotModel (siEnv inst)
  case stagedLenFor kind m sid of
    Nothing -> pure ckrGeneralError
    Just n -> do
      _ <- encodeLength pLen n
      pure ckrBufferTooSmall

-- | Whether the session's sign slot holds an OTP operation: its
-- staged bytes are an 'encodeOtpSignatureInfo' struct with relative
-- offsets, rebased onto the caller's buffer after the copy (#94).
isOtpSignOp :: Model -> SessionId -> Bool
isOtpSignOp m sid = case lookupSession m sid of
  Nothing -> False
  Just st -> case lookupSingle (ssOps st) SlotSign of
    Nothing -> False
    Just active -> case hotpRecipeFor (commonMech (commonOf active)) of
      Just _ -> True
      Nothing -> False

-- | Rebase an OTP info struct's relative offsets onto the buffer it
-- was just copied to: pParams points 16 in, pValue 40 in (#94).
-- Layout of 'encodeOtpSignatureInfo': 16-byte struct, 24-byte entry,
-- then the digits.
rebaseOtpPointers :: Ptr Word8 -> IO ()
rebaseOtpPointers pOut = do
  let base = fromIntegral (ptrToWordPtr pOut) :: Word64
  poke (castPtr pOut :: Ptr Word64) (base + 16)
  poke (castPtr (pOut `plusPtr` 24) :: Ptr Word64) (base + 40)

-- | Buffered one-shot/final dialogue for a classic slot.
runCryptoBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runCryptoBuffered inst sid kind func input regionName pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName (IntentBuffer cap)]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportShortLength inst sid kind pLen
      | otherwise -> usdtTerminalRV inst m sid kind func ModeSync
          PathReject Nothing rv
    Right pc -> do
      rv <- encodeCryptoCommit inst sid kind func m EncodeTerminal Nothing
        pOut pLen cap pc
      when (rv == ckrOk && kind == SlotSign && isOtpSignOp m sid) $
        rebaseOtpPointers pOut
      pure rv

-- | Size-query dialogue: run with the null intent so the
-- finisher stages (even an empty output), then report the staged
-- length with the slot kept for the recall.
runCryptoQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr CULong -> IO CULong
runCryptoQuery inst sid kind func input regionName pLen = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName IntentNull]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportCryptoQuery inst sid kind pLen
      | otherwise -> usdtTerminalRV inst m sid kind func ModeSync
          PathReject Nothing rv
    Right pc
      | pcCode pc == CKR_BUFFER_TOO_SMALL -> do
          mPost <- snapshotModel (siEnv inst)
          when (usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportCryptoQuery inst sid kind pLen
      | otherwise ->
          usdtTerminalRV inst m sid kind func ModeSync PathCommit Nothing
            (stdRvOf (pcCode pc))

messageRegion :: MsgFamily -> String
messageRegion MsgEncrypt = "message-encrypt"
messageRegion MsgDecrypt = "message-decrypt"
messageRegion MsgSign = "message-sign"
messageRegion MsgVerify = "message-verify"

matchingMessageLength :: MsgFamily -> Model -> SessionId -> Maybe Word64
matchingMessageLength fam m sid = do
  st <- lookupSession m sid
  msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
  if msFamily msg /= fam then Nothing else do
    staged <- stagedOf (msCommon msg)
    pure (fromIntegral (BS.length (stBytes staged)))

messageContinuation :: MsgFamily -> FunctionId -> ByteString -> Bool
messageContinuation fam func input = case (fam, func, decodeMsgNext fam input) of
  (MsgEncrypt, F_EncryptMessageNext, Just (MsgNextCipher _ _ False)) -> True
  (MsgDecrypt, F_DecryptMessageNext, Just (MsgNextCipher _ _ False)) -> True
  _ -> False

runMessageBuffered :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr Word8 -> Ptr CULong -> Word64 -> UsdtEncodeMode -> IO CULong
runMessageBuffered inst sid fam func input pOut pLen cap mode = do
  m <- snapshotModel (siEnv inst)
  let kind = msgFamilyKind fam
      -- A recall on a staged slot delivers the staged (final)
      -- output however the caller's end flag reads: the staged
      -- state, not the flag, decides terminality. Without this a
      -- non-final recall delivers with zero ends and strands the
      -- retention for the next delivery to misread (N1). NULL
      -- queries keep flag finality: they never deliver, so the
      -- staged state must not promote them.
      mode' = if usdtSlotStaged m sid kind then EncodeTerminal else mode
      req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes (messageRegion fam) (IntentBuffer cap)]
  result <- runCryptoPlan inst m req
  case result of
    Left rv
      | rv == ckrBufferTooSmall -> do
          mPost <- snapshotModel (siEnv inst)
          -- Only final parts retain: a non-final short stages
          -- nothing reportable (and shorts never arm anyway). A
          -- re-short on a staged slot re-retains identically.
          when (mode' == EncodeTerminal
                && usdtSlotStaged mPost sid kind) $
            usdtRetainFor inst mPost sid kind func
          reportShortLength inst sid kind pLen
      | otherwise -> case mode' of
          EncodeTerminal -> usdtTerminalRV inst m sid kind func
            ModeSync PathReject Nothing rv
          EncodeUpdate -> usdtNonTerminalRV inst m sid kind func
            Nothing rv
    Right pc
      | pcCode pc == CKR_OK && null (pcOutputs pc) -> do
          _ <- encodeLength pLen 0
          case mode' of
            EncodeTerminal -> usdtTerminalRV inst m sid kind func
              ModeSync PathCommit Nothing ckrOk
            EncodeUpdate -> pure ckrOk
      | otherwise ->
          encodeCryptoCommit inst sid kind func m mode' Nothing
            pOut pLen cap pc

runMessageQuery :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr CULong -> UsdtEncodeMode -> IO CULong
runMessageQuery inst sid fam func input pLen mode = do
  m <- snapshotModel (siEnv inst)
  let kind = msgFamilyKind fam
      req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes (messageRegion fam) IntentNull]
      planned = planCall (envRules (siEnv inst)) m req
      report n = encodeLength pLen n >> pure ckrOk
      -- Short legs retain staged metadata like the classical query
      -- path (a later teardown must find it); failures report like
      -- the buffered path (terminally for final parts, as updates
      -- otherwise), so finality never depends on a NULL pointer.
      retainShort = do
        mPost <- snapshotModel (siEnv inst)
        when (mode == EncodeTerminal
              && usdtSlotStaged mPost sid kind) $
          usdtRetainFor inst mPost sid kind func
        reportCryptoQuery inst sid kind pLen
      reportFailure path rv = case mode of
        EncodeTerminal -> usdtTerminalRV inst m sid kind func ModeSync
          path Nothing rv
        EncodeUpdate -> usdtNonTerminalRV inst m sid kind func
          Nothing rv
      execute = do
        result <- runCryptoPlanOn inst m planned
        case result of
          Left rv
            | rv == ckrBufferTooSmall -> retainShort
            | otherwise -> reportFailure PathReject rv
          Right pc
            | pcCode pc == CKR_BUFFER_TOO_SMALL -> retainShort
            | pcCode pc /= CKR_OK -> reportFailure PathCommit
                (stdRvOf (pcCode pc))
            | otherwise -> reportFailure PathReject ckrGeneralError
  case planned of
    Reject _ -> execute
    Execute _ _ -> execute
    Immediate pc
      | pcCode pc /= CKR_OK -> reportFailure PathReject
          (stdRvOf (pcCode pc))
      | Just n <- matchingMessageLength fam m sid -> report n
      | messageContinuation fam func input -> report 0
      | otherwise -> reportFailure PathReject ckrGeneralError

messageBytes :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> ByteString -> Ptr Word8 -> Ptr CULong -> UsdtEncodeMode -> IO CULong
messageBytes inst sid fam func frame pOut pLen mode
  | pLen == nullPtr = pure ckrArgsBad
  | pOut == nullPtr = runMessageQuery inst sid fam func frame pLen mode
  | otherwise = do
      cap <- fromIntegral <$> peek pLen
      runMessageBuffered inst sid fam func frame pOut pLen cap mode

-- | The AEAD mechanism of the active message operation, if it has one.
messageAeadMech :: StdInstance -> SessionId -> MsgFamily -> IO (Maybe MechanismId)
messageAeadMech inst sid fam = do
  m <- snapshotModel (siEnv inst)
  pure $ do
    st <- lookupSession m sid
    msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
    let mech = commonMech (msCommon msg)
    if msFamily msg == fam && isMessageAead mech then Just mech else Nothing

-- | Which numbering map a key counter uses. Plain counting and a
-- zero-basis XOR share the identity map; a nonzero XOR basis owns
-- its own map, and maps never mix: plain 0, 1, 2 followed by a
-- basis-2 XOR takes 2 ^ 3 = 1, the second IV again. 'GenMigrated'
-- marks a row from an unreleased development build: no recorded
-- layout means any numbering could repeat one, so it refuses
-- everything and the key must rotate.
data CounterGen = GenFresh | GenPlain | GenXor !Integer | GenMigrated
  deriving (Eq, Show, Read)

-- | A key counter: the next value, its numbering map, and the
-- fixed-bits layout it subscribed to on first use. A layout change
-- across operations refuses: widening the counter field reuses a
-- buffer suffix as a fresh IV.
type KeyCounter = (Word64, CounterGen, Maybe Word)

-- | One step of a key counter: the state to keep, and the value plus
-- the basis to mint it with (0 for plain counters). 'Nothing' on
-- @Word64@ exhaustion, a generator switch, a layout change, or a
-- migrated row. A missing layout ('Nothing') means the operation
-- already holds IV state: the core owns within-operation
-- consistency then (it refuses generator and layout switches with
-- precise codes), so the key check only subscribes and counts — a
-- zeroed XOR buffer evolves across calls and must not refuse.
stepCounter :: KeyCounter -> CounterUse -> Maybe Word -> Maybe (KeyCounter, (Word64, Integer))
stepCounter (next, gen, layout) use mFixed
  | next == maxBound = Nothing
  | otherwise = case mFixed of
      Nothing -> live (next, gen, layout) use
      Just f -> case pin layout f of
        Nothing -> Nothing
        Just l -> keyed (next, gen, l) use
  where
    pin Nothing f = Just (Just f)
    pin (Just l) f | l == f = Just (Just l)
    pin _ _ = Nothing
    -- The generator pins on first use, but the XOR basis is the
    -- first buffer, not every buffer: callers reuse the buffer, so
    -- later candidates are ignored, never matched.
    sub l u = case u of
      CounterPlain -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor 0 -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor s -> ((next + 1, GenXor s, l), (next, s))
    live (n, g, l) u = case g of
      GenMigrated -> Nothing
      GenFresh -> Just (sub l u)
      GenPlain -> Just ((n + 1, g, l), (n, 0))
      GenXor s -> Just ((n + 1, g, l), (n, s))
    keyed (n, g, l) u = case (g, u) of
      (GenMigrated, _) -> Nothing
      (GenFresh, _) -> Just (sub l u)
      (GenPlain, CounterPlain) -> Just ((n + 1, g, l), (n, 0))
      (GenPlain, CounterXor 0) -> Just ((n + 1, g, l), (n, 0))
      (GenXor s, CounterXor _) -> Just ((n + 1, g, l), (n, s))
      _ -> Nothing

-- | Parse a counter row: current rows first, then the two shapes the
-- unreleased development builds wrote (a bare value, a value\/basis
-- pair). Development rows recorded no layout, so any numbering
-- could repeat one: they migrate to 'GenMigrated' and refuse
-- everything. Anything else refuses loudly instead of minting
-- a guess.
parseCounterRow :: String -> Maybe KeyCounter
parseCounterRow s = case readMaybe s of
  Just cur -> Just cur
  Nothing -> case readMaybe s :: Maybe (Word64, Maybe Integer) of
    Just (w, _) -> Just (w, GenMigrated, Nothing)
    Nothing -> case readMaybe s :: Maybe Word64 of
      Just w -> Just (w, GenMigrated, Nothing)
      Nothing -> Nothing

-- | The material of the open message operation's key, if it has
-- material to count on.
messageKeyMaterial :: Model -> SessionId -> MsgFamily -> Maybe ByteString
messageKeyMaterial m sid fam = do
  st <- lookupSession m sid
  msg <- lookupMessage (ssOps st) (msgFamilyKind fam)
  if msFamily msg == fam
    then do
      key <- commonKey (msCommon msg)
      ost <- Map.lookup key (mObjects m)
      keyBytesOf ost
    else Nothing

-- | The counter reservation for a message start: the operation key's
-- next durable value, or a failing reservation when the operation
-- has no key material or the store is write-protected. The callers
-- plan with a dummy value first and reserve only when the plan
-- executes, so rejected and short calls spend nothing and pin
-- nothing. An operation that already holds IV state skips the key
-- checks: the core owns within-operation consistency, with its
-- precise codes.
messageReserve :: StdInstance -> SessionId -> MsgFamily -> IO (CounterUse -> Word -> IO (Maybe (Word64, Integer)))
messageReserve inst sid fam = do
  m <- snapshotModel (siEnv inst)
  protected <- storeWriteProtected inst sid
  let hasIvState = isJust
        (lookupSession m sid >>= \st -> lookupMessage (ssOps st) (msgFamilyKind fam) >>= msIv)
      checks fixed = if hasIvState then Nothing else Just fixed
  pure $ case messageKeyMaterial m sid fam of
    Just mat -> \use fixed -> do
      eDig <- digestOneShot (siBackend inst) D_SHA256 mat
      case eDig of
        EngineOk dig | BS.length dig == 32 ->
          reserveIvCounter inst dig protected use (checks fixed)
        _ -> pure Nothing
    Nothing -> \_ _ -> pure Nothing

-- | One durable per-key IV counter value (NIST SP 800-38D): each AEAD
-- counter message consumes the next value of its key, so IVs never
-- repeat across operations or restarts. The counter is keyed by the
-- SHA-256 of the key material, so copies and duplicate imports of
-- one key share it, whichever object counts first. With a store,
-- every key reserves durably (one value per write: a restart never
-- skips); the memory backend counts in memory only. 'Nothing' on
-- store errors, an unreadable counter, or @Word64@ exhaustion: the
-- call fails instead of minting a guess. On a write-protected store
-- every counter reservation refuses: two clients sharing the store
-- would mint from separate memory maps, and a shared durable
-- reservation is impossible without writes — so fail closed.
reserveIvCounter :: StdInstance -> ByteString -> Bool -> CounterUse -> Maybe Word
  -> IO (Maybe (Word64, Integer))
reserveIvCounter inst fp protected use mFixed
  | protected = pure Nothing
  | otherwise = case siStore inst of
      Nothing -> atomicModifyIORef' (siIvCounters inst) memoryOne
      Just (StdStore store _ _) -> do
        r <- (try (reserveTxn store) :: IO (Either SomeException (Maybe (Word64, Integer))))
        case r of
          Right v -> pure v
          Left _ -> pure Nothing
  where
    memoryOne m0 = case stepCounter (Map.findWithDefault fresh fp m0) use mFixed of
      Nothing -> (m0, Nothing)
      Just (cur', out) -> (Map.insert fp cur' m0, Just out)
    fresh = (0, GenFresh, Nothing)
    -- The row is the durable truth; the memory map only serves the
    -- memory backend, so the store path never touches it.
    reserveTxn store =
      bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \begun ->
        case begun of
          Left _ -> pure Nothing
          Right () -> do
            eMeta <- storeLoadMeta store
            case eMeta of
              Left _ -> pure Nothing
              Right meta -> case traverse parseCounterRow (lookup mkey meta) of
                Nothing -> pure Nothing
                Just mRow -> case stepCounter (fromMaybe fresh mRow) use mFixed of
                  Nothing -> pure Nothing
                  Just (cur', out) -> do
                    res <- storeCommit store emptyDelta { sdPutMeta = [(mkey, show cur')] }
                    case res of
                      Committed -> pure (Just out)
                      _ -> pure Nothing
    mkey = "ivctr." ++ hexBytes fp

-- | Lowercase hex of a strict byte string, for meta keys.
hexBytes :: ByteString -> String
hexBytes = concatMap w8 . BS.unpack
  where
    w8 b = let s = showHex b "" in if length s == 1 then '0' : s else s

-- | A size query mints nothing durable: value 0 with the caller's
-- own basis, discarded with the query. One-shot wrap shares it:
-- wrap refuses counter generators before the base matters.
queryReserve :: CounterUse -> Word -> IO (Maybe (Word64, Integer))
queryReserve CounterPlain _ = pure (Just (0, 0))
queryReserve (CounterXor cand) _ = pure (Just (0, cand))

-- | Read the message structure of an AEAD call. 'Nothing' when the
-- structure does not parse or a counter reservation fails: callers
-- map that to 'ckrGeneralError'.
withAeadParams
  :: StdInstance -> (CounterUse -> Word -> IO (Maybe (Word64, Integer))) -> AeadUse -> MechanismId -> Ptr Word8 -> CULong
  -> (AeadCall -> IO a) -> IO (Maybe a)
withAeadParams inst reserve use mech p (CULong pn) k =
  readAeadParams random reserve use mech p (fromIntegral pn) >>= traverse k
  where
    random n = do
      drawn <- randomBytes (siBackend inst) n
      pure $ case drawn of
        EngineOk bs | BS.length bs == n -> Just bs
        _ -> Nothing

-- | Write the IV that the token made for this message.
writeMadeIv :: StdInstance -> SessionId -> AeadCall -> IO ()
writeMadeIv inst sid call = when (acMakesIv call) $ do
  m <- snapshotModel (siEnv inst)
  let made = lookupSession m sid >>= \st ->
        lookupMessage (ssOps st) SlotEncrypt >>= msIv
  maybe (pure ()) (pokeBytes (acIv call) . ivsLast) made

pokeBytes :: Ptr Word8 -> ByteString -> IO ()
pokeBytes to bs = BSU.unsafeUseAsCStringLen bs $ \(from, n) ->
  copyBytes to (castPtr from) n

-- | @C_EncryptMessageBegin@ and @C_DecryptMessageBegin@. The
-- parameters are planned with a dummy reservation first; the real
-- one runs only when the plan executes, so a rejected begin spends
-- nothing and pins nothing.
messageBegin :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
messageBegin inst sid fam func p pn a an = do
  mAead <- messageAeadMech inst sid fam
  case mAead of
    Nothing -> do
      frame <- decodeMessageBeginFrame fam p (fromIntegral pn) a (fromIntegral an)
      either (const (pure ckrArgsBad)) run frame
    Just mech -> decodeInputBytes a (fromIntegral an) >>= \eAad -> case eAad of
      Left _ -> pure ckrArgsBad
      Right aad -> do
        mCall0 <- withAeadParams inst queryReserve use mech p pn pure
        case mCall0 of
          Nothing -> pure ckrGeneralError
          Just call0 -> do
            m <- snapshotModel (siEnv inst)
            let frame0 = encodeMsgBegin (MsgBegin (acParams call0) aad)
                req0 = Request Pkcs11_3_2 func (Just sid) Nothing frame0 []
            case planCall (envRules (siEnv inst)) m req0 of
              planned
                | executes planned -> do
                    reserve <- messageReserve inst sid fam
                    mCall1 <- withAeadParams inst reserve use mech p pn pure
                    case mCall1 of
                      Nothing -> pure ckrGeneralError
                      Just call1 -> do
                        rv <- run (encodeMsgBegin (MsgBegin (acParams call1) aad))
                        when (rv == ckrOk) $ writeMadeIv inst sid call1
                        pure rv
                -- A rejection reserves nothing; 'run' re-plans before
                -- acting, so only a model change between the two plans
                -- could execute this dummy frame — a concurrent admin
                -- act inside one call, with no honest instance (noted,
                -- not handled).
                | otherwise -> run frame0
  where
    use = AeadUse True (fam == MsgEncrypt) False
    run input = runCryptoSilent inst (Request Pkcs11_3_2 func (Just sid) Nothing input [])
    executes (Execute _ _) = True
    executes (Immediate pc) = pcCode pc == CKR_OK
    executes _ = False

-- | @C_EncryptMessage@ and @C_DecryptMessage@. The parameters are
-- planned with a dummy reservation first; the real one runs only
-- when the plan executes, so a rejected or short call spends
-- nothing and pins nothing.
messageOneShot :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
messageOneShot inst sid fam func p pn a an d dn out len = do
  mAead <- messageAeadMech inst sid fam
  case mAead of
    Nothing -> do
      frame <- decodeMessageCipherFrame fam p (fromIntegral pn) a (fromIntegral an) d (fromIntegral dn)
      case frame of
        Left _ -> pure ckrArgsBad
        Right input -> messageBytes inst sid fam func input out len EncodeTerminal
    Just mech -> do
      eAad <- decodeInputBytes a (fromIntegral an)
      eInput <- decodeInputBytes d (fromIntegral dn)
      case (,) <$> eAad <*> eInput of
        Left _ -> pure ckrArgsBad
        Right (aad, input) -> do
          mCall0 <- withAeadParams inst queryReserve use mech p pn pure
          case mCall0 of
            Nothing -> pure ckrGeneralError
            Just call0 -> do
              tag0 <- givenTag fam call0
              let what0 = Right (MsgOneShotCipher (acParams call0) aad (input <> tag0))
                  -- Only the parameter structure is re-read; the
                  -- decoded inputs are captured, never re-read. A
                  -- caller mutating the structure between the reads
                  -- gets fail-closed codes from the runner's
                  -- re-plan; the spend is safe-direction.
                  reread = do
                    reserve <- messageReserve inst sid fam
                    mCall <- withAeadParams inst reserve use mech p pn pure
                    case mCall of
                      Nothing -> pure Nothing
                      Just call1 -> do
                        tag1 <- givenTag fam call1
                        pure (Just (call1, Right (MsgOneShotCipher (acParams call1) aad (input <> tag1))))
              aeadMessageBytes inst sid fam func call0 what0 reread out len EncodeTerminal
  where
    use = AeadUse True (fam == MsgEncrypt) True

-- | Abort one family's open message after a refused Next input:
-- over-bound lengths alone prove the excess, and a malformed frame
-- fails its own decode, so the planner aborts through
-- 'planMessageAbort' without touching the caller's bytes (an idle
-- message planning no state change). Reports the input's code with
-- no USDT trace, like any FFI refusal.
abortRefusedMessage :: AbortInput -> StdInstance -> SessionId -> MsgFamily -> IO CULong
abortRefusedMessage what inst sid fam = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure ckrArgsBad
    Just st -> do
      epc <- runCryptoPlanOn inst m (planMessageAbort what fam st)
      encodeSilent epc

foreign export ccall "haskoki_std_message_abort_next" haskokiStdMessageAbortNext
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
-- | Abort one family's open message after the C surface refused a
-- malformed Next input (NULL with length, bad flags, missing
-- length word): the planner aborts and the call still reports
-- bad arguments. Unknown families answer general error; unknown
-- sessions answer bad arguments, like the refusal itself.
haskokiStdMessageAbortNext :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdMessageAbortNext ctx h code =
  withStdCtx ctx $ \inst -> case decodeOperationCode (fromIntegral code) >>= opFamily of
    Nothing -> pure ckrGeneralError
    Just fam -> abortRefusedMessage MalformedNext inst (SessionId (fromIntegral h)) fam
  where
    opFamily OpMessageEncrypt = Just MsgEncrypt
    opFamily OpMessageDecrypt = Just MsgDecrypt
    opFamily OpMessageSign = Just MsgSign
    opFamily OpMessageVerify = Just MsgVerify
    opFamily _ = Nothing

-- | @C_EncryptMessageNext@ and @C_DecryptMessageNext@.
messageNext :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
messageNext inst sid fam func p pn d dn out len flags
  -- Invalid flags are a malformed Next: they abort the open
  -- message like any other decode failure.
  | flags /= 0 && flags /= 1 = abortRefusedMessage MalformedNext inst sid fam
  | dn > fromIntegral maxInputBytes = abortRefusedMessage OversizePart inst sid fam
  | otherwise = do
      mAead <- messageAeadMech inst sid fam
      case mAead of
        Nothing
          | pn > fromIntegral maxInputBytes ->
              abortRefusedMessage OversizeParams inst sid fam
          | otherwise -> do
              frame <- decodeMessageCipherNextFrame fam p (fromIntegral pn) d (fromIntegral dn) end
              case frame of
                Left _ -> abortRefusedMessage MalformedNext inst sid fam
                Right input -> messageBytes inst sid fam func input out len mode
        Just mech -> decodeInputBytes d (fromIntegral dn) >>= \ePart -> case ePart of
          Left _ -> abortRefusedMessage MalformedNext inst sid fam
          -- Parts keep the IV the message started with: no
          -- reservation, so no second read either.
          Right part -> do
            mCall0 <- withAeadParams inst (\_ _ -> pure Nothing) (AeadUse False False end) mech p pn pure
            case mCall0 of
              Nothing -> pure ckrGeneralError
              Just call0 -> do
                tag <- if end then givenTag fam call0 else pure BS.empty
                let what0 = Left (MsgNextCipher (acParams call0) (part <> tag) end)
                aeadMessageBytes inst sid fam func call0 what0 (pure (Just (call0, what0))) out len mode
  where
    end = flags == 1
    mode = if end then EncodeTerminal else EncodeUpdate

-- | The tag that comes with a message to decrypt.
givenTag :: MsgFamily -> AeadCall -> IO ByteString
givenTag fam call
  | fam == MsgDecrypt && acTag call /= nullPtr =
      BS.packCStringLen (castPtr (acTag call), acTagLen call)
  | otherwise = pure BS.empty

-- | Run an AEAD message call that can give output. The length of the
-- output is known before: a query and a small buffer are answered from the
-- plan alone, so they use up nothing and make no IV. The caller's memory is
-- written only after success. The call arrives with a dummy reservation;
-- 'reread' re-reads the parameters with a real one, and runs only when
-- the dummy plan executes — so rejected and short calls spend nothing
-- and pin nothing.
aeadMessageBytes :: StdInstance -> SessionId -> MsgFamily -> FunctionId -> AeadCall -> Either MsgNext MsgOneShot
  -> IO (Maybe (AeadCall, Either MsgNext MsgOneShot)) -> Ptr Word8 -> Ptr CULong -> UsdtEncodeMode -> IO CULong
aeadMessageBytes inst sid fam func call0 what0 reread pOut pLen mode
  | pLen == nullPtr = pure ckrArgsBad
  | otherwise = do
      m <- snapshotModel (siEnv inst)
      CULong cap <- peek pLen
      let (frame0, size0, room0) = frameSize m what0
          req0 = Request Pkcs11_3_2 func (Just sid) Nothing frame0
            [RegionBytes (messageRegion fam) (IntentBuffer room0)]
          report n rv = encodeLength pLen (fromIntegral n) >> pure rv
      case (planCall (envRules (siEnv inst)) m req0, size0) of
        (Execute _ _, Just n)
          | pOut == nullPtr -> report n ckrOk
          | n > fromIntegral cap -> report n ckrBufferTooSmall
          | otherwise -> rereadBuffered
        -- Without a known size the query path may still publish, so
        -- it takes the real frame too; only the two pure reports
        -- above run dummy.
        (Execute _ _, Nothing)
          | pOut == nullPtr -> rereadQuery
          | otherwise -> rereadBuffered
        (Immediate pc, _)
          | pcCode pc == CKR_OK && pOut /= nullPtr -> rereadBuffered
          | otherwise -> dummyFallback frame0
        _ -> dummyFallback frame0
  where
    frameSize mm what =
      let frame = either encodeMsgNext encodeMsgOneShot what
          size = lookupSession mm sid >>= \st -> aeadMessageLength (ssOps st) fam what
          room = maybe 0 fromIntegral size + 16 :: Word64
      in (frame, size, room)
    rereadBuffered = do
      mReal <- reread
      case mReal of
        Nothing -> pure ckrGeneralError
        Just (call1, what1) -> buffered call1 what1
    rereadQuery = do
      mReal <- reread
      case mReal of
        Nothing -> pure ckrGeneralError
        Just (_, what1) ->
          messageBytes inst sid fam func (either encodeMsgNext encodeMsgOneShot what1) pOut pLen mode
    dummyFallback frame
      | pOut == nullPtr = messageBytes inst sid fam func frame pOut pLen mode
      | otherwise =
          -- A rejection reserves nothing: the dummy frame costs no
          -- counter value. The runners re-plan before acting, so only
          -- a model change between the two plans could execute it — a
          -- concurrent admin act inside one call, with no honest
          -- instance (noted, not handled).
          buffered call0 what0
    buffered call what = do
      m1 <- snapshotModel (siEnv inst)
      let (frame, size, room) = frameSize m1 what
      allocaBytes (fromIntegral room) $ \tmp -> alloca $ \tmpLen -> do
        poke tmpLen (fromIntegral room)
        rv <- runMessageBuffered inst sid fam func frame tmp tmpLen room mode
        if rv /= ckrOk then pure rv else do
          CULong total <- peek tmpLen
          let n = fromMaybe (fromIntegral total) size
              tagLen = fromIntegral total - n
          when (tagLen > 0) $ copyBytes (acTag call) (tmp `plusPtr` n) tagLen
          writeMadeIv inst sid call
          copyBytes pOut tmp n
          encodeLength pLen (fromIntegral n) >> pure ckrOk

-- | Resolve a session for the crypto dialogues (unknown handles
-- refuse exactly as planning would).
withStdSession :: StdInstance -> CULong -> (SessionId -> IO CULong) -> IO CULong
withStdSession inst (CULong h) k = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m (SessionId (fromIntegral h)) of
    Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> k (ssId st)

-- | The delta that terminates one session op slot: the slot leaves
-- the session ops, and a context grant left with no pending
-- operation to spend on drops back to a plain user login - the same
-- invalidation the step path applies ('invalidateStaleGrant'), so a
-- grant for one operation never authorizes the next. Early FFI
-- refusals publish this without reaching the planner, which is why
-- the grant check lives here rather than only on the step path.
terminateSlotDelta :: SessionState -> SlotKind -> StateDelta
terminateSlotDelta st kind = StateDelta (opsDelta ++ loginDelta)
  where
    ops' = removeSingle kind (ssOps st)
    opsDelta = [DeltaSetSessionOps (ssId st) ops']
    loginDelta =
      [ DeltaSetSessionLogin (ssId st) LoginUser
      | ssLogin st == LoginContextUser
      , not (hasAuthPendingOp ops')
      ]

-- | Terminate one session op slot, if active. Shared by the
-- Haskell-side early refusals and the C NULL-argument guards (via
-- 'haskokiStdTerminateSlot'): input-decode failures never reach the
-- planner, but the spec terminates on every error other than
-- BUFFER_TOO_SMALL (only the successful length query keeps the
-- slot), so the FFI publishes the termination itself.
terminateSlot :: StdInstance -> SessionId -> SlotKind -> IO ()
terminateSlot inst sid kind = do
  when (kind == SlotDigest) (void (cancelStdAsyncBinding inst sid JobDigest))
  when (kind == SlotSign) (void (cancelStdAsyncBinding inst sid JobSign))
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure ()
    Just st -> case lookupSingle (ssOps st) kind of
      Nothing -> pure ()
      Just _ -> do
        publishTermination inst st kind
        mPost <- snapshotModel (siEnv inst)
        usdtFlushAbandoned inst m mPost sid
        pure ()

-- | Publish 'terminateSlotDelta' and free the live backend
-- context a dying slot still holds, digest or HMAC.
publishTermination :: StdInstance -> SessionState -> SlotKind -> IO ()
publishTermination inst st kind = do
  _ <- publishStd inst (terminateSlotDelta st kind)
  drainReleases (siBackend inst)
    [ ReleaseEngineResource rid
    | Just rid <- [lookupSingle (ssOps st) kind >>= liveResourceOf . commonOf]
    ]

-- | Refuse a crypto data call with ARGS_BAD after terminating the
-- session's active operation of this slot kind. With no active op
-- this is a plain refusal. Staged bytes dying here get their
-- abandoned end from 'terminateSlot' itself, which flushes.
refuseArgsTerminate :: StdInstance -> SessionId -> SlotKind -> IO CULong
refuseArgsTerminate inst sid kind =
  terminateSlot inst sid kind >> pure ckrArgsBad

-- | The code for a decoded-input failure: an overlong input takes
-- the caller-supplied length code (which names the input kind),
-- while a null pointer with a nonzero length stays ARGS_BAD (a
-- shape error, not a length error).
decodeFailureRv :: ReturnCode -> DecodeError -> ReturnCode
decodeFailureRv tooLarge err = case err of
  DecodeTooLarge _ -> tooLarge
  DecodeNullInput _ -> CKR_ARGUMENTS_BAD

-- | 'refuseArgsTerminate' with the decoded-input code: the slot
-- still terminates, but an overlong input reports the length code
-- that names it.
refuseDecodeTerminate
  :: StdInstance -> SessionId -> SlotKind -> ReturnCode -> DecodeError -> IO CULong
refuseDecodeTerminate inst sid kind tooLarge err =
  terminateSlot inst sid kind >> pure (stdRvOf (decodeFailureRv tooLarge err))

-- | Slot encoding shared with cbits/standard_surface.c
-- (HSK_SLOT_*): 0 digest, 1 sign, 2 verify, 3 encrypt, 4 decrypt.
decodeSlotKind :: Word64 -> Maybe SlotKind
decodeSlotKind 0 = Just SlotDigest
decodeSlotKind 1 = Just SlotSign
decodeSlotKind 2 = Just SlotVerify
decodeSlotKind 3 = Just SlotEncrypt
decodeSlotKind 4 = Just SlotDecrypt
decodeSlotKind _ = Nothing

foreign export ccall "haskoki_std_terminate_slot" haskokiStdTerminateSlot
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong

-- | Terminate one session op slot for the C NULL-argument guards
-- (unknown sessions and slot codes are silent no-ops). Always
-- reports OK: the caller already decided the refusal code.
haskokiStdTerminateSlot
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdTerminateSlot ctx (CULong h) (CULong slot) =
  withStdCtx ctx $ \inst -> do
    case decodeSlotKind (fromIntegral slot) of
      Nothing -> pure ()
      Just kind -> terminateSlot inst (SessionId (fromIntegral h)) kind
    pure ckrOk

-- ---------------------------------------------------------------------------
-- digest
-- ---------------------------------------------------------------------------

-- Look at the borrowed view's live set before running a classic
-- Digest or Sign plan: any live job on the session blocks the whole
-- family with OPERATION_ACTIVE.
-- This also permits a Haskell proof caller to finish its private worker before
-- the next classic operation, without consulting a possibly freed token.
withStdAsyncIdle :: StdInstance -> SessionId -> IO CULong -> IO CULong
withStdAsyncIdle inst sid action = do
  views <- readIORef (siAsyncViews inst)
  busy <- case Map.lookup sid views of
    Nothing -> pure False
    Just view -> do
      c <- deRefStablePtr view
      not . Set.null <$> readIORef (acLive c)
  if busy then pure (stdRvOf CKR_OPERATION_ACTIVE) else action

foreign export ccall "haskoki_std_digest_init" haskokiStdDigestInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_digest" haskokiStdDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_digest_update" haskokiStdDigestUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_digest_final" haskokiStdDigestFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong

-- | Initialize a digest operation (no key, no permits, no auth).
haskokiStdDigestInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> IO CULong
haskokiStdDigestInit ctx h (CULong mech) pParams (CULong paramsLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eParams <- decodeInputBytes pParams paramsLen
    case eParams of
      Left _ -> pure ckrArgsBad
      Right raw -> withStdAsyncIdle inst sid $ do
        let mid = MechanismId (fromIntegral mech)
        -- Caller-native structs (the external-mu row) onto the
        -- canonical codecs; plain digests pass through.
        params <- normalizeMechParams mid pParams paramsLen raw
        let -- Decoded init arguments straight to the
            -- planner (no init frame to re-parse).
            dreq = DRInit sid InitDigest Nothing mid [] False params
        runCryptoSilentDecoded inst dreq

-- | Digest one-shot (init must precede it; size-query and
-- short-buffer recall per the shared dialogue).
haskokiStdDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDigest ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDigest
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDigest
          Right input -> withStdAsyncIdle inst sid $
            if pOut == nullPtr then runCryptoQuery inst sid SlotDigest F_Digest
                input "digest" pLen
            else do
                CULong cap <- peek pLen
                runStdDigestBuffered inst sid input pOut pLen cap

-- | Only a fresh fixed-width FxDigest execution with adequate caller storage
-- can become pending. Planner refusals, staged recalls, and short buffers all
-- use the existing synchronous publication/encoding dialogue.
runStdDigestBuffered
  :: StdInstance -> SessionId -> ByteString -> Ptr Word8 -> Ptr CULong
  -> Word64 -> IO CULong
runStdDigestBuffered inst sid input pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 F_Digest (Just sid) Nothing input
        [RegionBytes "digest" (IntentBuffer cap)]
      planned = planCall (envRules (siEnv inst)) m req
      mArgMech = case planned of
        Execute _ (EffectCrypto (FxDigest mech _)) -> Just mech
        _ -> Nothing
      synchronous = do
        epc <- runCryptoPlanOn inst m planned
        case epc of
          Left rv
            | rv == ckrBufferTooSmall -> do
                mPost <- snapshotModel (siEnv inst)
                when (usdtSlotStaged mPost sid SlotDigest) $
                  usdtRetainFor inst mPost sid SlotDigest F_Digest
                reportShortLength inst sid SlotDigest pLen
            | otherwise -> usdtTerminalRV inst m sid SlotDigest F_Digest
                ModeSync PathReject mArgMech rv
          Right pc -> encodeCryptoCommit inst sid SlotDigest F_Digest m
            EncodeTerminal mArgMech pOut pLen cap pc
  case planned of
    Execute _ (EffectCrypto (FxDigest mech _))
      | Just recipe <- digestRecipeFor mech
      , cap >= fromIntegral (drOutLen recipe) -> do
          enabled <- isAsyncSession (siAsyncTable inst) sid
          if not enabled then withDigestSurrender inst sid synchronous else do
            views <- readIORef (siAsyncViews inst)
            case Map.lookup sid views of
              Nothing -> pure ckrGeneralError
              Just view -> do
                c <- deRefStablePtr view
                live <- readIORef (acLive c)
                if not (Set.null live)
                  then pure (stdRvOf CKR_OPERATION_ACTIVE)
                  else startStdJob inst sid view JobDigest input pOut (min cap maxOutputBytes)
    _ -> synchronous

-- | The caller has admitted a fresh synchronous Digest and retains the C
-- state lock as its lifetime lease. Planning holds no model gate here. Only
-- this branch surrenders; the continuation owns execution and publication.
withDigestSurrender :: StdInstance -> SessionId -> IO CULong -> IO CULong
withDigestSurrender inst sid synchronous = mask $ \restore -> do
  -- DigestInit owns a native stream even before its first update. Reuse the
  -- cancellation plan and Standard publication/drain path, not a bare slot
  -- deletion, so refusal also releases that stream. CKF_DIGEST selects only
  -- this session's Digest; it does not retire the notification association.
  let terminate = do
        cancelStdAsyncBinding inst sid JobDigest
        runCryptoSilent inst (Request Pkcs11_3_2 F_SessionCancel (Just sid)
          Nothing (encodeCancelInput 0x400) [])
      cleanup = terminate >> pure ()
      refuse rv = do
        retired <- terminate
        pure (if retired == ckrOk then rv else retired)
  decision <- restore (surrenderDigest inst sid) `onException` cleanup
  case decision of
    NotifyContinue -> restore synchronous `onException` cleanup
    NotifyCancel -> refuse (stdRvOf CKR_FUNCTION_CANCELED)
    NotifyFailed -> refuse (stdRvOf CKR_FUNCTION_FAILED)

-- | Pending polls for a fresh attached digest: the live
-- @async_pending_polls@ for the session's slot, default 1 (#122).
-- Read once at submission, so a later edit affects only later
-- jobs; detached and joined jobs keep the budget they were
-- admitted with.
stdPendingPolls :: StdInstance -> SessionId -> IO Int
stdPendingPolls inst sid = do
  m <- snapshotModel (siEnv inst)
  settings <- liveSettings inst (ssSlot <$> lookupSession m sid)
  pure (fromMaybe 1 (lsAsyncPendingPolls settings))

-- | The worker copies the decoded input. Mask the handle-to-binding handoff;
-- if publication cannot finish, cancel through that same worker before unwind.
startStdJob
  :: StdInstance -> SessionId -> StablePtr AsyncCtx -> JobFunction -> ByteString
  -> Ptr Word8 -> Word64 -> IO CULong
startStdJob inst sid view func input pOut cap = mask_ $
  BS.useAsCStringLen input $ \(pInput, inputLen) -> alloca $ \pHandle -> do
    poke pHandle (castPtrToStablePtr nullPtr)
    polls <- stdPendingPolls inst sid
    rv <- haskokiAsyncStart view (CULong (fromIntegral (unSessionId sid)))
      (CULong (jobFunctionCode func))
      (castPtr pInput) (fromIntegral inputLen) (CULong cap) (fromIntegral polls + 1) pHandle
    handle <- peek pHandle
    c <- deRefStablePtr view
    live <- readIORef (acLive c)
    let isLive = Set.member (castStablePtrToPtr handle) live
        cancel = when isLive $ do
          _ <- haskokiAsyncCancel view handle
          pure ()
    if rv /= stdRvOf CKR_PENDING
      then cancel >> pure rv
      else if not isLive
        then pure ckrGeneralError
        else (do
          -- Atomic with the sibling installs and the GetID effect
          -- adjust: a stale write-back drops a binding or a flip.
          atomicModifyIORef' (siAsyncBindings inst) $ \bindings ->
            (Map.insert (sid, func)
              (StdAsyncBinding func handle pOut cap Nothing False Nothing) bindings, ())
          pure rv) `onException` cancel

-- | Digest multipart update.
haskokiStdDigestUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdDigestUpdate ctx h pData (CULong dataLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eInput <- decodeInputBytes pData dataLen
    case eInput of
      Left _ -> refuseArgsTerminate inst sid SlotDigest
      Right input -> withStdAsyncIdle inst sid $ do
        let req = Request Pkcs11_3_2 F_DigestUpdate (Just sid) Nothing input []
        runCryptoSilent inst req

foreign export ccall "haskoki_std_digest_key" haskokiStdDigestKey
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong

-- | Digest the value of a secret key into the active digest
-- operation (spec 5.13.4: exactly as if the value had been passed
-- to C_DigestUpdate, so op-presence and termination match the
-- update path by construction). Unknown or invisible handles
-- refuse KEY_HANDLE_INVALID (PKCS#11 v3.1 section 5.1.6; the 5.12.4
-- return list carries it, not OBJECT_HANDLE_INVALID), non-secret keys
-- KEY_INDIGESTIBLE; key-resolution refusals terminate the
-- active digest like every other error. Digesting never exposes
-- the value, so sensitivity/extractability do not gate it.
haskokiStdDigestKey
  :: StablePtr StdInstance -> CULong -> CULong -> IO CULong
haskokiStdDigestKey ctx h (CULong keyH) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    m <- snapshotModel (siEnv inst)
    -- Key-resolution refusals terminate the digest like every other
    -- error, then report through the single-op hook (reject plus
    -- the abandoned end iff staged bytes die). Mirrors
    -- 'terminateSlot' minus its flush, which would consume the
    -- retention out from under the hook and split the op.
    let refuse code = do
          cancelStdAsyncBinding inst sid JobDigest
          -- Re-snapshot after the cancel (N2): the termination
          -- delta overwrites the session ops, so it must postdate
          -- the cancel exactly like terminateSlot's does.
          mFresh <- snapshotModel (siEnv inst)
          forM_ (lookupSession mFresh sid) $ \st ->
            forM_ (lookupSingle (ssOps st) SlotDigest) $ \_ ->
              publishTermination inst st SlotDigest
          usdtNonTerminalRV inst mFresh sid SlotDigest F_DigestUpdate
            Nothing code
    case resolveHandle m (ExternalHandle (fromIntegral keyH)) of
      Nothing -> refuse (stdRvOf CKR_KEY_HANDLE_INVALID)
      Just ost -> case lookupSession m sid of
        Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
        Just st
          | not (objectVisible st ost) ->
              refuse (stdRvOf CKR_KEY_HANDLE_INVALID)
          | Map.lookup AttrClass (osAttrs ost)
              /= Just (ValULong ckoSecretKey) ->
              refuse (stdRvOf CKR_KEY_INDIGESTIBLE)
          | otherwise -> case keyBytesOf ost of
              Nothing -> refuse ckrGeneralError
              Just mat -> do
                rv <- runCryptoSilent inst
                  (Request Pkcs11_3_2 F_DigestUpdate (Just sid) Nothing mat [])
                when (rv == ckrOk) $ markKeyDigested inst sid
                pure rv

-- | Note that the digest now holds key bytes, which keeps it out of
-- saved operation state.
markKeyDigested :: StdInstance -> SessionId -> IO ()
markKeyDigested inst sid = do
  m <- snapshotModel (siEnv inst)
  forM_ (lookupSession m sid) $ \st ->
    forM_ (lookupSingle (ssOps st) SlotDigest) $ \active -> do
      let marked = setCommon active (setHoldsKey (commonOf active))
      _ <- publishStd inst (StateDelta
        [DeltaSetSessionOps sid (insertOp marked (ssOps st))])
      pure ()

-- | Digest final (size-query and short-buffer recall per the
-- shared dialogue; a query completes the final).
haskokiStdDigestFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdDigestFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDigest
      else withStdAsyncIdle inst sid $
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotDigest F_DigestFinal BS.empty
            "digest" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotDigest F_DigestFinal BS.empty
              "digest" pOut pLen cap

-- ---------------------------------------------------------------------------
-- key generation
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_generate_key" haskokiStdGenerateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
foreign export ccall "haskoki_std_generate_key_pair" haskokiStdGenerateKeyPair
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong

-- | Publish one key-management 'PlanResult': rejections publish
-- their termination and report; Immediate commits publish and
-- their handle outputs decode; anything off-shape fails closed.
publishKeyResult :: StdInstance -> PlanResult -> IO (Either CULong [Word64])
publishKeyResult inst pr = case pr of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (Left (faultRv fault))
      Right () -> case decodeHandles (pcOutputs pc) of
        Nothing -> pure (Left ckrGeneralError)
        Just hs
          | pcCode pc == CKR_OK -> pure (Right hs)
          | otherwise -> pure (Left (stdRvOf (pcCode pc)))
  Execute _ _ -> pure (Left ckrGeneralError)

-- | Publish one key-plan result with full outputs (the
-- key-material path: handles plus IV bytes, which
-- 'decodeHandles' cannot carry).
publishKeyResultFull :: StdInstance -> PlanResult -> IO (Either CULong [NativeOutput])
publishKeyResultFull inst pr = case pr of
  Reject rej -> do
    publishRejection inst rej
    pure (Left (stdRvOf (rejCode rej)))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (Left (faultRv fault))
      Right ()
        | pcCode pc == CKR_OK -> pure (Right (pcOutputs pc))
        | otherwise -> pure (Left (stdRvOf (pcCode pc)))
  Execute _ _ -> pure (Left ckrGeneralError)

-- | Finish key work under the write lock when it makes token objects.
-- The engine work is done by then: a slow key generation does not keep
-- other processes waiting.
withWriteFor :: PendingWork -> StdInstance -> (CULong -> a) -> IO a -> IO a
withWriteFor pw inst refuse
  | pendingWantsToken pw = withWriteLock inst refuse
  | otherwise = id

-- | Execute one key-management plan: denials report their code;
-- effects run through the instance backend with snapshot keys and
-- finish against a fresh snapshot; immediate commits publish.
-- Owner-aware read-only enforcement ('admitPending') refuses
-- token-object creation before any effect runs. Returns the
-- decoded handle outputs, or the CK_RV.
runKeyPlan
  :: StdInstance -> Model -> SessionState -> KeyPlan -> IO (Either CULong [Word64])
runKeyPlan inst m st kp = case kp of
  KeyDenied deny -> pure (Left (stdRvOf (kdCode deny)))
  KeyImmediate pr -> publishKeyResult inst pr
  -- Finisher-incoherent pairs refuse BEFORE any effect
  -- runs (same GENERAL_ERROR class as 'finishWork' internals).
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (Left (stdRvOf CKR_GENERAL_ERROR))
    | Left deny <- admitPending m st pw -> pure (Left (stdRvOf (kdCode deny)))
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    withWriteFor pw inst Left $ do
     m2 <- snapshotModel (siEnv inst)
     case finishWork (envRules (siEnv inst)) m2 st pw res of
      Immediate pc -> publishKeyResult inst (Immediate pc)
      Reject rej -> publishKeyResult inst (Reject rej)
      Execute res' (EffectCrypto fx') -> do
        res2 <- runEffect (siBackend inst) (stdResolver m2) fx'
        m3 <- snapshotModel (siEnv inst)
        case finishEffect (envRules (siEnv inst)) m3 res' (encodeResult res2) of
          Left rej -> publishKeyResult inst (Reject rej)
          Right pc -> publishKeyResult inst (Immediate pc)

-- | Execute one key-management plan with full outputs (the
-- key-material path): the 'runKeyPlan' flow, returning the
-- native outputs instead of decoded handles.
runKeyPlanFull
  :: StdInstance -> Model -> SessionState -> KeyPlan -> IO (Either CULong [NativeOutput])
runKeyPlanFull inst m st kp = case kp of
  KeyDenied deny -> pure (Left (stdRvOf (kdCode deny)))
  KeyImmediate pr -> publishKeyResultFull inst pr
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (Left (stdRvOf CKR_GENERAL_ERROR))
    | Left deny <- admitPending m st pw -> pure (Left (stdRvOf (kdCode deny)))
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    withWriteFor pw inst Left $ do
     m2 <- snapshotModel (siEnv inst)
     case finishWork (envRules (siEnv inst)) m2 st pw res of
      Immediate pc -> publishKeyResultFull inst (Immediate pc)
      Reject rej -> publishKeyResultFull inst (Reject rej)
      Execute res' (EffectCrypto fx') -> do
        res2 <- runEffect (siBackend inst) (stdResolver m2) fx'
        m3 <- snapshotModel (siEnv inst)
        case finishEffect (envRules (siEnv inst)) m3 res' (encodeResult res2) of
          Left rej -> publishKeyResultFull inst (Reject rej)
          Right pc -> publishKeyResultFull inst (Immediate pc)

-- | Publish one key-material result: handles into the ordered
-- slots, IV bytes into the sized buffers (zero-length IVs
-- write nothing), and an invalid primary when the caller
-- passed a handle slot (the trio returns no primary key).
-- Anything off-shape fails closed with zero partial writes
-- past the failing point (slots poke in order; a shape
-- mismatch refuses before any poke).
publishKeyMat :: KeyMatSlots -> [NativeOutput] -> Ptr CULong -> IO CULong
publishKeyMat slots outs phKey =
  case (mapM handleOf handleOuts, ivOf "iv-client", ivOf "iv-server") of
    (Just hs, Just ivC, Just ivS)
      | length hs == length (kmsHandles slots)
      , BS.length ivC == kmsIvCLen slots
      , BS.length ivS == kmsIvSLen slots -> do
          zipWithM_ poke (kmsHandles slots) (map CULong hs)
          pokeIv (kmsIvC slots) ivC
          pokeIv (kmsIvS slots) ivS
          when (phKey /= nullPtr) (poke phKey (CULong 0))
          pure ckrOk
    _ -> pure ckrGeneralError
  where
    handleOuts = [bs | NativeOutput (RegionHandle "key") bs <- outs]
    ivOf name = case [bs | NativeOutput (RegionBytes n _) bs <- outs, n == name] of
      [bs] -> Just bs
      [] -> Just BS.empty
      _ -> Nothing
    handleOf = beWord64
    pokeIv _ iv | BS.null iv = pure ()
    pokeIv ptr iv =
      BSU.unsafeUseAsCString iv $ \src ->
        copyBytes (castPtr ptr) src (BS.length iv)

-- | Resolve a session and run a key-path continuation with its
-- state (unknown handles refuse exactly as planning would).
-- Writability is owner-aware and enforced at the key-plan runner
-- ('admitPending'), which sees the pending objects; wrap creates
-- nothing and is ungated. Transport only, like 'requireSession'.
withSessionState
  :: StdInstance -> CULong -> (SessionState -> IO CULong) -> IO CULong
withSessionState inst (CULong h) k =
  withStdSession inst (CULong h) $ \sid -> do
    m <- snapshotModel (siEnv inst)
    case lookupSession m sid of
      Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
      Just st -> k st

-- | Generate one secret key from a template frame. The
-- pre-master keygens take raw version bytes, PBKD2 takes the
-- native @CK_PKCS5_PBKD2_PARAMS2@ struct (normalized onto
-- @pbkd2-params\/2@ here; unmappable images pass through raw so
-- the recipe refusal is unchanged), and PBE takes the native
-- @CK_PBE_PARAMS@ struct (normalized onto @pbe-params\/1@
-- plus the caller IV slot, written on success only); the
-- planner refuses params on every other keygen.
haskokiStdGenerateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
haskokiStdGenerateKey ctx h (CULong mech) pFrame (CULong frameLen)
    pParams (CULong paramsLen) phKey cEntryMech cEntryRev =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eTmpl <- readCreationFrame pFrame (CULong frameLen)
        eParams <- decodeInputBytes pParams paramsLen
        case (eTmpl, eParams) of
          (Left ferr, _) -> pure (frameErrorRV ferr)
          (_, Left _) -> pure ckrArgsBad
          (Right entries, Right raw) -> do
            let mid = MechanismId (fromIntegral mech)
            (params, mIvSlot) <- case kdfRecipeFor mid of
              Just r | rkPbkd2 r ->
                (, Nothing) . fromMaybe raw <$> normalizePbkd2Params2 pParams paramsLen
              _ | Just r <- pbeRecipeFor mid -> do
                mPbe <- normalizePbeParamsMaybeIv pParams paramsLen
                pure $ case mPbe of
                  -- RC4 makes no IV: pInitVector is ignored.
                  Just (b, slot)
                    | pbeIvLen (pbeKind r) == 0 -> (b, Nothing)
                    | isJust slot -> (b, slot)
                  _ -> (raw, Nothing)
              _ -> pure (raw, Nothing)
            m <- snapshotModel (siEnv inst)
            settings <- liveSettings inst (Just (ssSlot st))
            -- One revision per call, as for pairs: a set that lands
            -- mid-delay cannot smuggle a removed mechanism through.
            if mechanismRefused settings (fromIntegral mech)
              then do
                forM_ (siLive inst) $ \(LiveControl watch _) -> do
                  fr <- mechanismRefusalRow watch (Just (unSlotId (ssSlot st)))
                    (fromIntegral mech) (fromIntegral cEntryMech) (fromIntegral cEntryRev)
                  liveRuleRow inst "C_GenerateKey" (Just (unSlotId (ssSlot st))) 0x70 fr
                usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing
                  (stdRvOf CKR_MECHANISM_INVALID)
              else case mIvSlot of
              Just slot -> do
                eOut <- runKeyPlanFull inst m st
                  (planGenerateKey (envRules (siEnv inst)) m st mid params entries)
                case eOut of
                  Left rv -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
                  Right outs -> do
                    rv <- publishPbeKey slot outs phKey
                    usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
              Nothing -> do
                eHs <- runKeyPlan inst m st
                  (planGenerateKey (envRules (siEnv inst)) m st mid params entries)
                case eHs of
                  Left rv -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing rv
                  Right [oh] -> do
                    poke phKey (CULong oh)
                    usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing ckrOk
                  Right _ -> usdtTerminalKey inst F_GenerateKey mid BS.empty Nothing
                    ckrGeneralError

-- | Publish one PBE keygen result: the handle into the caller
-- slot and the 8 IV bytes into the params-embedded buffer.
-- Anything off-shape fails closed with zero partial writes.
publishPbeKey :: Ptr Word8 -> [NativeOutput] -> Ptr CULong -> IO CULong
publishPbeKey slot outs phKey =
  case (handles, ivs) of
    ([h], [iv]) | BS.length iv == 8 -> do
      poke phKey (CULong h)
      BSU.unsafeUseAsCString iv $ \src ->
        copyBytes (castPtr slot) src 8
      pure ckrOk
    _ -> pure ckrGeneralError
  where
    handles = [w | NativeOutput (RegionHandle "key") bs <- outs, Just w <- [beWord64 bs]]
    ivs = [bs | NativeOutput (RegionBytes n _) bs <- outs, n == "iv"]

-- | Generate a key pair from public/private template frames.
haskokiStdGenerateKeyPair
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> Ptr CULong -> Int64 -> Int64 -> IO CULong
haskokiStdGenerateKeyPair ctx h (CULong mech)
    pPubFrame (CULong pubLen) pPrivFrame (CULong privLen) phPub phPriv cEntryMech cEntryRev =
  withStdCtx ctx $ \inst ->
    if phPub == nullPtr || phPriv == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        ePub <- readCreationFrame pPubFrame (CULong pubLen)
        case ePub of
          Left ferr -> pure (frameErrorRV ferr)
          Right pubT -> do
            ePriv <- readCreationFrame pPrivFrame (CULong privLen)
            case ePriv of
              Left ferr -> pure (frameErrorRV ferr)
              Right privT -> do
                m <- snapshotModel (siEnv inst)
                let mid = MechanismId (fromIntegral mech)
                    plan = planGenerateKeyPair (envRules (siEnv inst)) m st mid pubT privT
                settings <- liveSettings inst (Just (ssSlot st))
                eHs <- case (plan, genAllowance settings mid pubT) of
                  -- One revision per call: the mechanism is re-checked
                  -- against the same settings the allowlist reads, so
                  -- a set that lands mid-delay cannot mix the entry
                  -- mechanisms with the later allowlist.
                  (KeyEffect _ _, _)
                    | mechanismRefused settings (fromIntegral mech) -> do
                        forM_ (siLive inst) $ \(LiveControl watch _) -> do
                          fr <- mechanismRefusalRow watch (Just (unSlotId (ssSlot st)))
                            (fromIntegral mech) (fromIntegral cEntryMech) (fromIntegral cEntryRev)
                          liveRuleRow inst "C_GenerateKeyPair" (Just (unSlotId (ssSlot st))) 0x70 fr
                        pure (Left (stdRvOf CKR_MECHANISM_INVALID))
                  -- The planner's denial wins: a malformed template
                  -- keeps its error, and only a clean plan meets the
                  -- allowlist, before either object is made.
                  (KeyEffect _ _, Just code) -> pure (Left (stdRvOf code))
                  _ -> runKeyPlan inst m st plan
                case eHs of
                  Left rv ->
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty Nothing rv
                  Right [ohPub, ohPriv] -> do
                    poke phPub (CULong ohPub)
                    poke phPriv (CULong ohPriv)
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty
                      (Just (ExternalHandle (fromIntegral ohPriv))) ckrOk
                  Right _ ->
                    usdtTerminalKey inst F_GenerateKeyPair mid BS.empty Nothing
                      ckrGeneralError

-- | Fixed output width for the async-eligible sign rows (#123):
-- plain CKM_SHA256_HMAC signs 32 bytes; CKM_SHA256_RSA_PKCS signs
-- the modulus width off the slot's key. Anything else (GENERAL
-- tags, other mechanisms, non-empty parameters, unresolvable keys)
-- stays synchronous.
signAsyncOutLen :: Model -> SessionId -> MechanismId -> ByteString -> Maybe Word64
signAsyncOutLen m sid mech params
  | mech == MechanismId ckm_SHA256_HMAC, BS.null params = Just 32
  | mech == MechanismId ckm_SHA256_RSA_PKCS, BS.null params = rsaWidth
  | otherwise = Nothing
  where
    rsaWidth = do
      st <- lookupSession m sid
      active <- lookupSingle (ssOps st) SlotSign
      oid <- commonKey (commonOf active)
      ost <- Map.lookup oid (mObjects m)
      width <- rsaSignWidth ost
      case width of
        n | n > 0 -> Just (fromIntegral n)
        _ -> Nothing

-- | The RSA signature width behind a key object: the DER modulus
-- first, else the raw stamped modulus attribute WITHOUT zero
-- stripping. An overstated gate only keeps the call synchronous;
-- an understated one would submit a job the delivery sizing could
-- never satisfy, so this errs long where 'recoverModulusWidth'
-- errs short.
rsaSignWidth :: ObjectState -> Maybe Int
rsaSignWidth ost = case keyBytesOf ost of
  Just der -> case parseRsaPublic der of
    Just (n, _) -> Just (BS.length n)
    Nothing -> case parseRsaPrivate der of
      Just crt -> Just (BS.length (crtN crt))
      Nothing -> fromAttr
  Nothing -> fromAttr
  where
    fromAttr = case Map.lookup AttrModulus (osAttrs ost) of
      Just (ValBytes n) ->
        if BS.null n then Nothing else Just (BS.length n)
      _ -> Nothing

-- | Only a fresh fixed-width FxSign execution with adequate caller storage
-- can become pending. Planner refusals, staged recalls, queries, finals,
-- other mechanisms, short buffers and ordinary sessions all use the
-- existing synchronous publication/encoding dialogue.
runStdSignBuffered
  :: StdInstance -> SessionId -> ByteString -> Ptr Word8 -> Ptr CULong
  -> Word64 -> IO CULong
runStdSignBuffered inst sid input pSig pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 F_Sign (Just sid) Nothing input
        [RegionBytes "sign" (IntentBuffer cap)]
      planned = planCall (envRules (siEnv inst)) m req
      mArgMech = case planned of
        Execute _ (EffectCrypto (FxSign mech _ _ _)) -> Just mech
        _ -> Nothing
      synchronous = do
        epc <- runCryptoPlanOn inst m planned
        case epc of
          Left rv
            | rv == ckrBufferTooSmall -> do
                mPost <- snapshotModel (siEnv inst)
                when (usdtSlotStaged mPost sid SlotSign) $
                  usdtRetainFor inst mPost sid SlotSign F_Sign
                reportShortLength inst sid SlotSign pLen
            | otherwise -> usdtTerminalRV inst m sid SlotSign F_Sign
                ModeSync PathReject mArgMech rv
          Right pc -> do
            rv <- encodeCryptoCommit inst sid SlotSign F_Sign m
              EncodeTerminal mArgMech pSig pLen cap pc
            when (rv == ckrOk && isOtpSignOp m sid) $
              rebaseOtpPointers pSig
            pure rv
  case planned of
    Execute _ (EffectCrypto (FxSign mech _ params _))
      | Just need <- signAsyncOutLen m sid mech params
      , cap >= need -> do
          enabled <- isAsyncSession (siAsyncTable inst) sid
          if not enabled then synchronous else do
            views <- readIORef (siAsyncViews inst)
            case Map.lookup sid views of
              Nothing -> pure ckrGeneralError
              Just view -> do
                c <- deRefStablePtr view
                live <- readIORef (acLive c)
                if not (Set.null live)
                  then pure (stdRvOf CKR_OPERATION_ACTIVE)
                  else startStdJob inst sid view JobSign input pSig (min cap maxOutputBytes)
    _ -> synchronous

-- ---------------------------------------------------------------------------
-- sign/verify
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_sign_init" haskokiStdSignInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_sign" haskokiStdSign
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_sign_update" haskokiStdSignUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_sign_final" haskokiStdSignFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_verify_init" haskokiStdVerifyInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_verify" haskokiStdVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong
foreign export ccall "haskoki_std_verify_update" haskokiStdVerifyUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_verify_final" haskokiStdVerifyFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong

-- | Shared keyed init: the key handle rides the decoded request
-- with the operation's own permit; the planner resolves
-- visibility, permits and auth.
runKeyedInit
  :: StdInstance -> SessionId -> InitFunction -> MechanismId
  -> ByteString -> Word64 -> IO CULong
runKeyedInit inst sid ifunc mid params key =
  -- Decoded init arguments straight to the planner (the
  -- permit derives from the same init tag - never supplied twice).
  let dreq = DRInit sid ifunc (Just (ExternalHandle (fromIntegral key)))
        mid [initOperation ifunc] False params
  in runCryptoSilentDecoded inst dreq

-- | Shared keyed-init intake: copy the parameter block, normalize
-- caller-native mechanism structs into the recipe canonical codecs
-- ('normalizeMechParams'), and plan.
runKeyedInitParams
  :: StdInstance -> SessionId -> InitFunction -> CULong
  -> Ptr Word8 -> CULong -> CULong -> IO CULong
runKeyedInitParams inst sid ifunc (CULong mech) pParams (CULong paramsLen) (CULong key) = do
  eParams <- decodeInputBytes pParams paramsLen
  case eParams of
    Left _ -> pure ckrArgsBad
    Right raw -> do
      let mid = MechanismId (fromIntegral mech)
      params <- normalizeMechParams mid pParams paramsLen raw
      runKeyedInit inst sid ifunc mid params key

-- | Initialize a sign operation over one key.
haskokiStdSignInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdSignInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    withStdAsyncIdle inst sid $
      runKeyedInitParams inst sid InitSign mech pParams paramsLen key

-- | Sign one-shot (size-query and short-buffer recall per the
-- shared dialogue; fresh full-buffer HMAC/RSA calls go pending on
-- async sessions via 'runStdSignBuffered').
haskokiStdSign
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdSign ctx h pData (CULong dataLen) pSig pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotSign
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left err -> refuseDecodeTerminate inst sid SlotSign CKR_DATA_LEN_RANGE err
          Right input -> withStdAsyncIdle inst sid $
            if pSig == nullPtr then runCryptoQuery inst sid SlotSign F_Sign
                input "sign" pLen
            else do
                CULong cap <- peek pLen
                runStdSignBuffered inst sid input pSig pLen cap

-- | Sign multipart update.
haskokiStdSignUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdSignUpdate ctx h pData (CULong dataLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eInput <- decodeInputBytes pData dataLen
    case eInput of
      Left err -> refuseDecodeTerminate inst sid SlotSign CKR_DATA_LEN_RANGE err
      Right input -> withStdAsyncIdle inst sid $ do
        let req = Request Pkcs11_3_2 F_SignUpdate (Just sid) Nothing input []
        runCryptoSilent inst req

-- | Sign final (size-query and short-buffer recall per the shared
-- dialogue).
haskokiStdSignFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdSignFinal ctx h pSig pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotSign
      else withStdAsyncIdle inst sid $
        if pSig == nullPtr
          then runCryptoQuery inst sid SlotSign F_SignFinal BS.empty
            "sign" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotSign F_SignFinal BS.empty
              "sign" pSig pLen cap

-- | Initialize a verify operation over one key.
haskokiStdVerifyInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdVerifyInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runKeyedInitParams inst sid InitVerify mech pParams paramsLen key

-- | Verify one-shot: data plus the candidate signature frame one
-- input; the verdict is the code (verdicts carry no bytes).
haskokiStdVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> CULong -> IO CULong
haskokiStdVerify ctx h pData (CULong dataLen) pSig (CULong sigLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eData <- decodeInputBytes pData dataLen
    case eData of
      Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_DATA_LEN_RANGE err
      Right dat -> do
        eSig <- decodeInputBytes pSig sigLen
        case eSig of
          Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_SIGNATURE_LEN_RANGE err
          Right sig -> do
            let req = Request Pkcs11_3_2 F_Verify (Just sid) Nothing
                  (encodeVerifyInput dat sig)
                  [RegionBytes "verify" (IntentBuffer 0)]
            runCryptoSilent inst req

-- | Verify multipart update.
haskokiStdVerifyUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdVerifyUpdate ctx h pData (CULong dataLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eInput <- decodeInputBytes pData dataLen
    case eInput of
      Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_DATA_LEN_RANGE err
      Right input -> do
        let req = Request Pkcs11_3_2 F_VerifyUpdate (Just sid) Nothing input []
        runCryptoSilent inst req

-- | Verify final: the candidate signature is the whole input; the
-- verdict is the code.
haskokiStdVerifyFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdVerifyFinal ctx h pSig (CULong sigLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eSig <- decodeInputBytes pSig sigLen
    case eSig of
      Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_SIGNATURE_LEN_RANGE err
      Right sig -> do
        let req = Request Pkcs11_3_2 F_VerifyFinal (Just sid) Nothing sig
              [RegionBytes "verify" (IntentBuffer 0)]
        runCryptoSilent inst req

-- ---------------------------------------------------------------------------
-- verify with the signature given at init (3.2 table)
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_verify_signature_init" haskokiStdVerifySignatureInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_verify_signature" haskokiStdVerifySignature
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_verify_signature_update" haskokiStdVerifySignatureUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
foreign export ccall "haskoki_std_verify_signature_final" haskokiStdVerifySignatureFinal
  :: StablePtr StdInstance -> CULong -> IO CULong

-- | Initialize a verify operation over one key and one signature.
haskokiStdVerifySignatureInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> IO CULong
haskokiStdVerifySignatureInit ctx h (CULong mech) pParams (CULong paramsLen)
    (CULong key) pSig (CULong sigLen) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eParams <- decodeInputBytes pParams paramsLen
    eSig <- decodeInputBytes pSig sigLen
    case (eParams, eSig) of
      (Right raw, Right sig) -> do
        let mid = MechanismId (fromIntegral mech)
        params <- normalizeMechParams mid pParams paramsLen raw
        runCryptoSilentDecoded inst (DRInitVerifySignature sid
          (Just (ExternalHandle (fromIntegral key))) mid
          [initOperation InitVerify] False params sig)
      _ -> pure ckrArgsBad

-- | Verify one-shot against the signature given at init.
haskokiStdVerifySignature
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdVerifySignature ctx h pData dataLen =
  verifySignatureData ctx h pData dataLen F_VerifySignature
    [RegionBytes "verify" (IntentBuffer 0)]

-- | Feed one part to the operation that has its signature.
haskokiStdVerifySignatureUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdVerifySignatureUpdate ctx h pData dataLen =
  verifySignatureData ctx h pData dataLen F_VerifySignatureUpdate []

-- | Check the parts against the signature given at init.
haskokiStdVerifySignatureFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdVerifySignatureFinal ctx h =
  verifySignatureData ctx h nullPtr 0 F_VerifySignatureFinal
    [RegionBytes "verify" (IntentBuffer 0)]

verifySignatureData
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> FunctionId
  -> [OutputRegion] -> IO CULong
verifySignatureData ctx h pData (CULong dataLen) func regions =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    eInput <- decodeInputBytes pData dataLen
    case eInput of
      Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_DATA_LEN_RANGE err
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 func (Just sid) Nothing input regions)

-- ---------------------------------------------------------------------------
-- sign/verify recovery
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_sign_recover_init" haskokiStdSignRecoverInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_sign_recover" haskokiStdSignRecover
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_verify_recover_init" haskokiStdVerifyRecoverInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_verify_recover" haskokiStdVerifyRecover
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong

-- | The RSA modulus byte width behind a key object, if it carries
-- RSA material: the DER parses first, the stamped modulus
-- attribute covers the rest. (The key-management width helper is
-- not exported; this mirrors its derivation.)
recoverModulusWidth :: ObjectState -> Maybe Int
recoverModulusWidth ost = case keyBytesOf ost of
  Just der -> case parseRsaPublic der of
    Just (n, _) -> Just (BS.length n)
    Nothing -> case parseRsaPrivate der of
      Just crt -> Just (BS.length (crtN crt))
      Nothing -> fromAttr
  Nothing -> fromAttr
  where
    fromAttr = case Map.lookup AttrModulus (osAttrs ost) of
      Just (ValBytes n) ->
        let stripped = BS.dropWhile (== 0) n
        in if BS.null stripped then Nothing else Just (BS.length stripped)
      _ -> Nothing

-- | Whether the registry serves a recovery route for the
-- mechanism. The FFI consults the same registry the planner
-- validates against, so the two never disagree.
recoverRouteServed :: Registry -> MechanismId -> Operation -> Bool
recoverRouteServed reg mid op = case lookupBehavior reg mid of
  Nothing -> False
  Just d -> op `elem` map routeOperation (descRoutes d)

-- | Shared recovery init: fix the modulus-width shape off the key
-- object, then plan decoded. Unknown or invisible handles refuse
-- exactly as the planner would; a served route over a key
-- without RSA material is a key-type refusal (the reviewed key
-- matrix carries no recover rows, so the planner cannot name
-- it - the FFI names it here instead, reading the same
-- registry). Anything else plans, and the planner owns every
-- remaining verdict (mechanism, params, usage, auth).
runRecoverInit
  :: StdInstance -> SessionId -> InitFunction -> MechanismId
  -> ByteString -> Word64 -> IO CULong
runRecoverInit inst sid ifunc mid params key = do
  m <- snapshotModel (siEnv inst)
  let h = ExternalHandle (fromIntegral key)
      op = initOperation ifunc
  case resolveHandle m h of
    Nothing -> pure (stdRvOf CKR_KEY_HANDLE_INVALID)
    Just ost -> case lookupSession m sid of
      Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
      Just st
        | not (objectVisible st ost) ->
            pure (stdRvOf CKR_KEY_HANDLE_INVALID)
        | otherwise -> case recoverModulusWidth ost of
            Nothing
              | recoverRouteServed (rulesRegistry (envRules (siEnv inst))) mid op ->
                  pure (stdRvOf CKR_KEY_TYPE_INCONSISTENT)
              | otherwise ->
                  -- No route and no width: the planner refuses on
                  -- mechanism grounds before ever reading the
                  -- placeholder shape.
                  let dreq = DRInitRecover sid ifunc (Just h) mid [op]
                        False params (RecoverSpec 1 1)
                  in runCryptoSilentDecoded inst dreq
            Just k ->
              let dreq = DRInitRecover sid ifunc (Just h) mid [op]
                    False params (RecoverSpec k k)
              in runCryptoSilentDecoded inst dreq

-- | Shared recovery-init intake: copy the parameter block,
-- normalize caller-native mechanism structs into the recipe
-- canonical codecs ('normalizeMechParams'), and plan.
runRecoverInitParams
  :: StdInstance -> SessionId -> InitFunction -> CULong
  -> Ptr Word8 -> CULong -> CULong -> IO CULong
runRecoverInitParams inst sid ifunc (CULong mech) pParams (CULong paramsLen) (CULong key) = do
  eParams <- decodeInputBytes pParams paramsLen
  case eParams of
    Left _ -> pure ckrArgsBad
    Right raw -> do
      let mid = MechanismId (fromIntegral mech)
      params <- normalizeMechParams mid pParams paramsLen raw
      runRecoverInit inst sid ifunc mid params key

-- | Initialize a sign-recover operation over one key.
haskokiStdSignRecoverInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdSignRecoverInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runRecoverInitParams inst sid InitSignRecover mech pParams paramsLen key

-- | Sign-recover one-shot (size-query and short-buffer recall per
-- the shared dialogue).
haskokiStdSignRecover
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdSignRecover ctx h pData (CULong dataLen) pSig pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotSign
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left err -> refuseDecodeTerminate inst sid SlotSign CKR_DATA_LEN_RANGE err
          Right input
            | pSig == nullPtr -> runCryptoQuery inst sid SlotSign F_SignRecover
                input "sign-recover" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotSign F_SignRecover input "sign-recover"
                  pSig pLen cap

-- | Initialize a verify-recover operation over one key.
haskokiStdVerifyRecoverInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdVerifyRecoverInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runRecoverInitParams inst sid InitVerifyRecover mech pParams paramsLen key

-- | Verify-recover one-shot (size-query and short-buffer recall
-- per the shared dialogue): the candidate block is the whole
-- input, the recovered bytes are the output.
haskokiStdVerifyRecover
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdVerifyRecover ctx h pBlock (CULong blockLen) pData pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotVerify
      else do
        eInput <- decodeInputBytes pBlock blockLen
        case eInput of
          Left err -> refuseDecodeTerminate inst sid SlotVerify CKR_SIGNATURE_LEN_RANGE err
          Right input
            | pData == nullPtr -> runCryptoQuery inst sid SlotVerify F_VerifyRecover
                input "verify-recover" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotVerify F_VerifyRecover input "verify-recover"
                  pData pLen cap

-- ---------------------------------------------------------------------------
-- message operations
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_message_encrypt_init" haskokiStdMessageEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageEncryptInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageEncryptInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgEncrypt mech p (fromIntegral pn)
    case frame of
      Left MsgInitBare -> pure (stdRvOf CKR_MECHANISM_INVALID)
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageEncryptInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_encrypt" haskokiStdMessageEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageEncrypt :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageEncrypt ctx h p pn a an d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageOneShot inst sid MsgEncrypt F_EncryptMessage p pn a an d dn out len

foreign export ccall "haskoki_std_message_encrypt_begin" haskokiStdMessageEncryptBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageEncryptBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageEncryptBegin ctx h p pn a an =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageBegin inst sid MsgEncrypt F_EncryptMessageBegin p pn a an

foreign export ccall "haskoki_std_message_encrypt_next" haskokiStdMessageEncryptNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageEncryptNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageEncryptNext ctx h p pn d dn out len end =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageNext inst sid MsgEncrypt F_EncryptMessageNext p pn d dn out len end

foreign export ccall "haskoki_std_message_encrypt_final" haskokiStdMessageEncryptFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageEncryptFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageEncryptFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageEncryptFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_decrypt_init" haskokiStdMessageDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageDecryptInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageDecryptInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgDecrypt mech p (fromIntegral pn)
    case frame of
      Left MsgInitBare -> pure (stdRvOf CKR_MECHANISM_INVALID)
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageDecryptInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_decrypt" haskokiStdMessageDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageDecrypt :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageDecrypt ctx h p pn a an d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageOneShot inst sid MsgDecrypt F_DecryptMessage p pn a an d dn out len

foreign export ccall "haskoki_std_message_decrypt_begin" haskokiStdMessageDecryptBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageDecryptBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageDecryptBegin ctx h p pn a an =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageBegin inst sid MsgDecrypt F_DecryptMessageBegin p pn a an

foreign export ccall "haskoki_std_message_decrypt_next" haskokiStdMessageDecryptNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageDecryptNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> CULong -> IO CULong
haskokiStdMessageDecryptNext ctx h p pn d dn out len end =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    messageNext inst sid MsgDecrypt F_DecryptMessageNext p pn d dn out len end

foreign export ccall "haskoki_std_message_decrypt_final" haskokiStdMessageDecryptFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageDecryptFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageDecryptFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageDecryptFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_sign_init" haskokiStdMessageSignInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageSignInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageSignInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgSign mech p (fromIntegral pn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageSignInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_sign" haskokiStdMessageSign
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSign :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSign ctx h p pn d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageSignFrame p (fromIntegral pn) d (fromIntegral dn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> messageBytes inst sid MsgSign F_SignMessage input out len EncodeTerminal

foreign export ccall "haskoki_std_message_sign_begin" haskokiStdMessageSignBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageSignBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageSignBegin ctx h p pn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageBeginFrame MsgSign p (fromIntegral pn) nullPtr 0
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_SignMessageBegin (Just sid) Nothing input [])

foreign export ccall "haskoki_std_message_sign_next" haskokiStdMessageSignNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSignNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdMessageSignNext ctx h p pn d dn out len =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    -- Over-bound inputs abort through 'abortRefusedMessage' in
    -- decode order instead of leaving the message open (#119
    -- follow-up).
    if pn > fromIntegral maxInputBytes then abortRefusedMessage OversizeParams inst sid MsgSign
    else if dn > fromIntegral maxInputBytes then abortRefusedMessage OversizePart inst sid MsgSign
    else do
      frame <- decodeMessageSignNextFrame p (fromIntegral pn) d (fromIntegral dn) (len /= nullPtr)
      case frame of
        Left _ -> abortRefusedMessage MalformedNext inst sid MsgSign
        Right input
          | len == nullPtr -> runCryptoSilent inst
              (Request Pkcs11_3_2 F_SignMessageNext (Just sid) Nothing input
                [RegionBytes "message-sign" (IntentBuffer 0)])
          | otherwise -> messageBytes inst sid MsgSign F_SignMessageNext input out len EncodeTerminal

foreign export ccall "haskoki_std_message_sign_final" haskokiStdMessageSignFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageSignFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageSignFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageSignFinal (Just sid) Nothing BS.empty [])

foreign export ccall "haskoki_std_message_verify_init" haskokiStdMessageVerifyInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageVerifyInit :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong -> IO CULong
haskokiStdMessageVerifyInit ctx h mech p pn key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageInitFrame MsgVerify mech p (fromIntegral pn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_MessageVerifyInit (Just sid)
          (Just (ExternalHandle (fromIntegral key))) input [])

foreign export ccall "haskoki_std_message_verify" haskokiStdMessageVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerify :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerify ctx h p pn d dn out wn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageVerifyFrame p (fromIntegral pn) d (fromIntegral dn) out (fromIntegral wn)
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst (Request Pkcs11_3_2 F_VerifyMessage (Just sid) Nothing input [RegionBytes "message-verify" (IntentBuffer 0)])

foreign export ccall "haskoki_std_message_verify_begin" haskokiStdMessageVerifyBegin
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyBegin :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyBegin ctx h p pn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    frame <- decodeMessageBeginFrame MsgVerify p (fromIntegral pn) nullPtr 0
    case frame of
      Left _ -> pure ckrArgsBad
      Right input -> runCryptoSilent inst
        (Request Pkcs11_3_2 F_VerifyMessageBegin (Just sid) Nothing input [])

foreign export ccall "haskoki_std_message_verify_next" haskokiStdMessageVerifyNext
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyNext :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdMessageVerifyNext ctx h p pn d dn out wn =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    -- Over-bound inputs abort through 'abortRefusedMessage' in
    -- decode order instead of leaving the message open (#119
    -- follow-up).
    if pn > fromIntegral maxInputBytes then abortRefusedMessage OversizeParams inst sid MsgVerify
    else if dn > fromIntegral maxInputBytes then abortRefusedMessage OversizePart inst sid MsgVerify
    else if wn > fromIntegral maxInputBytes then abortRefusedMessage OversizeWitness inst sid MsgVerify
    else do
      frame <- decodeMessageVerifyNextFrame p (fromIntegral pn) d (fromIntegral dn) out (fromIntegral wn)
      case frame of
        Left _ -> abortRefusedMessage MalformedNext inst sid MsgVerify
        -- A part carrying the candidate signature is the final part:
        -- its verdict reports terminally, like a classic final.
        Right input -> runCryptoSilentVerifyNext inst
          (Request Pkcs11_3_2 F_VerifyMessageNext (Just sid) Nothing input
            [RegionBytes "message-verify" (IntentBuffer 0)])
          (out /= nullPtr)

foreign export ccall "haskoki_std_message_verify_final" haskokiStdMessageVerifyFinal
  :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageVerifyFinal :: StablePtr StdInstance -> CULong -> IO CULong
haskokiStdMessageVerifyFinal ctx h =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid -> do
    runCryptoSilent inst
      (Request Pkcs11_3_2 F_MessageVerifyFinal (Just sid) Nothing BS.empty [])

-- ---------------------------------------------------------------------------
-- encrypt/decrypt
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_encrypt_init" haskokiStdEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_encrypt" haskokiStdEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_encrypt_update" haskokiStdEncryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_encrypt_final" haskokiStdEncryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_init" haskokiStdDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
foreign export ccall "haskoki_std_decrypt" haskokiStdDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_update" haskokiStdDecryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decrypt_final" haskokiStdDecryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong

-- | Cipher-update dialogue: stream the releasable prefix, or buffer
-- when nothing releases (zero bytes out). A short buffer refuses
-- with the re-derived streamable length; the planner changed no
-- state, so the caller repeats the same part with room.
runCryptoUpdateBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runCryptoUpdateBuffered inst sid kind func input regionName pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName (IntentBuffer cap)]
  epc <- runCryptoPlan inst m req
  case epc of
    Left rv
      | rv == ckrBufferTooSmall -> reportUpdateShortLength inst sid kind input pLen
      | otherwise -> usdtNonTerminalRV inst m sid kind func Nothing rv
    Right pc
      | pcCode pc == CKR_OK && null (pcOutputs pc) -> do
          _ <- encodeLength pLen 0
          pure ckrOk
      | otherwise ->
          encodeCryptoCommit inst sid kind func m EncodeUpdate Nothing
            pOut pLen cap pc

-- | Report an update short-buffer length: re-derive the planner's
-- own split from the live slot (the SMALL rejection changed no
-- state, so the slot still holds the pre-call buffer).
reportUpdateShortLength
  :: StdInstance -> SessionId -> SlotKind -> ByteString -> Ptr CULong -> IO CULong
reportUpdateShortLength inst sid kind part pLen = do
  m <- snapshotModel (siEnv inst)
  case updateLength m sid kind part of
    Just n -> encodeLength pLen (fromIntegral n) >> pure ckrBufferTooSmall
    Nothing -> pure ckrGeneralError

-- | What an update with this part gives out from the live slot.
updateLength :: Model -> SessionId -> SlotKind -> ByteString -> Maybe Int
updateLength m sid kind part = do
  st <- lookupSession m sid
  (dir, sc, spec) <- lookupSingle (ssOps st) kind >>= activeCipher
  pure (cipherUpdateLength sc spec dir (BS.length part))

-- | Update size-query dialogue: dry-run the planner and report the
-- streamable length WITHOUT committing or executing anything (no
-- append, no gate spend, no crypto). Rejections (missing slot,
-- bound violation) publish and report exactly as the real call.
runCryptoUpdateQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> ByteString -> String
  -> Ptr CULong -> IO CULong
runCryptoUpdateQuery inst sid kind func input regionName pLen = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input
        [RegionBytes regionName IntentNull]
  case planCall (envRules (siEnv inst)) m req of
    Reject rej -> do
      publishRejection inst rej
      usdtNonTerminalRV inst m sid kind func Nothing (stdRvOf (rejCode rej))
    Immediate _ -> do
      _ <- encodeLength pLen 0
      pure ckrOk
    Execute _ (EffectCrypto _) -> case updateLength m sid kind input of
      Just n -> encodeLength pLen (fromIntegral n) >> pure ckrOk
      Nothing -> pure ckrGeneralError

-- | Initialize an encrypt operation over one key.
haskokiStdEncryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdEncryptInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runKeyedInitParams inst sid InitEncrypt mech pParams paramsLen key

-- | Encrypt one-shot (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdEncrypt ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotEncrypt
          Right input
            | pOut == nullPtr -> runCryptoQuery inst sid SlotEncrypt F_Encrypt
                input "encrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotEncrypt F_Encrypt input "encrypt"
                  pOut pLen cap

-- | Encrypt multipart update (streams releasable blocks; retains
-- the suffix; short buffers refuse without consuming).
haskokiStdEncryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdEncryptUpdate ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotEncrypt
          Right input
            | pOut == nullPtr -> runCryptoUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate input "encrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate
                  input "encrypt" pOut pLen cap

-- | Encrypt final (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdEncryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdEncryptFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotEncrypt
      else
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotEncrypt F_EncryptFinal BS.empty
            "encrypt" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotEncrypt F_EncryptFinal BS.empty
              "encrypt" pOut pLen cap

-- | Initialize a decrypt operation over one key.
haskokiStdDecryptInit
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> IO CULong
haskokiStdDecryptInit ctx h mech pParams paramsLen key =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    runKeyedInitParams inst sid InitDecrypt mech pParams paramsLen key

-- | Decrypt one-shot (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdDecrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDecrypt ctx h pData (CULong dataLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else do
        eInput <- decodeInputBytes pData dataLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDecrypt
          Right input
            | pOut == nullPtr -> runCryptoQuery inst sid SlotDecrypt F_Decrypt
                input "decrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoBuffered inst sid SlotDecrypt F_Decrypt input "decrypt"
                  pOut pLen cap

-- | Decrypt multipart update (streams releasable blocks; retains
-- the suffix; short buffers refuse without consuming).
haskokiStdDecryptUpdate
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDecryptUpdate ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left _ -> refuseArgsTerminate inst sid SlotDecrypt
          Right input
            | pOut == nullPtr -> runCryptoUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate input "decrypt" pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runCryptoUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate
                  input "decrypt" pOut pLen cap

-- | Decrypt final (size-query and short-buffer recall per the
-- shared dialogue).
haskokiStdDecryptFinal
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdDecryptFinal ctx h pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseArgsTerminate inst sid SlotDecrypt
      else
        if pOut == nullPtr
          then runCryptoQuery inst sid SlotDecrypt F_DecryptFinal BS.empty
            "decrypt" pLen
          else do
            CULong cap <- peek pLen
            runCryptoBuffered inst sid SlotDecrypt F_DecryptFinal BS.empty
              "decrypt" pOut pLen cap

-- ---------------------------------------------------------------------------
-- dual updates
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_dual_digest_encrypt" haskokiStdDualDigestEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_decrypt_digest" haskokiStdDualDecryptDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_sign_encrypt" haskokiStdDualSignEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_dual_decrypt_verify" haskokiStdDualDecryptVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong

-- | Refuse a dual data call with ARGS_BAD after terminating both
-- sides (a malformed dual call ends the joint step on both slots).
-- Staged bytes dying on either side get their abandoned end from
-- 'terminateSlot' itself, which flushes.
refuseDualArgsTerminate :: StdInstance -> SessionId -> SlotKind -> SlotKind -> IO CULong
refuseDualArgsTerminate inst sid ka kb =
  terminateSlot inst sid ka >> terminateSlot inst sid kb >> pure ckrArgsBad

-- | 'refuseDualArgsTerminate' with the decoded-input code: both
-- sides still terminate, but an overlong input reports the length
-- code that names it.
refuseDualDecodeTerminate
  :: StdInstance -> SessionId -> SlotKind -> SlotKind -> ReturnCode -> DecodeError
  -> IO CULong
refuseDualDecodeTerminate inst sid ka kb tooLarge err =
  terminateSlot inst sid ka >> terminateSlot inst sid kb
    >> pure (stdRvOf (decodeFailureRv tooLarge err))

-- | The cipher output bytes of an update commit: exactly the one
-- byte region updates emit (nothing buffered yields no regions).
-- Anything else is an internal mismatch the caller reports loudly.
dualCipherBytes :: [NativeOutput] -> Maybe ByteString
dualCipherBytes [] = Just BS.empty
dualCipherBytes [NativeOutput (RegionBytes _ _) bs] = Just bs
dualCipherBytes _ = Nothing

-- | Run the digest/sign/verify side of a dual update over its input
-- (the caller's part for encrypt direction, the cipher output for
-- decrypt direction). Silent dialogue: the side produces no bytes.
runDualPeer :: StdInstance -> SessionId -> FunctionId -> ByteString -> IO CULong
runDualPeer inst sid func input = do
  m <- snapshotModel (siEnv inst)
  let req = Request Pkcs11_3_2 func (Just sid) Nothing input []
  epc <- runCryptoPlan inst m req
  encodeSilent epc

-- | Whether a decrypt-dual update may link its cipher slot to
-- its peer slot: the link continues (a previous combined update
-- linked THIS pair - the kind must match, so a decrypt-verify
-- flow never continues onto a digest peer), or both slots are
-- byte-fresh (a new combined flow). Checked BEFORE the cipher
-- plan runs (the plan drops the link); the set lands after cipher
-- success, before the peer runs. A broken link (separate cipher
-- activity cleared it while the peer holds combined bytes) never
-- re-forms, so the peer's stream-vs-buffer accumulation choice
-- can never flip mid-flow (the decrypt final itself feeds
-- nothing per section 5.17.2/section 5.17.4).
dualLinkAuth :: SessionOps -> SlotKind -> SlotKind -> Bool
dualLinkAuth ops cKind dKind =
  case (lookupSingle ops cKind, lookupSingle ops dKind) of
    (Just cActive, Just dActive) ->
      dualLinkOf (commonOf cActive) == Just dKind
        || (slotLinkFresh (commonOf cActive) && slotLinkFresh (commonOf dActive))
    _ -> False

-- | Establish the decrypt-dual peer link on the cipher slot. Runs
-- after cipher success and before the peer, so the peer planner
-- observes the link. A failed publication terminates both sides
-- and reports failure: running the peer unlinked would
-- desynchronize the pair (the cipher side proceeds as if the
-- peer buffered this part).
establishDualLink :: StdInstance -> SessionId -> SlotKind -> SlotKind -> IO Bool
establishDualLink inst sid cKind dKind = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure False
    Just st -> case lookupSingle (ssOps st) cKind of
      Nothing -> pure False
      Just cActive -> do
        let ops' = insertOp
              (setCommon cActive (setDualLink (Just dKind) (commonOf cActive)))
              (ssOps st)
        pr <- publishStd inst (StateDelta [DeltaSetSessionOps sid ops'])
        case pr of
          Left _ -> do
            terminateSlot inst sid cKind
            terminateSlot inst sid dKind
            pure False
          Right () -> pure True

-- | Run the peer side of a linked decrypt-dual update: establish
-- the peer link first (the cipher plan dropped it), then run the
-- peer over its input.
runLinkedPeer
  :: StdInstance -> SessionId -> SlotKind -> SlotKind -> FunctionId
  -> ByteString -> IO CULong
runLinkedPeer inst sid cKind dKind dFunc bytes = do
  ok <- establishDualLink inst sid cKind dKind
  if ok then runDualPeer inst sid dFunc bytes
        else pure ckrGeneralError

-- | Whether the peer side of a dual update may take input: the
-- peer slot must hold a classic multipart operation and be
-- unstaged. A message-only (or otherwise foreign) occupant is
-- not a classic peer, a concluded (staged) peer is not
-- update-eligible, and the external-mu row is never a peer (it
-- buffers: a joint update could advance the cipher and then
-- refuse on the digest buffer bound); refusing here keeps the
-- joint call atomic -- the cipher side never advances ahead of
-- a peer refusal. Checked BEFORE either dialogue touches
-- cipher state.
dualPeerEligible :: SessionOps -> SlotKind -> Bool
dualPeerEligible ops dKind = case lookupSingle ops dKind of
  Just dActive ->
    isNothing (stagedOf (commonOf dActive)) && peerClassic dKind dActive
  Nothing -> False
  where
    peerClassic SlotDigest a =
      isJust (activeDigest a) && isNothing (muRecipeFor (commonMech (commonOf a)))
    peerClassic SlotSign a = isJust (activeSign a)
    peerClassic SlotVerify a = isJust (activeVerify a)
    peerClassic _ _ = False

-- | Whether the cipher side of a dual update may run: the
-- cipher slot must hold a classic cipher operation (its
-- direction is fixed by the slot). A message-only occupant
-- refuses like a missing cipher -- OPERATION_NOT_INITIALIZED
-- with no state change -- instead of running the cipher plan
-- into its foreign-operation denial. Checked BEFORE either
-- dialogue runs, together with 'dualPeerEligible'.
dualCipherEligible :: SessionOps -> SlotKind -> Bool
dualCipherEligible ops cKind = case lookupSingle ops cKind of
  Just cActive -> isJust (activeCipher cActive)
  Nothing -> False

-- | Whether a dual update may run on this slot pair: both
-- sides must hold classic multipart operations (and the peer
-- must be unstaged). Checked BEFORE either dialogue runs, so
-- a foreign occupant refuses exactly like a missing
-- operation.
dualPairEligible :: SessionOps -> SlotKind -> SlotKind -> Bool
dualPairEligible ops cKind dKind =
  dualCipherEligible ops cKind && dualPeerEligible ops dKind

-- | Dual-update dialogue: both slots must hold classic multipart
-- operations ('dualPairEligible') or the call refuses
-- OPERATION_NOT_INITIALIZED with no state change. The peer must
-- also be unstaged: a concluded peer refuses before the cipher
-- side runs. The cipher side runs
-- first (its short-buffer refusal changes no state, so the caller
-- repeats the same part with room); its output encodes to the
-- caller before the peer runs, so delivered bytes always match a
-- successful cipher step exactly as the separate cipher update
-- would deliver them. Each side otherwise behaves exactly as its
-- separate update (same planner, same codes, same state effects),
-- in cipher-first order. Decrypt direction additionally links the
-- cipher slot to the peer slot after cipher success ('dualLinkAuth'
-- pre-check, 'establishDualLink' set), so the decrypt final can
-- complete the peer input with its recovered tail; the peer
-- planner observes the link.
runDualUpdateBuffered
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> String
  -> SlotKind -> FunctionId -> Bool
  -> ByteString -> Ptr Word8 -> Ptr CULong -> Word64 -> IO CULong
runDualUpdateBuffered inst sid cKind cFunc cRegion dKind dFunc isDecrypt input pOut pLen cap = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> pure (stdRvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> case (lookupSingle (ssOps st) cKind, lookupSingle (ssOps st) dKind) of
      (Just _, Just _) | dualPairEligible (ssOps st) cKind dKind -> do
        let link = isDecrypt && dualLinkAuth (ssOps st) cKind dKind
            runPeer = if link then runLinkedPeer inst sid cKind dKind dFunc
                              else runDualPeer inst sid dFunc
            cReq = Request Pkcs11_3_2 cFunc (Just sid) Nothing input
              [RegionBytes cRegion (IntentBuffer cap)]
        epcC <- runCryptoPlan inst m cReq
        case epcC of
          Left rv
            | rv == ckrBufferTooSmall -> reportUpdateShortLength inst sid cKind input pLen
            | otherwise -> usdtNonTerminalRV inst m sid cKind cFunc Nothing rv
          Right pcC
            | pcCode pcC == CKR_OK && null (pcOutputs pcC) -> do
                _ <- encodeLength pLen 0
                peerRv <- runPeer (if isDecrypt then BS.empty else input)
                usdtNonTerminalRV inst m sid dKind dFunc Nothing peerRv
            | otherwise -> do
                enc <- encodeCryptoCommit inst sid cKind cFunc m
                  EncodeUpdate Nothing pOut pLen cap pcC
                if enc /= ckrOk then pure enc
                else case dualCipherBytes (pcOutputs pcC) of
                  Nothing -> usdtNonTerminalRV inst m sid dKind dFunc Nothing ckrGeneralError
                  Just cBytes -> do
                    peerRv <- runPeer
                      (if isDecrypt then cBytes else input)
                    usdtNonTerminalRV inst m sid dKind dFunc Nothing peerRv
      _ -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
        (stdRvOf CKR_OPERATION_NOT_INITIALIZED)

-- | Dual size-query dialogue: both sides must hold classic multipart
-- operations with an unstaged peer ('dualPairEligible' -- a query
-- for a call that would refuse is itself a refusal), then the
-- cipher side dry-runs
-- exactly as the separate update query (no commit, no peer
-- append, no gate spend).
runDualUpdateQuery
  :: StdInstance -> SessionId -> SlotKind -> FunctionId -> String
  -> SlotKind -> ByteString -> Ptr CULong -> IO CULong
runDualUpdateQuery inst sid cKind cFunc cRegion dKind input pLen = do
  m <- snapshotModel (siEnv inst)
  case lookupSession m sid of
    Nothing -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
      (stdRvOf CKR_SESSION_HANDLE_INVALID)
    Just st -> case (lookupSingle (ssOps st) cKind, lookupSingle (ssOps st) dKind) of
      (Just _, Just _) | dualPairEligible (ssOps st) cKind dKind ->
        runCryptoUpdateQuery inst sid cKind cFunc input cRegion pLen
      _ -> usdtNonTerminalRV inst m sid cKind cFunc Nothing
        (stdRvOf CKR_OPERATION_NOT_INITIALIZED)

-- | Digest+encrypt combined update (digests and encrypts the part).
haskokiStdDualDigestEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDigestEncrypt ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotDigest SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotDigest SlotEncrypt
            CKR_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate "encrypt" SlotDigest input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate "encrypt"
                  SlotDigest F_DigestUpdate False input pOut pLen cap

-- | Decrypt+digest combined update (decrypts the part, digests the
-- recovered plaintext).
haskokiStdDualDecryptDigest
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDecryptDigest ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotDigest SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotDigest SlotDecrypt
            CKR_ENCRYPTED_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate "decrypt" SlotDigest input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate "decrypt"
                  SlotDigest F_DigestUpdate True input pOut pLen cap

-- | Sign+encrypt combined update (signs and encrypts the part).
haskokiStdDualSignEncrypt
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualSignEncrypt ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotSign SlotEncrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotSign SlotEncrypt
            CKR_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotEncrypt
                F_EncryptUpdate "encrypt" SlotSign input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                runDualUpdateBuffered inst sid SlotEncrypt F_EncryptUpdate "encrypt"
                  SlotSign F_SignUpdate False input pOut pLen cap

-- | Decrypt+verify combined update (decrypts the part, verifies the
-- recovered plaintext).
haskokiStdDualDecryptVerify
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> Ptr Word8
  -> Ptr CULong -> IO CULong
haskokiStdDualDecryptVerify ctx h pPart (CULong partLen) pOut pLen =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \sid ->
    if pLen == nullPtr
      then refuseDualArgsTerminate inst sid SlotVerify SlotDecrypt
      else do
        eInput <- decodeInputBytes pPart partLen
        case eInput of
          Left err -> refuseDualDecodeTerminate inst sid SlotVerify SlotDecrypt
            CKR_ENCRYPTED_DATA_LEN_RANGE err
          Right input
            | pOut == nullPtr -> runDualUpdateQuery inst sid SlotDecrypt
                F_DecryptUpdate "decrypt" SlotVerify input pLen
            | otherwise -> do
                CULong cap <- peek pLen
                m <- snapshotModel (siEnv inst)
                -- Either verify form may be the peer.
                let withSignature = isJust $ do
                      st <- lookupSession m sid
                      active <- lookupSingle (ssOps st) SlotVerify
                      signatureOf (commonOf active)
                    peerFunc
                      | withSignature = F_VerifySignatureUpdate
                      | otherwise = F_VerifyUpdate
                runDualUpdateBuffered inst sid SlotDecrypt F_DecryptUpdate "decrypt"
                  SlotVerify peerFunc True input pOut pLen cap

-- ---------------------------------------------------------------------------
-- random
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_generate_random" haskokiStdGenerateRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong

-- | Fill the caller buffer with backend random bytes. Session
-- validity is the only model check (no state changes); a zero
-- length is a vacuous OK. Lengths past 'generateRandomMaxBytes'
-- refuse with @DATA_LEN_RANGE@ before any allocation: the backend
-- would otherwise try to materialize the full request (the
-- oracle's 4 GiB probe OOM-killed the process pre-bound).
haskokiStdGenerateRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdGenerateRandom ctx h pOut (CULong len) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \_ ->
    if pOut == nullPtr
      then pure ckrArgsBad
      else
        if len == 0
          then pure ckrOk
          else
            if len > fromIntegral generateRandomMaxBytes
              then pure (stdRvOf CKR_DATA_LEN_RANGE)
              else do
                eBs <- randomBytes (siBackend inst) (fromIntegral len)
                case eBs of
                  EngineFail _ -> pure ckrGeneralError
                  EngineOk bs
                    | BS.length bs /= fromIntegral len -> pure ckrGeneralError
                    | otherwise -> do
                        BSU.unsafeUseAsCString bs $ \src ->
                          copyBytes (castPtr pOut) src (fromIntegral len)
                        pure ckrOk

foreign export ccall "haskoki_std_seed_random" haskokiStdSeedRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong

-- | Mix caller seed bytes into the backend RNG. Session
-- validity is the only model check (no state changes) and runs
-- FIRST; a zero length is a vacuous OK (NULL allowed); NULL with a
-- nonzero length is ARGS_BAD. Oversize seeds refuse with ARGS_BAD
-- BEFORE the caller buffer is copied (copying first would let one
-- call amplify into gigabytes of allocator pressure); backend bad
-- params stay ARGS_BAD; anything else fails closed as GENERAL_ERROR.
haskokiStdSeedRandom
  :: StablePtr StdInstance -> CULong -> Ptr Word8 -> CULong -> IO CULong
haskokiStdSeedRandom ctx h pSeed (CULong len) =
  withStdCtx ctx $ \inst -> withStdSession inst h $ \_ ->
    if pSeed == nullPtr && len /= 0
      then pure ckrArgsBad
      else
        if len == 0
          then pure ckrOk
          else
            if len > fromIntegral seedRandomMaxBytes
              then pure ckrArgsBad
              else do
                seed <- BS.packCStringLen (castPtr pSeed, fromIntegral len)
                eRes <- seedRandom (siBackend inst) seed
                case eRes of
                  EngineFail (BackendBadParam _ _) -> pure ckrArgsBad
                  EngineFail _ -> pure ckrGeneralError
                  EngineOk () -> pure ckrOk

-- ---------------------------------------------------------------------------
-- encapsulate/decapsulate
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_encapsulate_key" haskokiStdEncapsulateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_decapsulate_key" haskokiStdDecapsulateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong

-- | Publish one encapsulate-plan result: the query and
-- short-buffer legs report the ciphertext length (no key
-- created); a sufficient buffer lands the ciphertext bytes
-- plus exactly one secret handle. Anything off-shape fails
-- closed.
publishEncapsResult
  :: StdInstance -> PlanResult -> Ptr Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
publishEncapsResult inst pr pOut pLen phKey = case pr of
  Reject rej -> do
    publishRejection inst rej
    case rejCode rej of
      CKR_BUFFER_TOO_SMALL -> pokeLenOut (rejOutputs rej) pLen
        (stdRvOf CKR_BUFFER_TOO_SMALL)
      _ -> pure (stdRvOf (rejCode rej))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (faultRv fault)
      Right ()
        | pcCode pc /= CKR_OK -> pure (stdRvOf (pcCode pc))
        | pOut == nullPtr -> pokeLenOut (pcOutputs pc) pLen ckrOk
        | otherwise -> case pcOutputs pc of
            [NativeOutput (RegionBytes "ciphertext" _) ct, hout] ->
              case decodeHandles [hout] of
                Just [w] -> do
                  BSU.unsafeUseAsCString ct $ \src ->
                    copyBytes (castPtr pOut) src (BS.length ct)
                  poke pLen (CULong (fromIntegral (BS.length ct)))
                  poke phKey (CULong w)
                  pure ckrOk
                _ -> pure ckrGeneralError
            _ -> pure ckrGeneralError
  Execute _ _ -> pure ckrGeneralError

-- | Execute one encapsulate plan through the instance backend.
runEncapsPlan
  :: StdInstance -> Model -> SessionState -> KeyPlan
  -> Ptr Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
runEncapsPlan inst m st kp pOut pLen phKey = case kp of
  KeyDenied deny -> pure (stdRvOf (kdCode deny))
  KeyImmediate pr -> publishEncapsResult inst pr pOut pLen phKey
  -- Finisher-incoherent pairs refuse BEFORE any effect runs.
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (stdRvOf CKR_GENERAL_ERROR)
    | Left deny <- admitPending m st pw -> pure (stdRvOf (kdCode deny))
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    withWriteFor pw inst id $ do
     m2 <- snapshotModel (siEnv inst)
     publishEncapsResult inst (finishWork (envRules (siEnv inst)) m2 st pw res) pOut pLen phKey

-- | Encapsulate to a KEM public key: @CKM_ML_KEM@ takes no
-- mechanism parameters (anything non-empty is
-- @CKR_MECHANISM_PARAM_INVALID@); the set resolves from the
-- peer key's parameter tag. A NULL out-buffer queries the
-- ciphertext length, a short buffer reports it with
-- @CKR_BUFFER_TOO_SMALL@ (neither creates a key), and a
-- sufficient buffer lands the ciphertext plus one secret.
haskokiStdEncapsulateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> Ptr CULong -> IO CULong
haskokiStdEncapsulateKey ctx h (CULong mech) pParams (CULong paramsLen)
    (CULong keyH) pFrame (CULong frameLen) pOut pLen phKey =
  withStdCtx ctx $ \inst ->
    if pLen == nullPtr || phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eParams <- decodeInputBytes pParams paramsLen
        case eParams of
          Left _ -> pure ckrArgsBad
          Right raw
            | not (BS.null raw) -> pure (stdRvOf CKR_MECHANISM_PARAM_INVALID)
            | otherwise -> do
                eTmpl <- readCreationFrame pFrame (CULong frameLen)
                case eTmpl of
                  Left ferr -> pure (frameErrorRV ferr)
                  Right entries -> do
                    CULong cap <- peek pLen
                    let intent = if pOut == nullPtr then IntentNull
                                 else IntentBuffer (fromIntegral cap)
                        mid = MechanismId (fromIntegral mech)
                        kh = ExternalHandle (fromIntegral keyH)
                    m <- snapshotModel (siEnv inst)
                    rv <- runEncapsPlan inst m st
                      (withKeyTemplate AttrEncapsulateTemplate m st kh [entries] $ \merged ->
                        planKemEncaps m st mid kh (kemAlgOfKey m kh) (concat merged) intent)
                      pOut pLen phKey
                    -- Successful NULL/short queries answer lengths
                    -- without crypto; refused queries report through
                    -- the hook (policy denials must reject).
                    if (pOut == nullPtr && rv == ckrOk) || rv == ckrBufferTooSmall
                      then pure rv
                      else usdtTerminalKey inst F_EncapsulateKey mid BS.empty (Just kh) rv

-- | Decapsulate with a KEM private key: the parameter rule
-- matches encapsulate; the ciphertext is the whole input and
-- the answer is exactly one secret handle.
haskokiStdDecapsulateKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
haskokiStdDecapsulateKey ctx h (CULong mech) pParams (CULong paramsLen)
    (CULong keyH) pCt (CULong ctLen) pFrame (CULong frameLen) phKey =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eParams <- decodeInputBytes pParams paramsLen
        case eParams of
          Left _ -> pure ckrArgsBad
          Right raw
            | not (BS.null raw) -> pure (stdRvOf CKR_MECHANISM_PARAM_INVALID)
            | otherwise -> do
                eCt <- decodeInputBytes pCt ctLen
                case eCt of
                  Left _ -> pure ckrArgsBad
                  Right ct -> do
                    eTmpl <- readCreationFrame pFrame (CULong frameLen)
                    case eTmpl of
                      Left ferr -> pure (frameErrorRV ferr)
                      Right entries -> do
                        let mid = MechanismId (fromIntegral mech)
                            kh = ExternalHandle (fromIntegral keyH)
                        m <- snapshotModel (siEnv inst)
                        eHs <- runKeyPlan inst m st
                          (withKeyTemplate AttrDecapsulateTemplate m st kh [entries] $
                            planKemDecaps m st mid kh (kemAlgOfKey m kh) ct . concat)
                        case eHs of
                          Left rv ->
                            usdtTerminalKey inst F_DecapsulateKey mid BS.empty (Just kh) rv
                          Right [oh] -> do
                            poke phKey (CULong oh)
                            usdtTerminalKey inst F_DecapsulateKey mid BS.empty (Just kh) ckrOk
                          Right _ ->
                            usdtTerminalKey inst F_DecapsulateKey mid BS.empty (Just kh)
                              ckrGeneralError

-- ---------------------------------------------------------------------------
-- wrap/unwrap/derive
-- ---------------------------------------------------------------------------

foreign export ccall "haskoki_std_wrap_key" haskokiStdWrapKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_unwrap_key" haskokiStdUnwrapKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_wrap_key_authenticated" haskokiStdWrapKeyAuthenticated
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_unwrap_key_authenticated" haskokiStdUnwrapKeyAuthenticated
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_derive_hkdf" haskokiStdDeriveHkdf
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> CULong -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
foreign export ccall "haskoki_std_derive_opaque" haskokiStdDeriveOpaque
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong

-- | Copy one blob output to the caller buffer and report its
-- length. Anything off-shape fails closed.
pokeBlob :: [NativeOutput] -> Ptr Word8 -> Ptr CULong -> IO CULong
pokeBlob [NativeOutput _ bs] pOut pLen
  | pOut == nullPtr = pure ckrGeneralError
  | otherwise = do
      BSU.unsafeUseAsCString bs $ \src ->
        copyBytes (castPtr pOut) src (BS.length bs)
      poke pLen (CULong (fromIntegral (BS.length bs)))
      pure ckrOk
pokeBlob _ _ _ = pure ckrGeneralError

-- | Report one length output (8-byte big-endian) to the caller.
pokeLenOut :: [NativeOutput] -> Ptr CULong -> CULong -> IO CULong
pokeLenOut [NativeOutput _ bs] pLen rv = case beWord64 bs of
  Just n -> poke pLen (CULong n) >> pure rv
  Nothing -> pure ckrGeneralError
pokeLenOut _ _ _ = pure ckrGeneralError

-- | Publish one wrap-plan result: the query and short-buffer legs
-- report the padded length; a sufficient buffer lands the blob.
publishWrapResult
  :: StdInstance -> PlanResult -> Ptr Word8 -> Ptr CULong -> IO CULong
publishWrapResult inst pr pOut pLen = case pr of
  Reject rej -> do
    publishRejection inst rej
    case rejCode rej of
      CKR_BUFFER_TOO_SMALL -> pokeLenOut (rejOutputs rej) pLen
        (stdRvOf CKR_BUFFER_TOO_SMALL)
      _ -> pure (stdRvOf (rejCode rej))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (faultRv fault)
      Right ()
        | pcCode pc /= CKR_OK -> pure (stdRvOf (pcCode pc))
        | pOut == nullPtr -> pokeLenOut (pcOutputs pc) pLen ckrOk
        | otherwise -> pokeBlob (pcOutputs pc) pOut pLen
  Execute _ _ -> pure ckrGeneralError

-- | The terminal-event identity for a wrap/unwrap plan: effects
-- attribute through the pending work's carried identity
-- ('workFunction'), so ordinary and authenticated legs report
-- under their own entry; denials and immediate legs (no pending
-- work) attribute to the entry's own identity.
keyPlanFunction :: FunctionId -> KeyPlan -> FunctionId
keyPlanFunction _ (KeyEffect pw _) = workFunction pw
keyPlanFunction def _ = def

-- | Execute one wrap plan through the instance backend.
runWrapPlan
  :: StdInstance -> Model -> SessionState -> KeyPlan -> Ptr Word8 -> Ptr CULong
  -> IO CULong
runWrapPlan inst m st kp pOut pLen = case kp of
  KeyDenied deny -> pure (stdRvOf (kdCode deny))
  KeyImmediate pr -> publishWrapResult inst pr pOut pLen
  -- Finisher-incoherent pairs refuse BEFORE any effect runs.
  KeyEffect pw fx
    | not (keyPairCompatible pw fx) -> pure (stdRvOf CKR_GENERAL_ERROR)
    | otherwise -> do
    res <- runEffect (siBackend inst) (stdResolver m) fx
    m2 <- snapshotModel (siEnv inst)
    publishWrapResult inst (finishWork (envRules (siEnv inst)) m2 st pw res) pOut pLen

-- | 'obeyWrapTemplate' with the computed attributes of the target that
-- the template of the wrapping key names.
wrapTemplateCheck
  :: StdInstance -> Model -> SessionState -> Word64 -> Word64 -> IO (KeyPlan -> KeyPlan)
wrapTemplateCheck inst m st wrapH targetH = do
  let wh = ExternalHandle (fromIntegral wrapH)
  filled <- withComputed inst (wrapTemplateNames m st wh) (Just (CULong targetH)) m
  pure (obeyWrapTemplate filled st wh (ExternalHandle (fromIntegral targetH)))

-- | Wrap one key: the mechanism parameters ride the raw block
-- (an IV for AES-CBC, empty for v1.5, the native OAEP struct
-- normalized to the canonical codec); a NULL out-buffer queries
-- the blob length.
haskokiStdWrapKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdWrapKey ctx h (CULong mech) pIv (CULong ivLen)
    (CULong wrapH) (CULong targetH) pOut pLen =
  withStdCtx ctx $ \inst ->
    if pLen == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eIv <- decodeInputBytes pIv ivLen
        case eIv of
          Left _ -> pure ckrArgsBad
          Right raw -> do
            CULong cap <- peek pLen
            let intent = if pOut == nullPtr then IntentNull
                         else IntentBuffer (fromIntegral cap)
                mid = MechanismId (fromIntegral mech)
            params <- normalizeMechParams mid pIv ivLen raw
            m <- snapshotModel (siEnv inst)
            obeyed <- wrapTemplateCheck inst m st wrapH targetH
            let plan = obeyed $ planWrapKey m st mid params
                  (ExternalHandle (fromIntegral wrapH))
                  (ExternalHandle (fromIntegral targetH)) intent
            rv <- runWrapPlan inst m st plan pOut pLen
            -- Successful NULL/short queries answer lengths
            -- without crypto; refused queries report through
            -- the hook (policy denials must reject).
            if (pOut == nullPtr && rv == ckrOk) || rv == ckrBufferTooSmall
              then pure rv
              else usdtTerminalKey inst (keyPlanFunction F_WrapKey plan) mid params
                (Just (ExternalHandle (fromIntegral wrapH))) rv

-- | The message structure of an authenticated wrap or unwrap, with the
-- IV in the parameters: the caller's, or made here. A mechanism without
-- such a structure, and a structure that does not fit, give parameters
-- that the planner refuses, and no call to write into.
withAuthWrapParams
  :: StdInstance -> Bool -> MechanismId -> Ptr Word8 -> CULong -> ByteString
  -> (ByteString -> Maybe (AeadCall, ByteString) -> IO CULong) -> IO CULong
withAuthWrapParams inst wrapping mid p n raw k
  | not (isMessageAead mid) = k raw Nothing
  | otherwise = do
      mCall <- withAeadParams inst queryReserve (AeadUse True wrapping True) mid p n pure
      case mCall of
        Nothing -> pure ckrGeneralError
        Just call -> case decodeAeadMessage mid (acParams call) of
          Nothing -> k (acParams call) Nothing
          Just msg -> case oneShotIv msg of
            Left _ -> k (BS.singleton 0) Nothing
            Right iv -> k
              (encodeAeadMessage mid msg { amIv = iv, amSource = IvGiven })
              (Just (call, iv))

-- | Wrap one key with associated data (PKCS#11 v3.2 section 5.18.6).
-- The mechanism parameters are the message structure of AES-GCM or
-- AES-CCM: the wrapped key goes to the out-buffer, the tag and a made IV
-- into the structure's buffers. The planner answers the two as one blob,
-- so a first pass learns the length. The terminal event attributes
-- through the carried identity.
haskokiStdWrapKeyAuthenticated
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> Ptr CULong -> IO CULong
haskokiStdWrapKeyAuthenticated ctx h (CULong mech) pIv (CULong ivLen)
    (CULong wrapH) (CULong targetH) pAad (CULong aadLen) pOut pLen =
  withStdCtx ctx $ \inst ->
    if pLen == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eIv <- decodeInputBytes pIv ivLen
        eAad <- decodeInputBytes pAad aadLen
        case (eIv, eAad) of
          (Right raw, Right aad) -> do
            let mid = MechanismId (fromIntegral mech)
                wh = ExternalHandle (fromIntegral wrapH)
            withAuthWrapParams inst True mid pIv (CULong ivLen) raw $ \params made -> do
              m <- snapshotModel (siEnv inst)
              obeyed <- wrapTemplateCheck inst m st wrapH targetH
              let plan = obeyed . planAuthWrapKey m st mid params wh
                    (ExternalHandle (fromIntegral targetH)) aad
                  terminal = usdtTerminalKey inst
                    (keyPlanFunction F_WrapKeyAuthenticated (plan IntentNull))
                    mid params (Just wh)
              alloca $ \pBlobLen -> do
                poke pBlobLen 0
                sized <- runWrapPlan inst m st (plan IntentNull) nullPtr pBlobLen
                CULong blobLen <- peek pBlobLen
                let tagLen = maybe 0 (acTagLen . fst) made
                    keyLen = fromIntegral blobLen - tagLen
                CULong cap <- peek pLen
                if sized /= ckrOk
                  then terminal sized
                  else if pOut == nullPtr
                    then ckrOk <$ poke pLen (fromIntegral keyLen)
                    else if fromIntegral cap < keyLen
                      then ckrBufferTooSmall <$ poke pLen (fromIntegral keyLen)
                      else allocaBytes (fromIntegral blobLen) $ \blob -> do
                        rv <- runWrapPlan inst m st
                          (plan (IntentBuffer (fromIntegral blobLen))) blob pBlobLen
                        when (rv == ckrOk) $ for_ made $ \(call, iv) -> do
                          copyBytes pOut blob keyLen
                          copyBytes (acTag call) (blob `plusPtr` keyLen) tagLen
                          when (acMakesIv call) $ pokeBytes (acIv call) iv
                          poke pLen (fromIntegral keyLen)
                        terminal rv
          _ -> pure ckrArgsBad

-- | Unwrap one blob into a key from a template frame.
haskokiStdUnwrapKey
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
haskokiStdUnwrapKey ctx h (CULong mech) pIv (CULong ivLen) (CULong wrapH)
    pBlob (CULong blobLen) pFrame (CULong frameLen) phKey =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eIv <- decodeInputBytes pIv ivLen
        case eIv of
          Left _ -> pure ckrArgsBad
          Right raw -> do
            eBlob <- decodeInputBytes pBlob blobLen
            case eBlob of
              Left _ -> pure ckrArgsBad
              Right blob -> do
                eTmpl <- readCreationFrame pFrame (CULong frameLen)
                case eTmpl of
                  Left ferr -> pure (frameErrorRV ferr)
                  Right entries -> do
                    let mid = MechanismId (fromIntegral mech)
                    params <- normalizeMechParams mid pIv ivLen raw
                    m <- snapshotModel (siEnv inst)
                    let plan = withKeyTemplate AttrUnwrapTemplate m st
                          (ExternalHandle (fromIntegral wrapH)) [entries] $
                          planUnwrapKey (envRules (siEnv inst)) m st mid params
                            (ExternalHandle (fromIntegral wrapH)) blob . concat
                        fid = keyPlanFunction F_UnwrapKey plan
                    eHs <- runKeyPlan inst m st plan
                    let wh = ExternalHandle (fromIntegral wrapH)
                    case eHs of
                      Left rv -> usdtTerminalKey inst fid mid params (Just wh) rv
                      Right [oh] -> do
                        poke phKey (CULong oh)
                        usdtTerminalKey inst fid mid params (Just wh) ckrOk
                      Right _ -> usdtTerminalKey inst fid mid params (Just wh)
                        ckrGeneralError

-- | Unwrap one authenticated blob into a key from a template
-- frame: the tag is verified against the associated data before
-- the key mints. The terminal event attributes through the
-- carried identity.
haskokiStdUnwrapKeyAuthenticated
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
haskokiStdUnwrapKeyAuthenticated ctx h (CULong mech) pIv (CULong ivLen) (CULong wrapH)
    pBlob (CULong blobLen) pFrame (CULong frameLen) pAad (CULong aadLen) phKey =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eIv <- decodeInputBytes pIv ivLen
        case eIv of
          Left _ -> pure ckrArgsBad
          Right raw -> do
            eBlob <- decodeInputBytes pBlob blobLen
            case eBlob of
              Left _ -> pure ckrArgsBad
              Right blob -> do
                eTmpl <- readCreationFrame pFrame (CULong frameLen)
                case eTmpl of
                  Left ferr -> pure (frameErrorRV ferr)
                  Right entries -> do
                    eAad <- decodeInputBytes pAad aadLen
                    case eAad of
                      Left _ -> pure ckrArgsBad
                      Right aad -> do
                        let mid = MechanismId (fromIntegral mech)
                        withAuthWrapParams inst False mid pIv (CULong ivLen) raw $ \params made -> do
                          -- The planner takes the tag behind the wrapped key.
                          tag <- maybe (pure BS.empty)
                            (\(call, _) -> BS.packCStringLen
                              (castPtr (acTag call), acTagLen call)) made
                          m <- snapshotModel (siEnv inst)
                          let plan = withKeyTemplate AttrUnwrapTemplate m st
                                (ExternalHandle (fromIntegral wrapH)) [entries] $
                                planAuthUnwrapKey (envRules (siEnv inst)) m st mid params
                                  (ExternalHandle (fromIntegral wrapH)) (blob <> tag)
                                  aad . concat
                              fid = keyPlanFunction F_UnwrapKeyAuthenticated plan
                          eHs <- runKeyPlan inst m st plan
                          let wh = ExternalHandle (fromIntegral wrapH)
                          case eHs of
                            Left rv -> usdtTerminalKey inst fid mid params (Just wh) rv
                            Right [oh] -> do
                              poke phKey (CULong oh)
                              usdtTerminalKey inst fid mid params (Just wh) ckrOk
                            Right _ -> usdtTerminalKey inst fid mid params (Just wh)
                              ckrGeneralError

-- | Opaque derive for the ECDH, DH, SHA-KDF, TLS-PRF,
-- SP 800-108, TLS-KDF, IKE, byte-op, and key-material rows: the
-- C side forwards the mechanism id, the raw parameter image,
-- and the template frame. ECDH, DH, TLS-PRF, SP 800-108,
-- TLS-KDF, IKE, byte-op, and key-material structs normalize
-- here ('normalizeEcdhParams', 'normalizeDhPkcsParams' for the
-- bare PKCS#3 peer, 'normalizeDhX942Params' for the X9.42
-- struct, 'normalizeTlsPrfParams', 'normalizeSp800KdfParams',
-- the four 'normalizeTlsKdf*' normalizers dispatched by row
-- kind, the four 'normalizeIke*' normalizers likewise, the
-- three 'normalizeByteOps*' normalizers by param shape, and
-- the two key-material normalizers by struct shape); base
-- resolution and the key-type check
-- run first inside 'planDerive', so a wrong-typed base refuses
-- before parameter shape is examined. SHA rows take the image as
-- the info segment (emptiness enforced by 'planDerive').
-- Unmappable struct images pass through raw so the recipe refusal
-- (and its @CKR@) is unchanged. PBKD2 normalizes through
-- 'normalizePbkd2Params2' with the password segment pinned empty
-- (the password rides the base key on the derive route; a
-- non-empty struct password fails 'kdfParamsValid' and refuses
-- typed). Multi-output rows (SP 800-108 with
-- additional keys, the key-material trio) pack
-- params-embedded templates and write handles (plus IVs) back
-- into caller memory on success only; the trio accepts a NULL
-- @phKey@ (v3.2: it "should be a NULL_PTR").
haskokiStdDeriveOpaque
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
haskokiStdDeriveOpaque ctx h (CULong mech) pParams (CULong paramsLen)
    (CULong baseH) pFrame (CULong frameLen) phKey =
  withStdCtx ctx $ \inst ->
    let mid = MechanismId (fromIntegral mech)
    in if phKey == nullPtr && not (isKeyMatMulti mid)
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eParams <- decodeInputBytes pParams paramsLen
        case eParams of
          Left _ -> pure ckrArgsBad
          Right raw -> do
            eTmpl <- readCreationFrame pFrame (CULong frameLen)
            case eTmpl of
              Left ferr -> pure (frameErrorRV ferr)
              Right entries ->
                if not (isOpaqueDeriveMech mid)
                  then pure (stdRvOf CKR_MECHANISM_INVALID)
                  -- The derive path bypasses the registry, so the
                  -- intake gates experimental rows on the opt-in
                  -- itself (the Init path gets this from
                  -- 'lookupBehavior').
                  else if isExperimentalDeriveMech mid
                          && not (experimentalEnabled
                            (rulesRegistry (envRules (siEnv inst))))
                    then pure (stdRvOf CKR_MECHANISM_INVALID)
                    else deriveBlobEx mid raw >>= \case
                   -- An additional-key template that the shared
                   -- frame decoder refuses answers the primary
                   -- template's code, before planning.
                   Left rv -> pure rv
                   Right (blob, extraTmpls, wb) -> do
                    m <- snapshotModel (siEnv inst)
                    let plan = withKeyTemplate AttrDeriveTemplate m st
                          (ExternalHandle (fromIntegral baseH)) (entries : extraTmpls) $
                          planDerive (envRules (siEnv inst)) m st mid
                            (ExternalHandle (fromIntegral baseH)) . encodeDeriveParams blob
                    case wb of
                      WbKeyMat slots -> do
                        eOut <- runKeyPlanFull inst m st plan
                        case eOut of
                          Left rv -> usdtTerminalKey inst F_DeriveKey mid BS.empty
                            (Just (ExternalHandle (fromIntegral baseH))) rv
                          Right outs -> do
                            rv <- publishKeyMat slots outs phKey
                            usdtTerminalKey inst F_DeriveKey mid BS.empty
                              (Just (ExternalHandle (fromIntegral baseH))) rv
                      _ -> do
                        eHs <- runKeyPlan inst m st plan
                        case eHs of
                          Left rv -> usdtTerminalKey inst F_DeriveKey mid BS.empty
                            (Just (ExternalHandle (fromIntegral baseH))) rv
                          Right hs -> do
                            rv <- publishHandles wb hs
                            when (rv == ckrOk) (publishVersion m mid)
                            usdtTerminalKey inst F_DeriveKey mid BS.empty
                              (Just (ExternalHandle (fromIntegral baseH))) rv
  where
    -- A master-key derive tells the caller which protocol version
    -- the client put into the pre-master key: a server compares it
    -- to detect a version rollback.
    publishVersion m mid = do
      mSlot <- masterVersionSlot mid pParams paramsLen
      case (mSlot, resolveHandle m (ExternalHandle (fromIntegral baseH)) >>= keyBytesOf) of
        (Just slot, Just mat)
          | slot /= nullPtr, BS.length mat >= 2 -> do
              pokeByteOff slot 0 (BS.index mat 0)
              pokeByteOff slot 1 (BS.index mat 1)
        _ -> pure ()
    publishHandles phun hs = case (phun, hs) of
      (WbNone, [oh]) -> poke phKey (CULong oh) >> pure ckrOk
      (WbSp800 slots, oh : rest)
        | length rest == length slots -> do
            zipWithM_ poke slots (map CULong rest)
            poke phKey (CULong oh) >> pure ckrOk
      -- Unreachable, and it runs after the commit: 'planDerive'
      -- builds one pending object per template
      -- (@[entries] ++ extraTmpls@, so primary plus one per slot),
      -- 'finishWork' refuses a 'PwDerive' whose object and length
      -- counts disagree, and 'publishPending' mints one handle per
      -- pending object, so a published result always carries
      -- exactly @1 + length slots@ handles here.
      _ -> pure ckrGeneralError
    deriveBlobEx mid raw = case multiIntake mid of
      Just intake -> do
        mOut <- intake
        pure (fromMaybe (Right (raw, [], WbNone)) mOut)
      Nothing -> do
        blob <- deriveBlob mid raw
        pure (Right (blob, [], WbNone))
    multiIntake mid
      | Just r <- sp800RecipeFor mid = Just $ do
          mMulti <- normalizeSp800KdfParams (rsMode r) pParams paramsLen
          pure $ case mMulti of
            Just (b, slots) -> Just $
              case mapM (decodeCreationRecords . dksRecords) slots of
                Left ferr -> Left (frameErrorRV ferr)
                Right tmpls -> Right (b, tmpls, WbSp800 (map dksOut slots))
            Nothing -> Nothing
      | Just r <- tlsKeyMatRecipeFor mid = Just $ do
          mKm <- keyMatNormalizer (tkmKind r) pParams paramsLen
          pure $ case mKm of
            Just (b, slots) -> Just (Right (b, [], WbKeyMat slots))
            Nothing -> Nothing
      | Just r <- ssl3RecipeFor mid
      , ssl3Kind r == Ssl3KeyMat = Just $ do
          mKm <- normalizeSsl3KeyMatParams pParams paramsLen
          pure $ case mKm of
            Just (b, slots) -> Just (Right (b, [], WbKeyMat slots))
            Nothing -> Nothing
      | otherwise = Nothing
    deriveBlob mid raw
      | isJust (ecdhRecipeFor mid) =
          fromMaybe raw <$> normalizeEcdhParams pParams paramsLen
      | Just r <- dhRecipeFor mid
      , dhName r == "CKM_DH_PKCS_DERIVE" =
          pure (fromMaybe raw (normalizeDhPkcsParams raw))
      | isJust (dhRecipeFor mid) =
          fromMaybe raw <$> normalizeDhX942Params pParams paramsLen
      | isJust (tlsPrfRecipeFor mid) =
          fromMaybe raw <$> normalizeTlsPrfParams pParams paramsLen
      | Just r <- ssl3RecipeFor mid
      , ssl3Kind r == Ssl3Master || ssl3Kind r == Ssl3MasterDh =
          fromMaybe raw <$> normalizeSsl3MasterParams pParams paramsLen
      | Just r <- tlsKdfRecipeFor mid = case tkKind r of
          TlsMaster10 ->
            fromMaybe raw <$> normalizeTlsKdfMasterParams pParams paramsLen
          TlsMaster12 ->
            fromMaybe raw <$> normalizeTlsKdfTls12MasterParams pParams paramsLen
          TlsExtended12 ->
            fromMaybe raw <$> normalizeTlsKdfExtParams pParams paramsLen
          TlsKdfFree ->
            fromMaybe raw <$> normalizeTlsKdfFreeParams pParams paramsLen
      | Just r <- ikeRecipeFor mid = case ikKind r of
          Ike2PrfPlus ->
            fromMaybe raw <$> normalizeIkePrfPlusParams pParams paramsLen
          IkePrf ->
            fromMaybe raw <$> normalizeIkePrfParams pParams paramsLen
          Ike1Prf ->
            fromMaybe raw <$> normalizeIke1PrfParams pParams paramsLen
          Ike1Extended ->
            fromMaybe raw <$> normalizeIke1ExtParams pParams paramsLen
      | Just r <- ike2RecipeFor mid = case ik2Kind r of
          Ike2MultiKey ->
            fromMaybe raw <$> normalizeIke2MultiParams pParams paramsLen
          Ike2Resume ->
            fromMaybe raw <$> normalizeIke2ResumeParams pParams paramsLen
      | isJust (sshRecipeFor mid) =
          fromMaybe raw <$> normalizeSshKdfParams pParams paramsLen
      | Just r <- byteOpsRecipeFor mid = case boKind r of
          ConcatBaseAndKey ->
            fromMaybe raw <$> normalizeByteOpsConcatKeyParams pParams paramsLen
          ConcatBaseAndData ->
            fromMaybe raw <$> normalizeByteOpsStringDataParams pParams paramsLen
          ConcatDataAndBase ->
            fromMaybe raw <$> normalizeByteOpsStringDataParams pParams paramsLen
          XorBaseAndData ->
            fromMaybe raw <$> normalizeByteOpsStringDataParams pParams paramsLen
          ExtractKeyFromKey ->
            fromMaybe raw <$> normalizeByteOpsExtractParams pParams paramsLen
      -- Encrypt-data rows normalize their native structs (CBC:
      -- the @iv||data@ frame; ECB: the string-data chase onto the
      -- raw data bytes). A refused chase poisons to the empty
      -- blob, never the raw struct bytes: the canonical frame is
      -- unframed, so raw struct bytes could otherwise satisfy the
      -- recipe and accept malformed input.
      | Just r <- encryptDataRecipeFor mid
      , erIvBytes r /= 0 =
          fromMaybe BS.empty <$> normalizeEncryptDataCbcParams (erIvBytes r) pParams paramsLen
      | Just r <- encryptDataRecipeFor mid
      , erIvBytes r == 0 =
          fromMaybe BS.empty <$> normalizeEncryptDataEcbParams pParams paramsLen
      | Just r <- kdfRecipeFor mid
      , rkPbkd2 r =
          fromMaybe raw <$> normalizePbkd2Params2 pParams paramsLen
      | otherwise = pure raw

-- | Mechanisms served by 'haskokiStdDeriveOpaque': the ECDH rows,
-- the DH rows, the SHA-KDF rows (PBKD2 included: the native
-- struct normalizes through 'normalizePbkd2Params2'), TLS-PRF,
-- the SP 800-108 rows, the TLS-KDF rows, the IKE rows, the
-- byte-op rows, the key-material rows, the SSL3 derive rows,
-- the encrypt-data rows, and the pub-from-priv row (no native
-- decoder: the empty frame passes through and the planner
-- validates emptiness).
isOpaqueDeriveMech :: MechanismId -> Bool
isOpaqueDeriveMech mid =
  isJust (ecdhRecipeFor mid) || isJust (dhRecipeFor mid) || isJust (tlsPrfRecipeFor mid) || isJust (sp800RecipeFor mid) || isJust (tlsKdfRecipeFor mid) || isJust (ikeRecipeFor mid) || isIke2OpaqueDeriveMech mid || isSshOpaqueDeriveMech mid || isJust (byteOpsRecipeFor mid) || isJust (tlsKeyMatRecipeFor mid) || isJust (encryptDataRecipeFor mid) || isJust (pubPrivRecipeFor mid) || isSsl3DeriveMech mid || isJust (kdfRecipeFor mid)
  where
    isSsl3DeriveMech m = case ssl3RecipeFor m of
      Just r -> case ssl3Kind r of
        Ssl3Master -> True
        Ssl3MasterDh -> True
        Ssl3KeyMat -> True
        _ -> False
      Nothing -> False

-- | The experimental opaque-derive rows with a served native
-- intake (the multi-key, resumption, and SSH-KDF rows). The
-- intake gates these on the opt-in
-- ('isExperimentalDeriveMech'); listing here is not serving.
isIke2OpaqueDeriveMech :: MechanismId -> Bool
isIke2OpaqueDeriveMech mid = case ike2RecipeFor mid of
  Just r -> ik2Kind r == Ike2MultiKey || ik2Kind r == Ike2Resume
  Nothing -> False

-- | The SSH-KDF opaque-derive row (served native intake).
isSshOpaqueDeriveMech :: MechanismId -> Bool
isSshOpaqueDeriveMech mid = isJust (sshRecipeFor mid)

-- | Whether an opaque-derive mechanism needs the experimental
-- opt-in: the derive path bypasses the registry (recipe arms
-- match directly), so the intake enforces the gate the Init
-- path gets from 'lookupBehavior'.
isExperimentalDeriveMech :: MechanismId -> Bool
isExperimentalDeriveMech mid = isIke2OpaqueDeriveMech mid || isSshOpaqueDeriveMech mid

-- | The key-material multi-output rows (the only opaque rows
-- whose outputs live in the mechanism params, so a NULL
-- @phKey@ is legal): the TLS trio plus the SSL3 row.
isKeyMatMulti :: MechanismId -> Bool
isKeyMatMulti mid = isJust (tlsKeyMatRecipeFor mid) || case ssl3RecipeFor mid of
  Just r -> ssl3Kind r == Ssl3KeyMat
  Nothing -> False

-- | Key-material struct normalizer by row kind: the TLS 1.0
-- shape, the TLS 1.2 shape, or the key-safe shape (which
-- ignores the IV size, matching the planner's suppression).
keyMatNormalizer :: TlsKeyMatKind -> Ptr Word8 -> Word64 -> IO (Maybe (ByteString, KeyMatSlots))
keyMatNormalizer KeyMatTls10 = normalizeTlsKeyMatParams
keyMatNormalizer KeyMatTls12Safe = normalizeTls12KeySafeParams
keyMatNormalizer _ = normalizeTls12KeyMatParams

-- | Caller write-back targets for one multi-output derive: no
-- extras (the single-handle rows), SP 800-108 additional
-- handle slots (plan order past the primary), or the
-- key-material slots.
data DeriveWriteBack
  = WbNone
  | WbSp800 ![Ptr CULong]
  | WbKeyMat !KeyMatSlots
  deriving (Eq, Show)

-- | HKDF derive: the C side classifies the parameters (served
-- profiles only reach here) and passes the mechanism id, the
-- info bytes, the salt bytes and the stage mode; the template
-- frame carries the derived shape (exactly one key for
-- HKDF-DERIVE, exactly one data object for HKDF-DATA).
haskokiStdDeriveHkdf
  :: StablePtr StdInstance -> CULong -> CULong -> Ptr Word8 -> CULong
  -> Ptr Word8 -> CULong -> CULong -> CULong -> CULong
  -> Ptr Word8 -> CULong -> Ptr CULong -> IO CULong
haskokiStdDeriveHkdf ctx h (CULong mech) pInfo (CULong infoLen)
    pSalt (CULong saltLen) (CULong mode) (CULong prf) (CULong baseH)
    pFrame (CULong frameLen) phKey =
  withStdCtx ctx $ \inst ->
    if phKey == nullPtr
      then pure ckrArgsBad
      else withSessionState inst h $ \st -> do
        eInfo <- decodeInputBytes pInfo infoLen
        eSalt <- decodeInputBytes pSalt saltLen
        case (eInfo, eSalt) of
          (Right info, Right salt) -> do
            eTmpl <- readCreationFrame pFrame (CULong frameLen)
            case eTmpl of
              Left ferr -> pure (frameErrorRV ferr)
              Right entries -> do
                m <- snapshotModel (siEnv inst)
                let mid = MechanismId (fromIntegral mech)
                -- Defense in depth: the C arm only forwards the
                -- two HKDF mechanisms; anything else refuses here.
                if mid /= hkdfDeriveMech && mid /= hkdfDataMech
                  then pure (stdRvOf CKR_MECHANISM_INVALID)
                  else do
                    let planned = planDerive (envRules (siEnv inst)) m st mid
                          (ExternalHandle (fromIntegral baseH)) . encodeDeriveParams
                            (encodeHkdfInfo (fromIntegral prf) (fromIntegral mode) salt info)
                    -- The template is for keys; HKDF-DATA makes a data object.
                    eHs <- runKeyPlan inst m st $ if mid == hkdfDataMech
                      then planned [entries]
                      else withKeyTemplate AttrDeriveTemplate m st
                        (ExternalHandle (fromIntegral baseH)) [entries] planned
                    let bh = ExternalHandle (fromIntegral baseH)
                    case eHs of
                      Left rv -> usdtTerminalKey inst F_DeriveKey mid BS.empty (Just bh) rv
                      Right [oh] -> do
                        poke phKey (CULong oh)
                        usdtTerminalKey inst F_DeriveKey mid BS.empty (Just bh) ckrOk
                      Right _ -> usdtTerminalKey inst F_DeriveKey mid BS.empty (Just bh)
                        ckrGeneralError
          _ -> pure ckrArgsBad
