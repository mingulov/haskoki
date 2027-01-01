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
  (@cbits\/stdsurf_template.c@ @haskoki_std_pack_template@); all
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

import Haskoki.FFI.Standard.Wrap
import Haskoki.FFI.Notify
import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Store
import Haskoki.FFI.Standard.Pure
import Haskoki.FFI.Standard.Async
import Haskoki.FFI.Standard.Publish
import Haskoki.FFI.Standard.Session
import Haskoki.FFI.Standard.Object
import Haskoki.FFI.Standard.Provision
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Message
import Haskoki.FFI.Standard.Sign
import Haskoki.FFI.Standard.Cipher
