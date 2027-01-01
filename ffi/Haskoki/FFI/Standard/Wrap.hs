{- | Standard surface: encapsulate, wrap, derive.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Wrap
  ( haskokiStdDeriveHkdf
  , haskokiStdDeriveOpaque
  , haskokiStdUnwrapKey
  , haskokiStdWrapKey
  , runWrapPlan
  ) where

import Control.Monad ( when, zipWithM_)
import Data.Foldable (for_)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Unsafe as BSU
import Data.Maybe ( fromMaybe, isJust)
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( StablePtr
  )
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Storable ( peek, poke, pokeByteOff)

import Haskoki.FFI.Guards (rvOf)
import Haskoki.Attribute
  ( AttributeType (..)
  )
import Haskoki.FFI.Decode ( decodeInputBytes)
import Haskoki.FFI.MessageParams
  ( AeadCall (..)
  , AeadUse (..)
  )
import Haskoki.FFI.NativeParams (DerivedKeySlot (..), KeyMatSlots (..), keyMatStructFor, masterVersionSlot, normalizeDeriveParams, normalizeMechParams, sp800Struct)
import Haskoki.FFI.Struct (readStruct)
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  )
import Haskoki.Object ( resolveHandle)
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , encodeHkdfInfo
  , hkdfDataMech
  , hkdfDeriveMech
  , planDerive
  )
import Haskoki.Recipe.Dh (DhRecipe (..), dhRecipeFor)
import Haskoki.Recipe.Ecdh (ecdhRecipeFor)
import Haskoki.Recipe.EncryptData (EncryptDataRecipe (..), encryptDataRecipeFor)
import Haskoki.Recipe.Kdf (KdfRecipe (..), kdfRecipeFor)
import Haskoki.Recipe.MessageAead (AeadMessage (..), IvSource (..), decodeAeadMessage, encodeAeadMessage, isMessageAead, oneShotIv)
import Haskoki.Recipe.Sp800108 (Sp800Recipe (..), sp800RecipeFor)
import Haskoki.Recipe.TlsKdf (TlsKdfKind (..), TlsKdfRecipe (..), tlsKdfRecipeFor)
import Haskoki.Recipe.ByteOps (ByteOpsKind (..), ByteOpsRecipe (..), byteOpsRecipeFor)
import Haskoki.Recipe.Ssl3 (Ssl3Kind (..), Ssl3Recipe (ssl3Kind), ssl3RecipeFor)
import Haskoki.Recipe.TlsKeyMat (TlsKeyMatKind (..), TlsKeyMatRecipe (tkmKind), tlsKeyMatRecipeFor)
import Haskoki.Recipe.Ike (IkeKind (..), IkeRecipe (..), ikeRecipeFor)
import Haskoki.Recipe.Ike2 (Ike2Kind (..), Ike2Recipe (..), ike2RecipeFor)
import Haskoki.Recipe.SshKdf (sshRecipeFor)
import Haskoki.Recipe.TlsPrf (tlsPrfRecipeFor)
import Haskoki.Recipe.PubPriv (pubPrivRecipeFor)
import Haskoki.Operation.KeyManagement
  ( KeyPlan (..)
  , keyBytesOf
  , planAuthUnwrapKey
  , planAuthWrapKey
  , planUnwrapKey
  , planWrapKey
  , workFunction
  )
import Haskoki.Operation.KeyManagement.KeyTemplate (obeyWrapTemplate, withKeyTemplate, wrapTemplateNames)
import Haskoki.Operation.Kem
  ( kemAlgOfKey
  , planKemDecaps
  , planKemEncaps
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Registry
  ( MechanismId (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  , OutputRegion (..)
  )
import Haskoki.Registry.Experimental (experimentalEnabled)
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Message
import Haskoki.FFI.Standard.Publish
import Haskoki.FFI.Standard.Object
import Haskoki.FFI.Standard.Pure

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
        (rvOf CKR_BUFFER_TOO_SMALL)
      _ -> pure (rvOf (rejCode rej))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (faultRv fault)
      Right ()
        | pcCode pc /= CKR_OK -> pure (rvOf (pcCode pc))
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
runEncapsPlan inst m st kp pOut pLen phKey =
  runPlanWith inst m st kp id $ \pr -> publishEncapsResult inst pr pOut pLen phKey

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
            | not (BS.null raw) -> pure (rvOf CKR_MECHANISM_PARAM_INVALID)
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
            | not (BS.null raw) -> pure (rvOf CKR_MECHANISM_PARAM_INVALID)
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
        (rvOf CKR_BUFFER_TOO_SMALL)
      _ -> pure (rvOf (rejCode rej))
  Immediate pc -> do
    ePub <- publishCommit inst pc
    case ePub of
      Left fault -> pure (faultRv fault)
      Right ()
        | pcCode pc /= CKR_OK -> pure (rvOf (pcCode pc))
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
runWrapPlan inst m st kp pOut pLen =
  runPlanWith inst m st kp id $ \pr -> publishWrapResult inst pr pOut pLen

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
                          planUnwrapKey m st mid params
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
                                planAuthUnwrapKey m st mid params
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

-- | Derive one or more keys. The parameter structs are translated here;
-- 'planDerive' checks the base key first, so a base of the wrong type
-- refuses before the parameters do. SP 800-108 can make additional keys,
-- and the key-material rows return their keys and IVs through the
-- parameters: these places are written only on success, and the
-- key-material rows accept a null @phKey@.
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
                  then pure (rvOf CKR_MECHANISM_INVALID)
                  -- The derive path bypasses the registry, so the
                  -- intake gates experimental rows on the opt-in
                  -- itself (the Init path gets this from
                  -- 'lookupBehavior').
                  else if isExperimentalDeriveMech mid
                          && not (experimentalEnabled
                            (rulesRegistry (envRules (siEnv inst))))
                    then pure (rvOf CKR_MECHANISM_INVALID)
                    else deriveBlobEx mid raw >>= \case
                   -- An additional-key template that the shared
                   -- frame decoder refuses answers the primary
                   -- template's code, before planning.
                   Left rv -> pure rv
                   Right (blob, extraTmpls, wb) -> do
                    m <- snapshotModel (siEnv inst)
                    let plan = withKeyTemplate AttrDeriveTemplate m st
                          (ExternalHandle (fromIntegral baseH)) (entries : extraTmpls) $
                          planDerive m st mid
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
    deriveBlobEx mid raw
      | Just r <- sp800RecipeFor mid =
          readStruct (sp800Struct (rsMode r)) pParams paramsLen >>= \case
            Just (blob, slots) -> pure $
              case mapM (decodeCreationRecords . dksRecords) slots of
                Left ferr -> Left (frameErrorRV ferr)
                Right tmpls -> Right (blob, tmpls, WbSp800 (map dksOut slots))
            Nothing -> pure untranslated
      | Just struct <- keyMatStructFor mid =
          maybe untranslated (\(blob, slots) -> Right (blob, [], WbKeyMat slots))
            <$> readStruct struct pParams paramsLen
      | otherwise =
          (\blob -> Right (blob, [], WbNone)) <$> normalizeDeriveParams mid pParams paramsLen raw
      where untranslated = Right (raw, [], WbNone)

-- | Mechanisms served by 'haskokiStdDeriveOpaque': the ECDH rows,
-- the DH rows, the SHA-KDF rows with PBKD2, TLS-PRF,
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
isKeyMatMulti = isJust . keyMatStructFor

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
                  then pure (rvOf CKR_MECHANISM_INVALID)
                  else do
                    let planned = planDerive m st mid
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
