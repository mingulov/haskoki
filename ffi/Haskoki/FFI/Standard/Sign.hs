{- | Standard surface: sign, verify, recovery.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Sign
  ( haskokiStdSign
  , haskokiStdSignFinal
  , haskokiStdSignInit
  , haskokiStdSignRecover
  , haskokiStdSignRecoverInit
  , haskokiStdSignUpdate
  , haskokiStdVerify
  , haskokiStdVerifyFinal
  , haskokiStdVerifyInit
  , haskokiStdVerifyRecover
  , haskokiStdVerifyRecoverInit
  , haskokiStdVerifySignature
  , haskokiStdVerifySignatureFinal
  , haskokiStdVerifySignatureInit
  , haskokiStdVerifySignatureUpdate
  , haskokiStdVerifyUpdate
  , runKeyedInitParams
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, nullPtr)
import Foreign.StablePtr
  ( StablePtr
  )
import Foreign.Storable ( peek)

import Haskoki.FFI.Guards (rvOf)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der
  ( RsaCrt (..)
  , parseRsaPrivate
  , parseRsaPublic
  )
import Haskoki.FFI.Decode ( decodeInputBytes)
import Haskoki.FFI.NativeParams ( normalizeMechParams)
import Haskoki.Model
  ( ObjectState (..)
  , lookupSession
  )
import Haskoki.Object ( objectVisible, resolveHandle)
import Haskoki.Operation
  ( RecoverSpec (..)
  , SlotKind (..)
  )
import Haskoki.Operation.Codec ( encodeVerifyInput)
import Haskoki.Operation.KeyManagement
  ( keyBytesOf
  )
import Haskoki.Registry
  ( Descriptor (..)
  , MechanismId (..)
  , Operation (..)
  , Registry
  , RoutePolicy (..)
  , lookupBehavior
  )
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , InitFunction (..)
  , OutputIntent (..)
  , OutputRegion (..)
  , Request (..)
  , initOperation
  )
import Haskoki.Rules (Rules (..))
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto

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
    Nothing -> pure (rvOf CKR_KEY_HANDLE_INVALID)
    Just ost -> case lookupSession m sid of
      Nothing -> pure (rvOf CKR_SESSION_HANDLE_INVALID)
      Just st
        | not (objectVisible st ost) ->
            pure (rvOf CKR_KEY_HANDLE_INVALID)
        | otherwise -> case recoverModulusWidth ost of
            Nothing
              | recoverRouteServed (rulesRegistry (envRules (siEnv inst))) mid op ->
                  pure (rvOf CKR_KEY_TYPE_INCONSISTENT)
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
