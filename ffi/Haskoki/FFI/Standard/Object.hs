{- | Standard surface: objects: create, copy, set, destroy, get, find.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Object
  (checkImportedKey
  , haskokiStdCheckGetAttr
  , haskokiStdCopyObject
  , haskokiStdCreateObject
  , haskokiStdDestroyObject
  , haskokiStdFind
  , haskokiStdFindFinal
  , haskokiStdFindInit
  , haskokiStdGetObjectSize
  , haskokiStdGetOneAttr
  , haskokiStdSetAttributeValue
  , nativeEncodeAttr
  , nativeFromCanonical
  , withComputed
  ) where

import Control.Monad ( forM, forM_, when)
import Data.Bits ( shiftR, (.&.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef ( atomicModifyIORef', readIORef)
import qualified Data.Map.Strict as Map
import Data.Int (Int64)
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, nullPtr, plusPtr)
import Foreign.StablePtr
  ( StablePtr
  )
import Foreign.Marshal.Array (pokeArray)
import Foreign.Storable ( peek, poke, peekByteOff, pokeByteOff)

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , shapeMatches
  , templateAttrs
  )
import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyHalf (..)
  )
import Haskoki.Engine.Computed (computedAttrs, fillComputed)
import Haskoki.FFI.NativeParams ( ckAttrSize)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , lookupSession
  )
import Haskoki.Object (ImportCheck (..), importCheck, parseTemplate, resolveHandle)
import Haskoki.Object.Mechanisms (mechanismOfHandle)
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request
  ( DecodedRequest (..)
  , FunctionId (..)
  , Request (..)
  )
import Haskoki.Runtime.Live
  ( AttrAnswer (..)
  , LiveSettings (..)
  , attributeAnswer
  , attributeFired
  , mechanismHidden
  )
import Haskoki.Runtime.Lifecycle
  ( envRules
  , snapshotModel
  )
import Haskoki.Transition ( planCall, planDecoded)
import Haskoki.Types
  ( ExternalHandle (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )


import Haskoki.FFI.Standard.Instance
import Haskoki.FFI.Standard.Crypto
import Haskoki.FFI.Standard.Publish
import Haskoki.FFI.Standard.Pure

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



-- | Decode the single handle output of a create/copy plan.
decodeOneHandle :: [NativeOutput] -> Maybe Word64
decodeOneHandle [NativeOutput _ bs] = beWord64 bs
decodeOneHandle _ = Nothing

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
