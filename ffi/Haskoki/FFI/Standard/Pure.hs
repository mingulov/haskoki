{- | Standard surface: pure frames, wire mappings, scalars, PIN comparison.

Split from 'Haskoki.FFI.Standard'; behaviour unchanged.
-}
{-# LANGUAGE OverloadedStrings #-}

module Haskoki.FFI.Standard.Pure
  ( FrameError (..)
  , decodeFrameRecords
  , decodeNativeValue
  , ecParamsFromWire
  , ecParamsToWire
  , maxTemplateAttrs
  , parseTemplateFrame
  , pinsMatch
  , policyScalars
  , sessionScalars
  , tokenScalars
  , queryReserve
  , attributeTypeById
  , attributeIds
  , decodeCreationRecords
  , beWord64
  , decodeHandles
  , frameErrorRV
  , readCreationFrame
  , readFrame
  ) where

import Data.Bits (shiftL, xor, (.|.))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Control.Applicative ((<|>))
import Data.Word ( Word64, Word8)
import Foreign.C.Types ( CULong (..))
import Foreign.Ptr ( Ptr, castPtr, nullPtr)

import Haskoki.FFI.Guards (rvOf)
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
  ( curveTable
  , ecParamsNameOfOid
  , edwardsTable
  , montgomeryTable
  )
import Haskoki.FFI.MessageParams
  ( CounterUse (..)
  )
import Haskoki.FFI.NativeParams ( expandTemplates)
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , lookupTokenAuth
  , Switches (..)
  , tokenSwitches
  , sessionsOnSlot
  )
import Haskoki.Object ( encodeTemplate, maxTemplateEntries)
import Haskoki.Outcome
  ( NativeOutput (..)
  )
import Haskoki.Rules (Rules (..))
import Haskoki.Session
  ( EffectivePolicy (..)
  , SessionLogin (..)
  , TokenAuth (..)
  , effectivePolicy
  , locksAt
  )
import Haskoki.Types
  ( ReturnCode (..)
  , SlotId (..)
  )


import Haskoki.FFI.Standard.Instance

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


-- | A size query mints nothing durable: value 0 with the caller's
-- own basis, discarded with the query. One-shot wrap shares it:
-- wrap refuses counter generators before the base matters.
queryReserve :: CounterUse -> Word -> IO (Maybe (Word64, Integer))
queryReserve CounterPlain _ = pure (Just (0, 0))
queryReserve (CounterXor cand) _ = pure (Just (0, cand))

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


-- | Decode one 8-byte big-endian word (engine handle/length
-- outputs); anything else fails closed.
beWord64 :: ByteString -> Maybe Word64
beWord64 bs
  | BS.length bs /= 8 = Nothing
  | otherwise = Just (BS.foldl' (\acc b -> acc * 256 + fromIntegral b) 0 bs)

-- | Bound on frame bytes read from C (the packer caps its output
-- at 16 MiB plus record headers; anything past that from any
-- frame source fails closed before a single byte is read).


-- | Decode the handle outputs of a find plan, in order.
decodeHandles :: [NativeOutput] -> Maybe [Word64]
decodeHandles = mapM $ \(NativeOutput _ bs) -> beWord64 bs

-- | Ask the engine what a creation template's key needs answered
-- ('importCheck') and return the template to plan. 'Left' carries
-- the rejection.


-- | Map a template-frame fault onto its documented @CK_RV@:
-- truncation and count bounds are caller-memory faults
-- (@ARGUMENTS_BAD@), unknown type ids are
-- @ATTRIBUTE_TYPE_INVALID@, and wrongly shaped values are
-- @ATTRIBUTE_VALUE_INVALID@.
frameErrorRV :: FrameError -> CULong
frameErrorRV FrameTruncated = ckrArgsBad
frameErrorRV FrameTooManyAttrs = ckrArgsBad
frameErrorRV (FrameUnknownType _) = ckrAttrTypeInvalid
frameErrorRV (FrameBadValue _) = rvOf CKR_ATTRIBUTE_VALUE_INVALID
frameErrorRV (FrameReadOnly _) = rvOf CKR_ATTRIBUTE_READ_ONLY


-- | 'readFrame' for a template that creates an object.
readCreationFrame :: Ptr Word8 -> CULong -> IO (Either FrameError [(AttributeType, AttributeValue)])
readCreationFrame = readFrameWith decodeCreationRecords

maxFrameBytes :: Word64
maxFrameBytes = 16777216 + 8 + 16 * 64

-- | Read and parse one template frame from C.
readFrame :: Ptr Word8 -> CULong -> IO (Either FrameError [(AttributeType, AttributeValue)])
readFrame = readFrameWith decodeFrameRecords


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
