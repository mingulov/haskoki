{- | Object find and get-attribute planning.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.PlanQuery
  ( planFindObjects
  , matchesTemplate
  , viewForFind
  , readView
  , planGetAttributes
  , planGetObjectSize
  ) where

import Data.Bits (countLeadingZeros, finiteBitSize)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BS8
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Text.Printf (printf)
import Haskoki.Attribute
  ( AttributeResult (..)
  , AttributeType (..)
  , AttributeValue (..)
  , PartialReads (..)
  , encodeValue
  , getAttributes
  , payloadSealed
  , sealedAttrs
  )
import Haskoki.Der (derInt, dhSpkiFields, dsaSpkiFields, ecParamsNameOfOid, mldsaSpkiFields, mlkemSpkiFields, pkcs8KeyOctets, pqcExpandedKey, sec1Scalar, slhdsaSpkiFields, whole)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Registry.Experimental (experimentalEnabled)
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (Rules (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  )
import Haskoki.Object.Handles
import Haskoki.Object.NewKey (templateFault)
import Haskoki.Object.Mechanisms (mechanismObjects)
import Haskoki.Object.PlanReject
import Haskoki.Object.Profiles (profileObjects)
import Haskoki.Object.StorageAttrs
import Haskoki.Object.TemplateValidation
import Haskoki.Object.PlanCerts

-- | Plan a one-shot find: matches carry equality over the read-back
-- view ('viewOf': the same representation 'planGetAttributes'
-- returns, plus the common storage defaults a storage object
-- reports) in ascending object-id order, restricted to objects
-- visible to the calling session. An empty template matches every
-- visible object; a contradictory template is rejected, never
-- silently emptied. Matches without a current binding gain fresh
-- ones in the same combined delta (discovery mints bindings; it
-- never reuses a dead handle). The built-in profile objects come
-- last, with their fixed handles, then the built-in mechanism
-- objects under the experimental opt-in. Sealed components never
-- match: a template naming the value or any private component
-- only matches unsealed objects, so find cannot serve as a
-- guess-oracle against sealed material (sealed objects stay
-- discoverable by their other attributes). The read-back @y@ is
-- minimal (no leading zeros), so a find with a creation-time @y@
-- that had leading zero bytes still misses. The view projections
-- run only when the template names an attribute they change.
planFindObjects
  :: Rules -> Model -> SessionState -> [(AttributeType, AttributeValue)] -> PlanResult
planFindObjects rules model st tmpl = case checkDuplicates tmpl of
  Left t -> uncurry templateReject (templateFault (TemplateContradiction t))
  Right q ->
    let matches =
          [ (oid, ost)
          | (oid, ost) <- Map.toAscList (mObjects model)
          , objectVisible st ost
          , matchesTemplate q ost
          ]
        (binds, stored) = assign (mNextHandle model) matches
        mechs
          | experimentalEnabled (rulesRegistry rules) =
              [ NativeOutput (RegionHandle "object") (encodeHandle h)
              | (h, ost) <- mechanismObjects model (ssSlot st), matchesTemplate q ost ]
          | otherwise = []
        outs = stored ++
          [ NativeOutput (RegionHandle "object") (encodeHandle h)
          | (h, ost) <- profileObjects model (ssSlot st), matchesTemplate q ost ]
          ++ mechs
    in Immediate PreparedCommit
      { pcCode = CKR_OK
      , pcDelta = StateDelta binds
      , pcPersist = []
      , pcOutputs = outs
      , pcReleases = []
      , pcReasons = ["find matched " ++ show (length outs) ++ " objects"]
      }
  where
    -- The lowest current handle of every object, built once per search.
    currentHandles :: Map ObjectId ExternalHandle
    currentHandles = Map.fromListWith min
      [ (hbObject b, h)
      | (h, b) <- Map.toAscList (mHandles model)
      , Map.member (hbObject b) (mObjects model)
      ]
    assign :: Int -> [(ObjectId, ObjectState)] -> ([DeltaOp], [NativeOutput])
    assign _ [] = ([], [])
    assign next ((oid, _) : rest) = case Map.lookup oid currentHandles of
      Just h ->
        let (binds, outs) = assign next rest
        in (binds, NativeOutput (RegionHandle "object") (encodeHandle h) : outs)
      Nothing ->
        let h = ExternalHandle next
            (binds, outs) = assign (next + 1) rest
        in ( DeltaBindHandle h oid : binds
           , NativeOutput (RegionHandle "object") (encodeHandle h) : outs
           )

-- | Whether an object has every attribute of a template, as a search
-- sees it.
matchesTemplate :: Map AttributeType AttributeValue -> ObjectState -> Bool
matchesTemplate q ost = all hit (Map.toList q)
  where
    view = viewOf (Map.keysSet q) ost
    hit (t, _)
      | t `elem` sealedAttrs, payloadSealed view = False
    hit (t, v) = Map.lookup t view == Just v

-- | Key-value projection for reads: 'AttrValue' stores the DER the
-- engine loads (SPKI or PKCS#8/SEC1), while PKCS#11 defines
-- @CKA_VALUE@ as the raw key value, or not at all for RSA keys and
-- for EC, Edwards and Montgomery public keys. The projection runs as
-- part of 'readView', so reads, finds and copies agree, and objects
-- written by earlier releases convert the same way. Integers read
-- back minimal; EC scalars at the group order width. Other classes,
-- and material that is not in a DER key form (a raw ML-KEM key),
-- pass through.
projectKeyValue :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
projectKeyValue attrs = case (Map.lookup AttrClass attrs, Map.lookup AttrKeyType attrs, Map.lookup AttrValue attrs) of
  ( Just (ValULong c), Just (ValULong k), Just (ValBytes der))
    | c == ckoPublicKey -> publicValue k der
    | c == ckoPrivateKey -> privateValue k der
  _ -> attrs
  where
    absent = Map.delete AttrValue attrs
    raw v = Map.insert AttrValue (ValBytes v) attrs
    publicValue k der
      | k `elem` [ckkRsa, ckkEc, ckkEcEdwards, ckkEcMontgomery] = absent
      | k == ckkDsa = maybe attrs (\(_, _, _, y) -> raw y) (dsaSpkiFields der)
      | k == ckkDh || k == ckkX9_42Dh =
          maybe attrs (\(_, _, _, y) -> raw y) (dhSpkiFields der)
      | k == ckkMlDsa = maybe attrs (raw . snd) (mldsaSpkiFields der)
      | k == ckkSlhDsa = maybe attrs (raw . snd) (slhdsaSpkiFields der)
      | k == ckkMlKem = maybe attrs (raw . snd) (mlkemSpkiFields der)
      | otherwise = attrs
    privateValue k der
      | k == ckkRsa = absent
      -- Key generation stores bare SEC1 for EC keys.
      | k == ckkEc, Just d <- sec1Scalar der = raw d
      | otherwise = case pkcs8KeyOctets der of
          Just oct -> maybe absent raw (octetsValue k oct)
          Nothing -> attrs
    octetsValue k oct
      | k == ckkEc = sec1Scalar oct
      | k `elem` [ckkDsa, ckkDh, ckkX9_42Dh] = derInt oct
      | k == ckkEcEdwards || k == ckkEcMontgomery = whole 0x04 oct
      | k == ckkMlDsa || k == ckkMlKem = pqcExpandedKey oct
      | otherwise = Just oct

-- | @CKA_VALUE_BITS@ of a PKCS#3 DH private key: the length in
-- bits of its private value.
withValueBits
  :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
  -> Map AttributeType AttributeValue
withValueBits stored view
  | Map.lookup AttrClass stored == Just (ValULong ckoPrivateKey)
  , Map.lookup AttrKeyType stored == Just (ValULong ckkDh)
  , Just (ValBytes der) <- Map.lookup AttrValue stored
  , Just x <- pkcs8KeyOctets der >>= derInt
  , Just (top, rest) <- BS.uncons (BS.dropWhile (== 0) x) =
      Map.insert AttrValueBits (ValULong (fromIntegral
        (8 * BS.length rest + finiteBitSize top - countLeadingZeros top))) view
  | otherwise = view

-- | Curve-name normalization for reads: 'AttrEcParams' stores either
-- the engine curve name (generated and C-ABI-created keys) or the
-- raw SPKI parameter OID (pub-from-priv derivations), but the FFI
-- template decoder maps the OID to the name before matching - so a
-- stored OID reads as its name instead. Anything else (stored
-- names, foreign OIDs, non-bytes shapes) passes through untouched.
-- The normalization runs as part of 'readView'; stored bytes are
-- unchanged, and the C ABI still emits the OID DER via
-- 'ecParamsToWire'.
normalizeEcParams :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
normalizeEcParams attrs = case Map.lookup AttrEcParams attrs of
  Just (ValBytes bs) -> case ecParamsNameOfOid bs of
    Just name -> Map.insert AttrEcParams (ValBytes name) attrs
    Nothing -> attrs
  _ -> attrs

-- | The single shared read/find view: the key-value projection
-- and the curve-name normalization run only for the named
-- attributes that they change (find skips the DER parse when the
-- template does not name @CKA_VALUE@), then the common storage
-- defaults. Both 'planGetAttributes' and 'planFindObjects' use this
-- representation ('viewOf'), so a value a read returns always finds.
viewForFind :: Set AttributeType -> Map AttributeType AttributeValue -> Map AttributeType AttributeValue
viewForFind names attrs = effectiveAttrs (bits (norm (proj attrs)))
  where
    bits
      | Set.member AttrValueBits names = withValueBits attrs
      | otherwise = id
    proj
      | Set.member AttrValue names = projectKeyValue
      | otherwise = id
    norm
      | Set.member AttrEcParams names = normalizeEcParams
      | otherwise = id

-- | The full shared read/find view ('viewForFind' over both
-- projected attributes), for a copy.
readView :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
readView = viewForFind (Set.fromList [AttrValue, AttrEcParams, AttrValueBits])

-- | The view of an object for the named attributes. A storage object
-- also has @CKA_UNIQUE_ID@: its id, which no other object has and which
-- a token object keeps.
viewOf :: Set AttributeType -> ObjectState -> Map AttributeType AttributeValue
viewOf names ost
  | Set.member AttrUniqueId names, isStorageObject (osAttrs ost) =
      Map.insert AttrUniqueId (ValBytes uid) view
  | otherwise = view
  where
    view = viewForFind names (osAttrs ost)
    uid = BS8.pack (printf "%016x" (unObjectId (osId ost)))

-- | Plan an attribute read: the handle must resolve and be
-- visible to the calling session, then one mixed outcome. Every
-- readable value is delivered; withheld entries are recorded per
-- attribute. A fully readable read commits; any sensitive or
-- unavailable entry makes the whole outcome a rejection that STILL
-- carries the readable values (error plus required effects in one
-- outcome).
planGetAttributes
  :: Model -> SessionState -> ExternalHandle -> [AttributeType] -> PlanResult
planGetAttributes model st h wanted = case resolveHandle model h of
  Nothing -> invalidHandle "unknown or destroyed object handle"
  Just ost
    | not (objectVisible st ost) ->
        invalidHandle "object not visible to session"
    | otherwise ->
    let PartialReads code results =
          getAttributes (viewOf (Set.fromList wanted) ost) wanted
        outs =
          [ NativeOutput (RegionBytes (show t) IntentNull) (encodeValue v)
          | (t, ResOk v) <- results
          ]
        reasons = [show t ++ ": " ++ statusOf r | (t, r) <- results]
    in if code == CKR_OK
      then Immediate PreparedCommit
        { pcCode = CKR_OK
        , pcDelta = StateDelta []
        , pcPersist = []
        , pcOutputs = outs
        , pcReleases = []
        , pcReasons = reasons
        }
      else Reject Rejection
        { rejCode = code
        , rejOutputs = outs
        , rejDelta = StateDelta []
        , rejReleases = []
        , rejReasons = reasons
        , rejCause = Nothing
        }
  where
    statusOf :: AttributeResult -> String
    statusOf r = case r of
      ResOk _ -> "ok"
      ResSensitive -> "sensitive"
      ResUnavailable -> "unavailable"

-- | Plan an object-size query: the handle must resolve and be
-- visible to the calling session, then the size commits as one
-- 8-byte scalar: the sum of 'encodeValue' lengths over the STORED
-- attribute map ('osAttrs') only. Reported storage defaults
-- ('effectiveAttrs'), the key-value projection, and the
-- curve-name normalization ('readView') never count: the size is
-- the canonical stored bytes, stable across reads and finds. The
-- plan is effect-free (empty delta, no releases).
planGetObjectSize
  :: Model -> SessionState -> ExternalHandle -> PlanResult
planGetObjectSize model st h = case resolveHandle model h of
  Nothing -> invalidHandle "unknown or destroyed object handle"
  Just ost
    | not (objectVisible st ost) ->
        invalidHandle "object not visible to session"
    | otherwise ->
    let size = sum
          [ BS.length (encodeValue v) | v <- Map.elems (osAttrs ost) ]
    in Immediate PreparedCommit
      { pcCode = CKR_OK
      , pcDelta = StateDelta []
      , pcPersist = []
      , pcOutputs =
          [ NativeOutput (RegionScalar "size")
              (encodeValue (ValULong (fromIntegral size)))
          ]
      , pcReleases = []
      , pcReasons = ["object size " ++ show size ++ " bytes"]
      }
