{- | KeyManagement wrap planners: RSA/AES/KW wrap and unwrap
plus the wrapping-key readers and blob geometry behind them.

Imports the Types/Template/Codec/Codes/MechIds leaves only.
Imported by WrapComp and the shell dispatchers. The dispatchers
('planWrapKey', 'planUnwrapKey') stay in the shell: they fan out
across Wrap and WrapComp, so moving them would cycle.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Operation.KeyManagement.Wrap
  ( withWrappingKey
  , isCbcWrapMech
  , withRsaWrappingKey
  , rsaModulusBytes
  , withEcCompWrappingKey
  , withWrapTarget
  , planRsaWrapKey
  , planCbcWrapKey
  , planRsaUnwrapKey
  , planAesKwWrapKey
  , kwBlobLen
  , kwInitialValueOk
  , answerWrapLength
  , planCbcUnwrapKey
  , planAesKwUnwrapKey
  , kwBlobFramed
  ) where

import Control.Applicative ((<|>))
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Maybe (isJust)
import Data.Word (Word64)
import Haskoki.Bytes (pkcs7Pad)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der (rsaDerModulusBytes)
import Haskoki.Model (Model (..), ObjectState (..), SessionState (..))
import Haskoki.Object
  ( effectiveAttrs
  , exportPrivateKeyInfo
  , objectVisible
  , resolveHandle
  )
import Haskoki.Object.NewKey (Origin (..), stampKey)
import Haskoki.Operation.Effect (CryptoEffect (..))
import Haskoki.Operation.KeyManagement.Codes
import Haskoki.Operation.KeyManagement.MechIds
import Haskoki.Operation.KeyManagement.Template
import Haskoki.Operation.KeyManagement.Types
import Haskoki.Recipe.Digest (digestWidth)
import Haskoki.Recipe.RsaOaep
  ( decodeOaepParams
  , rsaOaepParamsValid
  , rsaOaepRecipeFor
  )
import Haskoki.Recipe.RsaPkcs1 (rsaPkcs1ParamsValid, rsaPkcs1RecipeFor)
import Haskoki.Recipe.RsaX509 (rsaX509ParamsValid, rsaX509RecipeFor)
import Haskoki.Recipe.WrapComp
  ( WrapCompDomain
  , WrapCompEcdhRecipe
  , wrapCompDomain
  , wrapCompEcdhKeyOk
  )
import Haskoki.Recipe.Cipher (cipherParamsValid, cipherRecipeFor)
import Haskoki.Registry (MechanismId (..))
import Haskoki.Request (OutputIntent (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  )

-- | The bad-handle code for the wrapping key of the running call.
wrappingHandleCode :: AttributeType -> ReturnCode
wrappingHandleCode usage
  | usage == AttrWrap = CKR_WRAPPING_KEY_HANDLE_INVALID
  | otherwise = CKR_UNWRAPPING_KEY_HANDLE_INVALID

-- | Resolve a wrapping key: the handle resolves to a visible object
-- carrying the required usage mark, listing the wrap mechanism in
-- its allowed mechanisms, and stored material. Every
-- caller is an AES-CBC wrap/unwrap path, so the key must be an AES
-- secret key; anything else (EC/RSA halves, generic secrets) is a
-- key-type refusal, never a silent coercion of foreign material.
-- Check order is usage, allowed list, then class\/type - unlike
-- operation init (type, class, allowed list, usage) - so an
-- unlisted mechanism on a wrong-type key reports
-- @CKR_KEY_FUNCTION_NOT_PERMITTED@ here. The RSA and EC-composition
-- helpers share this order.
withWrappingKey
  :: Model -> SessionState -> AttributeType -> String -> MechanismId -> ExternalHandle
  -> Either KeyDeny (ObjectId, ByteString)
withWrappingKey = withSecretWrappingKey [ckkAes]

-- | 'withWrappingKey' for a wrapping key of one of the given key
-- types: the cipher of the mechanism.
withSecretWrappingKey
  :: [Word64] -> Model -> SessionState -> AttributeType -> String -> MechanismId -> ExternalHandle
  -> Either KeyDeny (ObjectId, ByteString)
withSecretWrappingKey kinds model st usage label dMech h = do
  ost <- usableWrappingKey model st usage label dMech ckoSecretKey (`elem` kinds) h
  mat <- wrappingMaterial (keyBytesOf ost)
  Right (osId ost, mat)

-- | The key that a handle names, if it may do this work: visible in the
-- session, with the usage mark, with the mechanism in its allowed list, and
-- of the class and one of the key types that the mechanism takes.
usableWrappingKey
  :: Model -> SessionState -> AttributeType -> String -> MechanismId
  -> Word64 -> (Word64 -> Bool) -> ExternalHandle -> Either KeyDeny ObjectState
usableWrappingKey model st usage label dMech wantClass typeOk h = case resolveHandle model h of
  Nothing -> Left (KeyDeny (wrappingHandleCode usage)
    "unknown or destroyed wrapping-key handle")
  Just ost
    | not (objectVisible st ost) -> Left (KeyDeny (wrappingHandleCode usage)
        "wrapping key not visible in this session")
    | Map.lookup usage (osAttrs ost) /= Just (ValBool True) ->
        Left (KeyDeny CKR_KEY_FUNCTION_NOT_PERMITTED
          ("wrapping key does not permit " ++ label))
    | not (mechAllowed dMech ost) -> Left (KeyDeny CKR_KEY_FUNCTION_NOT_PERMITTED
        "mechanism is not in the key's allowed list")
    | Map.lookup AttrClass (osAttrs ost) == Just (ValULong wantClass)
    , Just (ValULong kty) <- Map.lookup AttrKeyType (osAttrs ost)
    , typeOk kty -> Right ost
    | otherwise -> Left (KeyDeny (if usage == AttrWrap
                                    then CKR_WRAPPING_KEY_TYPE_INCONSISTENT
                                    else CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)
        ("the mechanism does not take a key of this class or type for " ++ label))

-- | What the work needs of the key. Each stored key has it.
wrappingMaterial :: Maybe a -> Either KeyDeny a
wrappingMaterial = maybe
  (Left (KeyDeny CKR_GENERAL_ERROR "wrapping key lacks material")) Right

-- | Modulus byte width of an RSA key object: the stored DER first, the
-- stamped @CKA_MODULUS@ for material that does not parse.
rsaModulusBytes :: ObjectState -> Maybe Int
rsaModulusBytes ost = (keyBytesOf ost >>= rsaDerModulusBytes) <|> stamped
  where
    stamped = case Map.lookup AttrModulus (osAttrs ost) of
      Just (ValBytes n)
        | width <- BS.length (BS.dropWhile (== 0) n), width > 0 -> Just width
      _ -> Nothing

-- | An RSA key that wraps (the public half) or unwraps (the private half),
-- with the width of its modulus in bytes.
withRsaWrappingKey
  :: Model -> SessionState -> AttributeType -> String -> MechanismId -> Word64 -> ExternalHandle
  -> Either KeyDeny (ObjectId, Int)
withRsaWrappingKey model st usage label dMech wantClass h = do
  ost <- usableWrappingKey model st usage label dMech wantClass (== ckkRsa) h
  width <- wrappingMaterial (rsaModulusBytes ost)
  Right (osId ost, width)

-- | The key of an ECDH composition, with its material and domain. Wrapping
-- takes the public key of the recipient, as the agreement runs with a
-- temporary pair; unwrapping takes the private key. The mechanism decides
-- between EC and Montgomery keys.
withEcCompWrappingKey
  :: Model -> SessionState -> AttributeType -> String -> MechanismId -> WrapCompEcdhRecipe
  -> ExternalHandle -> Either KeyDeny (ObjectId, ByteString, WrapCompDomain)
withEcCompWrappingKey model st usage label dMech r h = do
  ost <- usableWrappingKey model st usage label dMech wantClass (wrapCompEcdhKeyOk r) h
  mat <- wrappingMaterial (keyBytesOf ost)
  Right (osId ost, mat, wrapCompDomain mat)
  where
    wantClass = if usage == AttrWrap then ckoPublicKey else ckoPrivateKey

-- | Resolve a wrap target: the handle resolves to a visible
-- extractable object carrying stored material. A private key wraps
-- as PKCS#8; a public key does not wrap.
withWrapTarget
  :: Model -> SessionState -> ExternalHandle
  -> Either KeyDeny ByteString
withWrapTarget model st h = case resolveHandle model h of
  Nothing -> Left (KeyDeny CKR_KEY_HANDLE_INVALID
    "unknown or destroyed target handle")
  Just ost
    | not (objectVisible st ost) -> Left (KeyDeny CKR_KEY_HANDLE_INVALID
        "target not visible in this session")
    | Map.lookup AttrClass (osAttrs ost) == Just (ValULong ckoPublicKey) ->
        Left (KeyDeny CKR_KEY_NOT_WRAPPABLE "a public key is not wrapped")
    | Map.lookup AttrExtractable (effectiveAttrs (osAttrs ost))
        /= Just (ValBool True) ->
        Left (KeyDeny CKR_KEY_UNEXTRACTABLE "target is not extractable")
    | otherwise -> case keyBytesOf ost of
        Just mat -> Right (exportPrivateKeyInfo (osAttrs ost) mat)
        Nothing -> Left (KeyDeny CKR_KEY_NOT_WRAPPABLE
          "target carries no key material")

-- | Padding overhead per RSA wrap mechanism: v1.5 takes empty
-- parameters and 11 bytes; OAEP takes the labeled
-- @oaep-params\/1@ parameters and 2*hLen+2 over the main hash
-- width; X.509 takes empty parameters and zero overhead (raw
-- block). Rejected shapes are argument errors (parse-first).
rsaWrapOverhead :: MechanismId -> ByteString -> Either KeyDeny Int
rsaWrapOverhead mech params
  | mech == rsaPkcsMech = case rsaPkcs1RecipeFor mech of
      Just r | rsaPkcs1ParamsValid r params -> Right 11
      _ -> Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
        "RSA v1.5 wrap takes empty mechanism parameters")
  | mech == rsaX509Mech = case rsaX509RecipeFor mech of
      Just r | rsaX509ParamsValid r params -> Right 0
      _ -> Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
        "RSA-X.509 wrap takes empty mechanism parameters")
  | otherwise = case rsaOaepRecipeFor mech of
      Just r | rsaOaepParamsValid r params ->
        case decodeOaepParams params of
          Just (d, _, _) -> case digestWidth d of
            Just h -> Right (2 * h + 2)
            -- Unreachable post-validation (the width table covers
            -- every code the codec admits); typed, never a crash.
            Nothing -> Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
              "RSA-OAEP hash width is unknown")
          Nothing -> Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
            "RSA-OAEP mechanism parameters rejected by the recipe")
      _ -> Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
        "RSA-OAEP mechanism parameters rejected by the recipe")

-- | Plan one RSA wrap: the public wrapping key needs the wrap
-- mark, the target must be extractable, and the raw material must
-- fit the padding input bound (over the wrapping key's modulus
-- width). Length queries and short buffers answer the
-- modulus-wide blob length and plan no crypto; a sufficient
-- buffer plans one wrap effect over the raw material.
planRsaWrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ExternalHandle -> OutputIntent
  -> KeyPlan
planRsaWrapKey model st mech params wrapH targetH intent =
  case rsaWrapOverhead mech params of
    Left deny -> KeyDenied deny
    Right over ->
      case withRsaWrappingKey model st AttrWrap "wrapping" mech ckoPublicKey wrapH of
        Left deny -> KeyDenied deny
        Right (wrapOid, k) -> case withWrapTarget model st targetH of
          Left deny -> KeyDenied deny
          Right mat
            | BS.length mat > k - over -> KeyDenied (KeyDeny CKR_DATA_LEN_RANGE
                "wrap payload escapes the RSA input bound")
            | otherwise ->
                answerWrapLength k intent (FxWrap mech (Just wrapOid) params mat)

-- | A secret-key CBC mechanism that wraps: its block width, the key
-- types of its wrapping key, and whether it pads with PKCS#7
-- (the CBC_PAD mechanisms, PKCS#11 v3.2 section 6.10.6) or with
-- zeros (CKM_AES_CBC, section 6.10.5).
data CbcWrap = CbcWrap
  { cwBlock :: !Int
  , cwKinds :: ![Word64]
  , cwPkcs7 :: !Bool
  }

cbcWrap :: MechanismId -> Maybe CbcWrap
cbcWrap mech = lookup mech
  [ (aesCbcMech, CbcWrap 16 [ckkAes] False)
  , (aesCbcPadMech, CbcWrap 16 [ckkAes] True)
  , (des3CbcPadMech, CbcWrap 8 [ckkDes3, ckkDes2] True)
  , (camelliaCbcPadMech, CbcWrap 16 [ckkCamellia] True)
  , (ariaCbcPadMech, CbcWrap 16 [ckkAria] True)
  , (seedCbcPadMech, CbcWrap 16 [ckkSeed] True)
  , (blowfishCbcPadMech, CbcWrap 8 [ckkBlowfish] True)
  ]

isCbcWrapMech :: MechanismId -> Bool
isCbcWrapMech = isJust . cbcWrap

-- | Plan one CBC wrap: the wrapping key needs the wrap mark, the
-- target must be extractable. The material is padded as the
-- mechanism says. Length queries and short buffers answer the
-- padded length and plan no crypto; a sufficient buffer plans one
-- wrap effect over the padded material.
planCbcWrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ExternalHandle -> OutputIntent
  -> KeyPlan
planCbcWrapKey model st mech iv wrapH targetH intent = case cbcWrap mech of
  Nothing -> KeyDenied (KeyDeny CKR_MECHANISM_INVALID
    ("not a CBC wrap mechanism: " ++ show mech))
  Just row
    | BS.length iv /= cwBlock row -> KeyDenied (KeyDeny CKR_MECHANISM_PARAM_INVALID
        ("CBC wrap needs an IV of one block, " ++ show (cwBlock row) ++ " bytes"))
    | otherwise ->
        case withSecretWrappingKey (cwKinds row) model st AttrWrap "wrapping" mech wrapH of
          Left deny -> KeyDenied deny
          Right (wrapOid, _) -> case withWrapTarget model st targetH of
            Left deny -> KeyDenied deny
            Right mat -> case pad row mat of
              Nothing -> KeyDenied (KeyDeny CKR_GENERAL_ERROR
                "wrap payload escapes the PKCS#7 range")
              Just padded -> answerWrapLength (BS.length padded) intent
                (FxWrap mech (Just wrapOid) iv padded)
  where
    pad row
      | cwPkcs7 row = pkcs7Pad (cwBlock row)
      | otherwise = Just . zeroPad (cwBlock row)

-- | Plan one RSA unwrap: the private wrapping key needs the
-- unwrap mark, the blob must be exactly modulus-wide, and the
-- template must name the new key's class and key type explicitly
-- (the blob carries no header). Admission gates last
-- (parse-first): mechanism, parameters, key, blob, template,
-- then admission just before the effect. The pending work is raw
-- (no PKCS#7 framing to strip).
planRsaUnwrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ByteString -> [(AttributeType, AttributeValue)]
  -> KeyPlan
planRsaUnwrapKey model st mech params wrapH blob tmpl =
  case validated of
    Left deny -> KeyDenied deny
    Right (pw, fx) -> KeyEffect pw fx
  where
    validated =
      case rsaWrapOverhead mech params of
        Left deny -> Left deny
        Right _ -> case withRsaWrappingKey model st AttrUnwrap "unwrapping" mech ckoPrivateKey wrapH of
          Left deny -> Left deny
          Right (wrapOid, k)
            | BS.length blob /= k ->
                Left (KeyDeny CKR_WRAPPED_KEY_LEN_RANGE
                  "wrapped blob length mismatches the RSA modulus")
            | not (any ((== AttrKeyType) . fst) tmpl) ->
                Left (KeyDeny CKR_TEMPLATE_INCOMPLETE
                  "unwrap template must name the key type")
            | otherwise -> case checkUnwrapTemplate tmpl of
                Left deny -> Left deny
                Right attrs
                  | mech == rsaX509Mech -> case Map.lookup AttrValueLen attrs of
                      Just (ValULong n)
                        | n >= 1 && fromIntegral n <= k -> Right
                            ( PwUnwrapTail (pendingFromAttrs st (stampKey Unwrapped attrs)) k (fromIntegral n)
                            , FxUnwrap mech (Just wrapOid) params blob
                            )
                        | otherwise -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
                            ("X.509 unwrap length escapes the modulus width: " ++ show n))
                      Just _ -> Left (KeyDeny CKR_TEMPLATE_INCONSISTENT
                        "X.509 unwrap value length is malformed")
                      Nothing -> Left (KeyDeny CKR_TEMPLATE_INCOMPLETE
                        "X.509 unwrap needs CKA_VALUE_LEN")
                  | otherwise -> Right
                      ( PwUnwrapRaw (pendingFromAttrs st (stampKey Unwrapped attrs))
                      , FxUnwrap mech (Just wrapOid) params blob
                      )

-- | Plan one AES key-wrap wrap: the wrapping key needs the wrap
-- mark (AES secret: 'withWrappingKey'), the target must be
-- extractable, the parameter is
-- an optional initial value. KW pads the
-- material with zeros to a multiple of 8 and needs 9 bytes or
-- more; KWP (both names) needs non-empty material. Both answer
-- ceil8 + 8.
-- Length queries and short buffers answer the expanded length and
-- plan no crypto; a sufficient buffer plans one wrap effect over
-- the raw material.
planAesKwWrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ExternalHandle -> OutputIntent
  -> KeyPlan
planAesKwWrapKey model st mech params wrapH targetH intent
  | not (kwInitialValueOk mech params) =
      KeyDenied (KeyDeny CKR_MECHANISM_PARAM_INVALID
        "AES key wrap initial value has the wrong length")
  | otherwise = case withWrappingKey model st AttrWrap "wrapping" mech wrapH of
      Left deny -> KeyDenied deny
      Right (wrapOid, _) -> case withWrapTarget model st targetH of
        Left deny -> KeyDenied deny
        Right mat -> case kwBlobLen mech (BS.length mat) of
          Nothing -> KeyDenied (KeyDeny CKR_DATA_LEN_RANGE
            "wrap payload escapes the key-wrap length rules")
          Just blobLen ->
            let payload
                  | mech == aesKwMech = zeroPad 8 mat
                  | otherwise = mat
            in answerWrapLength blobLen intent (FxWrap mech (Just wrapOid) params payload)

-- | The parameter of a key-wrap mechanism: nothing, or an initial
-- value of the mechanism's width (PKCS#11 v3.2 section 6.16.2).
kwInitialValueOk :: MechanismId -> ByteString -> Bool
kwInitialValueOk mech params =
  maybe False (`cipherParamsValid` params) (cipherRecipeFor mech)

-- | Zeros on the trailing end, up to a multiple of the block.
zeroPad :: Int -> ByteString -> ByteString
zeroPad width bs = bs <> BS.replicate ((- BS.length bs) `mod` width) 0

-- | Answer a wrap length query: size-null reports the blob length,
-- a short buffer reports it with 'CKR_BUFFER_TOO_SMALL', otherwise
-- the wrap effect runs.
answerWrapLength :: Int -> OutputIntent -> CryptoEffect -> KeyPlan
answerWrapLength blobLen intent fx =
  withOutputOf "wrapped" blobLen intent (KeyEffect (PwBlobOut "wrapped" WrapOrdinary) fx)

-- | Wrapped-blob length for a payload length, or 'Nothing' when
-- the payload violates the row's floor (KW: >= 9; KWP under
-- either name: >= 1). KW takes two 8-byte blocks or more (NIST
-- SP 800-38F section 5.3.1), and the unwrap side cuts at most 7
-- padding bytes (PKCS#11 v3.2 section 6.16.3), so 1 to 8 bytes
-- have no KW form. Non-wrap mechanisms answer
-- 'Nothing' (the dispatch guards first; total anyway).
kwBlobLen :: MechanismId -> Int -> Maybe Int
kwBlobLen mech n
  | mech == aesKwMech, n >= 9 = Just padded
  | mech == aesKwPadMech || mech == aesKwpMech, n >= 1 = Just padded
  | otherwise = Nothing
  where
    padded = n + (8 - n `mod` 8) `mod` 8 + 8

-- | Plan one CBC unwrap: the wrapping key needs the unwrap
-- mark, the blob must be block-aligned, and the template must
-- name the new key's class and key type explicitly (the blob
-- carries no header). Admission gates last (parse-first):
-- mechanism, IV, blob, key, template, then the bound check just
-- before the effect.
planCbcUnwrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ByteString -> [(AttributeType, AttributeValue)]
  -> KeyPlan
planCbcUnwrapKey model st mech iv wrapH blob tmpl =
  case maybe (Left notCbc) validated (cbcWrap mech) of
    Left deny -> KeyDenied deny
    Right (pw, fx) -> KeyEffect pw fx
  where
    notCbc = KeyDeny CKR_MECHANISM_INVALID ("not a CBC wrap mechanism: " ++ show mech)
    validated row
      | BS.length iv /= cwBlock row = Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
          ("CBC unwrap needs an IV of one block, " ++ show (cwBlock row) ++ " bytes"))
      | BS.null blob || BS.length blob `mod` cwBlock row /= 0 =
          Left (KeyDeny CKR_WRAPPED_KEY_LEN_RANGE "wrapped blob is not block-aligned")
      | not (any ((== AttrKeyType) . fst) tmpl) =
          Left (KeyDeny CKR_TEMPLATE_INCOMPLETE
            "unwrap template must name the key type")
      | otherwise = case withSecretWrappingKey (cwKinds row) model st AttrUnwrap "unwrapping" mech wrapH of
          Left deny -> Left deny
          Right (wrapOid, _) -> case checkUnwrapTemplate tmpl of
            Left deny -> Left deny
            Right attrs -> Right
              ( finisher row (pendingFromAttrs st (stampKey Unwrapped attrs))
              , FxUnwrap mech (Just wrapOid) iv blob
              )
    finisher row po
      | not (cwPkcs7 row) = PwUnwrapZeros po (cwBlock row)
      | cwBlock row == 8 = PwUnwrapPad8 po
      | otherwise = PwUnwrap po WrapOrdinary

-- | Plan one AES key-wrap unwrap: the parameter is an
-- optional initial value, the blob
-- must satisfy the row's framing (KW: multiple-of-8 >= 24; KWP
-- under either name: multiple-of-8 >= 16), the wrapping key needs
-- the unwrap mark (AES secret), and the template must name the
-- new key's class and key type explicitly (the blob carries no
-- header). Admission gates last (parse-first). KWP's pending work
-- is raw (the backend answers exact plaintext, consumed framing);
-- KW's cuts the zero padding, KW-PKCS7's the PKCS#7 padding.
planAesKwUnwrapKey
  :: Model -> SessionState -> MechanismId -> ByteString
  -> ExternalHandle -> ByteString -> [(AttributeType, AttributeValue)]
  -> KeyPlan
planAesKwUnwrapKey model st mech params wrapH blob tmpl =
  case validated of
    Left deny -> KeyDenied deny
    Right (pw, fx) -> KeyEffect pw fx
  where
    validated
      | not (kwInitialValueOk mech params) =
          Left (KeyDeny CKR_MECHANISM_PARAM_INVALID
            "AES key unwrap initial value has the wrong length")
      | not (kwBlobFramed mech (BS.length blob)) =
          Left (KeyDeny CKR_WRAPPED_KEY_LEN_RANGE
            "wrapped blob violates key-wrap framing")
      | not (any ((== AttrKeyType) . fst) tmpl) =
          Left (KeyDeny CKR_TEMPLATE_INCOMPLETE
            "unwrap template must name the key type")
      | otherwise = case withWrappingKey model st AttrUnwrap "unwrapping" mech wrapH of
          Left deny -> Left deny
          Right (wrapOid, _) -> case checkUnwrapTemplate tmpl of
            Left deny -> Left deny
            Right attrs -> Right
              ( finisher
                  (pendingFromAttrs st (stampKey Unwrapped attrs))
              , FxUnwrap mech (Just wrapOid) params blob
              )
    finisher
      | mech == aesKwMech = (`PwUnwrapZeros` 8)
      | mech == aesKwp7Mech = PwUnwrapPad8
      | otherwise = PwUnwrapRaw

-- | Wrapped-blob framing check: KW blobs are multiple-of-8 >= 24
-- (16-byte minimum plaintext plus IV); KWP blobs under either
-- name are multiple-of-8 >= 16; KW-PKCS7 frames like KW (the
-- padded image is the KW plaintext).
kwBlobFramed :: MechanismId -> Int -> Bool
kwBlobFramed mech n
  | mech == aesKwMech = n >= 24 && n `mod` 8 == 0
  | mech == aesKwp7Mech = n >= 24 && n `mod` 8 == 0
  | mech == aesKwPadMech || mech == aesKwpMech =
      n >= 16 && n `mod` 8 == 0
  | otherwise = False
