{- | Object creation planning.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Object.PlanCreate
  ( planCreateObject
  , ImportCheck (..)
  , importCheck
  , exportPrivateKeyInfo
  , importPrivateKeyInfo
  ) where

import Control.Monad (foldM, guard)

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.List (find)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import Data.Word (Word64)
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , historyAttrs
  , keyUsageAttrs
  , stampKeyDefaults
  )
import Haskoki.Bytes (bitsOf)
import Haskoki.Der.Primitives (derSeq, derSmallInt, seqTop, whole)
import Haskoki.Der (RsaCrt (..), curveNameOf, derOctet, dhPkcs8Fields, dsaPkcs8Fields, ecParamsNameOfOid, ecPkcs8Fields, eddsaPkcs8Fields, mldsaPkcs8Fields, mlkemPkcs8Fields, montgomeryPkcs8Fields, parseRsaPrivate, pkcs8Bare, sec1Scalar, slhdsaPkcs8Fields)
import Haskoki.Der
  ( curveCoordLen, curveOidOfParams, curveOrderOfOid, dhPrivateDer, dhPrivateDerQ, dhPublicDer, dhPublicDerQ, dsaPrivateDer, dsaPublicDer,
   ecPrivateDer, ecPublicDer, eddsaPrivateDer, eddsaPublicDer,
   edwardsOidOfParams, edwardsPointOnCurve, edwardsWidthsOfParams, mldsaOidOfCkp,
   montgomeryOidOfParams, montgomeryPrivateDer, montgomeryPublicDer,
   montgomeryWidthOfParams, unwrapMontgomeryPoint,
   mldsaPrivateDer, mldsaPublicDer, mldsaWidthsOfOid,
   slhdsaOidOfCkp, slhdsaPrivateDer, slhdsaPublicDer,
   slhdsaWidthsOfOid,
   mlkemEkWellFormed, mlkemOidOfCkp,
   mlkemPrivateDer, mlkemPublicDer, mlkemWidthsOfOid,
   pkcs8KeyOctets, pqcExpandedKey, pqcSeedDer,
   rsaPrivateDer, rsaPublicDer,
   namesCurve, otherEcPointForm, unwrapEcPoint, unwrapEdwardsPoint)
import Haskoki.Attribute.Generated (mustClassId)
import Haskoki.Model
  ( Model (..)
  , nextObjectId
  , SessionState (..)
  , tokenProtected
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection
  , StateDelta (..)
  )
import Haskoki.Request (OutputRegion (..))
import Haskoki.Session (SessionLogin (LoginSO), admitCode, admitPrivate, admitWritable)
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  )
import Haskoki.Object.Handles
import Haskoki.Object.PlanCerts
import Haskoki.Object.PlanReject
import Haskoki.Object.StorageAttrs
import Haskoki.Object.TemplateValidation

-- | Stamp one imported key: the caller-wins protection and usage
-- defaults plus import history. Imported material was exposed outside the
-- token, so history and origin read false (secret and private
-- keys take false history rows; public keys take the origin pair
-- and own no history rows). Non-key classes pass through
-- unchanged. Runs after 'importMaterial', before admission.
stampCreatedKey :: Map AttributeType AttributeValue -> Map AttributeType AttributeValue
stampCreatedKey attrs = case Map.lookup AttrClass attrs of
  Just (ValULong c)
    | c == ckoPublicKey ->
        Map.insert AttrKeyGenMechanism (ValULong maxBound)
          (Map.insert AttrLocal (ValBool False) (filled c))
    | c == ckoPrivateKey || c == ckoSecretKey ->
        Map.insert AttrKeyGenMechanism (ValULong maxBound)
          (Map.insert AttrLocal (ValBool False)
            (Map.insert AttrNeverExtractable (ValBool False)
              (Map.insert AttrAlwaysSensitive (ValBool False) (filled c))))
  _ -> attrs
  where
    filled c = stampUsageDefaults (stampKeyDefaults c attrs)

-- | Plan object creation: validate the template, derive key-import
-- material ('importMaterial'), stamp creation history on keys,
-- then allocate the object id and handle deterministically from
-- the model counters. A failed template leaves no partial object
-- and no binding.
planCreateObject
  :: Model -> SessionState -> [(AttributeType, AttributeValue)] -> PlanResult
planCreateObject model st tmpl = case validateTemplate tmpl of
  Left (TemplateContradiction t) -> templateReject CKR_TEMPLATE_INCONSISTENT
    ("contradictory attribute: " ++ show t)
  Left (TemplateWrongType t) -> templateReject CKR_ATTRIBUTE_VALUE_INVALID
    ("wrong shape for attribute: " ++ show t)
  Left (TemplateBadValue t) -> templateReject CKR_ATTRIBUTE_VALUE_INVALID
    ("undefined value for attribute: " ++ show t)
  Left TemplateIncomplete -> templateReject CKR_TEMPLATE_INCOMPLETE
    "template is missing the class"
  Right attrs
    | Just t <- find (`elem` historyAttrs) (Map.keys attrs) ->
        templateReject CKR_ATTRIBUTE_READ_ONLY
          ("history attribute not allowed in creation template: " ++ show t)
    | Map.lookup AttrClass attrs == Just (ValULong (mustClassId "CKO_PROFILE")) ->
        templateReject CKR_ATTRIBUTE_VALUE_INVALID
          "the token itself makes the profile objects"
    | Map.lookup AttrClass attrs == Just (ValULong (mustClassId "CKO_MECHANISM")) ->
        templateReject CKR_ATTRIBUTE_VALUE_INVALID
          "the token itself makes the mechanism objects"
    | not (isKeyClass attrs)
    , Just t <- find (`elem` keyUsageAttrs) (Map.keys attrs) ->
        templateReject CKR_TEMPLATE_INCONSISTENT
          ("key usage attribute does not apply to this object: " ++ show t)
    | otherwise -> case checkCertificateDates attrs of
    Left e -> templateReject CKR_ATTRIBUTE_VALUE_INVALID
      ("certificate date: " ++ show e)
    Right () -> case checkCertificateTemplate attrs of
      Left TemplateIncomplete -> templateReject CKR_TEMPLATE_INCOMPLETE
        "the certificate or trust template lacks a required attribute"
      Left e -> templateReject CKR_TEMPLATE_INCONSISTENT
        ("certificate template: " ++ show e)
      Right () -> case importMaterial attrs of
            Left (code, msg) -> templateReject code msg
            Right stored0
              | Left deny <- admitPrivate (ssLogin st) (mergedIsPrivate stored) ->
                  templateReject (admitCode deny)
                    "only the normal user may create private objects"
              | Left deny <- admitWritable (tokenProtected model (ssSlot st)) (ssReadOnly st) (mergedIsToken stored) ->
                  templateReject (admitCode deny)
                    "cannot create token objects here: read-only session or write-protected token"
              | Map.lookup AttrTrusted stored == Just (ValBool True)
              , ssLogin st /= LoginSO ->
                  templateReject CKR_ATTRIBUTE_READ_ONLY
                    "only the security officer may create TRUSTED=true objects"
              | otherwise ->
                let oid = nextObjectId model owner
                    h = ExternalHandle (mNextHandle model)
                    owner
                      | mergedIsToken stored = Nothing
                      | otherwise = Just (ssId st)
                in Immediate PreparedCommit
                  { pcCode = CKR_OK
                  , pcDelta = StateDelta
                      [ DeltaCreateObjectFull oid stored owner (ssSlot st)
                      , DeltaBindHandle h oid
                      ]
                  , pcPersist = []
                  , pcOutputs = [NativeOutput (RegionHandle "object") (encodeHandle h)]
                  , pcReleases = []
                  , pcReasons = ["created object " ++ show oid]
                  }
              where
                stored = stampCreatedKey stored0


-- | A question about the key in a creation template that only the
-- engine can answer. Planning is pure, so the caller asks it before
-- planning the creation.
data ImportCheck = ImportCheck
  { icPrivate :: !Bool -- ^ whether 'icDer' is PKCS#8 (else SPKI)
  , icDer :: !ByteString -- ^ key DER for the engine to load
  , icResume :: Maybe ByteString
      -> Either Rejection [(AttributeType, AttributeValue)]
    -- ^ the engine's encoding of the key ('Nothing' when it refuses
    -- the key) -> the template to plan
  }

-- | The engine check a creation template needs, if any. An ML-DSA
-- or ML-KEM seed must expand to the private value next to it, or the
-- token would hold two different keys in one object; without a value
-- the expanded key becomes the value. An EC public point must lie on
-- its curve (Edwards points are checked by the planner itself).
-- Templates the planner refuses anyway answer 'Nothing', so its codes
-- stand.
importCheck :: [(AttributeType, AttributeValue)] -> Maybe ImportCheck
importCheck tmpl = case validateTemplate tmpl of
  Left _ -> Nothing
  Right attrs -> case (Map.lookup AttrClass attrs, Map.lookup AttrKeyType attrs) of
    (Just (ValULong c), Just (ValULong k))
      | c == ckoPrivateKey && k == ckkMlDsa -> seeded attrs mldsaOidOfCkp mldsaSeedLen
      | c == ckoPrivateKey && k == ckkMlKem -> seeded attrs mlkemOidOfCkp mlkemSeedLen
      | c == ckoPublicKey && k == ckkEc -> publicPoint attrs
    _ -> Nothing
  where
    publicPoint attrs = case Map.lookup AttrValue <$> importMaterial attrs of
      Right (Just (ValBytes spki)) -> Just ImportCheck
        { icPrivate = False
        , icDer = spki
        , icResume = maybe (Left (templateRejection CKR_ATTRIBUTE_VALUE_INVALID
            "CKA_EC_POINT is not a point on the curve")) (const (Right tmpl))
        }
      _ -> Nothing
    seeded attrs oidOf seedLen = case
      (Map.lookup AttrParameterSet attrs, Map.lookup AttrSeed attrs) of
      (Just (ValULong set), Just (ValBytes seed)) -> do
        oid <- oidOf (fromIntegral set)
        guard (BS.length seed == seedLen)
        Just ImportCheck
          { icPrivate = True
          , icDer = pqcSeedDer oid seed
          , icResume = \enc -> case enc >>= pkcs8KeyOctets >>= pqcExpandedKey of
              Nothing -> Left (templateRejection CKR_ATTRIBUTE_VALUE_INVALID
                "the engine refused the private key seed")
              Just expanded -> case Map.lookup AttrValue attrs of
                Nothing -> Right (tmpl ++ [(AttrValue, ValBytes expanded)])
                Just v
                  | v == ValBytes expanded -> Right tmpl
                  | otherwise -> Left (templateRejection CKR_TEMPLATE_INCONSISTENT
                      "CKA_SEED does not expand to CKA_VALUE")
          }
      _ -> Nothing

-- | The PKCS#8 @PrivateKeyInfo@ of a stored private key, the form in
-- which a private key is wrapped. Most keys are stored in this form;
-- generated EC keys are bare SEC1, and an ML-DSA or ML-KEM key
-- imported without its seed has no standard framing. Other objects
-- pass through.
exportPrivateKeyInfo :: Map AttributeType AttributeValue -> ByteString -> ByteString
exportPrivateKeyInfo attrs mat = fromMaybe mat $
  case (Map.lookup AttrClass attrs, Map.lookup AttrKeyType attrs) of
    (Just (ValULong c), Just (ValULong k))
      | c /= ckoPrivateKey -> Nothing
      | k == ckkEc, Just (ValBytes params) <- Map.lookup AttrEcParams attrs ->
          ecPrivateDer <$> curveOidOfParams params <*> sec1Scalar mat
      | k == ckkMlDsa, Just (ValULong n) <- Map.lookup AttrParameterSet attrs -> do
          oid <- mldsaOidOfCkp (fromIntegral n)
          (_, privW, _) <- mldsaWidthsOfOid oid
          expanded <- pkcs8KeyOctets mat
          guard (BS.length expanded == privW)
          pure (expandedOnly oid expanded)
      | k == ckkMlKem, Just (ValULong n) <- Map.lookup AttrParameterSet attrs -> do
          oid <- mlkemOidOfCkp (fromIntegral n)
          (_, dkW, _) <- mlkemWidthsOfOid oid
          guard (BS.length mat == dkW)
          pure (expandedOnly oid mat)
    _ -> Nothing
  where
    expandedOnly oid key = derSeq [derSmallInt 0, derSeq [oid], derOctet (derOctet key)]

-- | Complete the attributes of an unwrapped private key from its
-- PKCS#8 @PrivateKeyInfo@: the key parts join the template (a part
-- that the template names with another value is a contradiction; a
-- curveName stays, because PKCS#8 has only the OID),
-- then the key takes the path of an imported key.
importPrivateKeyInfo
  :: Map AttributeType AttributeValue -> ByteString
  -> Either (ReturnCode, String) (Map AttributeType AttributeValue)
importPrivateKeyInfo tmpl der = case Map.lookup AttrKeyType tmpl of
  Just (ValULong k) | Just parts <- pkcs8Bare der >>= privateKeyParts k -> do
    attrs <- foldM merge tmpl parts
    case importMaterial attrs of
      Left (CKR_CURVE_NOT_SUPPORTED, msg) -> Left (CKR_CURVE_NOT_SUPPORTED, msg)
      Left (_, msg) -> Left (CKR_WRAPPED_KEY_INVALID, msg)
      Right done -> Right done
  _ -> Left (CKR_WRAPPED_KEY_INVALID,
    "unwrapped bytes are not a private key of the template's type")
  where
    merge attrs (t, v) = case Map.lookup t attrs of
      Just (ValBytes form) | t == AttrEcParams, Just name <- curveNameOf form
        , v == ValBytes name -> Right attrs
      Just v' | minimal v' /= minimal v -> Left (CKR_TEMPLATE_INCONSISTENT,
        "template differs from the wrapped key: " ++ show t)
      _ -> Right (Map.insert t v attrs)
    -- Big integers may carry leading zeros.
    minimal (ValBytes bs) = ValBytes (BS.dropWhile (== 0) bs)
    minimal v = v

-- | The creation attributes of a private key in PKCS#8.
privateKeyParts :: Word64 -> ByteString -> Maybe [(AttributeType, AttributeValue)]
privateKeyParts k der
  | k == ckkRsa = do
      crt <- parseRsaPrivate der
      pure [ (AttrModulus, ValBytes (crtN crt)), (AttrPublicExponent, ValBytes (crtE crt))
           , (AttrPrivateExponent, ValBytes (crtD crt)), (AttrPrime1, ValBytes (crtP crt))
           , (AttrPrime2, ValBytes (crtQ crt)), (AttrExponent1, ValBytes (crtDp crt))
           , (AttrExponent2, ValBytes (crtDq crt)), (AttrCoefficient, ValBytes (crtQinv crt)) ]
  | k == ckkEc = curve <$> ecPkcs8Fields der
  | k == ckkEcEdwards = curve <$> eddsaPkcs8Fields der
  | k == ckkEcMontgomery = curve <$> montgomeryPkcs8Fields der
  | k == ckkDsa = do
      (p, q, g, x) <- dsaPkcs8Fields der
      pure [ (AttrPrime, ValBytes p), (AttrSubprime, ValBytes q)
           , (AttrBase, ValBytes g), (AttrValue, ValBytes x) ]
  | k == ckkDh || k == ckkX9_42Dh = do
      (p, g, q, x) <- dhPkcs8Fields der
      pure ([(AttrPrime, ValBytes p), (AttrBase, ValBytes g), (AttrValue, ValBytes x)]
        ++ [(AttrSubprime, ValBytes b) | Just b <- [q]])
  | k == ckkMlDsa = pqc mldsaOidOfCkp [1 .. 3] mldsaPkcs8Fields
  | k == ckkMlKem = pqc mlkemOidOfCkp [1 .. 3] mlkemPkcs8Fields
  | k == ckkSlhDsa = do
      (oid, raw) <- slhdsaPkcs8Fields der
      set <- find ((== Just oid) . slhdsaOidOfCkp) [1 .. 12]
      pure [(AttrParameterSet, ValULong (fromIntegral set)), (AttrValue, ValBytes raw)]
  | otherwise = Nothing
  where
    curve (params, d) =
      [ (AttrEcParams, ValBytes (fromMaybe params (ecParamsNameOfOid params)))
      , (AttrValue, ValBytes d) ]
    -- With the seed when the wrapped key carries both forms, else
    -- the expanded key alone.
    pqc oidOf sets fields = do
      [_ver, algId, _oct] <- whole 0x30 der >>= seqTop
      [oid] <- whole 0x30 algId >>= seqTop
      set <- find ((== Just oid) . oidOf) sets
      expanded <- pkcs8KeyOctets der >>= pqcExpandedKey
      pure ([ (AttrParameterSet, ValULong (fromIntegral set)), (AttrValue, ValBytes expanded) ]
        ++ [ (AttrSeed, ValBytes seed) | Just (_, seed, _) <- [fields der] ])

-- | Seed lengths: the ML-DSA @xi@ and the ML-KEM @d || z@.
mldsaSeedLen, mlkemSeedLen :: Int
mldsaSeedLen = 32
mlkemSeedLen = 64

-- | Parameters outside the key type's curve table: a curve this type
-- does not serve, or bytes that name none.
curveRejection :: ByteString -> String -> (ReturnCode, String)
curveRejection params family
  | namesCurve params =
      (CKR_CURVE_NOT_SUPPORTED, "unsupported " ++ family ++ " curve parameters")
  | otherwise =
      (CKR_DOMAIN_PARAMS_INVALID, "malformed " ++ family ++ " curve parameters")

-- | Key-import material: RSA/EC public/private templates carry
-- components, but the engine consumes PKCS#8/SPKI DER in 'AttrValue'
-- (the same shape key generation stores). For those shapes,
-- require the complete component set ('CKR_TEMPLATE_INCOMPLETE'
-- when short), assemble the DER, and store it as the value
-- alongside the verbatim components. An RSA public import
-- additionally stamps @CKA_MODULUS_BITS@ (the true bit width of the
-- modulus) and refuses a template that supplies one;
-- the private half carries no size, per PKCS#11 3.2 section 6.1.
-- An explicit value next to
-- components contradicts (inconsistent), except the EC private
-- scalar, which arrives as the value and is consumed by the
-- assembly. Malformed parts refuse as inconsistent; foreign curves
-- refuse as 'CKR_CURVE_NOT_SUPPORTED'. ML-DSA halves assemble
-- from the parameter set plus the raw key value (the public
-- value, the private expanded key); a seed-only private template
-- arrives here with the value 'importCheck' expanded. DH halves assemble
-- from prime/base plus the raw value
-- (the public y, the private x); X9.42 additionally requires
-- the subprime while a PKCS#3 template carrying one refuses
-- inconsistent. SLH-DSA halves assemble the same way (the public
-- value, the private 4n secret). Secret keys require the key
-- type and the value, cohere the value with an explicit value length, restrict AES to
-- its fixed lengths, and stamp a derived value length when the
-- caller omits it. A public or private object with a symmetric key
-- type refuses as inconsistent. Anything else stores verbatim.
importMaterial
  :: Map AttributeType AttributeValue
  -> Either (ReturnCode, String) (Map AttributeType AttributeValue)
importMaterial attrs = case (classOf, keyTypeOf) of
  ( Just c, Just k)
    | c == ckoPrivateKey && k == ckkRsa -> rsaPrivate
    | c == ckoPublicKey && k == ckkRsa -> rsaPublic
    | c == ckoPrivateKey && k == ckkEc -> ecPrivate
    | c == ckoPublicKey && k == ckkEc -> ecPublic
    | c == ckoPrivateKey && k == ckkDsa -> dsaPrivate
    | c == ckoPublicKey && k == ckkDsa -> dsaPublic
    | c == ckoPrivateKey && (k == ckkDh || k == ckkX9_42Dh) -> dhPrivate k
    | c == ckoPublicKey && (k == ckkDh || k == ckkX9_42Dh) -> dhPublic k
    | c == ckoPrivateKey && k == ckkEcEdwards -> eddsaPrivate
    | c == ckoPublicKey && k == ckkEcEdwards -> eddsaPublic
    | c == ckoPrivateKey && k == ckkEcMontgomery -> xdhPrivate
    | c == ckoPublicKey && k == ckkEcMontgomery -> xdhPublic
    | c == ckoPrivateKey && k == ckkMlDsa -> mldsaPrivate
    | c == ckoPublicKey && k == ckkMlDsa -> mldsaPublic
    | c == ckoPrivateKey && k == ckkSlhDsa -> slhdsaPrivate
    | c == ckoPublicKey && k == ckkSlhDsa -> slhdsaPublic
    | c == ckoPrivateKey && k == ckkMlKem -> mlkemPrivate
    | c == ckoPublicKey && k == ckkMlKem -> mlkemPublic
    | c == ckoSecretKey -> secretKey k
    | c == ckoPublicKey || c == ckoPrivateKey, not (isAsymmetricKeyType k) ->
        Left (CKR_TEMPLATE_INCONSISTENT, "symmetric key type on an asymmetric object")
  -- Every key names its type at creation (PKCS#11 v3.2 common
  -- key attributes, footnote 1); without it the object would
  -- answer CKR_ATTRIBUTE_TYPE_INVALID for CKA_KEY_TYPE.
  (Just c, Nothing)
    | c == ckoSecretKey || c == ckoPublicKey || c == ckoPrivateKey ->
        Left (CKR_TEMPLATE_INCOMPLETE, "missing component: AttrKeyType")
  _ -> Right attrs
  where
    classOf = case Map.lookup AttrClass attrs of
      Just (ValULong c) -> Just c
      _ -> Nothing
    keyTypeOf = case Map.lookup AttrKeyType attrs of
      Just (ValULong k) -> Just k
      _ -> Nothing
    need t = case Map.lookup t attrs of
      Just (ValBytes bs)
        | not (BS.null bs) -> Right bs
        | otherwise -> Left (CKR_ATTRIBUTE_VALUE_INVALID,
            "empty component: " ++ show t)
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for component: " ++ show t)
      Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
        "missing component: " ++ show t)
    forbidValue
      | Map.member AttrValue attrs = Left (CKR_TEMPLATE_INCONSISTENT,
          "explicit value with key components")
      | otherwise = Right ()
    orReject rej = maybe (Left rej) Right
    rsaPrivate = do
      n <- need AttrModulus
      e <- need AttrPublicExponent
      d <- need AttrPrivateExponent
      p <- need AttrPrime1
      q <- need AttrPrime2
      dp <- need AttrExponent1
      dq <- need AttrExponent2
      qi <- need AttrCoefficient
      forbidValue
      pure (Map.insert AttrValue
        (ValBytes (rsaPrivateDer n e d p q dp dq qi)) attrs)
    rsaPublic = do
      n <- need AttrModulus
      e <- need AttrPublicExponent
      forbidValue
      if Map.member AttrModulusBits attrs
        then Left (CKR_TEMPLATE_INCONSISTENT,
          "CKA_MODULUS_BITS may not be supplied for a public key import")
        else Right ()
      pure (Map.insert AttrModulusBits (ValULong (fromIntegral (bitsOf n)))
        (Map.insert AttrValue
          (ValBytes (rsaPublicDer n e)) attrs))
    ecPrivate = do
      params <- need AttrEcParams
      scalar <- need AttrValue
      (oid, _, orderBytes) <- orReject
        (curveRejection params "EC")
        (resolveCurve params)
      scalar' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "EC scalar length does not match the curve")
        (checkScalar orderBytes scalar)
      pure (Map.insert AttrValue
        (ValBytes (ecPrivateDer oid scalar')) attrs)
    ecPublic = do
      params <- need AttrEcParams
      point <- need AttrEcPoint
      (oid, coordLen, _) <- orReject
        (curveRejection params "EC")
        (resolveCurve params)
      raw <- orReject (if otherEcPointForm coordLen point
          then (CKR_TEMPLATE_INCONSISTENT, "only uncompressed EC points are served")
          else (CKR_ATTRIBUTE_VALUE_INVALID, "EC_POINT is not a wrapped point of the curve"))
        (unwrapEcPoint coordLen point)
      forbidValue
      pure (Map.insert AttrValue
        (ValBytes (ecPublicDer oid raw)) attrs)
    dsaPrivate = do
      p <- need AttrPrime
      q <- need AttrSubprime
      g <- need AttrBase
      x <- need AttrValue
      pure (Map.insert AttrValue
        (ValBytes (dsaPrivateDer p q g x)) attrs)
    dsaPublic = do
      p <- need AttrPrime
      q <- need AttrSubprime
      g <- need AttrBase
      y <- need AttrValue
      pure (Map.insert AttrValue
        (ValBytes (dsaPublicDer p q g y)) attrs)
    dhPrivate k = do
      p <- need AttrPrime
      g <- need AttrBase
      x <- need AttrValue
      assemble k p g x
    dhPublic k = do
      p <- need AttrPrime
      g <- need AttrBase
      y <- need AttrValue
      assemble k p g y
    assemble k p g v
      | k == ckkX9_42Dh = do
          q <- need AttrSubprime
          pure (Map.insert AttrValue
            (ValBytes (if isPriv then dhPrivateDerQ p g q v else dhPublicDerQ p g q v)) attrs)
      | Map.member AttrSubprime attrs =
          Left (CKR_TEMPLATE_INCONSISTENT, "PKCS#3 DH takes no subprime")
      | otherwise =
          Right (Map.insert AttrValue
            (ValBytes (if isPriv then dhPrivateDer p g v else dhPublicDer p g v)) attrs)
      where isPriv = classOf == Just ckoPrivateKey
    eddsaPrivate = do
      params <- need AttrEcParams
      seed <- need AttrValue
      (oid, seedW, _) <- orReject
        (curveRejection params "Edwards")
        (resolveEdwards params)
      seed' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "EdDSA seed length does not match the curve")
        (checkExact seedW seed)
      pure (Map.insert AttrValue
        (ValBytes (eddsaPrivateDer oid seed')) attrs)
    eddsaPublic = do
      params <- need AttrEcParams
      point <- need AttrEcPoint
      (oid, seedW, _) <- orReject
        (curveRejection params "Edwards")
        (resolveEdwards params)
      raw <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "EC_POINT is not a raw or wrapped Edwards point")
        (unwrapEdwardsPoint seedW point)
      forbidValue
      if edwardsPointOnCurve oid raw
        then Right ()
        else Left (CKR_ATTRIBUTE_VALUE_INVALID,
          "CKA_EC_POINT is not a point on the curve")
      pure (Map.insert AttrValue
        (ValBytes (eddsaPublicDer oid raw)) attrs)
    resolveEdwards params = do
      oid <- edwardsOidOfParams params
      (seedW, sigW) <- edwardsWidthsOfParams oid
      pure (oid, seedW, sigW)
    xdhPrivate = do
      params <- need AttrEcParams
      scalar <- need AttrValue
      (oid, w) <- orReject
        (curveRejection params "Montgomery")
        (resolveMontgomery params)
      scalar' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "XDH scalar length does not match the curve")
        (checkExact w scalar)
      pure (Map.insert AttrValue
        (ValBytes (montgomeryPrivateDer oid scalar')) attrs)
    xdhPublic = do
      params <- need AttrEcParams
      point <- need AttrEcPoint
      (oid, w) <- orReject
        (curveRejection params "Montgomery")
        (resolveMontgomery params)
      raw <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "EC_POINT is not a raw or wrapped Montgomery point")
        (unwrapMontgomeryPoint w point)
      forbidValue
      pure (Map.insert AttrValue
        (ValBytes (montgomeryPublicDer oid raw)) attrs)
    resolveMontgomery params = do
      oid <- montgomeryOidOfParams params
      w <- montgomeryWidthOfParams oid
      pure (oid, w)
    mldsaPrivate = do
      (oid, _, privW, _) <- needMldsaSet
      _ <- checkSeed mldsaSeedLen
      value <- need AttrValue
      expanded <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "ML-DSA private value length does not match the parameter set")
        (checkExact privW value)
      pure (Map.insert AttrValue
        (ValBytes (mldsaPrivateDer oid expanded)) attrs)
    mldsaPublic = do
      (oid, pubW, _, _) <- needMldsaSet
      raw <- need AttrValue
      raw' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "ML-DSA public value length does not match the parameter set")
        (checkExact pubW raw)
      pure (Map.insert AttrValue
        (ValBytes (mldsaPublicDer oid raw')) attrs)
    needMldsaSet = case Map.lookup AttrParameterSet attrs of
      Just (ValULong n) -> orReject (CKR_PARAMETER_SET_NOT_SUPPORTED,
          "unknown ML-DSA parameter set: " ++ show n)
        (resolveMldsaSet n)
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for component: AttrParameterSet")
      Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
        "missing component: AttrParameterSet")
    resolveMldsaSet n = do
      oid <- mldsaOidOfCkp (fromIntegral n)
      (pubW, privW, sigW) <- mldsaWidthsOfOid oid
      pure (oid, pubW, privW, sigW)
    slhdsaPrivate = do
      (oid, _, privW, _) <- needSlhdsaSet
      raw <- case Map.lookup AttrValue attrs of
        Just (ValBytes bs)
          | not (BS.null bs) -> orReject (CKR_ATTRIBUTE_VALUE_INVALID,
              "SLH-DSA private value length does not match the parameter set")
              (checkExact privW bs)
          | otherwise -> Left (CKR_ATTRIBUTE_VALUE_INVALID,
              "empty component: AttrValue")
        Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
          "wrong shape for component: AttrValue")
        Nothing
          | Map.member AttrSeed attrs -> Left (CKR_TEMPLATE_INCONSISTENT,
              "seed-only SLH-DSA import is unsupported: supply CKA_VALUE (the 4n secret)")
          | otherwise -> Left (CKR_TEMPLATE_INCOMPLETE,
              "missing component: AttrValue")
      pure (Map.insert AttrValue
        (ValBytes (slhdsaPrivateDer oid raw)) attrs)
    slhdsaPublic = do
      (oid, pubW, _, _) <- needSlhdsaSet
      raw <- need AttrValue
      raw' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "SLH-DSA public value length does not match the parameter set")
        (checkExact pubW raw)
      pure (Map.insert AttrValue
        (ValBytes (slhdsaPublicDer oid raw')) attrs)
    needSlhdsaSet = case Map.lookup AttrParameterSet attrs of
      Just (ValULong n) -> orReject (CKR_PARAMETER_SET_NOT_SUPPORTED,
          "unknown SLH-DSA parameter set: " ++ show n)
        (resolveSlhdsaSet n)
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for component: AttrParameterSet")
      Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
        "missing component: AttrParameterSet")
    resolveSlhdsaSet n = do
      oid <- slhdsaOidOfCkp (fromIntegral n)
      (pubW, privW, sigW) <- slhdsaWidthsOfOid oid
      pure (oid, pubW, privW, sigW)
    mlkemPrivate = do
      (oid, _, dkW, _, alg) <- needMlkemSet
      seed <- checkSeed mlkemSeedLen
      dk <- case Map.lookup AttrValue attrs of
        Just (ValBytes bs)
          | not (BS.null bs) -> orReject (CKR_ATTRIBUTE_VALUE_INVALID,
              "ML-KEM private value length does not match the parameter set")
              (checkExact dkW bs)
          | otherwise -> Left (CKR_ATTRIBUTE_VALUE_INVALID,
              "empty component: AttrValue")
        Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
          "wrong shape for component: AttrValue")
        Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
          "missing component: AttrValue")
      -- The provider accepts seed+dk (its own SEQ form) but
      -- refuses flat-dk PKCS#8, so dk-only import stores the
      -- raw dk verbatim (the backend loads it via fromdata)
      -- while seed+dk assembles the provider form.
      let stored = maybe dk (\s -> mlkemPrivateDer oid s dk) seed
      pure (Map.insert AttrKemAlg (ValULong (fromIntegral alg))
        (Map.insert AttrValue (ValBytes stored) attrs))
    mlkemPublic = do
      (oid, ekW, _, _, alg) <- needMlkemSet
      ek <- need AttrValue
      ek' <- orReject (CKR_ATTRIBUTE_VALUE_INVALID,
          "ML-KEM public value length does not match the parameter set")
        (checkExact ekW ek)
      -- FIPS 203 section 7.2 modulus check at import time: a
      -- non-canonical ek is a malformed CKA_VALUE
      -- (CKR_ATTRIBUTE_VALUE_INVALID, the spec-correct code),
      -- never a key the backend would touch.
      if mlkemEkWellFormed oid ek'
        then pure (Map.insert AttrKemAlg (ValULong (fromIntegral alg))
          (Map.insert AttrValue
            (ValBytes (mlkemPublicDer oid ek')) attrs))
        else Left (CKR_ATTRIBUTE_VALUE_INVALID,
          "ML-KEM public value is not a canonical encapsulation key")
    needMlkemSet = case Map.lookup AttrParameterSet attrs of
      Just (ValULong n) -> orReject (CKR_PARAMETER_SET_NOT_SUPPORTED,
          "unknown ML-KEM parameter set: " ++ show n)
        (resolveMlkemSet n)
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for component: AttrParameterSet")
      Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
        "missing component: AttrParameterSet")
    resolveMlkemSet n = do
      oid <- mlkemOidOfCkp (fromIntegral n)
      (ekW, dkW, ctW) <- mlkemWidthsOfOid oid
      alg <- (case (fromIntegral n :: Int) of
        1 -> Just 512
        2 -> Just 768
        3 -> Just 1024
        _ -> Nothing) :: Maybe Int
      pure (oid, ekW, dkW, ctW, alg)
    -- An optional seed; a wrong length is a bad value on its own,
    -- whatever the rest of the template says.
    checkSeed w = case Map.lookup AttrSeed attrs of
      Nothing -> Right Nothing
      Just (ValBytes s)
        | BS.length s == w -> Right (Just s)
        | otherwise -> Left (CKR_ATTRIBUTE_VALUE_INVALID,
            "seed length is not " ++ show w ++ " bytes")
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for component: AttrSeed")
    checkExact w s
      | BS.length s == w = Just s
      | otherwise = Nothing
    resolveCurve params = do
      oid <- curveOidOfParams params
      coordLen <- curveCoordLen oid
      orderBytes <- curveOrderOfOid oid
      pure (oid, coordLen, orderBytes)
    -- | Private scalars must satisfy 1 <= d < n (SEC1 section 2.3.6,
    -- PKCS#11 section 6.3.4): measures the integer (spec big-integer
    -- has no minimal-encoding rule, so zero-padded values load),
    -- all-zero (d=0) refuses, over-wide refuses, and full-width
    -- values compare lexicographically against the order (equal
    -- length big-endian). Shorter values are always below the
    -- order (fewer bytes than its minimal encoding). Returns the
    -- order-width normalization (left-pad with zeros), so padding
    -- can never blow past downstream size limits.
    checkScalar orderBytes s =
      let stripped = BS.dropWhile (== 0) s
          orderLen = BS.length orderBytes
      in if BS.null stripped || BS.length stripped > orderLen
         then Nothing
         else if BS.length stripped < orderLen
              then Just (BS.replicate (orderLen - BS.length stripped) 0 <> stripped)
              else if stripped < orderBytes
                   then Just stripped
                   else Nothing
    secretKey k
      | isAsymmetricKeyType k = Left (CKR_TEMPLATE_INCONSISTENT,
          "asymmetric key type on a secret object")
      | otherwise = do
      bytes <- needValue
      let n = fromIntegral (BS.length bytes) :: Word64
      case Map.lookup AttrValueLen attrs of
        Just (ValULong want)
          | want /= n -> Left (CKR_TEMPLATE_INCONSISTENT,
              "CKA_VALUE_LEN does not match the value length")
          | otherwise -> checkAes k n
        Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
          "wrong shape for attribute: AttrValueLen")
        Nothing
          | k == ckkAes && n `notElem` [16, 24, 32] ->
              Left (CKR_ATTRIBUTE_VALUE_INVALID,
                "AES key value must be 16, 24, or 32 bytes")
          | otherwise -> Right (Map.insert AttrValueLen (ValULong n) attrs)
    checkAes k n
      | k == ckkAes && n `notElem` [16, 24, 32] =
          Left (CKR_ATTRIBUTE_VALUE_INVALID,
            "AES key value must be 16, 24, or 32 bytes")
      | otherwise = Right attrs
    needValue = case Map.lookup AttrValue attrs of
      Just (ValBytes bs) -> Right bs
      Just _ -> Left (CKR_TEMPLATE_INCONSISTENT,
        "wrong shape for attribute: AttrValue")
      Nothing -> Left (CKR_TEMPLATE_INCOMPLETE,
        "missing component: AttrValue")

