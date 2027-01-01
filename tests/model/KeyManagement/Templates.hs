{- | KeyManagement Templates: shared template builders and template gates.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.Templates
  ( genPremasterKey
  , premasterTmpl
  , le64
  , allowedList
  , genericTmpl
  , genKeyWith
  , hmacSha256Mech
  , mldsaPubTmpl
  , mldsaPrivTmpl
  , ecTmpls
  , denialDelta
  , caseKeyTemplatesRefuseHistory
  , caseDeriveTemplateRefusesUniqueId
  , caseDeriveRefusesBadDates
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Model
  ( Model (..)
  )
import Haskoki.Object
  ( encodeTemplate
  , planFindObjects
  , planGetAttributes
  )
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , encodeHkdfInfo
  , hkdfDeriveMech
  , planDerive
  )
import Haskoki.Operation.Effect
  ( CryptoEffect (..)
  , CryptoResult (..)
  )
import Haskoki.Operation.KeyManagement.KeyTemplate (withKeyTemplate)
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , aesKeyGenMech
  , ckkAes
  , ckkGenericSecret
  , ckoPublicKey
  , ckoSecretKey
  , planGenerateKey
  )
import Haskoki.Outcome
  ( DeltaOp (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , SlotId (..)
  )
import KeyManagement.Fixtures
import KeyManagement.Part2Fixtures

-- ---------------------------------------------------------------------------
-- Part 5: real-backend proofs (implemented capabilities only)
-- ---------------------------------------------------------------------------
import Data.Bits
  ( (.&.)
  , shiftR
  )
import Haskoki.Model (SessionState)
import Haskoki.Operation.KeyManagement
  ( ckkMlDsa
  , ckoPrivateKey
  )
import Haskoki.Registry.Generated (ckm_SHA256_HMAC)

-- ---------------------------------------------------------------------------
-- Pre-master keygens (slice 11a, phase 2)
-- ---------------------------------------------------------------------------

-- | Generate one pre-master key through the planner + synthetic backend.
genPremasterKey :: (Model -> CryptoEffect -> IO CryptoResult)
  -> Model -> SessionState -> MechanismId -> ByteString
  -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle)
genPremasterKey answer m st mech params tmpl =
  case planGenerateKey st mech params tmpl of
    KeyEffect pw fx -> do
      res <- answer m fx
      c <- finishCommit m st pw res 1
      h <- handleOf (pcOutputs c !! 0)
      m' <- expectRight (publishDelta m (pcDelta c))
      pure (m', h)
    other -> assertFailure ("keygen plan is not an effect: " ++ show other) >> undefined

premasterTmpl :: Int -> [(AttributeType, AttributeValue)]
premasterTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrSign, ValBool True)
  ]

le64 :: Word64 -> ByteString
le64 w = BS.pack
  [ fromIntegral ((w `shiftR` s) .&. 0xFF) | s <- [0, 8 .. 56] ]

-- | The stored form of a @CKA_ALLOWED_MECHANISMS@ list: packed
-- little-endian mechanism ids.
allowedList :: [MechanismId] -> AttributeValue
allowedList mechs = ValBytes (BS.concat (map (le64 . unMechanismId) mechs))

genericTmpl :: Int -> [(AttributeType, AttributeValue)]
genericTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkGenericSecret)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSign, ValBool True)
  , (AttrVerify, ValBool True)
  , (AttrEncrypt, ValBool True)
  ]

-- | Generate one key with an explicit mechanism through the planner
-- + synthetic backend.
genKeyWith :: (Model -> CryptoEffect -> IO CryptoResult)
  -> Model -> SessionState -> MechanismId -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle)
genKeyWith answer m st mech tmpl = case planGenerateKey st mech BS.empty tmpl of
  KeyEffect pw fx -> do
    res <- answer m fx
    c <- finishCommit m st pw res 1
    h <- handleOf (pcOutputs c !! 0)
    m' <- expectRight (publishDelta m (pcDelta c))
    pure (m', h)
  other -> assertFailure ("keygen plan is not an effect: " ++ show other) >> undefined

hmacSha256Mech :: MechanismId
hmacSha256Mech = MechanismId ckm_SHA256_HMAC

-- | ML-DSA keygen templates (the set rides the public half; the
-- private half inherits it).
mldsaPubTmpl :: [(AttributeType, AttributeValue)]
mldsaPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkMlDsa)
  , (AttrToken, ValBool False)
  , (AttrVerify, ValBool True)
  , (AttrParameterSet, ValULong 1)
  ]

mldsaPrivTmpl :: [(AttributeType, AttributeValue)]
mldsaPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkMlDsa)
  , (AttrToken, ValBool False)
  , (AttrSign, ValBool True)
  ]

-- | EC templates on the given engine curve name.
ecTmpls :: ByteString
  -> ([(AttributeType, AttributeValue)], [(AttributeType, AttributeValue)])
ecTmpls curve = (retmpl ecPubTmpl, retmpl ecPrivTmpl)
  where
    retmpl = map (\(t, v) -> if t == AttrEcParams then (t, ValBytes curve) else (t, v))

-- | The delta a key plan would publish: denials carry no objects
-- (empty delta); immediate outcomes carry their own delta; an
-- effect would allocate its pending objects on finish, so it maps
-- to a sentinel allocation at the model's next id (a plan that
-- allocates fails the size check instead of passing it).
denialDelta :: Model -> KeyPlan -> StateDelta
denialDelta m plan = case plan of
  KeyDenied _ -> StateDelta []
  KeyImmediate pr -> case pr of
    Immediate pc -> pcDelta pc
    Reject rej -> rejDelta rej
    Execute _ _ -> StateDelta [DeltaCreateObjectFull (ObjectId (mNextObject m)) Map.empty Nothing (SlotId 0)]
  KeyEffect _ _ -> StateDelta [DeltaCreateObjectFull (ObjectId (mNextObject m)) Map.empty Nothing (SlotId 0)]

-- | A history attribute in a generation template refuses
-- inconsistent at the strict choke point and allocates nothing:
-- publishing the denied plan's own delta leaves the pre-snapshot
-- unchanged.
caseKeyTemplatesRefuseHistory :: IO ()
caseKeyTemplatesRefuseHistory = do
  m0 <- seedModel
  st <- getSession m0
  let tmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkAes)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        , (AttrAlwaysSensitive, ValBool True)
        ]
      before = Map.size (mObjects m0)
      genPlan = planGenerateKey st aesKeyGenMech BS.empty tmpl
  mAfterGen <- expectRight (publishDelta m0 (denialDelta m0 genPlan))
  assertEqual "refused history generate allocates nothing" before (Map.size (mObjects mAfterGen))
  case genPlan of
    KeyDenied (KeyDeny code _) ->
      assertEqual "history generate code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("history generate must deny, got: " ++ show other)

-- | A read-only CKA_UNIQUE_ID in the effective derive template
-- refuses ATTRIBUTE_READ_ONLY, whether the caller supplies it
-- directly or inherits it from the base key's CKA_DERIVE_TEMPLATE
-- (issue #110): the merge runs the FFI composition
-- ('withKeyTemplate' over 'planDerive'). A normal inherited label
-- still lands on the child, a contradicting caller value still
-- refuses inconsistent, and the ID stays a legitimate search
-- predicate.
caseDeriveTemplateRefusesUniqueId :: IO ()
caseDeriveTemplateRefusesUniqueId = do
  m0 <- seedModel
  st <- getSession m0
  let baseMat = BS.pack [1 .. 32]
      baseTmpl extra =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        ] ++ extra
      kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      blob = encodeHkdfInfo 4 0x02 BS.empty "derive-info"
      derive m baseH tmpl = withKeyTemplate AttrDeriveTemplate m st baseH [tmpl] $
        planDerive m st hkdfDeriveMech baseH . encodeDeriveParams blob
  -- The inherited ID refuses and allocates nothing.
  (m1, idBaseH) <- plantKey m0 st
    (baseTmpl [(AttrDeriveTemplate, ValBytes (encodeTemplate [(AttrUniqueId, ValBytes "myID")]))])
    baseMat
  let before = Map.size (mObjects m1)
      inheritedPlan = derive m1 idBaseH kid
  mAfter <- expectRight (publishDelta m1 (denialDelta m1 inheritedPlan))
  assertEqual "refused inherited-ID derive allocates nothing" before (Map.size (mObjects mAfter))
  case inheritedPlan of
    KeyDenied (KeyDeny code _) ->
      assertEqual "inherited-ID derive code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("inherited-ID derive must deny, got: " ++ show other)
  -- The direct ID refuses the same way.
  (m2, plainH) <- plantKey m1 st (baseTmpl []) baseMat
  case derive m2 plainH (kid ++ [(AttrUniqueId, ValBytes "myID")]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "direct-ID derive code" CKR_ATTRIBUTE_READ_ONLY code
    other -> assertFailure ("direct-ID derive must deny, got: " ++ show other)
  -- A normal inherited label still lands on the child.
  (m3, labelH) <- plantKey m2 st
    (baseTmpl [(AttrDeriveTemplate, ValBytes (encodeTemplate [(AttrLabel, ValBytes "kid-label")]))])
    baseMat
  case derive m3 labelH kid of
    KeyEffect (PwDerive (po : _) _) _ ->
      assertEqual "inherited label lands"
        (Just (ValBytes "kid-label")) (Map.lookup AttrLabel (poAttrs po))
    other -> assertFailure ("label-inheriting derive must plan, got: " ++ show other)
  -- A contradicting caller value still refuses inconsistent.
  case derive m3 labelH (kid ++ [(AttrLabel, ValBytes "other")]) of
    KeyDenied (KeyDeny code _) ->
      assertEqual "contradicting derive code" CKR_TEMPLATE_INCONSISTENT code
    other -> assertFailure ("contradicting derive must deny, got: " ++ show other)
  -- The ID stays a legitimate search predicate.
  uid <- case planGetAttributes m3 st labelH [AttrUniqueId] of
    Immediate pc -> case pcOutputs pc of
      [o] -> pure (outBytes o)
      outs -> assertFailure ("ID read outputs arity: " ++ show outs) >> undefined
    other -> assertFailure ("ID read must commit, got: " ++ show other) >> undefined
  hits <- case planFindObjects defaultRules m3 st [(AttrUniqueId, ValBytes uid)] of
    Immediate fc -> mapM handleOf (pcOutputs fc)
    other -> assertFailure ("ID find must commit, got: " ++ show other) >> undefined
  assertEqual "find by ID hits the base" [labelH] hits

-- | Derived keys obey the key-date rule like generated ones
-- (#109 follow-up): malformed START_DATE/END_DATE refuse with
-- VALUE_INVALID and plan no effect.
caseDeriveRefusesBadDates :: IO ()
caseDeriveRefusesBadDates = do
  m0 <- seedModel
  st <- getSession m0
  (m1, baseH) <- plantKey m0 st
    [ (AttrClass, ValULong ckoSecretKey)
    , (AttrKeyType, ValULong ckkGenericSecret)
    , (AttrToken, ValBool False)
    , (AttrDerive, ValBool True)
    ] (BS.pack [1 .. 32])
  let kid =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 16)
        , (AttrToken, ValBool False)
        ]
      blob = encodeHkdfInfo 4 0x02 BS.empty "derive-info"
      deny label date =
        case planDerive m1 st hkdfDeriveMech baseH
               (encodeDeriveParams blob [kid ++ [date]]) of
          KeyDenied (KeyDeny code _) ->
            assertEqual label CKR_ATTRIBUTE_VALUE_INVALID code
          other -> assertFailure (label ++ " must deny, got: " ++ show other)
  deny "short start date" (AttrStartDate, ValBytes "2025013")
  deny "non-digit end date" (AttrEndDate, ValBytes "2025-01-3")
