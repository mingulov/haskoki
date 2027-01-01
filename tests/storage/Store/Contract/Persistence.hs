{- | Contract persistence cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Persistence
  ( testPersistReloadFresh
  , testBytePreservation
  , testLegacyReloadVerbatim
  , testEmptyLoadsEmpty
  , testRevisionAtomic
  , testResetKillsOldIds
  , testMissingTokenRefs
  , testNoPointerBytes
  , testRefusedPreservesBytes
  , freshObject
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , addToken
  , emptyModel
  , lookupObject
  , lookupSession
  )
import Haskoki.Attribute.Generated (mustClassId, mustKeyTypeId)
import Haskoki.Object (effectiveAttrs, planFindObjects, planGetAttributes)
import Haskoki.Operation.KeyManagement (KeyDeny (..), KeyPlan (..), aesKwMech, planWrapKey)
import Haskoki.Outcome
  ( DeltaOp (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request (OutputIntent (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , docTopKeys
  , emptyDelta
  , objectToRecord
  , reserveRestoredIds
  )
import Haskoki.Session (tokenAuthNew)
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )
import Store.Fixtures
import Store.Contract.Fixtures

-- | Acceptance 1: the same logical token objects across a
-- close/reopen boundary, bound to fresh handles in the new
-- generation. The new generation provokes counter divergence the
-- way a real restart does (a transient session object binds first),
-- so identical handle values would prove resurrection.
testPersistReloadFresh :: IO (Either StoreError Store) -> IO ()
testPersistReloadFresh openCurrent = do
  eStore1 <- openCurrent
  store1 <- either (assertFailure . show) pure eStore1
  let slot = SlotId 0
      tmpl1 =
        [ (AttrClass, ValULong 3)
        , (AttrKeyType, ValULong 5)
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes "first")
        , (AttrValue, ValBytes "payload-one")
        ]
      tmpl2 =
        [ (AttrClass, ValULong 4)
        , (AttrKeyType, ValULong 16)
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes "second")
        , (AttrValue, ValBytes "payload-two")
        ]
  mSeated <- expectRight "seat+open" (publishDelta (addToken emptyModel slot)
    (StateDelta [DeltaOpenSession (SessionId 1) slot False]))
  st <- expectJust "session 1" (lookupSession mSeated (SessionId 1))
  -- Generation 1 is a lived-in process: a transient session object
  -- binds first, so the token objects take handles 2 and 3.
  (m0, hT, _) <- expectCreated mSeated st
    [(AttrClass, ValULong 3), (AttrKeyType, ValULong 5), (AttrLabel, ValBytes "gen1-transient")]
  (m1, h1, oid1) <- expectCreated m0 st tmpl1
  (m2, h2, oid2) <- expectCreated m1 st tmpl2
  assertEqual "gen-1 handle history" [ExternalHandle 1, ExternalHandle 2, ExternalHandle 3] [hT, h1, h2]
  ost1 <- expectJust "object 1" (lookupObject m2 oid1)
  ost2 <- expectJust "object 2" (lookupObject m2 oid2)
  let tok = TokenRecord
        { trId = TokenId 1
        , trSlot = slot
        , trGeneration = Generation 1
        , trLabel = "demo-token-1"
        , trAuth = tokenAuthNew
        }
      delta = emptyDelta
        { sdPutTokens = [tok]
        , sdPutObjects =
            [ ObjectPut Nothing (objectToRecord (TokenId 1) ost1)
            , ObjectPut Nothing (objectToRecord (TokenId 1) ost2)
            ]
        }
  result1 <- storeCommit store1 delta
  assertEqual "initial commit" Committed result1
  -- The stored encoding carries no handle: pin the exact key set.
  docs <- expectInspect store1
  let objDocs = [d | d <- docs, docTable d == "objects"]
  assertEqual "two object docs" 2 (length objDocs)
  mapM_ assertObjectDocKeys objDocs
  mapM_ (assertBool "no handle leakage in stored bytes" . noHandleBytes . docJson) docs
  storeClose store1
  -- Generation 2: a fresh model (as after finalize/reinit) whose
  -- counters provably diverge, then reload and rebind.
  eStore2 <- openCurrent
  store2 <- either (assertFailure . show) pure eStore2
  eLoaded <- storeLoadTokens store2
  loaded <- either (assertFailure . show) pure eLoaded
  case loaded of
    [(tok2, objs2)] -> do
      assertEqual "token label survives" "demo-token-1" (trLabel tok2)
      assertEqual "token generation survives" (Generation 1) (trGeneration tok2)
      assertEqual "both objects survive" 2 (length objs2)
      let attrs2 = map orAttrs objs2
      assertBool "first attrs survive" (osAttrs ost1 `elem` attrs2)
      assertBool "second attrs survive" (osAttrs ost2 `elem` attrs2)
      assertEqual "object ids stable" [oid1, oid2] (map orId objs2)
      -- Generation 2 re-seats at init (before serving calls), so
      -- the live counters mint handles 1 and 2 for the restored
      -- objects: pairwise distinct from generation 1's 2 and 3.
      -- Object ids stay stable; handles never do.
      mNew <- expectRight "reseat+open" (publishDelta (addToken emptyModel slot)
        (StateDelta [DeltaOpenSession (SessionId 1) slot False]))
      let hNew = [ExternalHandle (mNextHandle mNew), ExternalHandle (mNextHandle mNew + 1)]
          rebinds = zipWith DeltaBindHandle hNew (map orId objs2)
          creates =
            [ DeltaCreateObjectFull (orId o) (orAttrs o) Nothing slot
            | o <- objs2
            ]
      assertEqual "live counters mint 1,2" [ExternalHandle 1, ExternalHandle 2] hNew
      mBound <- expectRight "rebind" (publishDelta mNew (StateDelta (creates ++ rebinds)))
      assertBool "handles are fresh, not resurrected"
        (and (zipWith (/=) [h1, h2] hNew))
      assertBool "rebound objects resolve"
        (all (resolves mBound) hNew)
      -- The restored id space is reserved, so later allocations
      -- never collide with it.
      stNew <- expectJust "new session 1" (lookupSession mBound (SessionId 1))
      let mReserved = reserveRestoredIds (map orId objs2) mBound
      (mFinal, hAfter, oidAfter) <- expectCreated mReserved stNew
        [(AttrClass, ValULong 3), (AttrKeyType, ValULong 5), (AttrLabel, ValBytes "post-reseat")]
      assertEqual "post-reseat object id advances" (ObjectId 4) oidAfter
      assertEqual "post-reseat handle advances" (ExternalHandle 3) hAfter
      assertBool "post-reseat object resolves" (resolves mFinal hAfter)
    _ -> assertFailure ("expected one token, got: " ++ show (length loaded))
  storeClose store2

-- | Acceptance 2 (no silent refixture): the stored bytes before and
-- after a close/reopen boundary are identical.
testBytePreservation :: Opener -> IO ()
testBytePreservation o = do
  e1 <- openCurrent o
  s1 <- either (\e -> assertFailure ("open: " ++ show e)) pure e1
  _ <- seedStore s1
  docsBefore <- expectInspect s1
  assertBool "seeded docs are non-empty" (not (null docsBefore))
  storeClose s1
  e2 <- openCurrent o
  s2 <- either (\e -> assertFailure ("reopen: " ++ show e)) pure e2
  docsAfter <- expectInspect s2
  storeClose s2
  assertEqual "stored bytes survive close/reopen"
    (map show docsBefore) (map show docsAfter)

-- | Legacy, partial and stamped rows reload verbatim and report the
-- key defaults: v0.4 maps lacking the six attributes, maps with
-- explicit protection but no history, partially stamped maps, fully
-- stamped maps, public halves and a non-key control all survive
-- close/reopen byte-identical on both backends, and the effective
-- view fills absent rows from the class defaults without unsealing
-- sealed material or overstating history. Read-only reopen writes
-- nothing. Hand-built records bypass the planner so the stored bytes
-- are exactly the legacy shapes (the encoder is untouched by this
-- lane, so these bytes are byte-identical to what the old base wrote
-- for the same shapes). The reloaded flag-less PQC and RSA rows are
-- then seated into a model exactly as stored and exercised through
-- read, find and wrap, which must all treat them as sealed.
testLegacyReloadVerbatim :: Opener -> IO ()
testLegacyReloadVerbatim o = do
  e1 <- openCurrent o
  s1 <- either (\e -> assertFailure ("open: " ++ show e)) pure e1
  let slot = SlotId 0
      tok = TokenRecord
        { trId = TokenId 7
        , trSlot = slot
        , trGeneration = Generation 1
        , trLabel = "legacy-token"
        , trAuth = tokenAuthNew
        }
      cSecret = mustClassId "CKO_SECRET_KEY"
      cPrivate = mustClassId "CKO_PRIVATE_KEY"
      cPublic = mustClassId "CKO_PUBLIC_KEY"
      cData = mustClassId "CKO_DATA"
      kAes = mustKeyTypeId "CKK_AES"
      kGeneric = mustKeyTypeId "CKK_GENERIC_SECRET"
      kRsa = mustKeyTypeId "CKK_RSA"
      kMldsa = mustKeyTypeId "CKK_ML_DSA"
      keyBase c k lab val =
        [ (AttrClass, ValULong c)
        , (AttrKeyType, ValULong k)
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes lab)
        , (AttrValue, ValBytes val)
        , (AttrValueLen, ValULong (fromIntegral (BS.length val)))
        ]
      -- (tag, stored map, expected effective six as (present, value);
      -- Nothing means the effective view carries no such row)
      cases :: [(String, [(AttributeType, AttributeValue)], [(AttributeType, Maybe AttributeValue)])]
      cases =
        [ ("legacy-empty", keyBase cSecret kAes "legacy-empty" (BS.replicate 16 1),
            eff False False False False False maxBound)
        , ("legacy-sealed", keyBase cSecret kAes "legacy-sealed" (BS.replicate 16 2)
            ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)],
            eff True False False False False maxBound)
        , ("legacy-open", keyBase cSecret kGeneric "legacy-open" (BS.replicate 32 3)
            ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)],
            eff False True False False False maxBound)
        , ("partial-sens-only", keyBase cSecret kAes "partial-sens-only" (BS.replicate 16 4)
            ++ [(AttrSensitive, ValBool True)],
            eff True False False False False maxBound)
        , ("partial-ext-only", keyBase cSecret kAes "partial-ext-only" (BS.replicate 16 5)
            ++ [(AttrExtractable, ValBool True)],
            eff False True False False False maxBound)
        , ("partial-local", keyBase cSecret kAes "partial-local" (BS.replicate 16 6)
            ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False), (AttrLocal, ValBool False)],
            eff False False False False False maxBound)
        , ("partial-almost", keyBase cSecret kAes "partial-almost" (BS.replicate 16 7)
            ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)
               , (AttrAlwaysSensitive, ValBool False), (AttrNeverExtractable, ValBool False)
               , (AttrLocal, ValBool False)],
            eff True False False False False maxBound)
        , ("stamped-generated", keyBase cSecret kAes "stamped-generated" (BS.replicate 16 8)
            ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)
               , (AttrAlwaysSensitive, ValBool True), (AttrNeverExtractable, ValBool True)
               , (AttrLocal, ValBool True), (AttrKeyGenMechanism, ValULong 0x1080)],
            [ (AttrSensitive, Just (ValBool True)), (AttrExtractable, Just (ValBool False))
            , (AttrAlwaysSensitive, Just (ValBool True)), (AttrNeverExtractable, Just (ValBool True))
            , (AttrLocal, Just (ValBool True)), (AttrKeyGenMechanism, Just (ValULong 0x1080)) ])
        , ("stamped-import", keyBase cSecret kAes "stamped-import" (BS.replicate 16 9)
            ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool False)
               , (AttrAlwaysSensitive, ValBool False), (AttrNeverExtractable, ValBool False)
               , (AttrLocal, ValBool False), (AttrKeyGenMechanism, ValULong maxBound)],
            eff False False False False False maxBound)
        , ("private-legacy", keyBase cPrivate kRsa "private-legacy" (BS.replicate 32 10),
            eff False False False False False maxBound)
        , ("mldsa-legacy",
            [ (AttrClass, ValULong cPrivate)
            , (AttrKeyType, ValULong kMldsa)
            , (AttrToken, ValBool True)
            , (AttrLabel, ValBytes "mldsa-legacy")
            , (AttrValue, ValBytes (BS.replicate 64 0x11))
            , (AttrSeed, ValBytes (BS.replicate 32 0x22))
            , (AttrParameterSet, ValULong 44)
            ],
            eff False False False False False maxBound)
        , ("rsa-legacy",
            [ (AttrClass, ValULong cPrivate)
            , (AttrKeyType, ValULong kRsa)
            , (AttrToken, ValBool True)
            , (AttrLabel, ValBytes "rsa-legacy")
            , (AttrModulus, ValBytes "legacy-modulus")
            , (AttrPublicExponent, ValBytes "legacy-pubexp")
            , (AttrPrivateExponent, ValBytes "legacy-privexp")
            , (AttrPrime1, ValBytes "legacy-prime1")
            , (AttrPrime2, ValBytes "legacy-prime2")
            , (AttrExponent1, ValBytes "legacy-exp1")
            , (AttrExponent2, ValBytes "legacy-exp2")
            , (AttrCoefficient, ValBytes "legacy-coeff")
            ],
            eff False False False False False maxBound)
        , ("public-legacy", keyBase cPublic kRsa "public-legacy" (BS.replicate 32 11),
            [ (AttrSensitive, Just (ValBool False)), (AttrExtractable, Just (ValBool True))
            , (AttrAlwaysSensitive, Nothing), (AttrNeverExtractable, Nothing)
            , (AttrLocal, Just (ValBool False)), (AttrKeyGenMechanism, Just (ValULong maxBound)) ])
        , ("public-stamped", keyBase cPublic kRsa "public-stamped" (BS.replicate 32 12)
            ++ [(AttrSensitive, ValBool False), (AttrExtractable, ValBool True)
               , (AttrLocal, ValBool False), (AttrKeyGenMechanism, ValULong maxBound)],
            [ (AttrSensitive, Just (ValBool False)), (AttrExtractable, Just (ValBool True))
            , (AttrAlwaysSensitive, Nothing), (AttrNeverExtractable, Nothing)
            , (AttrLocal, Just (ValBool False)), (AttrKeyGenMechanism, Just (ValULong maxBound)) ])
        , ("data-control",
            [ (AttrClass, ValULong cData)
            , (AttrToken, ValBool True)
            , (AttrLabel, ValBytes "data-control")
            , (AttrValue, ValBytes "plain-bytes")
            ],
            [ (AttrSensitive, Nothing), (AttrExtractable, Nothing)
            , (AttrAlwaysSensitive, Nothing), (AttrNeverExtractable, Nothing)
            , (AttrLocal, Nothing), (AttrKeyGenMechanism, Nothing) ])
        ]
      eff sens ext alw nev loc kgm =
        [ (AttrSensitive, Just (ValBool sens)), (AttrExtractable, Just (ValBool ext))
        , (AttrAlwaysSensitive, Just (ValBool alw)), (AttrNeverExtractable, Just (ValBool nev))
        , (AttrLocal, Just (ValBool loc)), (AttrKeyGenMechanism, Just (ValULong kgm)) ]
      mkOst n attrs = ObjectState
        { osId = ObjectId n
        , osRevision = Revision 1
        , osAttrs = Map.fromList attrs
        , osOwner = Nothing
        , osSlot = slot
        }
      osts = zipWith (\n (_, m, _) -> mkOst n m) [1 ..] cases
      recs = [objectToRecord (TokenId 7) ost | ost <- osts]
  result <- storeCommit s1 emptyDelta
    { sdPutTokens = [tok]
    , sdPutObjects = [ObjectPut Nothing r | r <- recs]
    }
  assertEqual "legacy commit" Committed result
  docsBefore <- expectInspect s1
  assertBool "seeded docs are non-empty" (not (null docsBefore))
  storeClose s1
  e2 <- openCurrent o
  s2 <- either (\e -> assertFailure ("reopen: " ++ show e)) pure e2
  eLoaded <- storeLoadTokens s2
  loaded <- either (\e -> assertFailure ("load: " ++ show e)) pure eLoaded
  case loaded of
    [(tok2, objs2)] -> do
      assertEqual "token label survives" "legacy-token" (trLabel tok2)
      assertEqual "all objects survive" (length cases) (length objs2)
      mapM_ (checkOne objs2) cases
      docsAfter <- expectInspect s2
      assertEqual "read-only reopen writes nothing"
        (map show docsBefore) (map show docsAfter)
      enforceReloadedAbsentProtections slot objs2
    _ -> assertFailure ("expected one token, got: " ++ show (length loaded))
  storeClose s2
  where
    checkOne objs2 (tag, origList, effExpect) = do
      let orig = Map.fromList origList
          label = case Map.lookup AttrLabel orig of
            Just (ValBytes b) -> b
            _ -> error ("case without label: " ++ tag)
          found = [rec | rec <- objs2, Map.lookup AttrLabel (orAttrs rec) == Just (ValBytes label)]
      case found of
        [rec] -> do
          assertEqual (tag ++ ": stored map untouched") orig (orAttrs rec)
          let eff = effectiveAttrs (orAttrs rec)
          mapM_ (\(t, want) -> assertEqual (tag ++ ": effective " ++ show t) want (Map.lookup t eff)) effExpect
        _ -> assertFailure (tag ++ ": expected one object, got " ++ show (length found))

-- | Enforcement over reloaded flag-less rows: the reloaded records
-- seat into a fresh model exactly as stored (a raw reseat, never
-- through creation, which would stamp them), and the PQC seed plus
-- the RSA private components must then refuse reads with no output
-- bytes, match no find, and refuse wrap as unextractable. Positive
-- controls (a public-component read, a label find) show the
-- session observes the objects, so the refusals are enforcement
-- rather than an empty model.
enforceReloadedAbsentProtections :: SlotId -> [ObjectRecord] -> IO ()
enforceReloadedAbsentProtections slot objs2 = do
  mNew <- expectRight "reseat+open" (publishDelta (addToken emptyModel slot)
    (StateDelta [DeltaOpenSession (SessionId 1) slot False]))
  let wrapOid = ObjectId (1 + maximum (0 : [unObjectId (orId o) | o <- objs2]))
      wrapAttrs = Map.fromList
        [ (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
        , (AttrKeyType, ValULong (mustKeyTypeId "CKK_AES"))
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes "kw-wrap")
        , (AttrValue, ValBytes (BS.replicate 16 0xA5))
        , (AttrValueLen, ValULong 16)
        , (AttrSensitive, ValBool False)
        , (AttrExtractable, ValBool True)
        , (AttrWrap, ValBool True)
        ]
      oids = map orId objs2 ++ [wrapOid]
      creates =
        [ DeltaCreateObjectFull (orId o) (orAttrs o) Nothing slot | o <- objs2 ]
        ++ [DeltaCreateObjectFull wrapOid wrapAttrs Nothing slot]
      hNew = [ExternalHandle n | n <- [mNextHandle mNew ..]]
      binds = zipWith DeltaBindHandle hNew oids
  mBound <- expectRight "rebind" (publishDelta mNew (StateDelta (creates ++ binds)))
  st <- expectJust "session 1" (lookupSession mBound (SessionId 1))
  let rowOf lab =
        case [o | o <- objs2
              , Map.lookup AttrLabel (orAttrs o) == Just (ValBytes lab)] of
          [o] -> pure (orId o, orAttrs o)
          _ -> assertFailure ("missing reloaded row: " ++ show lab)
      handleOf oid =
        case [h | (h, b) <- Handles.toList (mHandles mBound), b == oid] of
          [h] -> pure h
          hs -> assertFailure
            ("expected one handle, got " ++ show (length hs))
  (mldsaOid, mldsaAttrs) <- rowOf "mldsa-legacy"
  (rsaOid, rsaAttrs) <- rowOf "rsa-legacy"
  hMldsa <- handleOf mldsaOid
  hRsa <- handleOf rsaOid
  hWrap <- handleOf wrapOid
  let expectSealed tag h wants = case planGetAttributes mBound st h wants of
        Reject rej -> do
          assertEqual (tag ++ " code") CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
          assertEqual (tag ++ " emits no bytes") [] (rejOutputs rej)
        _ -> assertFailure (tag ++ ": sealed read was served")
  expectSealed "mldsa seed" hMldsa [AttrSeed]
  expectSealed "mldsa value" hMldsa [AttrValue]
  expectSealed "rsa private exponent" hRsa [AttrPrivateExponent]
  seedVal <- expectJust "seed stored" (Map.lookup AttrSeed mldsaAttrs)
  expVal <- expectJust "private exponent stored"
    (Map.lookup AttrPrivateExponent rsaAttrs)
  valVal <- expectJust "mldsa value stored" (Map.lookup AttrValue mldsaAttrs)
  let expectNoMatch tag tmpl = case planFindObjects defaultRules mBound st tmpl of
        Immediate pc -> assertEqual (tag ++ " matches nothing") [] (pcOutputs pc)
        _ -> assertFailure (tag ++ ": find refused")
  expectNoMatch "seed oracle" [(AttrSeed, seedVal)]
  expectNoMatch "value oracle" [(AttrValue, valVal)]
  expectNoMatch "private-exponent oracle" [(AttrPrivateExponent, expVal)]
  let expectUnextractable tag hT =
        case planWrapKey mBound st aesKwMech BS.empty hWrap hT IntentNull of
          KeyDenied deny ->
            assertEqual (tag ++ " code") CKR_KEY_UNEXTRACTABLE (kdCode deny)
          _ -> assertFailure (tag ++ ": wrap planned over a flag-less key")
  expectUnextractable "mldsa wrap" hMldsa
  expectUnextractable "rsa wrap" hRsa
  case planGetAttributes mBound st hRsa [AttrModulus] of
    Immediate pc -> assertEqual "modulus reads" 1 (length (pcOutputs pc))
    _ -> assertFailure "modulus read refused"
  case planFindObjects defaultRules mBound st [(AttrLabel, ValBytes "mldsa-legacy")] of
    Immediate pc -> assertEqual "label finds the key" 1 (length (pcOutputs pc))
    _ -> assertFailure "label find refused"

-- | Acceptance 2 (empty init): a fresh identity opens and loads
-- empty (SQLite initializes its schema transactionally).
testEmptyLoadsEmpty :: Opener -> IO ()
testEmptyLoadsEmpty o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  eLoaded <- storeLoadTokens s
  loaded <- either (\e -> assertFailure ("load: " ++ show e)) pure eLoaded
  assertEqual "fresh store is empty" [] loaded
  storeClose s

-- | Acceptance 4 (atomic multi-object transaction): a delta with
-- one stale expected revision refuses ENTIRELY - the innocent
-- put does not land either. The control (correct expectations)
-- commits both.
testRevisionAtomic :: Opener -> IO ()
testRevisionAtomic o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  (tok, recs) <- seedStore s
  recB <- case recs of
    [_, b] -> pure b
    _ -> assertFailure "seed must hold two objects"
  recC <- freshObject (trId tok)
  let badDelta = emptyDelta
        { sdPutObjects =
            [ ObjectPut Nothing recC
            , ObjectPut (Just (Revision 424242)) recB
            ]
        }
  bad <- storeCommit s badDelta
  case bad of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected revision conflict, got: " ++ show other)
  eLoaded <- storeLoadTokens s
  loaded <- either (\e -> assertFailure ("load: " ++ show e)) pure eLoaded
  let objs = concatMap snd loaded
  assertEqual "nothing landed" recs objs
  let goodDelta = emptyDelta
        { sdPutObjects =
            [ ObjectPut Nothing recC
            , ObjectPut (Just (orRevision recB)) recB
            ]
        }
  good <- storeCommit s goodDelta
  assertEqual "correct expectations commit" Committed good
  eLoaded2 <- storeLoadTokens s
  loaded2 <- either (\e -> assertFailure ("load: " ++ show e)) pure eLoaded2
  assertEqual "both land" 3 (length (concatMap snd loaded2))
  storeClose s

-- | Acceptance 5 (generation validation, record side): reset
-- replaces the token, removes its objects AND jobs atomically,
-- and kills the old generation's ids - while the new generation
-- stays writable.
testResetKillsOldIds :: Opener -> IO ()
testResetKillsOldIds o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  (tok, _) <- seedStore s
  let gen1 = trGeneration tok
  rJobs <- storeCommit s emptyDelta
    { sdPutJobs =
        [ demoJobPending 10 (trId tok) gen1
        , demoJobResult 11 (trId tok) gen1
        ]
    }
  assertEqual "jobs seed" Committed rJobs
  let replacement = tok { trGeneration = Generation 2, trLabel = "seed-token-gen2" }
  rr <- storeResetToken s (trId tok) gen1 replacement
  assertEqual "reset commits" Committed rr
  eLoaded <- storeLoadTokens s
  loaded <- either (\e -> assertFailure ("load: " ++ show e)) pure eLoaded
  case loaded of
    [(tok2, objs2)] -> do
      assertEqual "generation bumped" (Generation 2) (trGeneration tok2)
      assertEqual "objects removed" [] objs2
    _ -> assertFailure ("expected one token, got: " ++ show (length loaded))
  eJobs <- storeLoadJobs s
  jobs <- either (\e -> assertFailure ("load jobs: " ++ show e)) pure eJobs
  assertEqual "jobs removed" [] jobs
  -- Old generation ids are dead.
  stale <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 12 (trId tok) gen1] }
  case stale of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected generation refusal, got: " ++ show other)
  -- Current generation works.
  fresh <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 12 (trId tok) (Generation 2)] }
  assertEqual "new generation writable" Committed fresh
  -- Reset with a stale expectation refuses.
  rr2 <- storeResetToken s (trId tok) gen1 replacement
  case rr2 of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected stale reset refusal, got: " ++ show other)
  -- Reset of a missing token refuses.
  rr3 <- storeResetToken s (TokenId 99) (Generation 1) replacement
  case rr3 of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected missing reset refusal, got: " ++ show other)
  storeClose s

-- | Referential validation: object and job puts naming a missing
-- token refuse; a token created in the SAME delta satisfies refs.
testMissingTokenRefs :: Opener -> IO ()
testMissingTokenRefs o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  _ <- seedStore s
  recGhost <- freshObject (TokenId 99)
  bad <- storeCommit s emptyDelta
    { sdPutObjects = [ObjectPut Nothing recGhost] }
  case bad of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected object refusal, got: " ++ show other)
  badJ <- storeCommit s emptyDelta
    { sdPutJobs = [demoJobPending 20 (TokenId 99) (Generation 1)] }
  case badJ of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected job refusal, got: " ++ show other)
  let newTok = TokenRecord
        { trId = TokenId 100
        , trSlot = SlotId 1
        , trGeneration = Generation 1
        , trLabel = "late-token"
        , trAuth = tokenAuthNew
        }
  recNew <- freshObject (TokenId 100)
  ok <- storeCommit s emptyDelta
    { sdPutTokens = [newTok]
    , sdPutObjects = [ObjectPut Nothing recNew]
    , sdPutJobs = [demoJobPending 21 (TokenId 100) (Generation 1)]
    }
  assertEqual "same-delta refs commit" Committed ok
  storeClose s

-- | Acceptance 5 (encoding fixtures): no stored document mentions
-- pointers, handles, callbacks, or native contexts, and the only
-- bare JSON number is @format_version@.
testNoPointerBytes :: Opener -> IO ()
testNoPointerBytes o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  (tok, _) <- seedStore s
  r <- storeCommit s emptyDelta
    { sdPutJobs =
        [ demoJobPending 30 (trId tok) (trGeneration tok)
        , demoJobResult 31 (trId tok) (trGeneration tok)
        ]
    }
  assertEqual "jobs commit" Committed r
  docs <- expectInspect s
  assertBool "docs non-empty" (not (null docs))
  mapM_ checkDoc docs
  storeClose s
  where
    checkDoc d = do
      assertBool ("clean bytes: " ++ docTable d ++ "/" ++ docKey d)
        (cleanBytes (docJson d))
      assertBool ("numbers only as format_version: " ++ docKey d)
        (numbersClean (docJson d))

-- | The exact canonical key set of an object document. No handle,
-- no pointer, no out-of-band field may appear.
assertObjectDocKeys :: StoredDoc -> IO ()
assertObjectDocKeys d =
  assertEqual ("object doc keys: " ++ docKey d)
    [ "attrs"
    , "class"
    , "format_version"
    , "key_type"
    , "material"
    , "material_encoding"
    , "object_id"
    , "revision"
    , "token_id"
    ]
    (docTopKeys (docJson d))

-- | Reject any stored bytes mentioning handles/pointers.
noHandleBytes :: String -> Bool
noHandleBytes s =
  not (any (`isInfixOf` s) ["handle", "Handle", "HANDLE", "Ptr", "0x7f", "0x55"])

-- | A refused commit changes nothing: the inspected bytes and
-- the loaded records are identical before and after (the
-- refused-change leg of the provisioning lifecycle).
testRefusedPreservesBytes :: Opener -> IO ()
testRefusedPreservesBytes o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let tid = trId tok
      cred = CredentialRecord tid "so-pin-1" (Just "user-pin-1")
  r <- storeCommit s emptyDelta { sdPutCredentials = [cred] }
  assertEqual "credential put commits" Committed r
  docsBefore <- expectInspect s
  let badCred = CredentialRecord (TokenId 99) "so-x" (Just "user-x")
  r2 <- storeCommit s emptyDelta { sdPutCredentials = [badCred] }
  case r2 of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected revision conflict, got " ++ show other)
  docsAfter <- expectInspect s
  assertEqual "refused commit preserves bytes"
    (map show docsBefore) (map show docsAfter)
  eCreds <- storeLoadCredentials s
  creds <- either (\e -> assertFailure ("load credentials: " ++ show e)) pure eCreds
  assertEqual "credential untouched" [cred] creds

-- | Build a fresh object record (naturally 'ObjectId 3': two
-- dummies consumed first) via a scratch model.
freshObject :: TokenId -> IO ObjectRecord
freshObject tok = do
  let slot = SlotId 0
      dummy = [(AttrClass, ValULong 3), (AttrKeyType, ValULong 5), (AttrLabel, ValBytes "dummy")]
      tmplC =
        [ (AttrClass, ValULong 3)
        , (AttrKeyType, ValULong 5)
        , (AttrToken, ValBool True)
        , (AttrLabel, ValBytes "third")
        , (AttrValue, ValBytes "third-bytes")
        ]
  mSeated <- expectRight "seat+open" (publishDelta (addToken emptyModel slot)
    (StateDelta [DeltaOpenSession (SessionId 1) slot False]))
  st <- expectJust "session" (lookupSession mSeated (SessionId 1))
  (m1, _, _) <- expectCreated mSeated st dummy
  (m2, _, _) <- expectCreated m1 st dummy
  (m3, _, oidC) <- expectCreated m2 st tmplC
  assertEqual "fresh id" (ObjectId 3) oidC
  ostC <- expectJust "fresh object" (lookupObject m3 oidC)
  pure (objectToRecord tok ostC)

