{- | Object/slot admission-bound tests.

Every creation seam (create, copy, keygen, keypair, unwrap, derive)
refuses past 'rulesMaxObjects' with 'CKR_DEVICE_MEMORY', and token
seating refuses past 'rulesMaxTokens'; bounds come from the resolved
config on native paths ('rulesFromConfig'). All bounds here are
test-local (small @B@ via custom 'Rules'); production defaults are
pinned separately and never drive refusal.
-}
{-# LANGUAGE OverloadedStrings #-}
module AdmissionSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( Model (..)
  , SessionState (..)
  , Switches (..)
  , addToken
  , emptyModel
  , lookupSession
  , noSwitches
  )
import Haskoki.Object (decodeHandle, encodeTemplate)
import Haskoki.Operation.Effect (CryptoResult (GotBytes))
import Haskoki.Operation.Derive (encodeDeriveParams, encodeHkdfInfo, hkdfDeriveMech, planDerive)
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingObject (..)
  , PendingWork (..)
  , WrapIdentity (..)
  , admitPending
  , aesKeyGenMech
  , ckkAes
  , ckkEc
  , ckkGenericSecret
  , ckoPrivateKey
  , ckoPublicKey
  , ckoSecretKey
  , ecKeyPairGenMech
  , encodeKeyPair
  , finishWork
  , planGenerateKey
  , planGenerateKeyPair
  , planUnwrapKey
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Request (FunctionId (..), Request (..))
import Haskoki.Rules (Rules (..), defaultRules)
import Haskoki.Runtime.Config (Config (..), Limits (..), defaultConfig)
import Haskoki.Runtime.Lifecycle
  ( newEnv
  , restoreStoreState
  , rulesFromConfig
  , seatToken
  , setSwitches
  , snapshotModel
  )
import Haskoki.Runtime.Storage (ObjectRecord (..), TokenRecord (..))
import Haskoki.Session
  ( AdmitDeny (..)
  , admitCode
  , admitObjects
  , admitToken
  , tokenAuthNew
  )
import Haskoki.Transition (planCall, publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  , TokenId (..)
  )

spec :: TestTree
spec = testGroup "admission bounds"
  [ testCase "create: B+1 refused with CKR_DEVICE_MEMORY" caseCreateBound
  , testCase "copy: refused at a full store" caseCopyBound
  , testCase "a full store still names the template error" caseTemplateFirst
  , testCase "keygen: refused at a full store" caseKeygenBound
  , testCase "keypair: pair needs room for two" caseKeypairCount
  , testCase "a full store answers after the session" caseFullStoreLast
  , testCase "unwrap: refused at a full store" caseUnwrapBound
  , testCase "derive: refused at a full store" caseDeriveBound
  , testCase "derive: huge length refused loudly" caseDeriveHugeLength
  , testCase "admitObjects/admitToken: pure pins" casePurePins
  , testCase "seating: past-bound refused, count frozen" caseSeatBound
  , testCase "seating: reseat is idempotent" caseReseat
  , testCase "restore: over-bound reload refused atomically" caseRestoreBound
  , testCase "restore: over-cap objects refused atomically" caseRestoreObjectsBound
  , testCase "restore: live max-objects override admits over-base stores" caseRestoreObjectsBoundOverride
  , testCase "rulesFromConfig: small limits track enforcement" caseTracksConfig
  , testCase "rulesFromConfig defaultConfig == defaultRules" caseDefaultEquality
  , testCase "defaults mirror the [limits] section-3 values" caseDefaultPins
  , testCase "write protection: every call that changes the token refuses" caseProtectedRefuses
  , testCase "write protection: session objects, login and reads go on" caseProtectedAdmits
  , testCase "write protection: key work refuses for token objects only" caseProtectedKeyWork
  ]

-- ---------------------------------------------------------------------------
-- Harness (Rules-parameterized; ObjectSpec-shaped)
-- ---------------------------------------------------------------------------

rulesB :: Rules
rulesB = defaultRules { rulesMaxObjects = 8 }

rulesT :: Rules
rulesT = defaultRules { rulesMaxTokens = 2 }

slot0 :: SlotId
slot0 = SlotId 0

seeded :: Model
seeded = addToken emptyModel slot0

mkRequest :: FunctionId -> Maybe SessionId -> Request
mkRequest fun mSid = Request
  { reqVersion = Pkcs11_3_2
  , reqFunction = fun
  , reqSession = mSid
  , reqHandle = Nothing
  , reqInput = mempty
  , reqRegions = []
  }

tmpl :: [(AttributeType, AttributeValue)]
tmpl = [(AttrClass, ValULong 0), (AttrLabel, ValBytes "a")]

openSession :: Rules -> Model -> IO (SessionId, Model)
openSession rules model = do
  let req = (mkRequest F_OpenSession Nothing) { reqInput = "slot=0,rw" }
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("open delta fault: " ++ show fault)
      Right m' -> pure (SessionId (mNextSession model), m')
    other -> assertFailure ("open failed: " ++ show other)

loginAsUser :: Rules -> Model -> SessionId -> IO Model
loginAsUser rules model sid = do
  let req = (mkRequest F_Login (Just sid)) { reqInput = "user:ok" }
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("login delta fault: " ++ show fault)
      Right m' -> pure m'
    other -> assertFailure ("login failed: " ++ show other)

createOne :: Rules -> Model -> SessionId -> IO (ExternalHandle, Model)
createOne rules model sid = do
  let req = (mkRequest F_CreateObject (Just sid))
        { reqInput = encodeTemplate tmpl }
  case planCall rules model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("create delta fault: " ++ show fault)
      Right m' -> do
        h <- commitHandle pc
        pure (h, m')
    Reject rej -> assertFailure
      ("fill create rejected early: " ++ show (rejCode rej))
    Execute _ _ -> assertFailure "fill create executed (impossible)"

commitHandle :: PreparedCommit -> IO ExternalHandle
commitHandle pc = case pcOutputs pc of
  [NativeOutput _ bs] -> case decodeHandle bs of
    Just h -> pure h
    Nothing -> assertFailure "handle output undecodable"
  outs -> assertFailure ("expected one handle output, got: " ++ show outs)

fillObjects :: Rules -> SessionId -> Int -> Model -> IO Model
fillObjects _ _ 0 m = pure m
fillObjects rules sid n m = do
  (_, m') <- createOne rules m sid
  fillObjects rules sid (n - 1) m'

-- ---------------------------------------------------------------------------
-- Cases
-- ---------------------------------------------------------------------------

caseCreateBound :: IO ()
caseCreateBound = do
  (sid, m1) <- openSession rulesB seeded
  mFull <- fillObjects rulesB sid 8 m1
  assertEqual "filled to the bound" 8 (Map.size (mObjects mFull))
  let req = (mkRequest F_CreateObject (Just sid))
        { reqInput = encodeTemplate tmpl }
  case planCall rulesB mFull req of
    Reject rej -> assertEqual "refusal code" CKR_DEVICE_MEMORY (rejCode rej)
    Immediate pc -> assertFailure
      ("9th create committed (unbounded): " ++ show (pcCode pc))
    Execute _ _ -> assertFailure "9th create executed (impossible)"

-- | The template error wins over the full store, as in key generation.
caseTemplateFirst :: IO ()
caseTemplateFirst = do
  (sid, m1) <- openSession rulesB seeded
  (h, m2) <- createOne rulesB m1 sid
  mFull <- fillObjects rulesB sid 7 m2
  let code fun handle t =
        case planCall rulesB mFull (mkRequest fun (Just sid)) { reqHandle = handle, reqInput = encodeTemplate t } of
          Reject rej -> Just (rejCode rej)
          _ -> Nothing
  assertEqual "create without a class" (Just CKR_TEMPLATE_INCOMPLETE)
    (code F_CreateObject Nothing [(AttrLabel, ValBytes "a")])
  assertEqual "copy with two labels" (Just CKR_TEMPLATE_INCONSISTENT)
    (code F_CopyObject (Just h) [(AttrLabel, ValBytes "a"), (AttrLabel, ValBytes "b")])

caseCopyBound :: IO ()
caseCopyBound = do
  (sid, m1) <- openSession rulesB seeded
  (h, m2) <- createOne rulesB m1 sid
  mFull <- fillObjects rulesB sid 7 m2
  assertEqual "filled to the bound" 8 (Map.size (mObjects mFull))
  let req = (mkRequest F_CopyObject (Just sid))
        { reqHandle = Just h, reqInput = encodeTemplate [] }
  case planCall rulesB mFull req of
    Reject rej -> assertEqual "refusal code" CKR_DEVICE_MEMORY (rejCode rej)
    Immediate pc -> assertFailure
      ("copy committed at a full store: " ++ show (pcCode pc))
    Execute _ _ -> assertFailure "copy executed (impossible)"

-- | A plan after the admission that its runner asks for.
admitted :: Model -> SessionState -> KeyPlan -> KeyPlan
admitted m st plan = case plan of
  KeyEffect pw _ | Left deny <- admitPending rulesB m st pw -> KeyDenied deny
  _ -> plan

-- | The session's own refusal goes before a full store; encapsulation
-- and decapsulation ask for room like every other call.
caseFullStoreLast :: IO ()
caseFullStoreLast = do
  (sid, m1) <- openSession rulesB seeded
  mFull <- fillObjects rulesB sid 8 m1
  st <- sessionOf mFull sid
  let object token = PendingObject
        (Map.fromList [(AttrClass, ValULong ckoSecretKey), (AttrPrivate, ValBool False)])
        (if token then Nothing else Just sid) (ssSlot st)
      code = either kdCode (const CKR_OK)
  assertEqual "encapsulation" CKR_DEVICE_MEMORY
    (code (admitPending rulesB mFull st (PwEncaps (object False) 768 32)))
  assertEqual "decapsulation" CKR_DEVICE_MEMORY
    (code (admitPending rulesB mFull st (PwDecaps (object False))))
  assertEqual "read-only session first" CKR_SESSION_READ_ONLY
    (code (admitPending rulesB mFull st { ssReadOnly = True } (PwGenerateKey (object True))))

caseKeygenBound :: IO ()
caseKeygenBound = do
  (sid, m1) <- openSession rulesB seeded
  m1' <- loginAsUser rulesB m1 sid
  mFull <- fillObjects rulesB sid 8 m1'
  st <- sessionOf mFull sid
  case admitted mFull st (planGenerateKey mFull st aesKeyGenMech BS.empty (aesTmpl 32)) of
    KeyDenied deny -> assertEqual "refusal code" CKR_DEVICE_MEMORY (kdCode deny)
    other -> assertFailure ("keygen planned at a full store: " ++ show other)

caseKeypairCount :: IO ()
caseKeypairCount = do
  (sid, m1) <- openSession rulesB seeded
  m1' <- loginAsUser rulesB m1 sid
  m7 <- fillObjects rulesB sid 7 m1'
  st7 <- sessionOf m7 sid
  case admitted m7 st7 (planGenerateKeyPair m7 st7 ecKeyPairGenMech ecPubTmpl ecPrivTmpl) of
    KeyDenied deny -> assertEqual "refusal code" CKR_DEVICE_MEMORY (kdCode deny)
    other -> assertFailure ("pair planned without room for two: " ++ show other)
  m6 <- fillObjects rulesB sid 6 m1'
  st6 <- sessionOf m6 sid
  case admitted m6 st6 (planGenerateKeyPair m6 st6 ecKeyPairGenMech ecPubTmpl ecPrivTmpl) of
    KeyEffect _ _ -> pure ()
    other -> assertFailure ("pair refused with room for two: " ++ show other)

caseUnwrapBound :: IO ()
caseUnwrapBound = do
  (sid, m1) <- openSession rulesB seeded
  mFull <- fillObjects rulesB sid 8 m1
  st <- sessionOf mFull sid
  -- Parse-first: validation precedes admission, so unusable
  -- arguments refuse the validation code even at a full store
  -- (here the mechanism check fires first); the bound code is
  -- reserved for valid requests that do not fit. Fail-safe either
  -- way. (This pin asserted CKR_HOST_MEMORY before the flip.)
  case planUnwrapKey mFull st aesKeyGenMech "" (ExternalHandle 0) "" [] of
    KeyDenied deny -> assertEqual "refusal code" CKR_MECHANISM_INVALID (kdCode deny)
    other -> assertFailure ("unwrap planned at a full store: " ++ show other)

caseDeriveBound :: IO ()
caseDeriveBound = do
  (sid, m1) <- openSession rulesB seeded
  m2 <- loginAsUser rulesB m1 sid
  (baseH, m3) <- createBase m2 sid
  mFull <- fillObjects rulesB sid 7 m3
  assertEqual "filled to the bound" 8 (Map.size (mObjects mFull))
  st <- sessionOf mFull sid
  let blob = encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "derive-info") [soloTmpl]
  case admitted mFull st (planDerive mFull st hkdfDeriveMech baseH blob) of
    KeyDenied deny -> assertEqual "refusal code" CKR_DEVICE_MEMORY (kdCode deny)
    other -> assertFailure ("derive planned at a full store: " ++ show other)
  where
    soloTmpl =
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkGenericSecret)
      , (AttrValueLen, ValULong 32)
      , (AttrToken, ValBool False)
      , (AttrEncrypt, ValBool True)
      ]

-- | Plant a usable generic-secret derive-base key (HKDF
-- takes generic bases); shared by the derive cases.
createBase :: Model -> SessionId -> IO (ExternalHandle, Model)
createBase model sid = do
  let baseTmpl =
        [ (AttrClass, ValULong ckoSecretKey)
        , (AttrKeyType, ValULong ckkGenericSecret)
        , (AttrValueLen, ValULong 32)
        , (AttrToken, ValBool False)
        , (AttrDerive, ValBool True)
        , (AttrValue, ValBytes (BS.replicate 32 0x6B))
        ]
      req = (mkRequest F_CreateObject (Just sid))
        { reqInput = encodeTemplate baseTmpl }
  case planCall rulesB model req of
    Immediate pc -> case publishDelta model (pcDelta pc) of
      Left fault -> assertFailure ("base delta fault: " ++ show fault)
      Right m' -> do
        h <- commitHandle pc
        pure (h, m')
    other -> assertFailure ("base create failed: " ++ show other)

-- | A derived length past the 'Int' platform range refuses
-- loudly instead of wrapping through 'fromIntegral' into a
-- negative length.
caseDeriveHugeLength :: IO ()
caseDeriveHugeLength = do
  (sid, m1) <- openSession rulesB seeded
  m2 <- loginAsUser rulesB m1 sid
  (baseH, m3) <- createBase m2 sid
  st <- sessionOf m3 sid
  let blob = encodeDeriveParams (encodeHkdfInfo 4 0x02 BS.empty "derive-info") [hugeTmpl]
  case planDerive m3 st hkdfDeriveMech baseH blob of
    KeyDenied deny -> do
      assertEqual "refusal code" CKR_TEMPLATE_INCONSISTENT (kdCode deny)
      assertEqual "refusal reason" "derived length exceeds the platform range"
        (kdReason deny)
    other -> assertFailure ("huge derive planned: " ++ show other)
  where
    hugeTmpl =
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong ckkGenericSecret)
      , (AttrValueLen, ValULong maxBound)
      , (AttrToken, ValBool False)
      , (AttrEncrypt, ValBool True)
      ]

casePurePins :: IO ()
casePurePins = do
  assertEqual "objects full" (Left AdmitObjectsFull) (admitObjects rulesB 8 1)
  assertEqual "objects room" (Right ()) (admitObjects rulesB 7 1)
  assertEqual "pair needs two" (Left AdmitObjectsFull) (admitObjects rulesB 7 2)
  assertEqual "pair fits" (Right ()) (admitObjects rulesB 6 2)
  assertEqual "tokens full" (Left AdmitTokensFull) (admitToken rulesT 2)
  assertEqual "tokens room" (Right ()) (admitToken rulesT 1)
  assertEqual "objects code" CKR_DEVICE_MEMORY (admitCode AdmitObjectsFull)
  assertEqual "tokens code" CKR_HOST_MEMORY (admitCode AdmitTokensFull)

caseSeatBound :: IO ()
caseSeatBound = do
  env <- newEnv rulesT
  e0 <- seatToken env (SlotId 0)
  e1 <- seatToken env (SlotId 1)
  assertEqual "seat 0" (Right ()) e0
  assertEqual "seat 1" (Right ()) e1
  e2 <- seatToken env (SlotId 2)
  assertEqual "seat 2 refused" (Left AdmitTokensFull) e2
  m <- snapshotModel env
  assertEqual "seated count frozen" 2 (Map.size (mTokenAuth m))

caseReseat :: IO ()
caseReseat = do
  env <- newEnv rulesT
  e0 <- seatToken env (SlotId 0)
  e0' <- seatToken env (SlotId 0)
  assertEqual "first seat" (Right ()) e0
  assertEqual "reseat idempotent" (Right ()) e0'
  m <- snapshotModel env
  assertEqual "one seated" 1 (Map.size (mTokenAuth m))

caseRestoreBound :: IO ()
caseRestoreBound = do
  env <- newEnv rulesT
  eBig <- restoreStoreState env [mkToken 1 0, mkToken 2 1, mkToken 3 2]
  assertEqual "over-bound reload refused" (Left AdmitTokensFull) eBig
  m0 <- snapshotModel env
  assertEqual "nothing seated" 0 (Map.size (mTokenAuth m0))
  env2 <- newEnv rulesT
  eFit <- restoreStoreState env2 [mkToken 1 0, mkToken 2 1]
  assertEqual "at-bound reload commits" (Right ()) eFit
  m2 <- snapshotModel env2
  assertEqual "two seated" 2 (Map.size (mTokenAuth m2))
  where
    mkToken tid slot =
      ( TokenRecord (TokenId tid) (SlotId slot) (Generation 0)
          ("t" ++ show tid) tokenAuthNew
      , []
      )

-- | A stored generation whose objects would seat
-- past 'rulesMaxObjects' is refused all-or-nothing (tokens stay
-- unseated too), exactly like the token bound; an at-cap reload
-- commits (previously the over-cap reload committed).
caseRestoreObjectsBound :: IO ()
caseRestoreObjectsBound = do
  env <- newEnv rulesO
  eBig <- restoreStoreState env
    [ ( TokenRecord (TokenId 1) (SlotId 0) (Generation 0) "t1" tokenAuthNew
      , [mkObj 1, mkObj 2, mkObj 3]
      )
    ]
  assertEqual "over-cap reload refused" (Left AdmitObjectsFull) eBig
  m0 <- snapshotModel env
  assertEqual "no objects written" 0 (Map.size (mObjects m0))
  assertEqual "no tokens seated" 0 (Map.size (mTokenAuth m0))
  env2 <- newEnv rulesO
  eFit <- restoreStoreState env2
    [ ( TokenRecord (TokenId 1) (SlotId 0) (Generation 0) "t1" tokenAuthNew
      , [mkObj 1, mkObj 2]
      )
    ]
  assertEqual "at-cap reload commits" (Right ()) eFit
  m2 <- snapshotModel env2
  assertEqual "two objects restored" 2 (Map.size (mObjects m2))
  where
    mkObj n = ObjectRecord
      { orId = ObjectId n
      , orToken = TokenId 1
      , orClass = 0
      , orKeyType = Nothing
      , orAttrs = Map.fromList [(AttrClass, ValULong 0)]
      , orMaterialEncoding = "none"
      , orMaterial = Nothing
      , orRevision = Revision 1
      }

rulesO :: Rules
rulesO = defaultRules { rulesMaxObjects = 2 }

-- | A live max-objects override admits an over-base store on reload,
-- exactly like admission (#118); without it the refusal from
-- 'caseRestoreObjectsBound' stands.
caseRestoreObjectsBoundOverride :: IO ()
caseRestoreObjectsBoundOverride = do
  env <- newEnv rulesO
  setSwitches env (noSwitches { swMaxObjects = Just 3 }) Map.empty
  eFit <- restoreStoreState env
    [ ( TokenRecord (TokenId 1) (SlotId 0) (Generation 0) "t1" tokenAuthNew
      , [mkObj 1, mkObj 2, mkObj 3]
      )
    ]
  assertEqual "override admits over-base reload" (Right ()) eFit
  m2 <- snapshotModel env
  assertEqual "three objects restored" 3 (Map.size (mObjects m2))
  where
    mkObj n = ObjectRecord
      { orId = ObjectId n
      , orToken = TokenId 1
      , orClass = 0
      , orKeyType = Nothing
      , orAttrs = Map.fromList [(AttrClass, ValULong 0)]
      , orMaterialEncoding = "none"
      , orMaterial = Nothing
      , orRevision = Revision 1
      }

caseTracksConfig :: IO ()
caseTracksConfig = do
  let lims = (cfgLimits defaultConfig) { limObjects = 8 }
      cfg = defaultConfig { cfgLimits = lims }
      rules = rulesFromConfig cfg
  assertEqual "objects tracked" 8 (rulesMaxObjects rules)
  (sid, m1) <- openSession rules seeded
  mFull <- fillObjects rules sid 8 m1
  let req = (mkRequest F_CreateObject (Just sid))
        { reqInput = encodeTemplate tmpl }
  case planCall rules mFull req of
    Reject rej -> assertEqual "refusal code" CKR_DEVICE_MEMORY (rejCode rej)
    other -> assertFailure ("9th create not refused: " ++ show other)
  env <- newEnv rules
  mapM_ (seatToken env . SlotId) [0 .. 15]
  e2 <- seatToken env (SlotId 16)
  assertEqual "17th seat refused" (Left AdmitTokensFull) e2

caseDefaultEquality :: IO ()
caseDefaultEquality =
  assertEqual "default config derives default rules"
    defaultRules (rulesFromConfig defaultConfig)

caseDefaultPins :: IO ()
caseDefaultPins = do
  assertEqual "default objects" 100000 (rulesMaxObjects defaultRules)
  assertEqual "default tokens" 16 (rulesMaxTokens defaultRules)
  assertEqual "default sessions" 1024 (rulesMaxSessions defaultRules)

-- ---------------------------------------------------------------------------
-- Write protection
-- ---------------------------------------------------------------------------

protect :: Model -> Model
protect m = m { mSwitches = (mSwitches m) { swWriteProtected = True } }

-- | The planner's answer: the code and whether it would change state.
answer :: Model -> Request -> (ReturnCode, Bool)
answer m req = case planCall defaultRules m req of
  Reject rej -> (rejCode rej, rejDelta rej /= StateDelta [])
  Immediate pc -> (pcCode pc, True)
  Execute _ _ -> (CKR_OK, True)

onToken :: Bool -> [(AttributeType, AttributeValue)]
onToken flag = tmpl ++ [(AttrToken, ValBool flag)]

-- | A public read/write session, a read-only one, and one public
-- token object plus one session object, before protection starts.
protectFixture :: IO (Model, SessionId, SessionId, ExternalHandle, ExternalHandle)
protectFixture = do
  (rw, m1) <- openSession defaultRules seeded
  (ro, m2) <- commit m1 (mkRequest F_OpenSession Nothing) { reqInput = "slot=0,ro" }
    (SessionId (mNextSession m1))
  (hTok, m3) <- create m2 rw True
  (hSess, m4) <- create m3 rw False
  pure (m4, rw, ro, hTok, hSess)
  where
    commit m req out = case planCall defaultRules m req of
      Immediate pc -> case publishDelta m (pcDelta pc) of
        Left fault -> assertFailure ("fixture delta fault: " ++ show fault)
        Right m' -> pure (out, m')
      other -> assertFailure ("fixture call failed: " ++ show other)
    create m sid flag = do
      let req = (mkRequest F_CreateObject (Just sid))
            { reqInput = encodeTemplate (onToken flag) }
      case planCall defaultRules m req of
        Immediate pc -> do
          h <- commitHandle pc
          commit m req h
        other -> assertFailure ("fixture create failed: " ++ show other)

-- | Every planner entry that would change token objects, a PIN or the
-- token, on sessions that were open before: the protected code, no
-- state change (so no PIN attempt is counted), and the same code on a
-- read-only session.
caseProtectedRefuses :: IO ()
caseProtectedRefuses = do
  (m, rw, ro, hTok, hSess) <- protectFixture
  let on fun sid h input = (mkRequest fun sid) { reqHandle = h, reqInput = input }
      calls sid =
        [ ("CreateObject", on F_CreateObject sid Nothing (encodeTemplate (onToken True)))
        , ("CopyObject of a token object", on F_CopyObject sid (Just hTok) (encodeTemplate []))
        , ("CopyObject to the token", on F_CopyObject sid (Just hSess)
            (encodeTemplate [(AttrToken, ValBool True)]))
        , ("SetAttributeValue", on F_SetAttributeValue sid (Just hTok)
            (encodeTemplate [(AttrLabel, ValBytes "b")]))
        , ("DestroyObject", on F_DestroyObject sid (Just hTok) BS.empty)
        , ("InitPIN", on F_InitPIN sid Nothing BS.empty)
        , ("SetPIN, right PIN", on F_SetPIN sid Nothing "user:ok")
        , ("SetPIN, wrong PIN", on F_SetPIN sid Nothing "user:bad")
        ]
      whole =
        [ ("OpenSession read/write", on F_OpenSession Nothing Nothing "slot=0,rw")
        , ("InitToken, right PIN", on F_InitToken Nothing Nothing "slot=0,so:ok")
        , ("InitToken, wrong PIN", on F_InitToken Nothing Nothing "slot=0,so:bad")
        ]
      refused (label, req) = assertEqual label
        (CKR_TOKEN_WRITE_PROTECTED, False) (answer (protect m) req)
  mapM_ refused (calls (Just rw))
  mapM_ refused (calls (Just ro))
  mapM_ refused whole

caseProtectedAdmits :: IO ()
caseProtectedAdmits = do
  (m0, rw, ro, hTok, hSess) <- protectFixture
  let m = protect m0
      ok label req = assertEqual label CKR_OK (fst (answer m req))
      on fun sid h input = (mkRequest fun (Just sid)) { reqHandle = h, reqInput = input }
  ok "OpenSession read-only" (mkRequest F_OpenSession Nothing) { reqInput = "slot=0,ro" }
  mapM_ (\sid -> do
    ok "create a session object" (on F_CreateObject sid Nothing (encodeTemplate (onToken False)))
    ok "copy a token object into the session" (on F_CopyObject sid (Just hTok)
      (encodeTemplate [(AttrToken, ValBool False)]))
    ok "change a session object" (on F_SetAttributeValue sid (Just hSess)
      (encodeTemplate [(AttrLabel, ValBytes "b")]))
    ok "destroy a session object" (on F_DestroyObject sid (Just hSess) BS.empty)
    ok "login" (on F_Login sid Nothing "user:ok")) [rw, ro]
  assertEqual "a wrong login PIN still counts" (CKR_PIN_INCORRECT, True)
    (answer m (on F_Login rw Nothing "user:bad"))

-- | Generate, unwrap, derive, encapsulate and decapsulate share one
-- gate over the objects they are about to create, asked before the
-- work and again when it completes.
caseProtectedKeyWork :: IO ()
caseProtectedKeyWork = do
  (m, rw, ro, _, _) <- protectFixture
  stRw <- sessionOf m rw
  stRo <- sessionOf m ro
  let pending owner = PendingObject
        { poAttrs = Map.fromList [(AttrClass, ValULong ckoSecretKey)]
        , poOwner = owner
        , poSlot = slot0
        }
      work a b =
        [ ("generate", PwGenerateKey a)
        , ("generate with IV", PwGenerateKeyIv a 16)
        , ("generate pair, public", PwGeneratePair a b)
        , ("generate pair, private", PwGeneratePair b a)
        , ("unwrap", PwUnwrap a WrapOrdinary)
        , ("derive", PwDerive [b, a] [16, 16])
        , ("encapsulate", PwEncaps a 32 32)
        , ("decapsulate", PwDecaps a)
        ]
      token = pending Nothing
      session = pending (Just rw)
      code = either kdCode (const CKR_OK)
  mapM_ (\(label, pw) -> do
    assertEqual (label ++ " on read/write") CKR_TOKEN_WRITE_PROTECTED
      (code (admitPending rulesB (protect m) stRw pw))
    assertEqual (label ++ " on read-only") CKR_TOKEN_WRITE_PROTECTED
      (code (admitPending rulesB (protect m) stRo pw))
    assertEqual (label ++ " unprotected") CKR_OK (code (admitPending rulesB m stRw pw)))
    (work token session)
  mapM_ (\(label, pw) -> assertEqual (label ++ " into the session") CKR_OK
    (code (admitPending rulesB (protect m) stRw pw))) (work session session)
  let made = GotBytes (encodeKeyPair (BS.replicate 16 0x5a) Nothing)
  case finishWork defaultRules (protect m) stRw (PwGenerateKey token) made of
    Reject rej -> assertEqual "protected before completion"
      CKR_TOKEN_WRITE_PROTECTED (rejCode rej)
    other -> assertFailure ("completed on a protected token: " ++ show other)

-- ---------------------------------------------------------------------------
-- Fixtures (key templates mirror KeyManagementSpec)
-- ---------------------------------------------------------------------------

sessionOf :: Model -> SessionId -> IO SessionState
sessionOf m sid = case lookupSession m sid of
  Nothing -> assertFailure "session missing" >> undefined
  Just st -> pure st

aesTmpl :: Int -> [(AttributeType, AttributeValue)]
aesTmpl n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong ckkAes)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool True)
  ]

ecPubTmpl :: [(AttributeType, AttributeValue)]
ecPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkEc)
  , (AttrEcParams, ValBytes "P-256")
  , (AttrToken, ValBool False)
  , (AttrVerify, ValBool True)
  ]

ecPrivTmpl :: [(AttributeType, AttributeValue)]
ecPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkEc)
  , (AttrEcParams, ValBytes "P-256")
  , (AttrToken, ValBool False)
  , (AttrPrivate, ValBool True)
  , (AttrSensitive, ValBool True)
  , (AttrExtractable, ValBool False)
  , (AttrSign, ValBool True)
  ]
