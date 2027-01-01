{- | ObjectTests Visibility: login, logout, isolation and grants.
-}
{-# LANGUAGE OverloadedStrings #-}
module ObjectTests.Visibility
  ( caseVisibilityLogin
  , caseVisibilitySOIsolation
  , caseLogoutRetiresPrivateOps
  , caseLogoutRetiresDestroyedKeyStagedOps
  , caseSlotIsolation
  , caseLogoutNoResurrection
  , caseLogoutTokenPrivate
  , caseLogoutDestructionMatrix
  , caseSOCreationAdmission
  , caseContextGrantBinding
  , caseContextGrantSurvivesShortBuffer
  , caseContextCancelKeepsUnrelatedGrant
  , caseContextLockoutLogsOut
  , caseCreatorClose
  , caseRoleMatrix
  , casePublicRwPositive
  , caseTrustedSoOnly
  , caseVisibilityFindCounts
  ) where

import qualified Data.Map.Strict as Map
import Data.Word (Word32)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Test.Tasty.HUnit (assertBool)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  , encodeValue
  )
import Haskoki.Attribute.Generated
  ( mustClassId
  , mustKeyTypeId
  )
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , addToken
  , lookupObject
  , lookupSession
  )
import Haskoki.Object
  ( objectVisible
  , resolveHandle
  )
import Haskoki.Operation (CryptoEffect (..), SlotKind (..), activeSlots)
import Haskoki.Operation.Codec (encodeCancelInput, encodeInitInput, encodeVerifyInput)
import Haskoki.Outcome
  ( DeltaOp (..)
  , EffectRequest (..)
  , NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , Reservation (..)
  , StateDelta (..)
  )
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Registry (MechanismId (..), Operation (..))
import Haskoki.Request (FunctionId (..), OutputIntent (..), OutputRegion (..), Request (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Session (SessionLogin (..))
import Haskoki.Transition (finishEffect, planCall, publishDelta)
import Haskoki.Types
  ( EngineResourceId (..)
  , ExternalHandle (..)
  , ReturnCode (..)
  , SessionId (..)
  , SlotId (..)
  )
import ObjectTests.Fixtures

closeReq :: SessionId -> Request
closeReq sid = mkRequest F_CloseSession (Just sid)

loginAsSo :: Model -> SessionId -> IO Model
loginAsSo model sid = snd <$> runCommit model (soLoginReq sid)

data MatrixRole = MPublic | MUser | MSO deriving (Eq, Show)

data CellOp = OpCreate | OpCopy | OpSet | OpDestroy deriving (Eq, Show)

data Cell = Cell
  { cellName :: String
  , cellRole :: MatrixRole
  , cellRO :: Bool
  , cellPriv :: Bool
  , cellTok :: Bool
  , cellOp :: CellOp
  , cellWant :: Either ReturnCode ()
  }

loginFor :: MatrixRole -> Model -> SessionId -> IO Model
loginFor MPublic m _ = pure m
loginFor MSO m sid = loginAsSo m sid
-- Unreachable: runCell short-circuits MUser to `pure m5` (it reuses the setup
-- login); a second login would deny and a logout would kill private handles.
loginFor MUser _ _ = error "loginFor MUser unreachable"

-- One table cell. Order matters: setup logs in as user and creates the
-- target. User-role cells REUSE that login (a second login would deny, and
-- a logout would kill private handles); public/SO cells log out first so
-- the test login is the only one (token login is token-global).
runCell :: Cell -> IO ()
runCell c = do
  (sid, m1) <- openSessionMode slot0 (cellRO c) seeded
  (setup, m2) <- openSessionMode slot0 False m1
  m3 <- loginAs m2 setup
  let tmpl = [classData, label "cell", isToken (cellTok c), isPrivate (cellPriv c)]
      srcTmpl = [classData, label "src", isToken False, isPrivate False]
  (h, m4) <- case cellOp c of
    OpCreate -> pure (ExternalHandle 0, m3)
    OpCopy -> do
      (pc, m') <- runCommit m3 (createReq setup srcTmpl)
      h' <- commitHandle pc
      pure (h', m')
    _ -> do
      (pc, m') <- runCommit m3 (createReq setup tmpl)
      h' <- commitHandle pc
      pure (h', m')
  m5 <- if cellRole c == MUser then pure m4 else snd <$> runCommit m4 (logoutReq setup)
  m6 <- case cellRole c of
    MUser -> pure m5
    r -> loginFor r m5 sid
  let req = case cellOp c of
        OpCreate -> createReq sid tmpl
        OpCopy -> copyReq sid h [label "copy", isToken (cellTok c), isPrivate (cellPriv c)]
        OpSet -> setReq sid h [label "set"]
        OpDestroy -> destroyReq sid h
  case cellWant c of
    Right () -> do
      (pc, _) <- runCommit m6 req
      assertEqual (cellName c) CKR_OK (pcCode pc)
    Left want -> do
      (code, m') <- runReject m6 req
      assertEqual (cellName c) want code
      -- A refused set proves nothing by itself: read the label back
      -- to show the refusal changed nothing (cell 29 is the only
      -- set-refusal cell).
      if cellOp c == OpSet
        then do
          (pcG, _) <- runCommit m' (getReq sid h [AttrLabel])
          assertEqual (cellName c ++ ": refused set changes nothing")
            [encodeValue (ValBytes "cell")] [outBytes o | o <- pcOutputs pcG]
        else pure ()

-- | Plan an Execute step; fail otherwise. Returns the reservation and
-- effect for 'finishEffect'.
runExecute :: Model -> Request -> IO (Reservation, EffectRequest)
runExecute model req =
  case planCall defaultRules model req of
    Execute res eff -> pure (res, eff)
    Reject rej -> assertFailure ("expected execute, rejected: " ++ show (rejCode rej))
    Immediate pc -> assertFailure ("expected execute, committed: " ++ show (pcCode pc))

-- | One crypto data call with a single byte output region.
dataReq :: FunctionId -> SessionId -> String -> ByteString -> Int -> Request
dataReq fid sid name blob cap =
  (mkRequest fid (Just sid))
    { reqInput = blob
    , reqRegions = [RegionBytes name (IntentBuffer (fromIntegral cap))]
    }

privateFlag :: (AttributeType, AttributeValue)
privateFlag = (AttrPrivate, ValBool True)

tokenFlagTmpl :: (AttributeType, AttributeValue)
tokenFlagTmpl = (AttrToken, ValBool True)

caseVisibilityLogin :: IO ()
caseVisibilityLogin = do
  -- The pure rule first: public is always visible, private needs a
  -- user login (plain or context grant; SO does not qualify).
  (a0, m0) <- openSession seeded
  -- Public sessions cannot mint private objects in the first place.
  (codeP, _) <- runReject m0 (createReq a0 [classData, label "priv", privateFlag])
  assertEqual "public cannot create private" CKR_USER_NOT_LOGGED_IN codeP
  -- Log in, then create: visibility follows the login state.
  m0login <- loginAs m0 a0
  (pcP, m1) <- runCommit m0login (createReq a0 [classData, label "priv", privateFlag])
  hp <- commitHandle pcP
  (pcU, m2) <- runCommit m1 (createReq a0 [classData, label "pub"])
  hu <- commitHandle pcU
  st0 <- case lookupSession m2 a0 of
    Nothing -> assertFailure "setup session lost"
    Just st -> pure st
  let vis h login = case resolveHandle m2 h of
        Nothing -> assertFailure "setup handle lost"
        Just ost -> pure (objectVisible (st0 { ssLogin = login }) ost)
  assertBool "public visible to public" =<< vis hu LoginPublic
  assertBool "private hidden from public" . not =<< vis hp LoginPublic
  assertBool "private visible to user" =<< vis hp LoginUser
  -- End to end through the routes: read while logged in, logout, read.
  (pcG, _) <- runCommit m2 (getReq a0 hp [AttrLabel])
  assertEqual "user reads private" CKR_OK (pcCode pcG)
  (pcF, mf) <- runCommit m2 (findReq a0 [])
  foundUser <- findHandles pcF
  assertBool "find includes private while logged in" (hp `elem` foundUser)
  m4 <- snd <$> runCommit mf (logoutReq a0)
  (code, m5) <- runReject m4 (getReq a0 hp [AttrLabel])
  assertEqual "public cannot read private" CKR_OBJECT_HANDLE_INVALID code
  (pcF2, _) <- runCommit m5 (findReq a0 [])
  foundPublic <- findHandles pcF2
  assertBool "find excludes private while public" (hp `notElem` foundPublic)
  assertBool "find keeps public while public" (hu `elem` foundPublic)
  (pcG2, _) <- runCommit m5 (getReq a0 hu [AttrLabel])
  assertEqual "public reads public" CKR_OK (pcCode pcG2)

-- | SO/user private-object isolation (F-1): an SO session must not
-- see or use user @CKA_PRIVATE=true@ objects, while user, context,
-- and public visibility keep their established shapes. The planner
-- legs flip the session login to SO in-model with the binding live:
-- a real logout would kill the binding, which would fault for the
-- wrong reason. The final legs run the real login transitions
-- end to end (logout -> SO -> logout -> user).
caseVisibilitySOIsolation :: IO ()
caseVisibilitySOIsolation = do
  (a0, m0) <- openSession seeded
  m0login <- loginAs m0 a0
  let secretClass = ValULong (mustClassId "CKO_SECRET_KEY")
      genericSecret = ValULong (mustKeyTypeId "CKK_GENERIC_SECRET")
  (pcK, m1) <- runCommit m0login (createReq a0
    [ (AttrClass, secretClass)
    , (AttrKeyType, genericSecret)
    , (AttrValue, ValBytes "0123456789abcdef0123456789abcdef")
    , (AttrToken, ValBool True)
    , (AttrPrivate, ValBool True)
    , (AttrSign, ValBool True)
    , label "so-key"
    ])
  hk <- commitHandle pcK
  (pcU, m2) <- runCommit m1 (createReq a0 [classData, label "pub"])
  hu <- commitHandle pcU
  st0 <- case lookupSession m2 a0 of
    Nothing -> assertFailure "setup session lost"
    Just st -> pure st
  ostK <- case resolveHandle m2 hk of
    Nothing -> assertFailure "setup key lost"
    Just ost -> pure ost
  ostU <- case resolveHandle m2 hu of
    Nothing -> assertFailure "setup public object lost"
    Just ost -> pure ost
  -- The pure rule: SO joins public in hiding private objects; user,
  -- context, and SO-over-public keep their established shapes.
  assertBool "private hidden from SO" $
    not (objectVisible (st0 { ssLogin = LoginSO }) ostK)
  assertBool "private visible to user" $
    objectVisible (st0 { ssLogin = LoginUser }) ostK
  assertBool "private visible to context grant" $
    objectVisible (st0 { ssLogin = LoginContextUser }) ostK
  assertBool "private hidden from public" $
    not (objectVisible (st0 { ssLogin = LoginPublic }) ostK)
  assertBool "public visible to SO" $
    objectVisible (st0 { ssLogin = LoginSO }) ostU
  -- Find/read/use refuse with the binding live under an SO login.
  let mSO = m2
        { mSessions = Map.adjust (\st -> st { ssLogin = LoginSO }) a0 (mSessions m2) }
      sReq sid h = (mkRequest F_SignInit (Just sid))
        { reqHandle = Just h
        , reqInput = encodeInitInput (MechanismId 0x251) [OpSign] False BS.empty
        }
  (pcF, _) <- runCommit mSO (findReq a0 [])
  foundSO <- findHandles pcF
  assertBool "SO find excludes private key" (hk `notElem` foundSO)
  assertBool "SO find keeps public object" (hu `elem` foundSO)
  (codeG, _) <- runReject mSO (getReq a0 hk [AttrLabel])
  assertEqual "SO read faults" CKR_OBJECT_HANDLE_INVALID codeG
  (codeD, _) <- runReject mSO (destroyReq a0 hk)
  assertEqual "SO destroy faults" CKR_OBJECT_HANDLE_INVALID codeD
  (codeC, _) <- runReject mSO (copyReq a0 hk [label "smuggled"])
  assertEqual "SO copy faults" CKR_OBJECT_HANDLE_INVALID codeC
  (codeS, _) <- runReject mSO (setReq a0 hk [label "relabeled"])
  assertEqual "SO set-attributes faults" CKR_OBJECT_HANDLE_INVALID codeS
  (codeI, _) <- runReject mSO (sReq a0 hk)
  -- A key handle the session cannot see refuses at init like an unknown
  -- key handle: CKR_KEY_HANDLE_INVALID (PKCS#11 v3.1 section 5.1.6;
  -- C_SignInit 5.13.1 lists it, not CKR_OBJECT_HANDLE_INVALID).
  assertEqual "SO sign-init refused" CKR_KEY_HANDLE_INVALID codeI
  -- The user still uses the key at the same seam.
  (pcUI, _) <- runCommit m2 (sReq a0 hk)
  assertEqual "user sign-init commits" CKR_OK (pcCode pcUI)
  -- Login transitions end to end: logout -> SO hides the token key
  -- (public object stays), logout -> user reveals it under a fresh
  -- handle (logout killed the old binding, not the object).
  m4 <- snd <$> runCommit m2 (logoutReq a0)
  mSO2 <- snd <$> runCommit m4 (soLoginReq a0)
  (pcF2, _) <- runCommit mSO2 (findReq a0 [])
  foundSO2 <- findHandles pcF2
  assertEqual "SO find after transition sees public only" [hu] foundSO2
  m5 <- snd <$> runCommit mSO2 (logoutReq a0)
  m6 <- loginAs m5 a0
  (pcF3, m7) <- runCommit m6 (findReq a0 [])
  foundU2 <- findHandles pcF3
  assertEqual "user re-find reveals both objects" 2 (length foundU2)
  -- Final-triage F-1(b): length-only is blind to wrong-member sets.
  -- The key's old binding died at logout (fresh handle by design -
  -- asserting hk membership here is wrong); pin the documented shape:
  -- public handle stable, exactly one fresh non-hk handle, and the
  -- fresh handle resolves to a live object (not a phantom). The
  -- resolution runs against the POST-find state: find commits the
  -- fresh binding via DeltaBindHandle, so pre-find m6 cannot see it.
  assertBool "user re-find keeps public object" (hu `elem` foundU2)
  assertBool "key rebinding is fresh (old binding died)" (hk `notElem` foundU2)
  case filter (/= hu) foundU2 of
    [freshH] -> case resolveHandle m7 freshH of
      Nothing -> assertFailure "re-found key handle is dangling"
      -- Codex-final minor: identity, not just liveness - a fresh
      -- alias to the public object must not pass this pin.
      Just ost -> assertEqual "re-found handle resolves to the key object"
        (osId ostK) (osId ost)
    _ -> assertFailure "user re-find must add exactly one fresh handle"

ctxLoginReq :: SessionId -> Request
ctxLoginReq sid = (mkRequest F_Login (Just sid)) { reqInput = "context:ok" }

ctxLoginBadReq :: SessionId -> Request
ctxLoginBadReq sid = (mkRequest F_Login (Just sid)) { reqInput = "context:bad" }

cancelReq :: SessionId -> Word32 -> Request
cancelReq sid flags =
  (mkRequest F_SessionCancel (Just sid)) { reqInput = encodeCancelInput flags }

-- | The observed login of a live session.
loginOf :: Model -> SessionId -> IO SessionLogin
loginOf m sid = case lookupSession m sid of
  Nothing -> assertFailure "session lost"
  Just st -> pure (ssLogin st)

-- | Object/handle allocation counters: a refused creation must move none.
countersOf :: Model -> (Int, Int, Int, Int)
countersOf m =
  (Map.size (mObjects m), Handles.size (mHandles m), mNextObject m, mNextHandle m)

-- | A private token HMAC key with the always-authenticate mark: the
-- eligible shape for context grants.
authKeyTmpl :: ByteString -> [(AttributeType, AttributeValue)]
authKeyTmpl lbl =
  [ (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
  , (AttrKeyType, ValULong (mustKeyTypeId "CKK_GENERIC_SECRET"))
  , (AttrValue, ValBytes "0123456789abcdef0123456789abcdef")
  , (AttrToken, ValBool True)
  , (AttrPrivate, ValBool True)
  , (AttrSign, ValBool True)
  , (AttrVerify, ValBool True)
  , (AttrAlwaysAuthenticate, ValBool True)
  , label lbl
  ]

signInitReq :: SessionId -> ExternalHandle -> Request
signInitReq sid h = (mkRequest F_SignInit (Just sid))
  { reqHandle = Just h
  , reqInput = encodeInitInput (MechanismId 0x251) [OpSign] False BS.empty
  }

verifyInitReq :: SessionId -> ExternalHandle -> Request
verifyInitReq sid h = (mkRequest F_VerifyInit (Just sid))
  { reqHandle = Just h
  , reqInput = encodeInitInput (MechanismId 0x251) [OpVerify] False BS.empty
  }

-- | Finish a sign one-shot with a 32-byte stub signature, publishing
-- the resulting commit. Short caps stage (BUFFER_TOO_SMALL);
-- fitting caps complete (OK).
runSignFinish :: Model -> SessionId -> String -> ByteString -> Int -> IO (PreparedCommit, Model)
runSignFinish m sid name input cap = do
  (res, _) <- runExecute m (dataReq F_Sign sid name input cap)
  case finishEffect defaultRules m res (GotBytes (BS.replicate 32 0xEE)) of
    Left rej -> assertFailure ("sign finish rejected: " ++ show (rejCode rej))
    Right pc -> case publishDelta m (pcDelta pc) of
      Left fault -> assertFailure ("sign finish fault: " ++ show fault)
      Right m' -> pure (pc, m')

-- | F-1 follow-up (cached-operation bypass): logout retires every
-- cached operation bound to a private key - on every same-slot
-- session, staged outputs included - so neither a public session
-- nor a later SO login can drive init-before-logout key use. The
-- unkeyed digest survives both transitions: retirement is
-- selective, not a session wipe.
caseLogoutRetiresPrivateOps :: IO ()
caseLogoutRetiresPrivateOps = do
  (a0, m0) <- openSession seeded
  m0login <- loginAs m0 a0
  let secretClass = ValULong (mustClassId "CKO_SECRET_KEY")
      genericSecret = ValULong (mustKeyTypeId "CKK_GENERIC_SECRET")
      aesType = ValULong (mustKeyTypeId "CKK_AES")
      hmacMech = MechanismId 0x251
      sha256Mech = MechanismId 0x250
      aesCbcMech = MechanismId 0x1082
      iv = BS.replicate 16 0
      initReq fid h blob = (mkRequest fid (Just a0))
        { reqHandle = Just h, reqInput = blob }
  (pcK, m1) <- runCommit m0login (createReq a0
    [ (AttrClass, secretClass)
    , (AttrKeyType, genericSecret)
    , (AttrValue, ValBytes "0123456789abcdef0123456789abcdef")
    , (AttrToken, ValBool True)
    , (AttrPrivate, ValBool True)
    , (AttrSign, ValBool True)
    , (AttrVerify, ValBool True)
    , label "f1-op-hmac"
    ])
  hk <- commitHandle pcK
  (pcE, m2) <- runCommit m1 (createReq a0
    [ (AttrClass, secretClass)
    , (AttrKeyType, aesType)
    , (AttrValue, ValBytes "0123456789abcdef")
    , (AttrToken, ValBool True)
    , (AttrPrivate, ValBool True)
    , (AttrEncrypt, ValBool True)
    , (AttrDecrypt, ValBool True)
    , label "f1-op-aes"
    ])
  he <- commitHandle pcE
  -- All four keyed classic slots go active under the user login.
  (_, mS) <- runCommit m2 (initReq F_SignInit hk
    (encodeInitInput hmacMech [OpSign] False BS.empty))
  (_, mV) <- runCommit mS (initReq F_VerifyInit hk
    (encodeInitInput hmacMech [OpVerify] False BS.empty))
  (_, mE) <- runCommit mV (initReq F_EncryptInit he
    (encodeInitInput aesCbcMech [OpEncrypt] False iv))
  (_, mD) <- runCommit mE (initReq F_DecryptInit he
    (encodeInitInput aesCbcMech [OpDecrypt] False iv))
  -- Plus an unkeyed digest (stream alloc finished with a fake id).
  (resDI, effDI) <- runExecute mD ((mkRequest F_DigestInit (Just a0))
    { reqInput = encodeInitInput sha256Mech [OpDigest] False BS.empty })
  m3 <- case effDI of
    EffectCrypto (FxDigestInit _) ->
      case finishEffect defaultRules mD resDI
             (GotResource (EngineResourceId 11)) of
        Left rej ->
          assertFailure ("digest init finish rejected: " ++ show (rejCode rej))
        Right pc -> case publishDelta mD (pcDelta pc) of
          Left fault -> assertFailure ("digest init fault: " ++ show fault)
          Right m' -> pure m'
    _ -> assertFailure ("expected FxDigestInit, got: " ++ show effDI)
  -- A second same-slot session stages a signature under the user login.
  (b0, mB0) <- openSession m3
  stb <- case lookupSession mB0 b0 of
    Nothing -> assertFailure "second session lost"
    Just st -> pure st
  assertEqual "second session observes the user login" LoginUser (ssLogin stb)
  (_, mB1) <- runCommit mB0 ((mkRequest F_SignInit (Just b0))
    { reqHandle = Just hk
    , reqInput = encodeInitInput hmacMech [OpSign] False BS.empty
    })
  (resShort, _) <- runExecute mB1 (dataReq F_Sign b0 "signature" "f1-bytes" 8)
  mB2 <- case finishEffect defaultRules mB1 resShort
               (GotBytes (BS.replicate 32 0xEE)) of
    Left rej ->
      assertFailure ("short sign finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (pcCode pc)
      case publishDelta mB1 (pcDelta pc) of
        Left fault -> assertFailure ("short sign fault: " ++ show fault)
        Right m' -> pure m'
  -- Logout retires the private-key slots on both sessions; the
  -- unkeyed digest stays (so no stream is released).
  (pcL, m4) <- runCommit mB2 (logoutReq a0)
  assertEqual "logout releases nothing" [] (pcReleases pcL)
  sta <- case lookupSession m4 a0 of
    Nothing -> assertFailure "session lost across logout"
    Just st -> pure st
  assertEqual "only the digest survives on A" [SlotDigest] (activeSlots (ssOps sta))
  stb2 <- case lookupSession m4 b0 of
    Nothing -> assertFailure "second session lost across logout"
    Just st -> pure st
  assertEqual "staged sign retires on B" [] (activeSlots (ssOps stb2))
  -- Public use after logout: every keyed slot refuses.
  let signReq sid = dataReq F_Sign sid "signature" "f1-bytes" 64
      verifyReq sid = dataReq F_Verify sid "verify"
        (encodeVerifyInput "f1-bytes" (BS.replicate 32 0)) 64
      encReq sid = dataReq F_Encrypt sid "ciphertext" (BS.replicate 16 1) 64
      decReq sid = dataReq F_Decrypt sid "plaintext" (BS.replicate 16 2) 64
  (codePS, m5) <- runReject m4 (signReq a0)
  assertEqual "public sign after logout refuses"
    CKR_OPERATION_NOT_INITIALIZED codePS
  (codePV, m6) <- runReject m5 (verifyReq a0)
  assertEqual "public verify after logout refuses"
    CKR_OPERATION_NOT_INITIALIZED codePV
  (codePE, m7) <- runReject m6 (encReq a0)
  assertEqual "public encrypt after logout refuses"
    CKR_OPERATION_NOT_INITIALIZED codePE
  (codePD, m8) <- runReject m7 (decReq a0)
  assertEqual "public decrypt after logout refuses"
    CKR_OPERATION_NOT_INITIALIZED codePD
  -- The finding's exact path: SO login, then the cached sign refuses.
  mSO <- snd <$> runCommit m8 (soLoginReq a0)
  (codeSO, m9) <- runReject mSO (signReq a0)
  assertEqual "SO sign after logout refuses"
    CKR_OPERATION_NOT_INITIALIZED codeSO
  -- The staged signature retired with its slot: the retry refuses
  -- instead of delivering user-login bytes to the SO session.
  (codeR, m10) <- runReject m9 (dataReq F_Sign b0 "signature" BS.empty 64)
  assertEqual "SO staged-sign retry refuses"
    CKR_OPERATION_NOT_INITIALIZED codeR
  -- The unkeyed digest sailed through logout and the SO login: it
  -- still feeds, and still feeds after a user re-login.
  (_, effU1) <- runExecute m10
    ((mkRequest F_DigestUpdate (Just a0)) { reqInput = "hello" })
  case effU1 of
    EffectCrypto (FxDigestFeed _ fed) ->
      assertEqual "first feed intact" "hello" fed
    _ -> assertFailure ("expected FxDigestFeed, got: " ++ show effU1)
  m11 <- snd <$> runCommit m10 (logoutReq a0)
  m12 <- loginAs m11 a0
  (_, effU2) <- runExecute m12
    ((mkRequest F_DigestUpdate (Just a0)) { reqInput = "world" })
  case effU2 of
    EffectCrypto (FxDigestFeed _ fed) ->
      assertEqual "second feed intact" "world" fed
    _ -> assertFailure ("expected FxDigestFeed, got: " ++ show effU2)

-- | F-1 round 2 (staged-recall residual): a private-key decrypt
-- staged through a length query keeps its bytes in the slot when the
-- key is destroyed ('DeltaDestroyObject' leaves 'ssOps' intact), so
-- a logout retirement that skips keys which no longer resolve
-- strands the staged plaintext for a later SO login to recall
-- ('retryStaged' delivers staged bytes without key resolution).
-- Logout must retire keyed operations whose key no longer resolves.
caseLogoutRetiresDestroyedKeyStagedOps :: IO ()
caseLogoutRetiresDestroyedKeyStagedOps = do
  (a0, m0) <- openSession seeded
  m0login <- loginAs m0 a0
  let secretClass = ValULong (mustClassId "CKO_SECRET_KEY")
      aesType = ValULong (mustKeyTypeId "CKK_AES")
      aesCbcMech = MechanismId 0x1082
      iv = BS.replicate 16 0
      plain = "user-plaintext!!"
  assertEqual "fixture is one CBC block" 16 (BS.length plain)
  (pcK, m1) <- runCommit m0login (createReq a0
    [ (AttrClass, secretClass)
    , (AttrKeyType, aesType)
    , (AttrValue, ValBytes "0123456789abcdef")
    , (AttrToken, ValBool True)
    , (AttrPrivate, ValBool True)
    , (AttrDecrypt, ValBool True)
    , label "f1-op-aes-destroy"
    ])
  hk <- commitHandle pcK
  (_, m2) <- runCommit m1 ((mkRequest F_DecryptInit (Just a0))
    { reqHandle = Just hk
    , reqInput = encodeInitInput aesCbcMech [OpDecrypt] False iv
    })
  -- A length query stages the decrypted block without delivering it.
  let query = (mkRequest F_Decrypt (Just a0))
        { reqInput = BS.replicate 16 0x2A
        , reqRegions = [RegionBytes "plaintext" IntentNull]
        }
  (resQ, _) <- runExecute m2 query
  m3 <- case finishEffect defaultRules m2 resQ (GotBytes plain) of
    Left rej ->
      assertFailure ("query finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      assertEqual "query stages" CKR_BUFFER_TOO_SMALL (pcCode pc)
      case publishDelta m2 (pcDelta pc) of
        Left fault -> assertFailure ("query fault: " ++ show fault)
        Right m' -> pure m'
  -- Destroying the key leaves the staged slot intact (pre-existing
  -- shape: destroy touches objects/handles, not 'ssOps').
  (_, m4) <- runCommit m3 (destroyReq a0 hk)
  case resolveHandle m4 hk of
    Nothing -> pure ()
    Just _ -> assertFailure "destroyed key still resolves"
  -- Logout must retire the stranded staged slot even though its key
  -- no longer resolves; the SO login then recalls nothing.
  m5 <- snd <$> runCommit m4 (logoutReq a0)
  mSO <- snd <$> runCommit m5 (soLoginReq a0)
  case planCall defaultRules mSO (dataReq F_Decrypt a0 "plaintext" BS.empty 64) of
    Immediate pc
      | pcCode pc == CKR_OK ->
          assertFailure ("SO recalls destroyed-key staged plaintext: "
            ++ show [outBytes o | o <- pcOutputs pc])
      | otherwise ->
          assertFailure ("SO recall committed with: " ++ show (pcCode pc))
    Reject rej ->
      assertEqual "SO staged recall after destroy+logout refuses"
        CKR_OPERATION_NOT_INITIALIZED (rejCode rej)
    Execute _ _ ->
      assertFailure "SO recall executed instead of refusing"
  sta <- case lookupSession m5 a0 of
    Nothing -> assertFailure "session lost across logout"
    Just st -> pure st
  assertEqual "destroyed-key staged op retires at logout"
    [] (activeSlots (ssOps sta))

-- | Slot isolation: a session only sees objects on its own slot, on
-- every object gate (get, find, destroy, copy). Same-slot access
-- keeps working.
caseSlotIsolation :: IO ()
caseSlotIsolation = do
  let slot1 = SlotId 1
      twoSlot = addToken seeded slot1
  (a, m1) <- openSessionOn slot0 twoSlot
  (b, m2) <- openSessionOn slot1 m1
  (pcA, m3) <- runCommit m2 (createReq a [classData, label "on-a"])
  ha <- commitHandle pcA
  (pcB, m4) <- runCommit m3 (createReq b [classData, label "on-b"])
  hb <- commitHandle pcB
  (pcOwn, _) <- runCommit m4 (getReq a ha [AttrLabel])
  assertEqual "same-slot read works" CKR_OK (pcCode pcOwn)
  (codeX, m5) <- runReject m4 (getReq b ha [AttrLabel])
  assertEqual "cross-slot read faults" CKR_OBJECT_HANDLE_INVALID codeX
  (codeY, m6) <- runReject m5 (getReq a hb [AttrLabel])
  assertEqual "cross-slot read faults the other way" CKR_OBJECT_HANDLE_INVALID codeY
  (pcFA, _) <- runCommit m6 (findReq a [])
  assertEqual "find sees own slot only" [ha] =<< findHandles pcFA
  (pcFB, _) <- runCommit m6 (findReq b [])
  assertEqual "find sees own slot only, other side" [hb] =<< findHandles pcFB
  (codeD, m7) <- runReject m6 (destroyReq b ha)
  assertEqual "cross-slot destroy faults" CKR_OBJECT_HANDLE_INVALID codeD
  (codeC, _) <- runReject m7 (copyReq b ha [label "smuggled"])
  assertEqual "cross-slot copy faults" CKR_OBJECT_HANDLE_INVALID codeC

-- | Logout destroys private session objects (PKCS #11 3.2
-- section 5.6.10): the delta carries the destruction, the old handle dies,
-- and re-login finds nothing - the object is gone, not hidden. The
-- public session object is untouched throughout.
caseLogoutNoResurrection :: IO ()
caseLogoutNoResurrection = do
  (a, m0) <- openSession seeded
  m1 <- loginAs m0 a
  (pcP, m2) <- runCommit m1 (createReq a [classData, label "priv", privateFlag])
  hp <- commitHandle pcP
  (pcU, m3) <- runCommit m2 (createReq a [classData, label "pub"])
  hu <- commitHandle pcU
  ostP <- mustResolve m3 hp
  (pcL, m4) <- runCommit m3 (logoutReq a)
  let StateDelta lops = pcDelta pcL
  assertEqual "logout destroys the private session object"
    [osId ostP] [oid | DeltaDestroyObject oid <- lops]
  (code, m5) <- runReject m4 (getReq a hp [AttrLabel])
  assertEqual "logout kills the private handle" CKR_OBJECT_HANDLE_INVALID code
  (pcG, _) <- runCommit m5 (getReq a hu [AttrLabel])
  assertEqual "public handle survives logout" CKR_OK (pcCode pcG)
  m6 <- loginAs m5 a
  (code2, m7) <- runReject m6 (getReq a hp [AttrLabel])
  assertEqual "no resurrection after re-login" CKR_OBJECT_HANDLE_INVALID code2
  (pcF, mF) <- runCommit m7 (findReq a [label "priv"])
  found <- findHandles pcF
  assertEqual "destroyed object is not rediscovered" [] found
  assertEqual "only the public object remains" 1 (Map.size (mObjects mF))
  (pcG3, _) <- runCommit mF (getReq a hu [AttrLabel])
  assertEqual "public handle still the same one" CKR_OK (pcCode pcG3)

-- | Token-owned private objects take the opposite logout path from
-- session-owned ones: the handle dies at logout, stays dead across
-- re-login, and only a fresh discovery handle reads again. The
-- token object itself survives (logout destroys private session
-- objects only - the control for the destruction above).
caseLogoutTokenPrivate :: IO ()
caseLogoutTokenPrivate = do
  (a, m0) <- openSession seeded
  m1 <- loginAs m0 a
  (pcP, m2) <- runCommit m1
    (createReq a [classData, label "tokpriv", tokenFlagTmpl, privateFlag])
  hp <- commitHandle pcP
  m3 <- snd <$> runCommit m2 (logoutReq a)
  (code, m4) <- runReject m3 (getReq a hp [AttrLabel])
  assertEqual "logout kills the token-private handle" CKR_OBJECT_HANDLE_INVALID code
  m5 <- loginAs m4 a
  (code2, m6) <- runReject m5 (getReq a hp [AttrLabel])
  assertEqual "no resurrection after re-login" CKR_OBJECT_HANDLE_INVALID code2
  (pcF, mF) <- runCommit m6 (findReq a [label "tokpriv"])
  found <- findHandles pcF
  case found of
    [hp2] -> do
      assertBool "discovery mints a fresh handle" (hp2 /= hp)
      (pcG2, _) <- runCommit mF (getReq a hp2 [AttrLabel])
      assertEqual "fresh handle reads" CKR_OK (pcCode pcG2)
    _ -> assertFailure ("expected exactly the re-discovered handle, got: " ++ show found)

-- | Logout destruction is scoped: every private session object on
-- the token dies - including ones created by a second same-slot
-- session - while public session objects, every token object, and
-- every other token survive untouched.
caseLogoutDestructionMatrix :: IO ()
caseLogoutDestructionMatrix = do
  let slot1 = SlotId 1
      twoSlot = addToken seeded slot1
  (a, m1) <- openSessionOn slot0 twoSlot
  (b, m2) <- openSessionOn slot0 m1
  (c, m3) <- openSessionOn slot1 m2
  m4 <- loginAs m3 a
  m5 <- loginAs m4 c
  (pcPS, m6) <- runCommit m5 (createReq a [classData, label "priv-sess-a", privateFlag])
  hPS <- commitHandle pcPS
  (pcUS, m7) <- runCommit m6 (createReq a [classData, label "pub-sess-a"])
  hUS <- commitHandle pcUS
  (pcPT, m8) <- runCommit m7
    (createReq a [classData, label "priv-tok", tokenFlagTmpl, privateFlag])
  hPT <- commitHandle pcPT
  (pcUT, m9) <- runCommit m8 (createReq a [classData, label "pub-tok", tokenFlagTmpl])
  hUT <- commitHandle pcUT
  (pcPSB, m10) <- runCommit m9 (createReq b [classData, label "priv-sess-b", privateFlag])
  hPSB <- commitHandle pcPSB
  (pcPSC, m11) <- runCommit m10 (createReq c [classData, label "priv-sess-c", privateFlag])
  hPSC <- commitHandle pcPSC
  ostPT <- mustResolve m11 hPT
  -- Logout through B still clears the whole of slot 0.
  m12 <- snd <$> runCommit m11 (logoutReq b)
  assertEqual "A public" LoginPublic =<< loginOf m12 a
  assertEqual "B public" LoginPublic =<< loginOf m12 b
  assertEqual "other token stays logged in" LoginUser =<< loginOf m12 c
  assertEqual "slot-0 private session object destroyed" Nothing (resolveHandle m12 hPS)
  assertEqual "second-session private object destroyed" Nothing (resolveHandle m12 hPSB)
  assertBool "public session object survives" (hUS `resolvesIn` m12)
  assertBool "public token object survives" (hUT `resolvesIn` m12)
  assertEqual "private token handle dead" Nothing (resolveHandle m12 hPT)
  assertBool "private token object survives" (lookupObject m12 (osId ostPT) /= Nothing)
  assertBool "other-token private object survives" (hPSC `resolvesIn` m12)
  -- After re-login the destroyed objects stay gone while the token
  -- object re-discovers under a fresh handle.
  m13 <- loginAs m12 a
  (pcFA, m14) <- runCommit m13 (findReq a [label "priv-sess-a"])
  assertEqual "no rediscovery on A" [] =<< findHandles pcFA
  (pcFB, _) <- runCommit m14 (findReq b [label "priv-sess-b"])
  assertEqual "no rediscovery on B" [] =<< findHandles pcFB
  (pcFT, m15) <- runCommit m14 (findReq a [label "priv-tok"])
  foundT <- findHandles pcFT
  case foundT of
    [fresh] -> do
      assertBool "token rediscovery mints fresh" (fresh /= hPT)
      ostFresh <- mustResolve m15 fresh
      assertEqual "rediscovery names the token object" (osId ostPT) (osId ostFresh)
    _ -> assertFailure ("expected the token rediscovery, got: " ++ show foundT)
  (pcFU, _) <- runCommit m15 (findReq a [label "pub-sess-a"])
  assertEqual "public handle stable" [hUS] =<< findHandles pcFU
  (pcFC, _) <- runCommit m15 (findReq c [label "priv-sess-c"])
  assertEqual "other-token handle stable" [hPSC] =<< findHandles pcFC
  where
    resolvesIn h m = resolveHandle m h /= Nothing

-- | SO creation admission (PKCS #11 3.2 section 5.7.1-5.7.2): the SO
-- administers public objects (TRUSTED=true included) but cannot
-- mint private ones - create and copy both refuse with
-- CKR_USER_NOT_LOGGED_IN and allocate nothing. Template errors
-- still precede admission, and admission still precedes the
-- session mode.
caseSOCreationAdmission :: IO ()
caseSOCreationAdmission = do
  (a, m0) <- openSession seeded
  mSO <- snd <$> runCommit m0 (soLoginReq a)
  let before = countersOf mSO
  -- Private create refuses under SO, session and token alike.
  (codePS, m1) <- runReject mSO (createReq a [classData, label "so-priv", privateFlag])
  assertEqual "SO private session refused" CKR_USER_NOT_LOGGED_IN codePS
  (codePT, m2) <- runReject m1
    (createReq a [classData, label "so-priv-tok", tokenFlagTmpl, privateFlag])
  assertEqual "SO private token refused" CKR_USER_NOT_LOGGED_IN codePT
  assertEqual "refusals allocate nothing" before (countersOf m2)
  -- Public administration still admits, TRUSTED=true included.
  (pcU, m3) <- runCommit m2 (createReq a [classData, label "so-pub"])
  hU <- commitHandle pcU
  (pcT, m4) <- runCommit m3
    (createReq a [classData, label "so-trusted", (AttrTrusted, ValBool True)])
  hT <- commitHandle pcT
  ostT <- mustResolve m4 hT
  assertEqual "SO trusted stored"
    (Just (ValBool True)) (Map.lookup AttrTrusted (osAttrs ostT))
  -- Copy to private refuses; copy to public admits.
  (codeC, m5) <- runReject m4 (copyReq a hU [label "so-copy", privateFlag])
  assertEqual "SO copy to private refused" CKR_USER_NOT_LOGGED_IN codeC
  assertEqual "copy refusal allocates nothing" (countersOf m4) (countersOf m5)
  (_, m6) <- runCommit m5 (copyReq a hU [label "so-copy-pub"])
  -- Template errors precede admission even for SO private shapes.
  (codeTI, m7) <- runReject m6 (createReq a [classData, label "x", label "y", privateFlag])
  assertEqual "contradiction precedes admission" CKR_TEMPLATE_INCONSISTENT codeTI
  (codeTC, _) <- runReject m7 (createReq a [label "noclass", privateFlag])
  assertEqual "incompleteness precedes admission" CKR_TEMPLATE_INCOMPLETE codeTC
  -- Admission precedes the session mode: an SO login on a
  -- read-only session (unreachable live - the SO/RO exclusion
  -- forbids it - so flipped in-model purely to pin the planner
  -- order) still reports the role, not the mode.
  let mRO = m7
        { mSessions = Map.adjust (\st -> st { ssReadOnly = True }) a (mSessions m7) }
  (codeRM, _) <- runReject mRO
    (createReq a [classData, label "so-ro", tokenFlagTmpl, privateFlag])
  assertEqual "role precedes mode" CKR_USER_NOT_LOGGED_IN codeRM
  -- And the mode check is still live for the user on a read-only
  -- session asking for a private token object.
  mP <- snd <$> runCommit m7 (logoutReq a)
  mU0 <- loginAs mP a
  (roU, mU1) <- openSessionMode slot0 True mU0
  (codeRU, _) <- runReject mU1
    (createReq roU [classData, label "u-ro", tokenFlagTmpl, privateFlag])
  assertEqual "user RO token refused by mode" CKR_SESSION_READ_ONLY codeRU

-- | Context-grant binding (G27): a grant issues only for the single
-- eligible active marked operation (binding by uniqueness), spends
-- on the first data use, and never authorizes a later operation or
-- another session. Two keys and two sessions across success,
-- failure, and cancellation, plus the simultaneous-pending pair.
caseContextGrantBinding :: IO ()
caseContextGrantBinding = do
  (a, m0) <- openSession seeded
  (b, m1) <- openSession m0
  m2 <- loginAs m1 a
  (pcA, m3) <- runCommit m2 (createReq a (authKeyTmpl "key-a"))
  hA <- commitHandle pcA
  (pcB, m4) <- runCommit m3 (createReq a (authKeyTmpl "key-b"))
  hB <- commitHandle pcB
  -- An idle session takes no grant even with a sibling pending, and
  -- a plain active operation does not qualify either.
  (_, m5) <- runCommit m4 (signInitReq a hA)
  (codeIdle, m6) <- runReject m5 (ctxLoginReq b)
  assertEqual "idle session takes no grant" CKR_OPERATION_NOT_INITIALIZED codeIdle
  (resDI, effDI) <- runExecute m6 ((mkRequest F_DigestInit (Just b))
    { reqInput = encodeInitInput (MechanismId 0x250) [OpDigest] False BS.empty })
  m7 <- case effDI of
    EffectCrypto (FxDigestInit _) ->
      case finishEffect defaultRules m6 resDI (GotResource (EngineResourceId 11)) of
        Left rej -> assertFailure ("digest init finish rejected: " ++ show (rejCode rej))
        Right pc -> case publishDelta m6 (pcDelta pc) of
          Left fault -> assertFailure ("digest init fault: " ++ show fault)
          Right m' -> pure m'
    _ -> assertFailure ("expected FxDigestInit, got: " ++ show effDI)
  (codeDigest, m8) <- runReject m7 (ctxLoginReq b)
  assertEqual "plain digest takes no grant" CKR_OPERATION_NOT_INITIALIZED codeDigest
  -- The pending marked key grants - on its session only.
  m9 <- snd <$> runCommit m8 (ctxLoginReq a)
  assertEqual "grant lands on A" LoginContextUser =<< loginOf m9 a
  assertEqual "B stays plain user" LoginUser =<< loginOf m9 b
  -- First data use spends the grant and succeeds.
  (pcS1, m10) <- runSignFinish m9 a "signature" "g27-bytes" 64
  assertEqual "granted sign ok" CKR_OK (pcCode pcS1)
  assertEqual "grant consumed" LoginUser =<< loginOf m10 a
  -- The next operation needs a fresh grant: grantless use denies and
  -- terminates, so a late grant finds nothing.
  (_, m11) <- runCommit m10 (signInitReq a hB)
  (codeNext, m12) <- runReject m11 (dataReq F_Sign a "signature" "g27-bytes" 64)
  assertEqual "next key without fresh grant" CKR_USER_NOT_LOGGED_IN codeNext
  stA12 <- case lookupSession m12 a of
    Nothing -> assertFailure "session lost"
    Just st -> pure st
  assertEqual "grantless slot terminated" [] (activeSlots (ssOps stA12))
  -- A fresh grant for the next key succeeds.
  (_, m13) <- runCommit m12 (signInitReq a hB)
  m14 <- snd <$> runCommit m13 (ctxLoginReq a)
  (pcS2, m15) <- runSignFinish m14 a "signature" "g27-bytes" 64
  assertEqual "fresh-grant sign ok" CKR_OK (pcCode pcS2)
  -- Cancellation before first use kills the grant: the replacement
  -- operation cannot spend it.
  (_, m16) <- runCommit m15 (signInitReq a hA)
  m17 <- snd <$> runCommit m16 (ctxLoginReq a)
  assertEqual "grant lands again" LoginContextUser =<< loginOf m17 a
  m18 <- snd <$> runCommit m17 (cancelReq a 0x7f00)
  assertEqual "cancel kills the grant" LoginUser =<< loginOf m18 a
  (_, m19) <- runCommit m18 (signInitReq a hB)
  (codeCancel, m20) <- runReject m19 (dataReq F_Sign a "signature" "g27-bytes" 64)
  assertEqual "replacement needs a fresh grant" CKR_USER_NOT_LOGGED_IN codeCancel
  -- A terminating crypto failure ends the spent operation; the next
  -- one still needs its own grant.
  (_, m21) <- runCommit m20 (signInitReq a hA)
  m22 <- snd <$> runCommit m21 (ctxLoginReq a)
  (resF, _) <- runExecute m22 (dataReq F_Sign a "signature" "g27-bytes" 64)
  m23 <- case finishEffect defaultRules m22 resF
      (GotCryptoError (CryptoBadParam "sign" "boom")) of
    Left rej -> do
      assertEqual "crypto failure code" CKR_DATA_LEN_RANGE (rejCode rej)
      case publishDelta m22 (rejDelta rej) of
        Left fault -> assertFailure ("failure fault: " ++ show fault)
        Right m' -> pure m'
    Right pc -> assertFailure ("failure committed: " ++ show (pcCode pc))
  (_, m24) <- runCommit m23 (signInitReq a hB)
  (codeFail, m25) <- runReject m24 (dataReq F_Sign a "signature" "g27-bytes" 64)
  assertEqual "post-failure needs a fresh grant" CKR_USER_NOT_LOGGED_IN codeFail
  -- A grant never crosses sessions: B's pending key cannot spend A's.
  (_, m26) <- runCommit m25 (signInitReq a hA)
  m27 <- snd <$> runCommit m26 (ctxLoginReq a)
  m28 <- snd <$> runCommit m27 (cancelReq b 0x7f00)
  (_, m29) <- runCommit m28 (signInitReq b hB)
  (codeX, m30) <- runReject m29 (dataReq F_Sign b "signature" "g27-bytes" 64)
  assertEqual "sibling grant does not cross" CKR_USER_NOT_LOGGED_IN codeX
  assertEqual "A still holds its grant" LoginContextUser =<< loginOf m30 a
  -- B's own grant spends on B while A keeps its own.
  (_, m31) <- runCommit m30 (signInitReq b hB)
  m32 <- snd <$> runCommit m31 (ctxLoginReq b)
  (pcS3, m33) <- runSignFinish m32 b "signature" "g27-bytes" 64
  assertEqual "sibling fresh-grant sign ok" CKR_OK (pcCode pcS3)
  assertEqual "A grant untouched" LoginContextUser =<< loginOf m33 a
  (pcS4, m34) <- runSignFinish m33 a "signature" "g27-bytes" 64
  assertEqual "original grant still spends" CKR_OK (pcCode pcS4)
  -- Two simultaneously pending operations take no grant: the grant
  -- binds by uniqueness. Reducing to one grants again.
  (_, m35) <- runCommit m34 (signInitReq a hA)
  (_, m36) <- runCommit m35 (verifyInitReq a hB)
  (codePair, m37) <- runReject m36 (ctxLoginReq a)
  assertEqual "simultaneous pending takes no grant" CKR_OPERATION_NOT_INITIALIZED codePair
  m38 <- snd <$> runCommit m37 (cancelReq a 0x6000)
  m39 <- snd <$> runCommit m38 (ctxLoginReq a)
  (pcS5, m40) <- runSignFinish m39 a "signature" "g27-pair" 64
  assertEqual "reduced grant spends" CKR_OK (pcCode pcS5)
  -- A second pending init while a grant is outstanding refuses, so
  -- no later operation can steal the bound grant; a plain init
  -- still admits and the bound grant still spends.
  (_, m41) <- runCommit m40 (signInitReq a hA)
  m42 <- snd <$> runCommit m41 (ctxLoginReq a)
  (codeSteal, m43) <- runReject m42 (verifyInitReq a hB)
  assertEqual "second pending init refused" CKR_OPERATION_ACTIVE codeSteal
  _ <- runExecute m43 ((mkRequest F_DigestInit (Just a))
    { reqInput = encodeInitInput (MechanismId 0x250) [OpDigest] False BS.empty })
  (pcS6, _) <- runSignFinish m43 a "signature" "g27-steal" 64
  assertEqual "bound grant still spends" CKR_OK (pcCode pcS6)

-- | A spent grant stays spent across nonterminal outputs: short
-- buffers and size queries stage and retry without re-login.
caseContextGrantSurvivesShortBuffer :: IO ()
caseContextGrantSurvivesShortBuffer = do
  (a, m0) <- openSession seeded
  m1 <- loginAs m0 a
  (pcK, m2) <- runCommit m1 (createReq a (authKeyTmpl "key-s"))
  hK <- commitHandle pcK
  (_, m3) <- runCommit m2 (signInitReq a hK)
  m4 <- snd <$> runCommit m3 (ctxLoginReq a)
  -- A short buffer stages; the retry delivers with no fresh grant.
  (pcShort, m5) <- runSignFinish m4 a "signature" "g27-short" 8
  assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (pcCode pcShort)
  assertEqual "still plain user" LoginUser =<< loginOf m5 a
  (pcRetry, m6) <- runCommit m5 (dataReq F_Sign a "signature" "g27-short" 64)
  assertEqual "retry delivers" CKR_OK (pcCode pcRetry)
  -- A size query stages; the recall delivers with no fresh grant.
  (_, m7) <- runCommit m6 (signInitReq a hK)
  m8 <- snd <$> runCommit m7 (ctxLoginReq a)
  (resQ, _) <- runExecute m8 ((mkRequest F_Sign (Just a))
    { reqInput = "g27-query"
    , reqRegions = [RegionBytes "signature" IntentNull]
    })
  m9 <- case finishEffect defaultRules m8 resQ (GotBytes (BS.replicate 32 0xEE)) of
    Left rej -> assertFailure ("query finish rejected: " ++ show (rejCode rej))
    Right pc -> do
      assertEqual "query stages" CKR_BUFFER_TOO_SMALL (pcCode pc)
      case publishDelta m8 (pcDelta pc) of
        Left fault -> assertFailure ("query fault: " ++ show fault)
        Right m' -> pure m'
  (pcRecall, _) <- runCommit m9 (dataReq F_Sign a "signature" "g27-query" 64)
  assertEqual "recall delivers" CKR_OK (pcCode pcRecall)
  -- Other data is signed anew, also with no fresh grant.
  (pcOther, _) <- runSignFinish m9 a "signature" "g27-other" 64
  assertEqual "other data delivers" CKR_OK (pcCode pcOther)

-- | Cancelling an unrelated selection leaves the grant alone: only
-- the granted operation's own end invalidates it.
caseContextCancelKeepsUnrelatedGrant :: IO ()
caseContextCancelKeepsUnrelatedGrant = do
  (a, m0) <- openSession seeded
  m1 <- loginAs m0 a
  (pcK, m2) <- runCommit m1 (createReq a (authKeyTmpl "key-c"))
  hK <- commitHandle pcK
  (_, m3) <- runCommit m2 (signInitReq a hK)
  m4 <- snd <$> runCommit m3 (ctxLoginReq a)
  -- Cancelling an idle selection is a no-op: the grant survives and
  -- still spends.
  m5 <- snd <$> runCommit m4 (cancelReq a 0x400)
  assertEqual "idle cancel keeps the grant" LoginContextUser =<< loginOf m5 a
  (pcS, _) <- runSignFinish m5 a "signature" "g27-sel" 64
  assertEqual "grant still spends" CKR_OK (pcCode pcS)

-- | Context-PIN lockout performs the full logout transition: the
-- token goes public on every session, private session objects die,
-- private handles stale, and private-key operations retire - while
-- the user role stays locked and the SO role stays independent.
caseContextLockoutLogsOut :: IO ()
caseContextLockoutLogsOut = do
  (a, m0) <- openSession seeded
  (b, m1) <- openSession m0
  m2 <- loginAs m1 a
  (pcK, m3) <- runCommit m2 (createReq a (authKeyTmpl "key-l"))
  hK <- commitHandle pcK
  (pcS, m4) <- runCommit m3 (createReq a [classData, label "lock-priv", privateFlag])
  hS <- commitHandle pcS
  (_, m5) <- runCommit m4 (signInitReq a hK)
  (_, m6) <- runCommit m5 (signInitReq b hK)
  ostK <- mustResolve m6 hK
  -- The first misses refuse without logging out.
  (code1, m7) <- runReject m6 (ctxLoginBadReq a)
  assertEqual "first context miss" CKR_PIN_INCORRECT code1
  assertEqual "still user on A" LoginUser =<< loginOf m7 a
  assertEqual "still user on B" LoginUser =<< loginOf m7 b
  (code2, m8) <- runReject m7 (ctxLoginBadReq a)
  assertEqual "second context miss" CKR_PIN_INCORRECT code2
  -- The locking miss logs the token out.
  (code3, m9) <- runReject m8 (ctxLoginBadReq a)
  assertEqual "third context miss locks" CKR_PIN_LOCKED code3
  assertEqual "A public" LoginPublic =<< loginOf m9 a
  assertEqual "B public" LoginPublic =<< loginOf m9 b
  assertEqual "private session object destroyed" Nothing (resolveHandle m9 hS)
  assertEqual "private key handle dead" Nothing (resolveHandle m9 hK)
  assertBool "private token key survives" (lookupObject m9 (osId ostK) /= Nothing)
  stA9 <- case lookupSession m9 a of
    Nothing -> assertFailure "session lost"
    Just st -> pure st
  assertEqual "A ops retired" [] (activeSlots (ssOps stA9))
  stB9 <- case lookupSession m9 b of
    Nothing -> assertFailure "session lost"
    Just st -> pure st
  assertEqual "B ops retired" [] (activeSlots (ssOps stB9))
  -- The user role is locked (PIN_LOCKED, not ALREADY_LOGGED_IN -
  -- the token is public), while SO login still works.
  (codeU, m10) <- runReject m9 (loginReq a)
  assertEqual "locked user stays locked" CKR_PIN_LOCKED codeU
  mSO <- snd <$> runCommit m10 (soLoginReq a)
  assertEqual "SO independent" LoginSO =<< loginOf mSO a

caseCreatorClose :: IO ()
caseCreatorClose = do
  (a, m0) <- openSession seeded
  (b, m1) <- openSession m0
  (pcS, m2) <- runCommit m1 (createReq a [classData, label "sess"])
  hs <- commitHandle pcS
  (pcT, m3) <- runCommit m2 (createReq a [classData, label "tok", tokenFlagTmpl])
  ht <- commitHandle pcT
  case (resolveHandle m3 hs, resolveHandle m3 ht) of
    (Just sos, Just too) -> do
      assertEqual "session-owned" (Just a) (osOwner sos)
      assertEqual "token-owned" Nothing (osOwner too)
    _ -> assertFailure "setup handles lost"
  -- Cross-session use before the close: B reads both.
  (pcB1, _) <- runCommit m3 (getReq b hs [AttrLabel])
  assertEqual "B reads session object" CKR_OK (pcCode pcB1)
  (pcB2, _) <- runCommit m3 (getReq b ht [AttrLabel])
  assertEqual "B reads token object" CKR_OK (pcCode pcB2)
  (pcF, _) <- runCommit m3 (findReq b [])
  assertEqual "B finds both" [hs, ht] =<< findHandles pcF
  -- Closing the creator destroys its session objects only.
  m4 <- snd <$> runCommit m3 (closeReq a)
  (code, m5) <- runReject m4 (getReq b hs [AttrLabel])
  assertEqual "session object died with creator" CKR_OBJECT_HANDLE_INVALID code
  (pcB3, _) <- runCommit m5 (getReq b ht [AttrLabel])
  assertEqual "token object survives creator close" CKR_OK (pcCode pcB3)
  (pcF2, _) <- runCommit m5 (findReq b [])
  assertEqual "only the token object remains" [ht] =<< findHandles pcF2

roleCells :: [Cell]
roleCells =
  [ Cell "01 public/RW create pub+sess" MPublic False False False OpCreate (Right ())
  , Cell "02 public/RW create pub+tok" MPublic False False True OpCreate (Right ())
  , Cell "03 public/RW create priv+sess" MPublic False True False OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "04 public/RW create priv+tok" MPublic False True True OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "05 public/RO create pub+sess" MPublic True False False OpCreate (Right ())
  , Cell "06 public/RO create pub+tok" MPublic True False True OpCreate (Left CKR_SESSION_READ_ONLY)
  , Cell "07 public/RO create priv+sess" MPublic True True False OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "08 public/RO create priv+tok" MPublic True True True OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "09 user/RW create pub+sess" MUser False False False OpCreate (Right ())
  , Cell "10 user/RW create pub+tok" MUser False False True OpCreate (Right ())
  , Cell "11 user/RW create priv+sess" MUser False True False OpCreate (Right ())
  , Cell "12 user/RW create priv+tok" MUser False True True OpCreate (Right ())
  , Cell "13 user/RO create pub+sess" MUser True False False OpCreate (Right ())
  , Cell "14 user/RO create pub+tok" MUser True False True OpCreate (Left CKR_SESSION_READ_ONLY)
  , Cell "15 user/RO create priv+sess" MUser True True False OpCreate (Right ())
  , Cell "16 user/RO create priv+tok" MUser True True True OpCreate (Left CKR_SESSION_READ_ONLY)
  , Cell "17 SO/RW create pub+sess" MSO False False False OpCreate (Right ())
  , Cell "18 SO/RW create pub+tok" MSO False False True OpCreate (Right ())
  , Cell "19 SO/RW create priv+sess" MSO False True False OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "20 SO/RW create priv+tok" MSO False True True OpCreate (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "22 public/RW copy to pub+tok" MPublic False False True OpCopy (Right ())
  , Cell "23 user/RW copy to pub+tok" MUser False False True OpCopy (Right ())
  , Cell "24 SO/RW copy to pub+tok" MSO False False True OpCopy (Right ())
  , Cell "25 public/RO copy to pub+tok" MPublic True False True OpCopy (Left CKR_SESSION_READ_ONLY)
  , Cell "26 public/RW copy to priv+sess" MPublic False True False OpCopy (Left CKR_USER_NOT_LOGGED_IN)
  , Cell "27 user/RW copy to priv+sess" MUser False True False OpCopy (Right ())
  , Cell "28 public/RW set on pub+tok" MPublic False False True OpSet (Right ())
  , Cell "29 public/RO set on pub+tok" MPublic True False True OpSet (Left CKR_SESSION_READ_ONLY)
  , Cell "30 user/RW set on pub+tok" MUser False False True OpSet (Right ())
  , Cell "31 user/RW set on priv+sess" MUser False True False OpSet (Right ())
  , Cell "34 public/RW destroy pub+tok" MPublic False False True OpDestroy (Right ())
  , Cell "35 public/RO destroy pub+tok" MPublic True False True OpDestroy (Left CKR_SESSION_READ_ONLY)
  , Cell "36 user/RW destroy pub+sess" MUser False False False OpDestroy (Right ())
  , Cell "37 user/RO destroy pub+sess" MUser True False False OpDestroy (Right ())
  , Cell "43 SO/RW set on pub+tok" MSO False False True OpSet (Right ())
  , Cell "44 SO/RW destroy pub+tok" MSO False False True OpDestroy (Right ())
  ]

caseRoleMatrix :: IO ()
caseRoleMatrix = do
  mapM_ runCell roleCells
  -- Cell 21: SO login is refused while any read-only session is
  -- open (the caseSoRoConflict precedent).
  (_ro, m1) <- openSessionMode slot0 True seeded
  (rw, m2) <- openSessionMode slot0 False m1
  (code, _) <- runReject m2 (soLoginReq rw)
  assertEqual "cell 21 SO login refused while RO open" CKR_SESSION_READ_ONLY_EXISTS code

-- | The permitted-public-RW-mutation positive control: cells 2/22/28/34
-- on ONE public read/write session, with a label readback after each
-- mutation (the readback after destroy is the refusal itself: the
-- handle no longer resolves).
casePublicRwPositive :: IO ()
casePublicRwPositive = do
  (sid, m0) <- openSessionMode slot0 False seeded
  (pcC, m1) <- runCommit m0
    (createReq sid [classData, label "pub-tok", isToken True, isPrivate False])
  assertEqual "public RW create pub+tok" CKR_OK (pcCode pcC)
  hTok <- commitHandle pcC
  (pcG1, _) <- runCommit m1 (getReq sid hTok [AttrLabel])
  assertEqual "create label reads back"
    [encodeValue (ValBytes "pub-tok")] [outBytes o | o <- pcOutputs pcG1]
  (pcS, m2) <- runCommit m1
    (createReq sid [classData, label "src", isToken False, isPrivate False])
  hSrc <- commitHandle pcS
  (pcCp, m3) <- runCommit m2
    (copyReq sid hSrc [label "copy-tok", isToken True, isPrivate False])
  assertEqual "public RW copy to pub+tok" CKR_OK (pcCode pcCp)
  hCopy <- commitHandle pcCp
  (pcG2, _) <- runCommit m3 (getReq sid hCopy [AttrLabel])
  assertEqual "copy label reads back"
    [encodeValue (ValBytes "copy-tok")] [outBytes o | o <- pcOutputs pcG2]
  (pcSet, m4) <- runCommit m3 (setReq sid hTok [label "set-tok"])
  assertEqual "public RW set on pub+tok" CKR_OK (pcCode pcSet)
  (pcG3, _) <- runCommit m4 (getReq sid hTok [AttrLabel])
  assertEqual "set label reads back"
    [encodeValue (ValBytes "set-tok")] [outBytes o | o <- pcOutputs pcG3]
  (pcD, m5) <- runCommit m4 (destroyReq sid hTok)
  assertEqual "public RW destroy pub+tok" CKR_OK (pcCode pcD)
  (codeG, _) <- runReject m5 (getReq sid hTok [AttrLabel])
  assertEqual "destroyed handle reads back invalid" CKR_OBJECT_HANDLE_INVALID codeG

-- | Trusted objects admit only the security officer: user create/set
-- of TRUSTED=true refuse, SO create/set commit, and admission
-- outranks the trusted check (a public read-only set of
-- TRUSTED=true on a public token target reports the mode). The
-- cells use a secret-key class, where TRUSTED is defined (it is
-- not defined for data objects).
caseTrustedSoOnly :: IO ()
caseTrustedSoOnly = do
  let secretClass = (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
      secretType = (AttrKeyType, ValULong (mustKeyTypeId "CKK_GENERIC_SECRET"))
      secretBytes = (AttrValue, ValBytes "0123456789abcdef0123456789abcdef")
  (sid, m0) <- openSessionMode slot0 False seeded
  mU <- loginAs m0 sid
  (codeC, m1) <- runReject mU
    (createReq sid [secretClass, secretType, secretBytes, label "t-user", isToken True, isPrivate False, (AttrTrusted, ValBool True)])
  assertEqual "user create TRUSTED refused" CKR_ATTRIBUTE_READ_ONLY codeC
  mP1 <- snd <$> runCommit m1 (logoutReq sid)
  mSO <- loginAsSo mP1 sid
  (pcT, m2) <- runCommit mSO
    (createReq sid [secretClass, secretType, secretBytes, label "t-so", isToken True, isPrivate False, (AttrTrusted, ValBool True)])
  assertEqual "SO create TRUSTED commits" CKR_OK (pcCode pcT)
  hT <- commitHandle pcT
  ostT <- mustResolve m2 hT
  assertEqual "SO trusted stored"
    (Just (ValBool True)) (Map.lookup AttrTrusted (osAttrs ostT))
  (pcP, m3) <- runCommit m2
    (createReq sid [secretClass, secretType, secretBytes, label "plain", isToken True, isPrivate False])
  hP <- commitHandle pcP
  mP2 <- snd <$> runCommit m3 (logoutReq sid)
  mU2 <- loginAs mP2 sid
  (codeS, m4) <- runReject mU2 (setReq sid hP [(AttrTrusted, ValBool True)])
  assertEqual "user set TRUSTED refused" CKR_ATTRIBUTE_READ_ONLY codeS
  mP3 <- snd <$> runCommit m4 (logoutReq sid)
  mSO2 <- loginAsSo mP3 sid
  (pcS, m5) <- runCommit mSO2 (setReq sid hP [(AttrTrusted, ValBool True)])
  assertEqual "SO set TRUSTED commits" CKR_OK (pcCode pcS)
  mP4 <- snd <$> runCommit m5 (logoutReq sid)
  (ro, m6) <- openSessionMode slot0 True mP4
  (codeP, _) <- runReject m6 (setReq ro hP [(AttrTrusted, ValBool True)])
  assertEqual "RO set TRUSTED reports mode first" CKR_SESSION_READ_ONLY codeP

-- | Find visibility follows the login state: with one public and one
-- private token object present, public and SO find-all return
-- exactly the public handle; after logout the remembered private
-- handle refuses - logout kills private bindings, so stale and
-- invisible agree on CKR_OBJECT_HANDLE_INVALID.
caseVisibilityFindCounts :: IO ()
caseVisibilityFindCounts = do
  (sid, m0) <- openSessionMode slot0 False seeded
  mU <- loginAs m0 sid
  (pcU, m1) <- runCommit mU
    (createReq sid [classData, label "vis-pub", isToken True, isPrivate False])
  hu <- commitHandle pcU
  (pcK, m2) <- runCommit m1
    (createReq sid [classData, label "vis-priv", isToken True, isPrivate True])
  hk <- commitHandle pcK
  mP <- snd <$> runCommit m2 (logoutReq sid)
  (pcF1, _) <- runCommit mP (findReq sid [])
  foundP <- findHandles pcF1
  assertEqual "public find sees public only" [hu] foundP
  mSO <- loginAsSo mP sid
  (pcF2, _) <- runCommit mSO (findReq sid [])
  foundSO <- findHandles pcF2
  assertEqual "SO find sees public only" [hu] foundSO
  mP2 <- snd <$> runCommit mSO (logoutReq sid)
  (codeD, _) <- runReject mP2 (destroyReq sid hk)
  assertEqual "remembered private handle invalid after logout" CKR_OBJECT_HANDLE_INVALID codeD
