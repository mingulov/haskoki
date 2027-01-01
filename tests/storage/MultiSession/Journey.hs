{- | Multi-session provision-journey cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module MultiSession.Journey
  ( caseProvisionJourneyFresh
  , caseProvisionSiblingIsolation
  , caseProvisionStaleRefused
  ) where

import qualified Data.Map.Strict as Map
import qualified Data.ByteString.Char8 as BC8
import Data.List (sortOn)
import Foreign.C.Types (CULong (..))
import System.Directory (removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Control.Exception (SomeException, bracket, try)
import Data.IORef (newIORef)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Database.SQLite3 as S

import Haskoki.FFI.Guards (rvOf)
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.FFI.Standard
  ( stdAcquisition
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , JobRecord (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , Store (..)
  , StoreDelta (..)
  , TokenRecord (..)
  , emptyDelta
  , encodeHex16
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , TokensCfg (..)
  , defaultConfig
  )
import Haskoki.Runtime.Storage.SQLite
  ( openSQLiteStore
  )
import SQLiteSeams
  ( assertTablesEqual
  , dumpTables
  )
import Haskoki.Session (TokenAuth (..))
import Haskoki.Types
  ( ObjectId (..)
  , ReturnCode (..)
  , SlotId (..)
  , TokenId (..)
  )
import StoreSpec
  ( awaitHolderExit
  , demoJobPending
  , demoJobResult
  , freshObject
  , makeTempDir
  , releaseHolder
  , spawnHolderEnv
  , EnvScope
  )
import MultiSession.Fixtures

-- ---------------------------------------------------------------------------
-- Fresh-process provision/change/lock/recover/reset journey
-- ---------------------------------------------------------------------------

-- | Fixture PINs: fixed strings (lengths travel with the values,
-- never hardcoded).
pinAlpha, pinBravo, pinCharlie, pinDelta :: String
pinAlpha = "pin-alpha-01"
pinBravo = "pin-bravo-02"
pinCharlie = "pin-charlie-03"
pinDelta = "pin-delta-04"

-- | A return code as the decimal text the child reports.
rvText :: ReturnCode -> String
rvText rc = let CULong n = rvOf rc in show n

-- | The FFI's @CKR_USER_PIN_NOT_INITIALIZED@ (0x102): the core
-- has no such 'ReturnCode', so the serving layer answers the
-- FFI-owned value ('ckrUserPinNotInitialized'); this is its
-- test-local name, not a second literal per use.
rvUserPinNotInitialized :: CULong
rvUserPinNotInitialized = CULong 0x102

-- | The journey store config: the two-token catalog over a SQLite
-- file (slot 0 demo, slot 1 ops).
journeyConfig :: FilePath -> Config
journeyConfig path = defaultConfig
  { cfgStorage = StorageCfg StorageSQLite (Just path)
  , cfgTokens = (cfgTokens defaultConfig)
      { tcEntries = [("haskoki-demo", "5678", "1234"), ("haskoki-ops", "6789", "2345")] }
  }

-- | Load the two journey token rows by slot, pinning the positional
-- identities (slot 0 is token 1, slot 1 is token 2).
journeyTokens :: FilePath -> IO (TokenRecord, TokenRecord)
journeyTokens path = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  loaded <- either (assertFailure . show) pure =<< storeLoadTokens st
  storeClose st
  case (findSlot (SlotId 0) loaded, findSlot (SlotId 1) loaded) of
    (Just demo, Just ops) -> do
      assertEqual "demo token id" (TokenId 1) (trId demo)
      assertEqual "ops token id" (TokenId 2) (trId ops)
      pure (demo, ops)
    _ -> assertFailure "expected one token row per slot"
  where
    findSlot slot rows = case [t | (t, _) <- rows, trSlot t == slot] of
      [t] -> Just t
      _ -> Nothing

-- | Read one token's durable auth straight from the file.
journeyTokenAuth :: FilePath -> TokenId -> IO TokenAuth
journeyTokenAuth path tid = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  loaded <- either (assertFailure . show) pure =<< storeLoadTokens st
  storeClose st
  case [trAuth t | (t, _) <- loaded, trId t == tid] of
    [auth] -> pure auth
    _ -> assertFailure ("expected one row for " ++ show tid)

-- | PIN-observing helper: 'TokenAuth' carries counters and lock
-- flags only; PIN bytes live in 'CredentialRecord'
-- ('crSoPin'/'crUserPin') via 'storeLoadCredentials'. Callers
-- compare with 'assertBool' so failure output never logs
-- credential bytes.
journeyCredential :: FilePath -> TokenId -> IO CredentialRecord
journeyCredential path tid = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  creds <- either (assertFailure . show) pure =<< storeLoadCredentials st
  storeClose st
  case [c | c <- creds, crToken c == tid] of
    [c] -> pure c
    _ -> assertFailure ("expected one credential row for " ++ show tid)

-- | Spawn one provision child over the path with the given script,
-- join it, and return its exact result lines. The parent holds no
-- live instance or store across the spawn (one owner at a time);
-- every child must exit 0.
runProvisionChild :: IO EnvScope -> FilePath -> FilePath -> FilePath -> String -> IO [String]
runProvisionChild mkScope dir path result script = do
  reaped <- newIORef False
  bracket
    (spawnHolderEnv mkScope
      [ ("HASKOKI_HOLDER_MODE", "provision")
      , ("HASKOKI_PROVISION_SCRIPT", script)
      , ("HASKOKI_PROVISION_RESULT", result)
      ]
      path (dir </> "holder.done") (dir </> "holder.ready"))
    (releaseHolder reaped)
    $ \ph -> do
        awaitHolderExit reaped ph "provision child"
        lines <$> readFile result

-- | The five journey legs: each pair is one child's script and its
-- exact expected result lines (the second case replays the same
-- legs, so they live here, not pasted per case).
journeyChildren :: [(String, [String])]
journeyChildren = [child1, child2, child3, child4, child5]
  where
    child1 =
      ( "open,login/user/1234,set-pin/1234/" ++ pinBravo ++ ",logout,login-state,close"
      , [ "open=0"
        , "login=0"
        , "set-pin=0"
        , "logout=0"
        , "login-state=0"
        , "close=0"
        ]
      )
    child2 =
      ( "open,set-pin/" ++ pinBravo ++ "/" ++ pinCharlie ++ ",login/user/" ++ pinCharlie ++ ",logout,close"
      , [ "open=0"
        , "set-pin=0"
        , "login=0"
        , "logout=0"
        , "close=0"
        ]
      )
    child3 =
      ( "open,login/user/bad001,login/user/bad002,login/user/bad003,lock-check/" ++ pinCharlie
      , [ "open=0"
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_LOCKED
        , "lock-check=" ++ rvText CKR_PIN_LOCKED
        ]
      )
    child4 =
      ( "open,lock-check/" ++ pinCharlie ++ ",login/so/5678,init-pin/" ++ pinDelta ++ ",logout,login/user/" ++ pinDelta ++ ",logout,close"
      , [ "open=0"
        , "lock-check=" ++ rvText CKR_PIN_LOCKED
        , "login=0"
        , "init-pin=0"
        , "logout=0"
        , "login=0"
        , "logout=0"
        , "close=0"
        ]
      )
    -- Three user strikes and three SO strikes precede the
    -- reset, so both roles lock and every post-reset auth
    -- assert discriminates: without the reset the flags would
    -- read back locked with 3 attempts each. Reinit
    -- authorization is the SO PIN bytes only
    -- ('haskokiStdInitToken' compares PINs, never the lock
    -- flags), so the reset still answers 0 on a locked token.
    child5 =
      ( "open,login/user/bad005,login/user/bad006,login/user/bad007,login/so/0001,login/so/0002,login/so/0003,close,init-token/haskoki-demo/5678,open,login-state"
      , [ "open=0"
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_LOCKED
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_INCORRECT
        , "login=" ++ rvText CKR_PIN_LOCKED
        , "close=0"
        , "init-token=0"
        , "open=0"
        , "login-state=0"
        ]
      )

-- | One journey leg by number (1-5).
journeyChild :: Int -> (String, [String])
journeyChild n = journeyChildren !! (n - 1)

-- | Re-token a minted object row with a fresh id and label/value
-- attributes (object ids are globally keyed, so every journey row
-- carries a distinct id, label, and value).
retokenJourneyObject :: ObjectRecord -> TokenId -> ObjectId -> String -> ObjectRecord
retokenJourneyObject rec tok oid name = rec
  { orId = oid
  , orToken = tok
  , orAttrs = Map.insert AttrLabel (ValBytes (BC8.pack name))
      (Map.insert AttrValue (ValBytes (BC8.pack (name ++ "-bytes"))) (orAttrs rec))
  }

-- | The journey object rows: 'ObjectId' 3 (@"third"@, as minted)
-- plus 4 (@"fourth"@) on the first token, 5 (@"fifth"@) and 6
-- (@"sixth"@) on the second.
journeyObjects :: TokenId -> TokenId -> IO ([ObjectRecord], [ObjectRecord])
journeyObjects tokDemo tokOps = do
  minted <- freshObject tokDemo
  pure
    ( [ minted, retokenJourneyObject minted tokDemo (ObjectId 4) "fourth" ]
    , [ retokenJourneyObject minted tokOps (ObjectId 5) "fifth"
      , retokenJourneyObject minted tokOps (ObjectId 6) "sixth"
      ]
    )

-- | This token's objects and jobs, sorted by id (the witness shape
-- for sibling-untouched comparisons).
journeySlotRows :: FilePath -> TokenId -> IO ([ObjectRecord], [JobRecord])
journeySlotRows path tid = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  loaded <- either (assertFailure . show) pure =<< storeLoadTokens st
  jobs <- either (assertFailure . show) pure =<< storeLoadJobs st
  storeClose st
  pure
    ( sortOn orId [o | (_, os) <- loaded, o <- os, orToken o == tid]
    , sortOn jrPersistentId [j | j <- jobs, jrToken j == tid]
    )

-- | Five fresh processes run provision/change/lock/SO-recover/reset
-- on slot 0 while slot-1 rows stay byte-equal and sessions come
-- back public: a logged-in change, a public change, a three-strike
-- lockout, SO recovery, and a reset that drops only its own
-- token's rows and unsets only its own user PIN.
caseProvisionJourneyFresh :: IO EnvScope -> IO ()
caseProvisionJourneyFresh mkScope =
  bracket (makeTempDir "haskoki-provision-journey") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "journey.db"
        cfg = journeyConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \_ -> pure ()
    (tokDemo, tokOps) <- journeyTokens path
    (demoObjs, opsObjs) <- journeyObjects (trId tokDemo) (trId tokOps)
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    rSeed <- storeCommit st emptyDelta
      { sdPutObjects = map (ObjectPut Nothing) (demoObjs ++ opsObjs)
      , sdPutJobs =
          [ demoJobPending 101 (trId tokDemo) (trGeneration tokDemo)
          , demoJobResult 102 (trId tokDemo) (trGeneration tokDemo)
          , demoJobPending 201 (trId tokOps) (trGeneration tokOps)
          , demoJobResult 202 (trId tokOps) (trGeneration tokOps)
          ]
      }
    storeClose st
    assertEqual "seed journey rows" Committed rSeed
    witnessBefore@(witnessObjs, witnessJobs) <- journeySlotRows path (trId tokOps)
    assertEqual "witnessBefore: slot-1 seeded rows read back" (2, 2)
      (length witnessObjs, length witnessJobs)
    -- Leg 1: a logged-in change to B.
    let (script1, expected1) = journeyChild 1
    childOut1 <- runProvisionChild mkScope dir path (dir </> "result-1") script1
    assertEqual "leg 1 lines" expected1 childOut1
    cred1 <- journeyCredential path (trId tokDemo)
    assertBool "leg 1: SO PIN unchanged" (crSoPin cred1 == BC8.pack "5678")
    assertBool "leg 1: user PIN is B" (crUserPin cred1 == Just (BC8.pack pinBravo))
    witnessAfter1 <- journeySlotRows path (trId tokOps)
    assertEqual "leg 1: slot-1 rows unchanged" witnessBefore witnessAfter1
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      h1 <- openAuthSessionOn ctx 1
      sessionLoginOf ctx h1 >>= assertEqual "leg 1: slot-1 session public" (CULong 0)
    -- Leg 2: a public change to C (no prior login).
    let (script2, expected2) = journeyChild 2
    childOut2 <- runProvisionChild mkScope dir path (dir </> "result-2") script2
    assertEqual "leg 2 lines" expected2 childOut2
    cred2 <- journeyCredential path (trId tokDemo)
    assertBool "leg 2: SO PIN unchanged" (crSoPin cred2 == BC8.pack "5678")
    assertBool "leg 2: user PIN is C" (crUserPin cred2 == Just (BC8.pack pinCharlie))
    -- Leg 3: three strikes lock the role; the right PIN then locks too.
    let (script3, expected3) = journeyChild 3
    childOut3 <- runProvisionChild mkScope dir path (dir </> "result-3") script3
    assertEqual "leg 3 lines" expected3 childOut3
    auth3 <- journeyTokenAuth path (trId tokDemo)
    assertEqual "leg 3: user locked" True (taUserLocked auth3)
    assertEqual "leg 3: three attempts" 3 (taUserAttempts auth3)
    -- Leg 4: SO recovery sets D and clears the lock.
    let (script4, expected4) = journeyChild 4
    childOut4 <- runProvisionChild mkScope dir path (dir </> "result-4") script4
    assertEqual "leg 4 lines" expected4 childOut4
    cred4 <- journeyCredential path (trId tokDemo)
    assertBool "leg 4: SO PIN unchanged" (crSoPin cred4 == BC8.pack "5678")
    assertBool "leg 4: user PIN is D" (crUserPin cred4 == Just (BC8.pack pinDelta))
    auth4 <- journeyTokenAuth path (trId tokDemo)
    assertEqual "leg 4: lock cleared" False (taUserLocked auth4)
    assertEqual "leg 4: attempts reset" 0 (taUserAttempts auth4)
    -- Leg 5: reset drops only its own rows and unsets only its own user PIN.
    (slot0ObjsBefore, slot0JobsBefore) <- journeySlotRows path (trId tokDemo)
    assertEqual "leg 5 pre: slot-0 seeded rows read back" (2, 2)
      (length slot0ObjsBefore, length slot0JobsBefore)
    let (script5, expected5) = journeyChild 5
    childOut5 <- runProvisionChild mkScope dir path (dir </> "result-5") script5
    assertEqual "leg 5 lines" expected5 childOut5
    (slot0Objs, slot0Jobs) <- journeySlotRows path (trId tokDemo)
    assertEqual "leg 5: slot-0 objects dropped" [] slot0Objs
    assertEqual "leg 5: slot-0 jobs dropped" [] slot0Jobs
    cred5 <- journeyCredential path (trId tokDemo)
    assertBool "leg 5: SO PIN unchanged" (crSoPin cred5 == BC8.pack "5678")
    assertBool "leg 5: user PIN unset" (crUserPin cred5 == Nothing)
    auth5 <- journeyTokenAuth path (trId tokDemo)
    assertEqual "leg 5: user unlocked" False (taUserLocked auth5)
    assertEqual "leg 5: user attempts reset" 0 (taUserAttempts auth5)
    assertEqual "leg 5: SO unlocked" False (taSoLocked auth5)
    assertEqual "leg 5: SO attempts reset" 0 (taSoAttempts auth5)
    witnessAfter5 <- journeySlotRows path (trId tokOps)
    assertEqual "leg 5: slot-1 rows still unchanged" witnessBefore witnessAfter5
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      h0 <- openAuthSession ctx
      loginAs ctx h0 1 pinDelta >>= assertEqual "leg 5: user PIN uninitialized"
        rvUserPinNotInitialized
      sessionLoginOf ctx h0 >>= assertEqual "leg 5: slot-0 session public" (CULong 0)
      h1 <- openAuthSessionOn ctx 1
      sessionLoginOf ctx h1 >>= assertEqual "leg 5: slot-1 session public" (CULong 0)

-- | The same five legs replayed over a store whose slot-1 rows are
-- snapshotted at the raw-table level: slot-1 rows stay byte-equal
-- end to end. A credential-targeted perturbation of the snapshot
-- must mismatch, so the equality is a witnessed comparison,
-- never a degenerate empty pass.
caseProvisionSiblingIsolation :: IO EnvScope -> IO ()
caseProvisionSiblingIsolation mkScope =
  bracket (makeTempDir "haskoki-provision-isolation") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "isolation.db"
        cfg = journeyConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \_ -> pure ()
    (tokDemo, tokOps) <- journeyTokens path
    (_, opsObjs) <- journeyObjects (trId tokDemo) (trId tokOps)
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    rSeed <- storeCommit st emptyDelta
      { sdPutObjects = map (ObjectPut Nothing) opsObjs
      , sdPutJobs =
          [ demoJobPending 201 (trId tokOps) (trGeneration tokOps)
          , demoJobResult 202 (trId tokOps) (trGeneration tokOps)
          ]
      }
    storeClose st
    assertEqual "seed slot-1 rows" Committed rSeed
    (isoObjs, isoJobs) <- journeySlotRows path (trId tokOps)
    assertEqual "isolation: slot-1 seeded rows read back" (2, 2)
      (length isoObjs, length isoJobs)
    before <- slotSnapshot path (trId tokOps)
    let rowsOfTable t = maybe [] id (lookup t before)
    assertBool "isolation: objects in snapshot" (not (null (rowsOfTable "objects")))
    assertBool "isolation: detached_jobs in snapshot" (not (null (rowsOfTable "detached_jobs")))
    assertBool "isolation: credentials in snapshot" (not (null (rowsOfTable "credentials")))
    mapM_ (\n -> do
      let (script, expected) = journeyChild n
      out <- runProvisionChild mkScope dir path (dir </> ("result-" ++ show n)) script
      assertEqual ("isolation leg " ++ show n) expected out) [1, 2, 3, 4, 5]
    after <- slotSnapshot path (trId tokOps)
    assertTablesEqual before after
    control <- try (assertTablesEqual before (perturbSnapshot before)) :: IO (Either SomeException ())
    case control of
      Left _ -> pure ()
      Right () -> assertFailure "control: a perturbed snapshot must mismatch"

-- | This token's raw rows across the token-owned tables
-- (@store_meta@ excluded: its job-id high-water mark is global,
-- not per-token).
slotSnapshot :: FilePath -> TokenId -> IO [(Text, [[S.SQLData]])]
slotSnapshot path tid = do
  dump <- dumpTables path
  let want = S.SQLText (T.pack (encodeHex16 (unTokenId tid)))
  pure [(t, filter (elem want) rows) | (t, rows) <- dump, t /= "store_meta"]

-- | Flip one byte in the credential document of the snapshot's
-- @credentials@ row (the control: the snapshot must carry the
-- credential cells, so a targeted perturbation must mismatch; a
-- snapshot without a flippable credential cell comes back
-- unchanged and the control comparison passes, which the caller
-- treats as failure).
perturbSnapshot :: [(Text, [[S.SQLData]])] -> [(Text, [[S.SQLData]])]
perturbSnapshot snapshot = case break ((== "credentials") . fst) snapshot of
  (_, []) -> snapshot
  (pre, (t, rows) : post) -> case perturbCredentialRows rows of
    Nothing -> snapshot
    Just rows' -> pre ++ ((t, rows') : post)

-- | Flip one byte in the @record_json@ cell (second column) of
-- the first credentials row ('Nothing' when no row carries a
-- flippable credential cell).
perturbCredentialRows :: [[S.SQLData]] -> Maybe [[S.SQLData]]
perturbCredentialRows [] = Nothing
perturbCredentialRows (r : rs) = case r of
  [tok, S.SQLText doc, ver] -> case T.uncons doc of
    Nothing -> (r :) <$> perturbCredentialRows rs
    Just (c, rest) ->
      Just ([tok, S.SQLText (T.cons (if c == 'X' then 'Y' else 'X') rest), ver] : rs)
  _ -> (r :) <$> perturbCredentialRows rs

-- | A completed change leaves no stale grant behind: after one
-- child moves the user PIN 1234 -> A -> B, a fresh process finds
-- A refused and B serving.
caseProvisionStaleRefused :: IO EnvScope -> IO ()
caseProvisionStaleRefused mkScope =
  bracket (makeTempDir "haskoki-provision-stale") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "stale.db"
        cfg = journeyConfig path
        scriptA = "open,set-pin/1234/" ++ pinAlpha ++ ",set-pin/" ++ pinAlpha ++ "/" ++ pinBravo ++ ",close"
        expectedA =
          [ "open=0"
          , "set-pin=0"
          , "set-pin=0"
          , "close=0"
          ]
        scriptB = "open,login/user/" ++ pinAlpha ++ ",login/user/" ++ pinBravo ++ ",close"
        expectedB =
          [ "open=0"
          , "login=" ++ rvText CKR_PIN_INCORRECT
          , "login=0"
          , "close=0"
          ]
    withAuthInstanceOnCfg stdAcquisition cfg $ \_ -> pure ()
    outA <- runProvisionChild mkScope dir path (dir </> "result-1") scriptA
    assertEqual "establish A then B" expectedA outA
    outB <- runProvisionChild mkScope dir path (dir </> "result-2") scriptB
    assertEqual "stale A refused, B serves" expectedB outB
