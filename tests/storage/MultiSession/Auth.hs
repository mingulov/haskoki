{- | Multi-session auth/session cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module MultiSession.Auth
  ( caseLoginLockoutDurable
  , caseLoginFailClosed
  , caseLoginDiskFull
  , caseLoginUnknownLanded
  , caseLoginReloadFailsLanded
  , caseLoginTokenIndependent
  , caseSerialFromIdentity
  , caseSerialFollowsMove
  , caseSameLabelDifferentId
  , caseInitTokenKeepsSerial
  , caseRestartPreservesIdentity
  , caseSetPinDurable
  , caseInitPinRecovery
  , caseUnlockRecoveryTwin
  , caseInitTokenResets
  , caseSetPinRefusedPreserves
  , caseSetPinPublic
  , caseProvisionReadOnly
  , caseProvisionDirty
  , caseRowlessTokenFailsClosed
  , caseUnbackedSlotFailsClosed
  , caseRowDeletedLaterFailsClosed
  , caseConfigPinEditIgnored
  ) where

import qualified Data.Map.Strict as Map
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.Char (chr)
import Data.List (isInfixOf, isPrefixOf)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Foreign.StablePtr (StablePtr, castStablePtrToPtr, deRefStablePtr)
import Foreign.Storable (peek, poke)
import System.Directory (doesFileExist, removeDirectoryRecursive)
import System.FilePath ((</>))
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Control.Exception (bracket)
import Control.Monad (when)
import Data.IORef (IORef, atomicModifyIORef', newIORef)
import Data.Word (Word8)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Ctl (CtlExit (..), runCtl)
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdInstance (..)
  , StdStore (..)
  , haskokiStdClose
  , haskokiStdCloseSession
  , haskokiStdInitPin
  , haskokiStdLogout
  , haskokiStdOpenSession
  , haskokiStdTokenSerial
  , openStdInstanceWith
  , openStdStore
  , openStdStoreWith
  , StdStoreError (..)
  , stdAcquisition
  , stdRvOf
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , FaultInjector (..)
  , FaultPoint (..)
  , ObjectPut (..)
  , ObjectRecord (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , planSlotMoves
  , scriptedFaults
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , defaultConfig
  , parseConfig
  )
import Haskoki.Runtime.Lifecycle (newEnv, rulesFromConfig)
import Haskoki.Runtime.Storage.SQLite
  ( openSQLiteStore
  , openSQLiteStoreWith
  )
import Haskoki.Session (TokenAuth (..))
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  , TokenId (..)
  )
import StoreSpec
  ( awaitHolderExit
  , demoJobPending
  , makeTempDir
  , releaseHolder
  , spawnHolderEnv
  , EnvScope
  )
import MultiSession.Fixtures

-- ---------------------------------------------------------------------------
-- Durable login across processes
-- ---------------------------------------------------------------------------

-- | End-to-end durable authentication over one SQLite file. Wrong
-- user PINs consume retries that survive finalize/reinitialize
-- ('haskokiStdClose' plus 'openStdInstance'); a correct login
-- resets them; the third strike locks the role; a reopened
-- session is never restored authenticated; and a second OS
-- process observes the same counters and lockout while the SO
-- role stays independent. A raw store read after each restart
-- pins the durable counters behind the observed return codes.
caseLoginLockoutDurable :: IO EnvScope -> IO ()
caseLoginLockoutDurable mkScope =
  bracket (makeTempDir "haskoki-auth-test") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
        doneFile = dir </> "done"
        readyFile = dir </> "ready"
        resultFile = dir </> "probe.out"
    -- Phase A: strike, reset, log out, strike again, then an
    -- SO login left standing across the close. The logout keeps
    -- the reset counters (logout is transient-only) while
    -- freeing the token for the next attempt.
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "strike 1" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "1234" >>= assertEqual "reset login" (CULong 0)
      haskokiStdLogout ctx h >>= assertEqual "reset logout" (CULong 0)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 1 again" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 0 "5678" >>= assertEqual "SO login" (CULong 0)
    -- Phase B: reinitialize. The session opens public (the SO
    -- login was never restored); two more user strikes lock the
    -- role, proving the pre-lockout count survived the restart.
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      sessionLoginOf ctx h >>= assertEqual "reopened session public" (CULong 0)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 2" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 3 locks" (stdRvOf CKR_PIN_LOCKED)
    authAfterB <- readTokenAuth path
    assertEqual "user strikes" 3 (taUserAttempts authAfterB)
    assertEqual "user locked" True (taUserLocked authAfterB)
    assertEqual "SO settled" 0 (taSoAttempts authAfterB)
    -- Phase C: a second OS process observes the lockout, then
    -- exercises the independent SO role.
    reaped <- newIORef False
    bracket
      (spawnHolderEnv mkScope
        [ ("HASKOKI_HOLDER_MODE", "auth-probe")
        , ("HASKOKI_AUTH_SCRIPT", "info,u-good,s-bad,s-good,logout")
        , ("HASKOKI_AUTH_RESULT", resultFile)
        ]
        path doneFile readyFile)
      (releaseHolder reaped)
      $ \ph -> do
        awaitHolderExit reaped ph "auth probe"
        out <- readFile resultFile
        let CULong incorrect = stdRvOf CKR_PIN_INCORRECT
            CULong locked = stdRvOf CKR_PIN_LOCKED
        assertEqual "probe lines"
          [ "info=0"
          , "u-good=" ++ show locked
          , "s-bad=" ++ show incorrect
          , "s-good=0"
          , "logout=0"
          ]
          (lines out)
    -- Phase D: reinitialize again. The user lockout held; the SO
    -- role serves and logs out normally.
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "1234" >>= assertEqual "user still locked" (stdRvOf CKR_PIN_LOCKED)
      loginAs ctx h 0 "5678" >>= assertEqual "SO login" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "session SO" (CULong 2)
      haskokiStdLogout ctx h >>= assertEqual "SO logout" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "session public" (CULong 0)
    authAfterD <- readTokenAuth path
    assertEqual "SO settled after good login" 0 (taSoAttempts authAfterD)
    assertEqual "user lock held" True (taUserLocked authAfterD)

-- | Open a serving instance over the database path (home
-- catalog, SQLite store), closing it on exit.
withAuthInstance :: FilePath -> (StablePtr StdInstance -> IO a) -> IO a
withAuthInstance = withAuthInstanceOn stdAcquisition

-- | 'withAuthInstance' over injected acquisition steps (fault
-- wrappers observe or rewrite the opened store's commits).
withAuthInstanceOn
  :: StdAcquisition -> FilePath -> (StablePtr StdInstance -> IO a) -> IO a
withAuthInstanceOn sa path = withAuthInstanceOnCfg sa sqliteCfg
  where
    sqliteCfg = defaultConfig
      { cfgStorage = StorageCfg StorageSQLite (Just path) }

-- | Read the home token's durable auth straight from the file
-- (fails unless exactly one token row is stored).
readTokenAuth :: FilePath -> IO TokenAuth
readTokenAuth path = do
  eSt <- openSQLiteStore path
  st <- either (assertFailure . show) pure eSt
  eLoaded <- storeLoadTokens st
  loaded <- either (assertFailure . show) pure eLoaded
  storeClose st
  case loaded of
    [(tok, _)] -> pure (trAuth tok)
    _ -> assertFailure "expected exactly one token row"

-- | A durable auth write that does not land fails the login
-- with @CKR_GENERAL_ERROR@ (@0x05@) instead of the denial code:
-- the counters never moved, so answering @CKR_PIN_INCORRECT@
-- would spend an attempt the store never recorded. A grant on
-- settled counters still succeeds (transient-only, bypassing
-- the broken store), and the raw counters stay settled.
caseLoginFailClosed :: IO ()
caseLoginFailClosed =
  bracket (makeTempDir "haskoki-auth-failclosed") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    -- Seed the file with a clean open first: the failing
    -- acquisition must not break the seed commit itself.
    withAuthInstance path $ \_ -> pure ()
    withAuthInstanceOn failingAcquisition path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "failed write fails closed" (CULong 0x05)
      loginAs ctx h 1 "1234" >>= assertEqual "settled grant bypasses" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "session user" (CULong 1)
      haskokiStdLogout ctx h >>= assertEqual "logout" (CULong 0)
    auth <- readTokenAuth path
    assertEqual "counters never moved" 0 (taUserAttempts auth)
    assertEqual "unlocked" False (taUserLocked auth)

-- | Acquisition whose store refuses every commit without
-- effect: the login path's fail-closed leg.
failingAcquisition :: StdAcquisition
failingAcquisition = stdAcquisition
  { saOpenStore = \env cfg -> do
      eStore <- saOpenStore stdAcquisition env cfg
      case eStore of
        Left err -> pure (Left err)
        Right mStore -> pure (Right (fmap wrapStd mStore))
  }
  where
    wrapStd ss = ss { stdStore = (stdStore ss)
      { storeCommit = \_ -> pure (NotCommitted (StoreIO "injected auth failure")) } }

-- | A write that finds the disk full answers for that, not with a
-- general error, and the next write serves normally.
caseLoginDiskFull :: IO ()
caseLoginDiskFull =
  bracket (makeTempDir "haskoki-disk-full") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \_ -> pure ()
    inj <- scriptedFaults [FaultFullDisk]
    withAuthInstanceOn (realUnknownAcquisition inj) path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "full disk" (stdRvOf CKR_DEVICE_MEMORY)
      loginAs ctx h 1 "0000" >>= assertEqual "space again" (stdRvOf CKR_PIN_INCORRECT)

-- | An auth write that lands but reports unknown reconciles
-- through the serving instance, against REAL backend faults
-- (ambiguous commit plus verification failure, so the backend
-- quarantines for real): the denial code still answers, the
-- inline reload clears the quarantine (pinned live: removing
-- the recovery reload wedges the next write instead), the next
-- attempt serves normally, and the raw counters show both
-- strikes - the attempt counted exactly once, never replayed.
caseLoginUnknownLanded :: IO ()
caseLoginUnknownLanded =
  bracket (makeTempDir "haskoki-auth-unknown") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \_ -> pure ()
    inj <- scriptedFaults [FaultAmbiguousCommit, FaultVerifyReload]
    withAuthInstanceOn (realUnknownAcquisition inj) path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "unknown still incorrect" (stdRvOf CKR_PIN_INCORRECT)
      liveQuarantine ctx >>= assertEqual "reload cleared quarantine" []
      loginAs ctx h 1 "0000" >>= assertEqual "second strike" (stdRvOf CKR_PIN_INCORRECT)
    auth <- readTokenAuth path
    assertEqual "both strikes durable, never replayed" 2 (taUserAttempts auth)

-- | Acquisition whose store opens with a scripted fault
-- injector through the production open path
-- ('openStdStoreWith'): injected faults exercise the real
-- backend commit protocol under the serving instance.
realUnknownAcquisition :: FaultInjector -> StdAcquisition
realUnknownAcquisition inj = stdAcquisition
  { saOpenStore = \env cfg ->
      openStdStoreWith (\p -> openSQLiteStoreWith p defaultLimits inj) env cfg
  }

-- | A landed write still publishes when its recovery reload
-- fails: the reload already proved durable holds the delta, so
-- the reconciled model is the authority-matching state. The
-- first commit lands-for-real but reports unknown while the
-- first reload fails outright; both logins still answer their
-- denial codes and both strikes land exactly once.
caseLoginReloadFailsLanded :: IO ()
caseLoginReloadFailsLanded =
  bracket (makeTempDir "haskoki-auth-reloadfail") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \_ -> pure ()
    once <- newIORef True
    reloadOnce <- newIORef True
    withAuthInstanceOn (lyingAcquisition once reloadOnce) path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "landed answers" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "second strike" (stdRvOf CKR_PIN_INCORRECT)
    auth <- readTokenAuth path
    assertEqual "both strikes durable" 2 (taUserAttempts auth)

-- | Acquisition whose store commits the first delta for real
-- but reports it unknown, and whose first reload fails
-- outright; everything after reports honestly.
lyingAcquisition :: IORef Bool -> IORef Bool -> StdAcquisition
lyingAcquisition once reloadOnce = stdAcquisition
  { saOpenStore = \env cfg -> do
      eStore <- saOpenStore stdAcquisition env cfg
      case eStore of
        Left err -> pure (Left err)
        Right mStore -> pure (Right (fmap wrapStd mStore))
  }
  where
    wrapStd ss = ss { stdStore = (stdStore ss)
      { storeCommit = lyingCommit (storeCommit (stdStore ss))
      , storeReload = lyingReload (storeReload (stdStore ss)) } }
    lyingCommit backing delta = do
      fire <- atomicModifyIORef' once (\b -> (False, b))
      res <- backing delta
      if fire
        then pure (CommitUnknown (StoreIO "injected ambiguity"))
        else pure res
    lyingReload backing = do
      fire <- atomicModifyIORef' reloadOnce (\b -> (False, b))
      if fire
        then pure (Left (StoreIO "injected reload failure"))
        else backing

-- | Retry state is per token: strikes and lockout on slot 0
-- never disturb slot 1, and the slot-0 lockout survives a
-- close/reopen boundary while slot 1 keeps serving.
caseLoginTokenIndependent :: IO ()
caseLoginTokenIndependent =
  bracket (makeTempDir "haskoki-auth-tokens") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    cfg <- twoTokenConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      s0 <- openAuthSessionOn ctx 0
      s1 <- openAuthSessionOn ctx 1
      loginAs ctx s0 1 "0000" >>= assertEqual "slot-0 strike 1" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx s0 1 "0000" >>= assertEqual "slot-0 strike 2" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx s1 1 "2345" >>= assertEqual "slot-1 unaffected" (CULong 0)
      haskokiStdLogout ctx s1 >>= assertEqual "slot-1 logout" (CULong 0)
      loginAs ctx s0 1 "0000" >>= assertEqual "slot-0 strike 3 locks" (stdRvOf CKR_PIN_LOCKED)
      loginAs ctx s1 1 "2345" >>= assertEqual "slot-1 still fine" (CULong 0)
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      s0 <- openAuthSessionOn ctx 0
      s1 <- openAuthSessionOn ctx 1
      loginAs ctx s0 1 "1234" >>= assertEqual "slot-0 lockout durable" (stdRvOf CKR_PIN_LOCKED)
      loginAs ctx s1 1 "2345" >>= assertEqual "slot-1 serves" (CULong 0)

-- | AC-04: the serial is the seated slot's durable identity in the
-- canonical 16-hex form, independent of slot and label. Slot 1
-- pins TokenId 26, so it reports @000000000000001a@ (the retired
-- slot-derived form reported @0000000000000002@); the serial
-- survives a close/reopen; bad slots and a null buffer refuse
-- before any byte is written.
caseSerialFromIdentity :: IO ()
caseSerialFromIdentity =
  bracket (makeTempDir "haskoki-serial-identity") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "serial.db"
    cfg <- pinnedTwoTokenConfig path ["1", "26"]
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      tokenSerialOf ctx 0 >>= assertEqual "home serial" (CULong 0, "0000000000000001")
      tokenSerialOf ctx 1 >>= assertEqual "pinned id 26 serial" (CULong 0, "000000000000001a")
      -- CKR_SLOT_ID_INVALID (0x03): no such configured slot, and
      -- the sentinel buffer is untouched.
      tokenSerialOf ctx 7 >>= assertEqual "unknown slot refused first" (CULong 0x03, sentinel16)
      haskokiStdTokenSerial ctx 1 nullPtr
        >>= assertEqual "null buffer refused" (stdRvOf CKR_ARGUMENTS_BAD)
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx ->
      tokenSerialOf ctx 1 >>= assertEqual "serial survives reopen" (CULong 0, "000000000000001a")
  where
    sentinel16 = replicate 16 'Z'

-- | A non-home move changes no identity: after
-- @planSlotMoves [(2,2),(3,1)]@ and a reopen under the matching
-- pinned catalog, slot 1 reports token 3's serial and serves
-- token 3's credentials, slot 2 the same for token 2. Serials
-- stay distinct across every slot before and after. (The
-- objects following the move are pinned by the store-level
-- @caseOpenAcceptsMoved@.)
caseSerialFollowsMove :: IO ()
caseSerialFollowsMove =
  bracket (makeTempDir "haskoki-serial-move") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "move.db"
    cfg <- threeTokenConfig path
      ["haskoki-demo", "haskoki-ops", "haskoki-audit"]
      ["5678", "6789", "7890"] ["1234", "2345", "3456"] []
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      serials <- mapM (fmap snd . tokenSerialOf ctx) [0, 1, 2]
      assertEqual "positional serials, all distinct"
        ["0000000000000001", "0000000000000002", "0000000000000003"] serials
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    eLoaded <- storeLoadTokens st
    loaded <- either (assertFailure . show) pure eLoaded
    move <- case planSlotMoves [(TokenId 2, SlotId 2), (TokenId 3, SlotId 1)] [t | (t, _) <- loaded] of
      Left refusal -> storeClose st >> assertFailure ("swap must plan: " ++ show refusal)
      Right delta -> pure delta
    r <- storeCommit st move
    storeClose st
    assertEqual "swap commits" Committed r
    cfgSwap <- threeTokenConfig path
      ["haskoki-demo", "haskoki-audit", "haskoki-ops"]
      ["5678", "7890", "6789"] ["1234", "3456", "2345"] ["1", "3", "2"]
    withAuthInstanceOnCfg stdAcquisition cfgSwap $ \ctx -> do
      serials <- mapM (fmap snd . tokenSerialOf ctx) [0, 1, 2]
      assertEqual "serials follow identity, all distinct"
        ["0000000000000001", "0000000000000003", "0000000000000002"] serials
      audit <- openAuthSessionOn ctx 1
      loginAs ctx audit 1 "3456" >>= assertEqual "slot 1 serves token 3's PIN" (CULong 0)
      ops <- openAuthSessionOn ctx 2
      loginAs ctx ops 1 "2345" >>= assertEqual "slot 2 serves token 2's PIN" (CULong 0)

-- | Two stores label @haskoki-ops@ under different ids: their
-- serials differ, and opening the id-2 store with the id-5
-- catalog refuses (the stored token has no catalog entry)
-- without writing.
caseSameLabelDifferentId :: IO ()
caseSameLabelDifferentId =
  bracket (makeTempDir "haskoki-same-label") removeDirectoryRecursive $ \dir -> do
    let pathA = dir </> "a.db"
        pathB = dir </> "b.db"
    cfgA <- pinnedTwoTokenConfig pathA ["1", "2"]
    cfgB <- pinnedTwoTokenConfig pathB ["1", "5"]
    serialA <- withAuthInstanceOnCfg stdAcquisition cfgA $ \ctx -> tokenSerialOf ctx 1
    serialB <- withAuthInstanceOnCfg stdAcquisition cfgB $ \ctx -> tokenSerialOf ctx 1
    assertEqual "store A ops serial" (CULong 0, "0000000000000002") serialA
    assertEqual "store B ops serial" (CULong 0, "0000000000000005") serialB
    cfgCross <- pinnedTwoTokenConfig pathA ["1", "5"]
    env <- newEnv (rulesFromConfig cfgCross)
    bytesBefore <- BS.readFile pathA
    eAcq <- openStdStore env cfgCross
    case eAcq of
      -- "has no catalog entry" is rendered only for
      -- 'RefuseStoredUnconfigured' ('renderIdentityRefusal').
      Left (StdStoreIdentityRefusal msg) ->
        assertBool "refusal is RefuseStoredUnconfigured for the stored ops token"
          ("has no catalog entry" `isInfixOf` msg && "\"haskoki-ops\"" `isInfixOf` msg)
      Left err -> assertFailure ("cross-id open refused for the wrong reason: " ++ show err)
      Right mAcq -> do
        mapM_ (storeClose . stdStore) mAcq
        assertFailure "store opened under a catalog naming another id"
    bytesAfter <- BS.readFile pathA
    assertBool "the refused cross-id open writes nothing (file bytes identical)"
      (bytesBefore == bytesAfter)
    journalLeft <- doesFileExist (pathA ++ "-journal")
    assertBool "no rollback journal left behind" (not journalLeft)
    withAuthInstanceOnCfg stdAcquisition cfgA $ \ctx ->
      tokenSerialOf ctx 1 >>= assertEqual "store A unchanged after the refusal" serialA

-- | In-band InitToken on slot 1 keeps the token's identity, so
-- the serial does not move, while its credential row is
-- replaced (the user PIN is unset; the SO PIN stays).
caseInitTokenKeepsSerial :: IO ()
caseInitTokenKeepsSerial =
  bracket (makeTempDir "haskoki-inittoken-serial") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "reset.db"
    cfg <- twoTokenConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      before <- tokenSerialOf ctx 1
      assertEqual "ops serial before" (CULong 0, "0000000000000002") before
      credsBefore <- liveCredentials ctx
      assertEqual "ops row before"
        [("6789", Just "2345")] (opsRow credsBefore)
      callInitToken ctx 1 "6789" "haskoki-ops" >>= assertEqual "init-token" (CULong 0)
      tokenSerialOf ctx 1 >>= assertEqual "serial survives InitToken" before
      credsAfter <- liveCredentials ctx
      assertEqual "ops row replaced: SO PIN kept, user PIN unset"
        [("6789", Nothing)] (opsRow credsAfter)
      assertEqual "demo row untouched"
        [c | c <- credsBefore, crToken c == TokenId 1]
        [c | c <- credsAfter, crToken c == TokenId 1]
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx ->
      tokenSerialOf ctx 1 >>= assertEqual "serial survives reopen" (CULong 0, "0000000000000002")
  where
    opsRow creds =
      [ (BC8.unpack (crSoPin c), BC8.unpack <$> crUserPin c)
      | c <- creds, crToken c == TokenId 2 ]

-- | A restart (close, then a fresh open of the same file) keeps
-- every serial, the token's stored object and its detached job,
-- and never restores a login: the session that was logged in
-- before the close is gone, and a new session starts public.
caseRestartPreservesIdentity :: IO ()
caseRestartPreservesIdentity =
  bracket (makeTempDir "haskoki-restart-identity") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "restart.db"
    cfg <- twoTokenConfig path
    serialsBefore <- withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      h <- openAuthSessionOn ctx 1
      loginAs ctx h 1 "2345" >>= assertEqual "ops user login" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "logged in before the restart" (CULong 1)
      mapM (tokenSerialOf ctx) [0, 1]
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    let obj = ObjectRecord
          { orId = ObjectId 41
          , orToken = TokenId 2
          , orClass = 3
          , orKeyType = Nothing
          , orAttrs = Map.fromList [(AttrClass, ValULong 3)]
          , orMaterialEncoding = "none"
          , orMaterial = Nothing
          , orRevision = Revision 1
          }
        job = demoJobPending 41 (TokenId 2) (Generation 0)
    r <- storeCommit st emptyDelta
      { sdPutObjects = [ObjectPut Nothing obj], sdPutJobs = [job] }
    storeClose st
    assertEqual "object and job commit" Committed r
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      serialsAfter <- mapM (tokenSerialOf ctx) [0, 1]
      assertEqual "serials survive the restart" serialsBefore serialsAfter
      h <- openAuthSessionOn ctx 1
      sessionLoginOf ctx h >>= assertEqual "no login restored" (CULong 0)
    eSt2 <- openSQLiteStore path
    st2 <- either (assertFailure . show) pure eSt2
    eLoaded <- storeLoadTokens st2
    eJobs <- storeLoadJobs st2
    storeClose st2
    loaded <- either (assertFailure . show) pure eLoaded
    jobs <- either (assertFailure . show) pure eJobs
    assertEqual "the object survives the restart"
      [ObjectId 41] [orId o | (t, os) <- loaded, trId t == TokenId 2, o <- os]
    assertEqual "the detached job survives the restart" [job] jobs

-- | A three-token SQLite config with explicit labels, PINs and
-- (when non-empty) pinned @token_ids@.
threeTokenConfig :: FilePath -> [String] -> [String] -> [String] -> [String] -> IO Config
threeTokenConfig path labels soPins userPins ids = case parseConfig (unlines (
  [ "schema_version = 1"
  , "[tokens]"
  , "labels = " ++ show labels
  , "so_pins = " ++ show soPins
  , "user_pins = " ++ show userPins
  ] ++ ["token_ids = " ++ show ids | not (null ids)])) of
    Left err -> assertFailure ("three-token config must parse: " ++ show err)
    Right cfg -> pure (cfg { cfgStorage = StorageCfg StorageSQLite (Just path) })

-- | Read one slot's 16-byte serial through the export into a
-- buffer pre-filled with @Z@, returning the code and the bytes.
tokenSerialOf :: StablePtr StdInstance -> CULong -> IO (CULong, String)
tokenSerialOf ctx slot =
  allocaBytes 16 $ \(p :: Ptr Word8) -> do
    pokeArray p (replicate 16 (fromIntegral (fromEnum 'Z')))
    rv <- haskokiStdTokenSerial ctx slot p
    bytes <- peekArray 16 p
    pure (rv, map (chr . fromIntegral) bytes)

-- | 'twoTokenConfig' with pinned @token_ids@.
pinnedTwoTokenConfig :: FilePath -> [String] -> IO Config
pinnedTwoTokenConfig path ids = case parseConfig (unlines
  [ "schema_version = 1"
  , "[tokens]"
  , "labels = [\"haskoki-demo\", \"haskoki-ops\"]"
  , "so_pins = [\"5678\", \"6789\"]"
  , "user_pins = [\"1234\", \"2345\"]"
  , "token_ids = " ++ show ids
  ]) of
    Left err -> assertFailure ("pinned two-token config must parse: " ++ show err)
    Right cfg -> pure (cfg { cfgStorage = StorageCfg StorageSQLite (Just path) })

-- | Call InitPIN on a session with a Haskell-string PIN.
callInitPin :: StablePtr StdInstance -> CULong -> String -> IO CULong
callInitPin ctx h pinStr =
  BS.useAsCStringLen (BC8.pack pinStr) $ \(cstr, len) ->
    haskokiStdInitPin ctx h (castPtr cstr) (fromIntegral len)

-- | Read the live instance's stored credentials (no second
-- handle: the instance's own store answers).
liveCredentials :: StablePtr StdInstance -> IO [CredentialRecord]
liveCredentials ctx = do
  inst <- deRefStablePtr ctx
  case siStore inst of
    Nothing -> assertFailure "expected a stored instance" >> pure []
    Just ss -> do
      eCreds <- storeLoadCredentials (stdStore ss)
      either (assertFailure . show) pure eCreds

-- | A user PIN change persists across close and reopen: the
-- old PIN refuses, the new PIN serves.
caseSetPinDurable :: IO ()
caseSetPinDurable =
  bracket (makeTempDir "haskoki-setpin-durable") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "1234" >>= assertEqual "user login" (CULong 0)
      callSetPin ctx h "1234" "9999" >>= assertEqual "set-pin" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "still logged in" (CULong 1)
      haskokiStdLogout ctx h >>= assertEqual "logout" (CULong 0)
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "1234" >>= assertEqual "old PIN refused" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "9999" >>= assertEqual "new PIN serves" (CULong 0)

-- | SO recovery: after the user locks out, an SO login plus
-- InitPIN sets a fresh user PIN, clears the lock, and resets
-- the counter; the user serves again on the new PIN.
caseInitPinRecovery :: IO ()
caseInitPinRecovery =
  bracket (makeTempDir "haskoki-initpin-recovery") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "strike 1" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 2" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 3 locks" (stdRvOf CKR_PIN_LOCKED)
      loginAs ctx h 0 "5678" >>= assertEqual "SO login" (CULong 0)
      callInitPin ctx h "5555" >>= assertEqual "init-pin" (CULong 0)
      haskokiStdLogout ctx h >>= assertEqual "SO logout" (CULong 0)
      loginAs ctx h 1 "5555" >>= assertEqual "user serves again" (CULong 0)
    auth <- readTokenAuth path
    assertEqual "attempts reset" 0 (taUserAttempts auth)
    assertEqual "lock cleared" False (taUserLocked auth)

-- | Offline twin of 'caseInitPinRecovery': after the user locks
-- out, closing the store and running @store unlock@ clears the
-- lock and resets the counter WITHOUT rotating credentials -
-- the user serves again on the ORIGINAL PIN - while a
-- committed object and the credential rows survive
-- byte-identical.
caseUnlockRecoveryTwin :: IO ()
caseUnlockRecoveryTwin =
  bracket (makeTempDir "haskoki-unlock-recovery") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "strike 1" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 2" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 3 locks" (stdRvOf CKR_PIN_LOCKED)
      haskokiStdCloseSession ctx h >>= assertEqual "close session" (CULong 0)
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    rObj <- storeCommit st emptyDelta { sdPutObjects = [ObjectPut Nothing keptObject] }
    assertEqual "object commits" Committed rObj
    eCreds <- storeLoadCredentials st
    credsBefore <- either (assertFailure . show) pure eCreds
    storeClose st
    r <- runCtl ["store", "unlock", "--path", path]
    assertEqual "unlock exits 0" 0 (ceCode r)
    assertBool "names the unlock" (("unlock: " ++ path) `isPrefixOf` ceOut r)
    auth <- readTokenAuth path
    assertEqual "attempts reset" 0 (taUserAttempts auth)
    assertEqual "lock cleared" False (taUserLocked auth)
    eSt2 <- openSQLiteStore path
    st2 <- either (assertFailure . show) pure eSt2
    eLoaded <- storeLoadTokens st2
    loaded <- either (assertFailure . show) pure eLoaded
    eCreds2 <- storeLoadCredentials st2
    credsAfter <- either (assertFailure . show) pure eCreds2
    storeClose st2
    assertEqual "credentials kept" credsBefore credsAfter
    case loaded of
      [(_, [obj])] -> assertEqual "object kept" keptObject obj
      other -> assertFailure ("expected one token with one object, got: " ++ show (length other))
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "1234" >>= assertEqual "user serves on the original PIN" (CULong 0)
  where
    keptObject = ObjectRecord
      { orId = ObjectId 7
      , orToken = TokenId 1
      , orClass = 3
      , orKeyType = Nothing
      , orAttrs = Map.fromList [(AttrClass, ValULong 3)]
      , orMaterialEncoding = "none"
      , orMaterial = Nothing
      , orRevision = Revision 1
      }

-- | InitToken resets its token: fresh auth, the new SO PIN,
-- the same label still reconciling, and an uninitialized user
-- PIN (user login answers @CKR_USER_PIN_NOT_INITIALIZED@
-- until the SO runs InitPIN). The full lifecycle then
-- persists across a reopen.
caseInitTokenResets :: IO ()
caseInitTokenResets =
  bracket (makeTempDir "haskoki-inittoken-resets") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "0000" >>= assertEqual "strike 1" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 2" (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx h 1 "0000" >>= assertEqual "strike 3 locks" (stdRvOf CKR_PIN_LOCKED)
      haskokiStdCloseSession ctx h >>= assertEqual "close session" (CULong 0)
      callInitToken ctx 0 "5678" "haskoki-demo" >>= assertEqual "init-token" (CULong 0)
      h2 <- openAuthSession ctx
      loginAs ctx h2 1 "1234" >>= assertEqual "user PIN uninitialized" (CULong 0x102)
      loginAs ctx h2 0 "5678" >>= assertEqual "SO PIN serves" (CULong 0)
      -- rotation is via SO SetPIN: re-init authorizes, never rotates
      callSetPin ctx h2 "5678" "7777" >>= assertEqual "SO PIN rotates" (CULong 0)
      haskokiStdLogout ctx h2 >>= assertEqual "SO logout" (CULong 0)
      loginAs ctx h2 0 "7777" >>= assertEqual "rotated SO PIN serves" (CULong 0)
      callInitPin ctx h2 "8888" >>= assertEqual "init-pin" (CULong 0)
      haskokiStdLogout ctx h2 >>= assertEqual "SO logout" (CULong 0)
      loginAs ctx h2 1 "8888" >>= assertEqual "user serves on new PIN" (CULong 0)
    auth <- readTokenAuth path
    assertEqual "attempts fresh" 0 (taUserAttempts auth)
    assertEqual "unlocked" False (taUserLocked auth)
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "8888" >>= assertEqual "lifecycle survives reopen" (CULong 0)

-- | A refused PIN change (wrong old PIN) preserves the stored
-- credential byte-exact while consuming one attempt: the
-- strike counts, the PIN does not move.
caseSetPinRefusedPreserves :: IO ()
caseSetPinRefusedPreserves =
  bracket (makeTempDir "haskoki-setpin-refused") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      loginAs ctx h 1 "1234" >>= assertEqual "user login" (CULong 0)
      callSetPin ctx h "1234" "9999" >>= assertEqual "set-pin" (CULong 0)
      before <- liveCredentials ctx
      assertEqual "one credential row" 1 (length before)
      callSetPin ctx h "0000" "1111" >>= assertEqual "wrong old PIN refused"
        (stdRvOf CKR_PIN_INCORRECT)
      after <- liveCredentials ctx
      assertEqual "credential preserved" before after
    auth <- readTokenAuth path
    assertEqual "strike consumed" 1 (taUserAttempts auth)

-- | Open one read-only session on slot 0 (fails unless OK).
openAuthSessionRO :: StablePtr StdInstance -> IO CULong
openAuthSessionRO ctx =
  alloca $ \(phSession :: Ptr CULong) -> do
    poke phSession (CULong 0)
    rv <- haskokiStdOpenSession ctx (CULong 0) (CULong 1) phSession
    assertEqual "open read-only session" (CULong 0) rv
    peek phSession

-- | The old PIN authenticates: a public read/write session
-- changes the user PIN without logging in (the reference
-- session-state rule), and the new PIN serves afterwards.
caseSetPinPublic :: IO ()
caseSetPinPublic =
  bracket (makeTempDir "haskoki-setpin-public") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      sessionLoginOf ctx h >>= assertEqual "session public" (CULong 0)
      callSetPin ctx h "1234" "31337" >>= assertEqual "public set-pin" (CULong 0)
      sessionLoginOf ctx h >>= assertEqual "session still public" (CULong 0)
      loginAs ctx h 1 "31337" >>= assertEqual "new PIN serves" (CULong 0)

-- | Read-only sessions refuse provisioning: SetPIN answers
-- @CKR_SESSION_READ_ONLY@ even logged in, and InitPIN answers
-- @CKR_USER_NOT_LOGGED_IN@ on any non-SO session (a read-only
-- session can never be an SO session: opening one while the SO
-- is logged in refuses, and the SO cannot log in while one is
-- open). No refusal consumes an attempt.
caseProvisionReadOnly :: IO ()
caseProvisionReadOnly =
  bracket (makeTempDir "haskoki-provision-ro") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      rw <- openAuthSession ctx
      ro <- openAuthSessionRO ctx
      loginAs ctx ro 1 "1234" >>= assertEqual "user login on read-only" (CULong 0)
      callSetPin ctx ro "1234" "9999" >>= assertEqual "logged-in read-only refuses"
        (stdRvOf CKR_SESSION_READ_ONLY)
      callInitPin ctx ro "9999" >>= assertEqual "InitPIN on read-only refuses"
        (stdRvOf CKR_USER_NOT_LOGGED_IN)
      callInitPin ctx rw "9999" >>= assertEqual "InitPIN on public session refuses"
        (stdRvOf CKR_USER_NOT_LOGGED_IN)
    auth <- readTokenAuth path
    assertEqual "no user strike" 0 (taUserAttempts auth)
    assertEqual "no SO strike" 0 (taSoAttempts auth)

-- | A failed provisioning write settles the serving view: the
-- re-sync attempt fails here (the store handle is closed), so
-- the slot marks dirty, and a later login - even one whose
-- settled counters would bypass the store - fails closed with
-- @CKR_GENERAL_ERROR@ instead of authenticating against a
-- possibly stale view.
caseProvisionDirty :: IO ()
caseProvisionDirty =
  bracket (makeTempDir "haskoki-provision-dirty") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "auth.db"
    withAuthInstance path $ \ctx -> do
      h <- openAuthSession ctx
      inst <- deRefStablePtr ctx
      case siStore inst of
        Nothing -> assertFailure "expected a stored instance"
        Just ss -> storeClose (stdStore ss)
      callSetPin ctx h "1234" "9999" >>= assertEqual "set-pin fails closed"
        (CULong 0x05)
      loginAs ctx h 1 "1234" >>= assertEqual "login fails closed on dirty view"
        (CULong 0x05)

-- | A stored token whose credential row is gone never falls back
-- to the configured PINs: the next open refuses the whole store
-- as migration-required, naming only that token, and the
-- instance open fails closed instead of serving catalog PINs.
caseRowlessTokenFailsClosed :: IO ()
caseRowlessTokenFailsClosed =
  bracket (makeTempDir "haskoki-rowless") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "rowless.db"
    cfg <- twoTokenConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \_ -> pure ()
    eSt <- openSQLiteStore path
    st <- either (assertFailure . show) pure eSt
    r <- storeCommit st emptyDelta { sdDropCredentials = [TokenId 2] }
    storeClose st
    assertEqual "ops credential row dropped" Committed r
    env <- newEnv (rulesFromConfig cfg)
    eAcq <- openStdStore env cfg
    case eAcq of
      Left (StdStoreMigrationRequired ids) ->
        assertEqual "refusal names only the rowless token" [TokenId 2] ids
      Left err -> assertFailure ("rowless open refused for the wrong reason: " ++ show err)
      Right mAcq -> do
        mapM_ (storeClose . stdStore) mAcq
        assertFailure "store with a rowless token opened"
    ctx <- openStdInstanceWith stdAcquisition cfg
    when (castStablePtrToPtr ctx /= nullPtr) $ do
      haskokiStdClose ctx
      assertFailure "instance served a store with a rowless token"

-- | Serving fail-closed at instance assembly (the defensive branch
-- behind the open refusal): an acquisition that drops the ops
-- credential row after the production open accepted the store
-- hands the instance a stored token without a row. Its slot starts
-- dirty and its re-sync finds no row, so login with the catalog
-- PIN fails closed (@CKR_GENERAL_ERROR@) instead of falling back to
-- the configured PINs; the backed home slot still logs in.
caseUnbackedSlotFailsClosed :: IO ()
caseUnbackedSlotFailsClosed =
  bracket (makeTempDir "haskoki-unbacked") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "unbacked.db"
    cfg <- twoTokenConfig path
    let dropOps env c = do
          eAcq <- openStdStore env c
          case eAcq of
            Right (Just ss) -> do
              r <- storeCommit (stdStore ss) emptyDelta { sdDropCredentials = [TokenId 2] }
              assertEqual "ops credential row dropped after the open" Committed r
            _ -> assertFailure "production open must accept the seeded store"
          pure eAcq
    withAuthInstanceOnCfg stdAcquisition { saOpenStore = dropOps } cfg $ \ctx -> do
      ops <- openAuthSessionOn ctx 1
      loginAs ctx ops 1 "2345" >>= assertEqual "catalog user PIN on the rowless slot fails closed"
        (stdRvOf CKR_GENERAL_ERROR)
      loginAs ctx ops 0 "6789" >>= assertEqual "catalog SO PIN on the rowless slot fails closed"
        (stdRvOf CKR_GENERAL_ERROR)
      demo <- openAuthSessionOn ctx 0
      loginAs ctx demo 1 "1234" >>= assertEqual "the backed home slot still logs in" (CULong 0)

-- | Serving fail-closed on re-sync: a credential row deleted while
-- the instance serves (through the instance's own store handle),
-- then a dirty mark on its slot, makes the re-sync find no row, so
-- login with the catalog PIN fails closed instead of falling back.
caseRowDeletedLaterFailsClosed :: IO ()
caseRowDeletedLaterFailsClosed =
  bracket (makeTempDir "haskoki-row-deleted") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "deleted.db"
    cfg <- twoTokenConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \ctx -> do
      ops <- openAuthSessionOn ctx 1
      loginAs ctx ops 1 "2345" >>= assertEqual "seeded ops user PIN accepted" (CULong 0)
      haskokiStdLogout ctx ops >>= assertEqual "ops logout" (CULong 0)
      inst <- deRefStablePtr ctx
      ss <- maybe (assertFailure "sqlite instance must hold a store") pure (siStore inst)
      r <- storeCommit (stdStore ss) emptyDelta { sdDropCredentials = [TokenId 2] }
      assertEqual "ops credential row dropped while serving" Committed r
      atomicModifyIORef' (siDirty inst) (\d -> (SlotId 1 : d, ()))
      loginAs ctx ops 1 "2345" >>= assertEqual "catalog user PIN fails closed after the row is gone"
        (stdRvOf CKR_GENERAL_ERROR)

-- | Seeded tokens keep their durable credentials when the config
-- PINs are edited: after one open seeds both tokens, a reopen with
-- the ops user PIN and the demo SO PIN changed still accepts the
-- original PINs and rejects the edited ones, and the two unedited
-- role PINs keep working.
caseConfigPinEditIgnored :: IO ()
caseConfigPinEditIgnored =
  bracket (makeTempDir "haskoki-pin-edit") removeDirectoryRecursive $ \dir -> do
    let path = dir </> "pins.db"
    cfg <- twoTokenConfig path
    withAuthInstanceOnCfg stdAcquisition cfg $ \_ -> pure ()
    cfgEdited <- twoTokenConfigPins path ["1111", "6789"] ["1234", "9999"]
    withAuthInstanceOnCfg stdAcquisition cfgEdited $ \ctx -> do
      ops <- openAuthSessionOn ctx 1
      loginAs ctx ops 1 "9999" >>= assertEqual "edited ops user PIN rejected"
        (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx ops 1 "2345" >>= assertEqual "seeded ops user PIN accepted" (CULong 0)
      haskokiStdLogout ctx ops >>= assertEqual "ops user logout" (CULong 0)
      loginAs ctx ops 0 "6789" >>= assertEqual "unedited ops SO PIN accepted" (CULong 0)
      haskokiStdLogout ctx ops >>= assertEqual "ops SO logout" (CULong 0)
      demo <- openAuthSessionOn ctx 0
      loginAs ctx demo 0 "1111" >>= assertEqual "edited demo SO PIN rejected"
        (stdRvOf CKR_PIN_INCORRECT)
      loginAs ctx demo 0 "5678" >>= assertEqual "seeded demo SO PIN accepted" (CULong 0)
      haskokiStdLogout ctx demo >>= assertEqual "demo SO logout" (CULong 0)
      loginAs ctx demo 1 "1234" >>= assertEqual "unedited demo user PIN accepted" (CULong 0)
