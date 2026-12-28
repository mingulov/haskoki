{- | @haskoki-ctl store check@ and @store migrate@: argument parsing,
exit codes (0 completed with nothing refused, 1 diagnosed refusal,
2 usage, 130 interrupted by SIGINT) and the redacted text. The logic
lives in "Haskoki.Runtime.Storage.Preflight".
-}
module Haskoki.Ctl.Store
  ( storeCheck
  , storeMigrate
  , storeUnlock
  , storeMigrateCommandWith
  , storeProblem
  , renderUnexpectedFailure
  , renderCheckUnexpectedFailure
  ) where

import Control.Exception (AsyncException (..), displayException, IOException, SomeException, asyncExceptionFromException, catch, fromException, throwIO, try)
import Data.Bifunctor (first)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (intercalate, isPrefixOf)
import Data.Maybe (fromMaybe)
import qualified Database.SQLite3 as S
import System.Directory (doesDirectoryExist)
import System.FilePath (takeDirectory)
import System.IO (hFlush, stdout)
import System.Posix.Files (fileAccess, fileExist)

import Haskoki.Ctl.Args
import Haskoki.Runtime.Catalog (demoCredentialIds, desiredTokens, readConfigLiveLimits, renderDemoPinWarning, tokenSerial)
import Haskoki.Runtime.Config (Config (..), Limits (..), StorageCfg (..), StorageKind (..))
import Haskoki.Runtime.Storage (DesiredToken (..), StoreError (..), renderIdentityRefusal)
import Haskoki.Runtime.Storage.Preflight
import Haskoki.Runtime.Storage.SQLite
  ( OwnerState (..), StoreSnapshot (..), ownedDbMatches, readStoreSnapshotAllowCold, resolveStoreSpelling
  , resolveStoreSpellingTracked, sqliteSchemaVersion, unlockOwned, withOwnedStoreFile )
import Haskoki.Runtime.Trace (renderSpellingRefusal)
import Haskoki.Types (TokenId)

line :: (String, String) -> String
line (tag, detail) = tag ++ ": " ++ detail ++ "\n"

-- | POSIX-shell-quote a path for the copy-paste migration hint:
-- single-quote it, escaping embedded quotes, so names with
-- spaces or comment characters replay intact.
shQuote :: FilePath -> String
shQuote s = "'" ++ concatMap esc s ++ "'"
  where
    esc '\'' = "'\\''"
    esc c = [c]

-- | The copy-paste migration command: plain single quotes
-- normally, but a path containing a newline cannot stay on
-- one physical line inside quotes, so it gets a @printf@
-- assignment ahead of the command (@printf '%b'@ over an
-- octal-escaped spelling: newline, backslash, and quote
-- escaped - the octal escapes carry three digits after the
-- leading zero, so a following octal digit cannot join the
-- escape - a @_@ sentinel appended) and the argument
-- references @"${var%_}"@. The sentinel must survive command
-- substitution inside a variable (which strips only
-- newlines, so a trailing @_@ protects trailing newlines of
-- the value) and die by parameter expansion: stripping it
-- inside the substitution would re-expose trailing newlines
-- to the strip. NUL bytes need no handling: both hinted
-- paths arrive through argv, which cannot carry them.
hintCommand :: FilePath -> FilePath -> String
hintCommand raw cfgPath =
  let (preP, p) = shArg "__haskoki_path" raw
      (preC, c) = shArg "__haskoki_config" cfgPath
      pre = intercalate "; " (filter (not . null) [preP, preC])
      cmd = "haskoki-ctl store migrate --path " ++ p ++ " --config " ++ c
            ++ " --backup-dir DIR"
  in if null pre then cmd else pre ++ "; " ++ cmd

-- | Shell-quote one hint argument: plain single quotes, or a
-- @(setup, reference)@ pair when the value contains a
-- newline (see 'hintCommand').
shArg :: String -> FilePath -> (String, String)
shArg _ s | '\n' `notElem` s = ("", shQuote s)
shArg var s = (var ++ "=$(printf '%b' '" ++ octal ++ "')", "\"${" ++ var ++ "%_}\"")
  where
    octal = concatMap oct s ++ "_"
    oct '\n' = "\\0012"
    oct '\\' = "\\\\"
    oct '\'' = "\\0047"
    oct c = [c]

-- | 'try' for synchronous exceptions only: an async exception is
-- re-thrown as itself (so outer handlers still see its type) and
-- never reported as a store outcome.
trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  r <- try act
  case r of
    Left ex -> case asyncExceptionFromException ex :: Maybe AsyncException of
      Just a -> throwIO a
      Nothing -> pure (Left ex)
    Right v -> pure (Right v)

-- | An interrupt anywhere in the check command is exit 130 with a
-- fixed line, never a verdict. Any other async exception propagates.
onCheckInterrupt :: AsyncException -> IO Result
onCheckInterrupt UserInterrupt =
  pure (130, "", line ("check-interrupted", "no verdict; rerun store check"))
onCheckInterrupt e = throwIO e

-- | An interrupt anywhere in the migrate command is exit 130 with a
-- fixed line, never a migration outcome. The cold-journal clearing
-- line rides along once the flag is set (not in the unlink-to-flag
-- window). Any other async exception propagates.
onMigrateInterrupt :: String -> AsyncException -> IO Result
onMigrateInterrupt coldLine UserInterrupt =
  pure (130, coldLine, line ("migrate-interrupted", "store state unknown; run store check"))
onMigrateInterrupt _ e = throwIO e

pathOption :: Option
pathOption = Option "--path" "FILE" False False "the store file (the one of the configuration)"

storeCheck :: Command
storeCheck = Command
  { cName = ["store", "check"]
  , cWords = ""
  , cConfig = True
  , cOptions = [pathOption]
  , cAbout = "look whether a store fits its configuration, without a change"
  , cMore = ["For a store that no program uses. config check also takes one in use."]
  , cRun = \args -> withStore storeCheck args check `catch` onCheckInterrupt
  }
  where
    check cfgPath path cfg = do
      -- The spelling check precedes the config select: a --path the
      -- opener would refuse reports the precise spelling refusal, never
      -- a config-mismatch masking it.
      eSpelling <- resolveStoreSpelling path
      case eSpelling of
        Left r -> pure (1, "", line ("store-spelling", renderSpellingRefusal r path))
        Right eff -> do
          sel <- configSelectsStore eff path cfg
          case sel of
            Left r -> pure (1, "", line ("config-mismatch", renderPreflightRefusal r))
            -- The probe runs on the resolved spelling; the hint replays
            -- the operator's, so the printed command selects exactly as
            -- this one did.
            Right () -> checkSelected eff path cfgPath cfg

-- | The configuration, and the store that @--path@ or the configuration names.
withStore :: Command -> Given -> (FilePath -> FilePath -> Config -> IO Result) -> IO Result
withStore command args act = withConfig command args $ \cfgPath cfg ->
  case (given "--path" args, scPath (cfgStorage cfg)) of
    (Just path, _) -> act cfgPath path cfg
    (_, Just path) -> act cfgPath path cfg
    _ -> refused "no-store" (cfgPath ++ " keeps its token in memory: there is no file")

-- | The @refuse_example_pins@ gate over a plan: a plan that
-- would seed or freeze example PINs refuses (identity refusals keep precedence:
-- the migration reports those first too).
demoGate :: Config -> StoreOpenPlan -> Maybe (String, String)
demoGate cfg plan
  | not (cfgRefuseExamplePins cfg) = Nothing
  | otherwise = case (planVerdict plan, planDemoPins cfg plan) of
      (VerdictIdentityRefused _, _) -> Nothing
      (_, []) -> Nothing
      (_, demo) -> Just (renderDemoPinRefusal demo)

-- | The token ids the open would add to the store: an empty list
-- means the open writes nothing (#121).
pendingSeeds :: StoreOpenPlan -> [TokenId]
pendingSeeds plan = case sopIdentity plan of
  Right ids -> ids
  Left _ -> []

-- | Whether the pending seeds of a plan may be written: no seeds,
-- or the store file and its directory both accept writes (SQLite
-- journals beside the file). A read-only probe, like the fresh
-- directory check, predicting what the open would hit.
storeWritable :: FilePath -> StoreOpenPlan -> IO Bool
storeWritable store plan
  | null (pendingSeeds plan) = pure True
  | otherwise = (&&) <$> fileAccess store False True False
                     <*> fileAccess (takeDirectory store) False True False

-- | The pending-write report for a plan whose seeds cannot be
-- written: which tokens, and where to provision them.
pendingWrite :: [TokenId] -> String
pendingWrite ids =
  "the open would add tokens " ++ unwords (map tokenSerial ids)
  ++ " but the store cannot be written:"
  ++ " finish provisioning on a writable copy before mounting it read-only"

-- | The read-only-seeds note for @store check@: the store itself
-- is fine and the verdict stays green, but the next open on this
-- mount cannot add the pending tokens (#121).
seedNote :: FilePath -> StoreOpenPlan -> IO String
seedNote store plan = do
  writable <- storeWritable store plan
  pure $ case (writable, pendingSeeds plan) of
    (False, ids@(_ : _)) -> "note: " ++ pendingWrite ids ++ "\n"
    _ -> ""

-- | For @config check@: why @C_Initialize@ would refuse the store of this
-- configuration, or notes. It decides with the code of the open, but it
-- changes nothing, and a store in use is fine.
storeProblem :: Config -> IO (Either (String, String) [String])
storeProblem cfg = case (scKind (cfgStorage cfg), scPath (cfgStorage cfg)) of
  (StorageSQLite, Just spelled) -> first (aboutStore spelled) <$> look spelled
  _ -> pure (Right [])
  where
    look spelled = resolveStoreSpellingTracked spelled >>= \resolved -> case resolved of
      Left r -> pure (Left ("store-unreadable", renderSpellingRefusal r spelled))
      Right (store, viaLink) -> do
        there <- fileExist store
        case () of
          _ | there -> either (Left . renderStoreRefusal) id <$> existing store
            | viaLink -> pure (Left ("store-missing", "a link to " ++ store ++ ", which does not exist"))
            | otherwise -> fresh (takeDirectory store)
    fresh dir = do
      there <- doesDirectoryExist dir
      writable <- if there then fileAccess dir False True True else pure False
      pure $ case demoCredentialIds cfg (map dtId (desiredTokens cfg)) of
        _ | not there -> Left ("store-unreadable", "there is no directory " ++ dir)
          | not writable -> Left ("store-unreadable", "no permission to make a file in " ++ dir)
        demo | cfgRefuseExamplePins cfg, not (null demo) -> Left (renderDemoPinRefusal demo)
        _ -> Right []
    existing store = do
      r <- trySync (readStoreSnapshotAllowCold store)
      case r of
        Left e -> pure (Left (StoreIO (displayException e)))
        -- The next open rolls an interrupted change back.
        Right (Left (StoreJournalPresent _)) -> pure (Right (Right
          ["a program was stopped while it changed the store; the next one that opens it repairs that"]))
        Right (Left err) -> pure (Left err)
        Right (Right snap) -> do
          (_, mObj) <- readConfigLiveLimits cfg
          let effMax = fromMaybe (limObjects (cfgLimits cfg)) mObj
              plan = planStoreOpen store OwnerAbsent cfg snap
          writable <- storeWritable store plan
          pure (Right (judge effMax writable plan))
    judge effMax writable plan
      | Just refusal <- demoGate cfg plan = Left refusal
      | snapObjectCount (sopSnapshot plan) > effMax = Left tooManyObjects
      | otherwise = case planVerdict plan of
          VerdictOpenable
            | writable -> Right (sopLabelNotes plan)
            | otherwise -> Left ("store-not-writable", pendingWrite (pendingSeeds plan))
          VerdictMigrationRequired -> Left ("store-migration-required", "run haskoki-ctl store migrate")
          VerdictIdentityRefused r -> Left ("store-identity-refused", renderIdentityRefusal r)

checkSelected :: FilePath -> FilePath -> FilePath -> Config -> IO Result
checkSelected resolved raw cfgPath cfg = do
  r <- trySync (checkStoreOpen resolved cfg) :: IO (Either SomeException (Either StoreError StoreOpenPlan))
  case r of
    Left ex -> pure (1, "", line (renderCheckUnexpectedFailure ex))
    Right (Left (StoreIO m))
      | "no store file" `isPrefixOf` m -> pure (1, "", line ("store-missing", m))
    Right (Left cold@(StoreJournalCold _)) -> coldOkOrRefusal cold
    Right (Left se) -> pure (1, "", line (renderStoreRefusal se))
    Right (Right plan) -> do
      note <- seedNote resolved plan
      pure $ case demoGate cfg plan of
        Just refusal -> (1, renderPlan plan, line refusal)
        Nothing -> case planVerdict plan of
          VerdictOpenable -> (0, renderPlan plan ++ note, "")
          VerdictMigrationRequired -> (1, renderPlan plan, line ("store-migration-required",
            "stop the store owner, then run " ++ hintCommand raw cfgPath))
          VerdictIdentityRefused ir ->
            (1, renderPlan plan, line ("store-identity-refused", renderIdentityRefusal ir))
  where
    -- A cold journal whose plan is otherwise openable is not a
    -- refusal: preflight reports the store openable, subject to
    -- checks only the serving open performs - a shared database
    -- flock, a sidecar-only flock, a read-only database or lock,
    -- or a missing lock in an unwritable directory can pass the
    -- probe yet fail serving's read-write acquisition (the probe
    -- takes only a shared lock on the database, reads the lock
    -- without flocking, and never creates one), and value-level
    -- checks (durable counters must parse positive) stay with
    -- the serving open too, leaving any cold journal alone for
    -- the next write to reuse. An identity refusal takes
    -- precedence over the cold-journal message (migrate reports
    -- it too). Any other retry outcome keeps the cold refusal.
    coldOkOrRefusal cold = do
      r2 <- trySync (checkStoreOpenAllowCold resolved cfg)
        :: IO (Either SomeException (Either StoreError StoreOpenPlan))
      pure $ case r2 of
        Right (Right plan) | Just refusal <- demoGate cfg plan ->
          (1, renderPlan plan, line refusal)
        Right (Right plan) | planVerdict plan == VerdictOpenable ->
          (0, renderPlan plan ++ "journal: cold (harmless; left alone by this command)\n", "")
        Right (Right plan) | VerdictIdentityRefused ir <- planVerdict plan ->
          (1, renderPlan plan, line ("store-identity-refused", renderIdentityRefusal ir))
        _ -> (1, "", line (renderStoreRefusal cold))

storeMigrate :: Command
storeMigrate = storeMigrateWith noMigrateHooks

-- | 'storeMigrate' over injected migration hooks (the storage suite
-- fails the run after the cold-journal clear to pin the clearing report).
storeMigrateWith :: MigrateHooks -> Command
storeMigrateWith hooks = command
  where
    command = Command
      { cName = ["store", "migrate"]
      , cWords = ""
      , cConfig = True
      , cOptions = [pathOption, Option "--backup-dir" "DIR" True False "where the copy of the old store goes"]
      , cAbout = "bring a store of an older version to this one"
      , cMore = ["Stop every program that uses the store first. Writes a checked backup before the change."]
      , cRun = \args -> withStore command args (migrate args) `catch` onMigrateInterrupt ""
      }
    migrate args _ path cfg = do
      eSpelling <- resolveStoreSpelling path
      case eSpelling of
        Left r -> pure (1, "", line ("store-spelling", renderSpellingRefusal r path))
        -- No config pre-select: migrateStoreWith selects after both
        -- spellings check, so a bad --backup-dir spelling beats a config
        -- mismatch; the mismatch renders identically inside.
        Right _ -> migrateSelectedWith hooks path cfg (fromMaybe "" (given "--backup-dir" args))

-- | 'storeMigrateWith' over an argument tail.
storeMigrateCommandWith :: MigrateHooks -> [String] -> IO Result
storeMigrateCommandWith = runCommand . storeMigrateWith

-- | The exception's type name only, never its message: PINs are not
-- digit-only, so no redaction of message text can be complete.
-- Known store-layer failures name themselves; anything else is a
-- bare 'SomeException'.
exceptionTypeName :: SomeException -> String
exceptionTypeName ex =
  case fromException ex :: Maybe IOException of
    Just _ -> "IOException"
    Nothing -> case fromException ex :: Maybe S.SQLError of
      Just _ -> "SQLError"
      Nothing -> case fromException ex :: Maybe StoreError of
        Just _ -> "StoreError"
        Nothing -> "SomeException"

-- | An unexpected synchronous exception as a fixed tagged line:
-- the exception type only, never raw message text, so no credential
-- of any shape can reach operator output. One tagged diagnostic,
-- like every other exit-1 refusal (details echoing paths can span
-- lines). Its own tag: @migrate-failed@ reports a
-- transaction that failed before committing with a kept backup
-- (no rollback claim; run store check), which an unforeseen
-- failure cannot promise.
renderUnexpectedFailure :: SomeException -> (String, String)
renderUnexpectedFailure ex =
  ("migrate-unexpected", "unexpected failure: " ++ exceptionTypeName ex
    ++ "; run store check before anything else")

-- | An unexpected exception through check as a fixed tagged line:
-- the exception type only, never the raw message.
renderCheckUnexpectedFailure :: SomeException -> (String, String)
renderCheckUnexpectedFailure ex =
  ("store-unreadable", "unexpected failure: " ++ exceptionTypeName ex)

-- | Run the selected migration over injected hooks. The clearing
-- line is printed to stdout and flushed the moment the cold journal
-- is cleared (like the backup lines below), so a run killed after
-- the flush still leaves its record (a kill between the unlink and
-- the flush can leave neither file nor record); every reported
-- outcome after the flag is set also carries the line at the
-- end (in the receipt when one is written), so operator logs
-- usually show it twice - a SIGINT between the unlink and the
-- flag is reported without the line, and one between the flag
-- and the print leaves the outcome's copy as the only one.
-- The verified backup's path and
-- SHA-256 are printed to stdout the moment verification passes,
-- before the transaction begins, and flushed, so a killed run still
-- leaves its digest in the operator's log (the receipt repeats both
-- lines on success).
migrateSelectedWith :: MigrateHooks -> FilePath -> Config -> FilePath -> IO Result
migrateSelectedWith hooks0 path cfg dir = do
  clearedRef <- newIORef False
  let hooks = hooks0
        { mhOnColdClear = mhOnColdClear hooks0 >> writeIORef clearedRef True
            >> putStrLn "cold-journal-removed: yes" >> hFlush stdout
        , mhOnBackupVerified = \bak n sha -> do
            mhOnBackupVerified hooks0 bak n sha
            putStrLn ("backup: " ++ bak)
            putStrLn ("backup-sha256: " ++ sha)
            hFlush stdout
        }
      onInt e = do
        cleared <- readIORef clearedRef
        let coldLine = if cleared then "cold-journal-removed: yes\n" else ""
        onMigrateInterrupt coldLine e
      run = do
        r <- trySync (migrateStoreWith hooks path cfg dir) :: IO (Either SomeException (Either MigrateError MigrateOutcome))
        cleared <- readIORef clearedRef
        let coldLine = if cleared then "cold-journal-removed: yes\n" else ""
            render = if cleared then renderMigrateErrorAfterClear else renderMigrateError
        pure $ case r of
          Left ex -> (1, coldLine, line (renderUnexpectedFailure ex))
          Right (Left me) -> (1, coldLine, line (render me))
          Right (Right MigrateNotNeeded) -> (0, coldLine ++ line ("migrate-not-needed",
            "the store is at schema " ++ show sqliteSchemaVersion
              ++ " and every token has a credential row; no migration transaction ran"), "")
          Right (Right (Migrated rc)) ->
            let demo = demoCredentialIds cfg (mrFrozen rc)
                warn = if null demo then "" else renderDemoPinWarning demo ++ "\n"
            in (0, warn ++ renderReceipt rc ++ "receipt: " ++ mrReceipt rc ++ "\nmigrate-done\n", "")
  run `catch` onInt

-- | Offline unlock: refuse live stores; on an offline store
-- clear every token row's PIN retry counters and lock flags
-- while keeping objects, jobs, and credentials byte-identical
-- (the lockout repair when no live owner can serve
-- InitPIN/reinit). It works
-- under the exclusive lock, on the file that it checked; the
-- write itself is one idempotent transaction, so a failed run
-- simply reruns. The report names the path and the outcome
-- only.
storeUnlock :: Command
storeUnlock = Command
  { cName = ["store", "unlock"]
  , cWords = ""
  , cConfig = True
  , cOptions = [pathOption]
  , cAbout = "unlock the PINs after too many wrong ones"
  , cMore = ["Keeps the objects and the PINs. Stop every program that uses the token first."]
  , cRun = \args -> case (given "--path" args, given "--dir" args, given "--config" args) of
      (Just path, Nothing, Nothing) -> unlock path
      _ -> withStore storeUnlock args (\_ path _ -> unlock path)
  }

unlock :: FilePath -> IO Result
unlock path0 = resolveStoreSpelling path0 >>= \ePath -> case ePath of
  Left r -> refused "store-spelling" (renderSpellingRefusal r path0)
  Right path -> do
    exists <- fileExist path
    if exists then clear path else refused "store-missing" path
  where
    clear path = do
      r <- withOwnedStoreFile path $ \owned -> do
        same <- ownedDbMatches owned
        if same
          then unlockOwned owned >>= either (refused "unlock-failed" . renderUnlockFailure)
            (\() -> pure (0, "unlock: " ++ path ++ " locks cleared (offline)\n", ""))
          else refused "unlock-failed" ("store database replaced during unlock: " ++ path)
      case r of
        Right done -> pure done
        Left (StoreSecondWriter msg) -> refused "unlock-refused" ("store is live (" ++ msg ++ ")")
        Left err -> refused "unlock-refused" ("cannot confirm the store is offline: " ++ snd (renderStoreRefusal err))
    -- A fixed redacted line per failure: raw SQLite detail can
    -- quote row bytes, so only the failure kind renders (the
    -- migrate-unexpected redaction precedent).
    renderUnlockFailure :: StoreError -> String
    renderUnlockFailure (StoreNeedsMigration found target) =
      "schema " ++ show found ++ " needs haskoki-ctl store migrate to reach schema " ++ show target
    renderUnlockFailure (StoreCorrupt _) = "the store content is damaged or inconsistent: restore a backup"
    renderUnlockFailure (StoreFull _) = "the store cannot grow: free disk space and retry"
    renderUnlockFailure (StoreIO _) = "the store cannot be unlocked (I/O or SQLite failure): run store check before retrying"
    renderUnlockFailure _ = "the store cannot be unlocked: run store check before retrying"
