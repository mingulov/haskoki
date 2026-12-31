{- | Init-diagnostic path cases: rows, aliases, URIs, encodings, links.
-}
{-# LANGUAGE OverloadedStrings #-}
module InitDiagnostic.Paths
  ( caseSeatingRow
  , caseSQLiteRow
  , caseIdentityRow
  , caseMigrationRow
  , caseNoTracerNull
  , caseSuccessSilent
  , caseRollbackCloseDrainsRow
  , caseAliasSkipped
  , caseDistinctWrites
  , caseSymlinkSkipped
  , caseHardlinkSkipped
  , caseDotDotSkipped
  , caseUnprovenSkipped
  , caseMissingParentEmits
  , caseBindMountSkipped
  , caseDanglingSkipped
  , caseVariantSkipped
  , caseUriDecodedSkipped
  , caseUriPercentDecoded
  , caseUriDotDotSkipped
  , caseUriNulSkipped
  , caseUriUndecodableSkipped
  , caseUriDotSlashSkipped
  , caseMagicLinkSkipped
  , caseCasefoldSkipped
  , caseShadowDanglingSkipped
  , caseBindMountDanglingSkipped
  , caseSurrogatePathSkipped
  , caseEncodingNames
  , caseEncodingDropQuadrants
  , caseLatin1Drop
  , caseSpellingDrops
  , caseRawSurrogateLinkSkipped
  , caseFortyLinksResolve
  , caseFortyOneLinksDrop
  , caseRendererPins
  , caseTagAgreement
  , caseReasonShape
  , caseDocTags
  ) where

import Control.Exception (IOException, bracket, try)
import Control.Monad (when)
import Data.Char (isAlphaNum, isAscii, ord)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (isInfixOf, isPrefixOf, nub, sort)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.Maybe (listToMaybe)
import GHC.IO.Encoding (getFileSystemEncoding, textEncodingName)
import System.Info (os)
import GHC.Clock (getMonotonicTimeNSec)
import System.Directory
  ( canonicalizePath
  , createDirectory
  , doesDirectoryExist
  , doesFileExist
  , getCurrentDirectory
  , getTemporaryDirectory
  , listDirectory
  , removeDirectoryRecursive
  , removeFile
  )
import System.Environment (lookupEnv)
import System.IO (IOMode (..), hFileSize, withFile)
import System.Posix.Files (createLink, createSymbolicLink, readSymbolicLink)
import qualified System.Posix.Directory.ByteString as BDir
import System.Posix.IO (OpenFileFlags (..), OpenMode (..), closeFd, defaultFileFlags)
import qualified System.Posix.IO.ByteString as BIO
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Haskoki.FFI.Instance
  ( buildInstance
  , haskokiInstanceClose
  , newInstanceCell
  )
import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdStoreError (..)
  , haskokiStdClose
  , haskokiStdOpen
  , openStdInstanceWith
  , renderInitRefusal
  , stdAcquisition
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  , TraceCfg (..)
  , defaultConfig
  )
import Haskoki.Runtime.Storage (StoreError (..))
import Haskoki.Runtime.Storage.Preflight (renderStoreRefusal)
import Haskoki.Runtime.Trace
  ( DrainReport (..)
  , TraceEvent (..)
  , TraceStamp (..)
  , drainTracer
  , droppedTraces
  , newFileTracer
  , newTracer
  , isUtf8EncodingName
  , renderJSONL
  , shouldDropForEncoding
  , spellingDropsWith
  , tracerAliasesStoreWith
  )
import Haskoki.Session (AdmitDeny (..))
import Haskoki.Types (TokenId (..))
import InitDiagnostic.Fixtures

-- | Run a refused open with a collecting tracer: inject the store
-- failure, assert NULL, drain, and return the rows oldest-first.
refusedRows :: StdStoreError -> IO [String]
refusedRows refusal = do
  rows <- newIORef []
  tr <- newTracer 64 (\l -> modifyIORef' rows (BC8.unpack l :) >> pure (Right ())) False
  let sa = stdAcquisition
        { saTracer = Just tr
        , saOpenStore = \_ _ -> pure (Left refusal)
        }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "refused open is NULL" (isNull sp)
  _ <- drainTracer tr
  reverse <$> readIORef rows

-- | The row carries the exact field values (comma-terminated, so
-- @\"ckr\":5,@ cannot match a hypothetical @\"ckr\":50@) and the
-- exact full reason - never a tag prefix with arbitrary text after
-- it. Reasons are pinned literally here (the wiring level); the
-- renderer pins below hold the same literals (the mapping level).
assertCauseRow :: String -> String -> [String] -> IO ()
assertCauseRow tag reason [line] = do
  assertBool "names the entry" ("\"function\":\"C_Initialize\"," `isInfixOf` line)
  assertBool "rejected" ("\"disposition\":\"rejected\"," `isInfixOf` line)
  assertBool "keeps the code" ("\"ckr\":5," `isInfixOf` line)
  assertBool "sync mode" ("\"mode\":\"sync\"," `isInfixOf` line)
  assertBool ("exact reason for " ++ tag)
    (("\"reason\":\"" ++ tag ++ ": " ++ reason ++ "\",") `isInfixOf` line)
assertCauseRow tag _ other =
  assertFailure ("expected exactly one cause row for " ++ tag ++ ", got: " ++ show other)

caseSeatingRow :: IO ()
caseSeatingRow = do
  ls <- refusedRows (StdStoreSeating AdmitTokensFull)
  assertCauseRow "store-seating-refused"
    "the configured tokens do not fit (AdmitTokensFull)" ls

caseSQLiteRow :: IO ()
caseSQLiteRow = do
  ls <- refusedRows (StdStoreSQLite (StoreSecondWriter "store is in use (pid 1): /tmp/x"))
  assertCauseRow "store-live"
    "store is in use (pid 1): /tmp/x; stop the programs that use the store and retry" ls

caseIdentityRow :: IO ()
caseIdentityRow = do
  ls <- refusedRows (StdStoreIdentityRefusal "stored token 2 relabeled (ignored payload)")
  assertCauseRow "store-identity-refused"
    "stored token 2 relabeled (ignored payload)" ls

caseMigrationRow :: IO ()
caseMigrationRow = do
  ls <- refusedRows (StdStoreMigrationRequired [TokenId 1, TokenId 2])
  assertCauseRow "store-migration-required"
    "no PINs are stored for token 1, token 2: run haskoki-ctl store migrate" ls

caseNoTracerNull :: IO ()
caseNoTracerNull = do
  let sa = stdAcquisition
        { saTracer = Nothing
        , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
        }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "refused open is NULL" (isNull sp)

caseSuccessSilent :: IO ()
caseSuccessSilent = do
  rows <- newIORef []
  tr <- newTracer 64 (\l -> modifyIORef' rows (BC8.unpack l :) >> pure (Right ())) False
  let sa = stdAcquisition { saTracer = Just tr }
  sp <- openStdInstanceWith sa defaultConfig
  assertBool "open succeeds" (not (isNull sp))
  haskokiStdClose sp
  _ <- drainTracer tr
  ls <- reverse <$> readIORef rows
  mapM_ (\l -> assertBool ("no C_Initialize row, got: " ++ l)
    (not ("C_Initialize" `isInfixOf` l))) ls

-- | End-to-end delivery through the production close path (no
-- injected opener, no manual drain): a real instance over a
-- directory-as-store refuses the standard open with NULL, the trace
-- file does not exist yet, and after the rollback close it carries
-- the exact cause row.
caseRollbackCloseDrainsRow :: IO ()
caseRollbackCloseDrainsRow =
  bracket acquire release $ \(dir, tracePath) -> do
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just dir
              }
          , cfgTrace = TraceCfg True tracePath
          }
    inst <- buildInstance cfg
    cell <- newInstanceCell inst
    std <- haskokiStdOpen cell
    assertBool "refused std open is NULL" (isNull std)
    assertBool "no trace file before the rollback close" . not
      =<< doesFileExist tracePath
    haskokiInstanceClose cell
    content <- readFile tracePath
    -- The delivered file holds exactly one row with the exact
    -- fields and the exact full reason (a file-wide substring
    -- would also accept duplicate rows or the fields scattered
    -- across lines).
    assertCauseRow "store-unreadable"
      ("storage.path: not a regular file: " ++ dir)
      (lines content)
  where
    acquire = do
      base <- getTemporaryDirectory
      t <- getMonotonicTimeNSec
      let dir = base ++ "/haskoki-initdiag-" ++ show t
      createDirectory dir
      pure (dir, dir ++ "/trace.jsonl")
    release (dir, _) = do
      _ <- try (removeDirectoryRecursive dir) :: IO (Either IOException ())
      pure ()

-- | A file tracer aimed at the store file itself: the refusal row
-- is skipped (fail closed) - after the drain the store path still
-- does not exist and the drop is counted. Without the guard the
-- drain would create it with the row.
caseAliasSkipped :: IO ()
caseAliasSkipped =
  withAliasScratch $ \_dir store _trace -> do
    tr <- newFileTracer (TraceCfg True store)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist store
    assertBool "no trace file created at the store path" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | Control: a distinct trace file still receives the refusal row
-- (the guard must not mute everything).
caseDistinctWrites :: IO ()
caseDistinctWrites =
  withAliasScratch $ \_dir store trace -> do
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    content <- readFile trace
    assertBool "row names the entry" ("\"function\":\"C_Initialize\"," `isInfixOf` content)
    drops <- droppedTraces tr
    assertEqual "no drops" 0 drops

-- | A file tracer linked to the store file (symlink or
-- hardlink): the guard must catch the alias - after the
-- drain the target bytes are unchanged and the drop is counted.
caseAliasLinkSkipped :: (FilePath -> FilePath -> IO ()) -> IO ()
caseAliasLinkSkipped link =
  withAliasScratch $ \_dir store trace -> do
    BC8.writeFile store (BC8.replicate 64 's')
    link store trace
    prologue <- BC8.readFile trace
    assertEqual "link aims at the store" (BC8.replicate 64 's') prologue
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    bytes <- BC8.readFile store
    assertEqual "target bytes unchanged" 64 (BC8.length bytes)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A file tracer symlinked to the store file: the sink would
-- follow the link, so the guard must catch the resolved target -
-- after the drain the target bytes are unchanged and the drop is
-- counted.
caseSymlinkSkipped :: IO ()
caseSymlinkSkipped = caseAliasLinkSkipped createSymbolicLink

-- | A file tracer hardlinked to the store file: same inode under a
-- different name must still match - bytes unchanged, drop counted.
caseHardlinkSkipped :: IO ()
caseHardlinkSkipped = caseAliasLinkSkipped createLink

-- | A store path with a missing interior component resolves the way
-- the opener resolves it ("missing/.." drops): a trace destination
-- at the normalized location must match - bytes unchanged, drop
-- counted. (Characterization: both spellings skip; the URI twin
-- below pins that the second resolution does the work.)
caseDotDotSkipped :: IO ()
caseDotDotSkipped =
  withAliasScratch $ \dir store _trace -> do
    BC8.writeFile store (BC8.replicate 64 's')
    tr <- newFileTracer (TraceCfg True store)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just (dir ++ "/missing/../store.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    bytes <- BC8.readFile store
    assertEqual "target bytes unchanged" 64 (BC8.length bytes)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A store path the guard cannot resolve for non-absence reasons
-- (here ENOTDIR through a regular file) fails closed: no trace
-- file appears and the drop is counted.
caseUnprovenSkipped :: IO ()
caseUnprovenSkipped =
  withAliasScratch $ \_dir store trace -> do
    BC8.writeFile store (BC8.replicate 64 's')
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just (store ++ "/child.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist trace
    assertBool "no trace file created" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A store whose parent is missing (pure absence, no unproven
-- leg) keeps a distinct row: the missing files are evidence of
-- distinct destinations, not a reason to drop.
caseMissingParentEmits :: IO ()
caseMissingParentEmits =
  withAliasScratch $ \dir _store trace -> do
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just (dir ++ "/nodir/store.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    content <- readFile trace
    assertBool "row names the entry" ("\"function\":\"C_Initialize\"," `isInfixOf` content)
    drops <- droppedTraces tr
    assertEqual "no drops" 0 drops

-- | Bind-mounted alias: two names for one directory, journal absent
-- under both spellings. String resolution cannot see the shared
-- directory object, but the parent-identity leg matches - no
-- journal appears and the drop is counted. Needs
-- HASKOKI_ALIAS_BIND_SRC (an existing store file) and
-- HASKOKI_ALIAS_BIND_DST (the missing journal path through the
-- other mount); vacuous otherwise. Exercise under e.g.
-- `unshare -rm` with `mount --bind`.
caseBindMountSkipped :: IO ()
caseBindMountSkipped = do
  mSrc <- lookupEnv "HASKOKI_ALIAS_BIND_SRC"
  mDst <- lookupEnv "HASKOKI_ALIAS_BIND_DST"
  case (mSrc, mDst) of
    (Just store, Just journal) -> do
      tr <- newFileTracer (TraceCfg True journal)
      let cfg = defaultConfig
            { cfgStorage = (cfgStorage defaultConfig)
                { scKind = StorageSQLite
                , scPath = Just store
                }
            }
          sa = stdAcquisition
            { saTracer = Just tr
            , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
            }
      sp <- openStdInstanceWith sa cfg
      assertBool "refused open is NULL" (isNull sp)
      _ <- drainTracer tr
      exists <- doesFileExist journal
      assertBool "no journal created through the bind" (not exists)
      drops <- droppedTraces tr
      assertEqual "the skipped row is counted" 1 drops
    _ -> assertBool "bind-mount test needs HASKOKI_ALIAS_BIND_SRC/DST (not exercised)" True

-- | A trace path dangling through a symlink at a shadow: the sink
-- would follow the link and create the store's journal, so the
-- guard resolves the link first - nothing appears and the drop
-- is counted.
caseDanglingSkipped :: IO ()
caseDanglingSkipped =
  withAliasScratch $ \dir store _trace -> do
    let link = dir ++ "/link.jsonl"
        journal = store ++ "-journal"
    createSymbolicLink journal link
    tr <- newFileTracer (TraceCfg True link)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist journal
    assertBool "no journal created through the link" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A trace leaf differing only by case: casefolded filesystems
-- would alias it, so the guard matches case-insensitively (and
-- over-blocks on sensitive filesystems by design) - nothing
-- appears and the drop is counted.
caseVariantSkipped :: IO ()
caseVariantSkipped =
  withAliasScratch $ \dir store _trace -> do
    let upper = dir ++ "/STORE.SQLITE"
    tr <- newFileTracer (TraceCfg True upper)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist upper
    assertBool "no trace file created" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A @file:@ URI store guards the decoded spelling SQLite opens,
-- not just the literal: a trace at the decoded path must skip.
caseUriDecodedSkipped :: IO ()
caseUriDecodedSkipped =
  withAliasScratch $ \_dir store _trace -> do
    tr <- newFileTracer (TraceCfg True store)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("file:" ++ store)
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist store
    assertBool "no trace file created at the decoded path" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | Percent-escapes decode as UTF-8 bytes (what SQLite opens), not
-- per byte into Latin-1: `%C3%A9` must match a literal U+00E9 in the
-- trace path - nothing appears and the drop is counted.
caseUriPercentDecoded :: IO ()
caseUriPercentDecoded =
  withAliasScratch $ \dir _store _trace -> do
    let trace = dir ++ "/café.sqlite"
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("file:" ++ dir ++ "/caf%C3%A9.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist trace
    assertBool "no trace file created" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A decoded escape introducing dot-dot components normalizes the
-- way the opener normalizes: the guard compares the normalized
-- spelling, not the raw decoded text. Uses %2E%2E (not plain
-- ..) so decoding introduces the component - plain .. would
-- already normalize in the first resolution.
caseUriDotDotSkipped :: IO ()
caseUriDotDotSkipped =
  withAliasScratch $ \dir store _trace -> do
    tr <- newFileTracer (TraceCfg True store)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("file:" ++ dir ++ "/missing/%2E%2E/store.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist store
    assertBool "no trace file created at the normalized path" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A NUL escape in a URI store drops: SQLite truncates at NUL
-- while pure string processing would keep the suffix, so no
-- decoded spelling is trustworthy - the existing target (what
-- SQLite opens) keeps its bytes and the drop is counted.
caseUriNulSkipped :: IO ()
caseUriNulSkipped =
  withAliasScratch $ \dir _store _trace -> do
    let target = dir ++ "/x"
    BC8.writeFile target (BC8.replicate 64 's')
    tr <- newFileTracer (TraceCfg True target)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("file:" ++ dir ++ "/x%00")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    bytes <- BC8.readFile target
    assertEqual "target bytes unchanged" 64 (BC8.length bytes)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | An undecodable file: URI (SQLite keeps a bare % literally)
-- fails closed: the guard cannot place the effective file, so
-- the row is skipped and counted instead of risking the
-- literal-kept location.
caseUriUndecodableSkipped :: IO ()
caseUriUndecodableSkipped =
  withAliasScratch $ \_dir store _trace -> do
    let kept = store ++ "-kept%ger"
    tr <- newFileTracer (TraceCfg True kept)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("file:" ++ kept)
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist kept
    assertBool "no trace file created at the kept-literal path" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A @./file:@ spelling has no URI prefix until resolution drops
-- the dot: the guard tests the RESOLVED spelling (what SQLite
-- receives), so the decoded location matches - nothing appears
-- and the drop is counted. (Unique names in the runner's
-- directory, removed afterwards either way.)
caseUriDotSlashSkipped :: IO ()
caseUriDotSlashSkipped = do
  cwd <- getCurrentDirectory
  t <- getMonotonicTimeNSec
  let name = "y1-" ++ show t ++ "-store"
      trace = cwd ++ "/" ++ name
      cleanup = do
        _ <- try (removeFile trace) :: IO (Either IOException ())
        pure ()
  bracket (pure ()) (const cleanup) $ \_ -> do
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just ("./file:" ++ name)
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist trace
    assertBool "no trace file created at the decoded path" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A procfs descriptor link keeps the store inode reachable after
-- its name is gone: the identity leg reads the ORIGINAL trace
-- path (which follows the magic link), not the resolved text
-- (which stats missing). The survivor hardlink's bytes stay
-- put and the drop is counted. Linux-only; vacuous elsewhere.
caseMagicLinkSkipped :: IO ()
caseMagicLinkSkipped = do
  hasProc <- doesDirectoryExist "/proc/self/fd"
  if not hasProc
    then assertBool "no /proc/self/fd (not exercised)" True
    else withAliasScratch $ \dir store _trace -> do
      let survivor = store ++ ".live"
      BC8.writeFile store (BC8.replicate 64 's')
      createLink store survivor
      cDir <- canonicalizePath dir
      withFile store ReadMode $ \_h -> do
        removeFile store
        mLink <- findProcFd (cDir ++ "/store.sqlite")
        case mLink of
          Nothing -> assertFailure "test setup lost the descriptor link"
          Just link -> do
            tr <- newFileTracer (TraceCfg True link)
            let cfg = defaultConfig
                  { cfgStorage = (cfgStorage defaultConfig)
                      { scKind = StorageSQLite
                      , scPath = Just survivor
                      }
                  }
                sa = stdAcquisition
                  { saTracer = Just tr
                  , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
                  }
            sp <- openStdInstanceWith sa cfg
            assertBool "refused open is NULL" (isNull sp)
            _ <- drainTracer tr
            bytes <- BC8.readFile survivor
            assertEqual "survivor bytes unchanged" 64 (BC8.length bytes)
            drops <- droppedTraces tr
            assertEqual "the skipped row is counted" 1 drops
  where
    findProcFd want = do
      fds <- listDirectory "/proc/self/fd"
      found <- mapM (tryReadlink want) fds
      pure (listToMaybe ["/proc/self/fd/" ++ fd | (fd, True) <- zip fds found])
    tryReadlink want fd = do
      r <- try (readSymbolicLink ("/proc/self/fd/" ++ fd)) :: IO (Either IOException FilePath)
      pure $ case r of
        Right dest -> want `isPrefixOf` dest
        Left _ -> False

-- | Casefold twins (U+00DF vs SS) match on the leaf leg: nothing
-- appears and the drop is counted. (On a case-sensitive
-- filesystem this over-blocks by design.)
caseCasefoldSkipped :: IO ()
caseCasefoldSkipped =
  withAliasScratch $ \dir _store _trace -> do
    let trace = dir ++ "/STRASSE.SQLITE"
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just (dir ++ "/straße.sqlite")
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist trace
    assertBool "no trace file created" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | A trace destination naming a dangling sidecar link's missing
-- target through a differently-resolved spelling (here a
-- case variant; the bind-mount shape is the env-gated twin
-- below): the full-identity legs cannot see the alias, so the
-- guard resolves sidecar links and the parent-identity leg
-- matches the target - nothing appears and the drop is counted.
-- (On a case-sensitive filesystem this over-blocks by design,
-- like 'caseVariantSkipped': the variant would be a distinct
-- file, but on a folding filesystem it IS the target.)
caseShadowDanglingSkipped :: IO ()
caseShadowDanglingSkipped =
  withAliasScratch $ \dir store _trace -> do
    let wal = store ++ "-wal"
        ghost = dir ++ "/GHOST.JSONL"
    createSymbolicLink (dir ++ "/ghost.jsonl") wal
    tr <- newFileTracer (TraceCfg True ghost)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist ghost
    assertBool "no trace file created at the variant spelling" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | The dangling-target shape through a bind mount: the trace names the
-- dangling target through the other mount, so only the
-- parent-identity leg (on the resolved sidecar target) can match.
-- Needs HASKOKI_ALIAS_BIND_DANGLING_STORE (a store whose -wal is
-- a dangling symlink to the ghost) and
-- HASKOKI_ALIAS_BIND_DANGLING_GHOST (the ghost through the other
-- mount); vacuous otherwise. Exercise under e.g. `unshare -rm`
-- with `mount --bind`.
caseBindMountDanglingSkipped :: IO ()
caseBindMountDanglingSkipped = do
  mStore <- lookupEnv "HASKOKI_ALIAS_BIND_DANGLING_STORE"
  mGhost <- lookupEnv "HASKOKI_ALIAS_BIND_DANGLING_GHOST"
  case (mStore, mGhost) of
    (Just store, Just ghost) -> do
      tr <- newFileTracer (TraceCfg True ghost)
      let cfg = defaultConfig
            { cfgStorage = (cfgStorage defaultConfig)
                { scKind = StorageSQLite
                , scPath = Just store
                }
            }
          sa = stdAcquisition
            { saTracer = Just tr
            , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
            }
      sp <- openStdInstanceWith sa cfg
      assertBool "refused open is NULL" (isNull sp)
      _ <- drainTracer tr
      exists <- doesFileExist ghost
      assertBool "no ghost created through either mount" (not exists)
      drops <- droppedTraces tr
      assertEqual "the skipped row is counted" 1 drops
    _ -> assertBool "bind-mount dangling test needs HASKOKI_ALIAS_BIND_DANGLING_STORE/GHOST (not exercised)" True

-- | A store under an undecodable directory name, spelled with
-- surrogate escapes (as argv/readdir produce): POSIX lookups
-- round-trip them to the true bytes while the SQLite opener's
-- Text round-trip replaces them, so the guard cannot compare
-- what SQLite opens - the row drops, the true bytes stay put,
-- and nothing appears at the mangled spelling.
caseSurrogatePathSkipped :: IO ()
caseSurrogatePathSkipped =
  withAliasScratch $ \dir _store _trace -> do
    let rawSub = BC8.pack (dir ++ "/d") <> BS.singleton 0xFF
        mangledSub = dir ++ "/d\xFFFD"
        rawStore = rawSub <> BC8.pack "/store.sqlite"
        storeArg = dir ++ "/d\xDCFF/store.sqlite"
        traceArg = mangledSub ++ "/trace.jsonl"
    BDir.createDirectory rawSub 0o700
    createDirectory mangledSub
    bracket (BIO.openFd rawStore WriteOnly defaultFileFlags { creat = Just 0o600 })
      closeFd
      (\fd -> BIO.fdWrite fd (BC8.replicate 64 's') >> pure ())
    tr <- newFileTracer (TraceCfg True traceArg)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just storeArg
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    size <- withFile storeArg ReadMode hFileSize
    assertEqual "true store bytes unchanged" 64 size
    exists <- doesFileExist traceArg
    assertBool "nothing created at the mangled spelling" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | Filesystem-encoding names classify UTF-8 (verified names:
-- utf8/latin1/char8/ASCII probed live; matching is
-- case-insensitive over alphanumerics).
caseEncodingNames :: IO ()
caseEncodingNames = do
  assertBool "UTF-8 counts" (isUtf8EncodingName "UTF-8")
  assertBool "utf8 counts" (isUtf8EncodingName "utf8")
  assertBool "latin1 does not" (not (isUtf8EncodingName "ISO-8859-1"))
  assertBool "ASCII does not" (not (isUtf8EncodingName "ASCII"))

-- | The drop quadrants: ASCII-only spellings never drop (they
-- encode identically on ASCII-compatible filesystem encodings);
-- non-ASCII spellings drop exactly when the filesystem encoding
-- is not UTF-8.
caseEncodingDropQuadrants :: IO ()
caseEncodingDropQuadrants = do
  assertBool "ascii+utf8 proceeds" (not (shouldDropForEncoding True "/a" "/b"))
  assertBool "ascii+latin1 proceeds" (not (shouldDropForEncoding False "/a" "/b"))
  assertBool "non-ascii+utf8 proceeds" (not (shouldDropForEncoding True "/caf\xe9" "/b"))
  assertBool "non-ascii trace+latin1 drops" (shouldDropForEncoding False "/b" "/caf\xe9/x")
  assertBool "non-ascii store+latin1 drops" (shouldDropForEncoding False "/caf\xe9" "/b")

-- | The guard with a simulated non-UTF-8 filesystem drops
-- non-ASCII spellings (direct-sqlite would open different
-- bytes), and proceeds when UTF-8 is simulated: the probe is
-- injected because it reads process-global state. Uses real
-- UTF-8-byte files under the ambient encoding.
caseLatin1Drop :: IO ()
caseLatin1Drop =
  withAliasScratch $ \dir _store _trace -> do
    let rawSub = BC8.pack (dir ++ "/d") <> BS.pack [0xC3, 0xA9]
        storeBytes = rawSub <> BC8.pack "/store.sqlite"
        storeArg = dir ++ "/d\xe9/store.sqlite"
        traceArg = dir ++ "/d\xe9/trace.jsonl"
    BDir.createDirectory rawSub 0o700
    bracket (BIO.openFd storeBytes WriteOnly defaultFileFlags { creat = Just 0o600 })
      closeFd
      (\fd -> BIO.fdWrite fd (BC8.replicate 64 's') >> pure ())
    tr <- newFileTracer (TraceCfg True traceArg)
    dropIt <- tracerAliasesStoreWith (pure False) tr storeArg
    assertBool "simulated latin1 drops" dropIt
    enc <- getFileSystemEncoding
    if isUtf8EncodingName (textEncodingName enc)
      then do
        keepIt <- tracerAliasesStoreWith (pure True) tr storeArg
        assertBool "simulated UTF-8 proceeds" (not keepIt)
      else assertBool "proceed control needs a UTF-8 filesystem (not exercised)" True

-- | Pre-resolve spelling drops: surrogates always drop (either
-- probe); non-ASCII drops exactly without UTF-8; ASCII proceeds
-- under both probes.
caseSpellingDrops :: IO ()
caseSpellingDrops = do
  surrogateUtf8 <- spellingDropsWith (pure True) "/d\xDCFF/x"
  assertBool "surrogate drops under UTF-8" surrogateUtf8
  surrogateLatin <- spellingDropsWith (pure False) "/d\xDCFF/x"
  assertBool "surrogate drops under latin1" surrogateLatin
  uniUtf8 <- spellingDropsWith (pure True) "/caf\xe9/x"
  assertBool "non-ASCII proceeds under UTF-8" (not uniUtf8)
  uniLatin <- spellingDropsWith (pure False) "/caf\xe9/x"
  assertBool "non-ASCII drops under latin1" uniLatin
  asciiLatin <- spellingDropsWith (pure False) "/plain/x"
  assertBool "ASCII proceeds under latin1" (not asciiLatin)

-- | A surrogate spelling resolving through a symlink to clean
-- ASCII: the guard would only see the resolved spelling, so the
-- caller checks the raw spelling first - the row drops and
-- nothing is created.
caseRawSurrogateLinkSkipped :: IO ()
caseRawSurrogateLinkSkipped =
  withAliasScratch $ \dir store trace -> do
    let rawSub = BC8.pack (dir ++ "/d") <> BS.singleton 0xFF
        storeArg = dir ++ "/d\xDCFF/link.sqlite"
    BDir.createDirectory rawSub 0o700
    createSymbolicLink store storeArg
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just storeArg
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    exists <- doesFileExist trace
    assertBool "no trace file created" (not exists)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | Forty final-component symlinks resolve (Linux allows 40
-- traversals): a trace destination through such a chain emits
-- instead of dropping. Content presence is Linux-gated (other
-- kernels refuse the open past 32); the guard verdict (no drop)
-- holds everywhere. The scratch is canonicalized so a symlinked
-- TMPDIR cannot add a traversal.
caseFortyLinksResolve :: IO ()
caseFortyLinksResolve =
  withAliasScratch $ \dir0 _store0 _trace -> do
    dir <- canonicalizePath dir0
    let store = dir ++ "/store.sqlite"
    end <- buildLinkChain dir 40
    let trace = dir ++ "/chain-l0"
    BC8.writeFile end (BC8.replicate 64 't')
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    rep <- drainTracer tr
    drops <- droppedTraces tr
    assertEqual "forty links do not drop" 0 drops
    when (os == "linux") $ do
      assertBool "row written through forty links" (drWritten rep >= 1)
      bytes <- BC8.readFile end
      assertBool "target grew" (BC8.length bytes > 64)

-- | Forty-one links exceed every supported kernel: the guard
-- drops without opening, the target keeps its bytes, and the
-- drop is counted - on every platform.
caseFortyOneLinksDrop :: IO ()
caseFortyOneLinksDrop =
  withAliasScratch $ \dir0 _store0 _trace -> do
    dir <- canonicalizePath dir0
    let store = dir ++ "/store.sqlite"
    end <- buildLinkChain dir 41
    let trace = dir ++ "/chain-l0"
    BC8.writeFile end (BC8.replicate 64 't')
    tr <- newFileTracer (TraceCfg True trace)
    let cfg = defaultConfig
          { cfgStorage = (cfgStorage defaultConfig)
              { scKind = StorageSQLite
              , scPath = Just store
              }
          }
        sa = stdAcquisition
          { saTracer = Just tr
          , saOpenStore = \_ _ -> pure (Left (StdStoreSeating AdmitTokensFull))
          }
    sp <- openStdInstanceWith sa cfg
    assertBool "refused open is NULL" (isNull sp)
    _ <- drainTracer tr
    bytes <- BC8.readFile end
    assertEqual "target bytes unchanged" 64 (BC8.length bytes)
    drops <- droppedTraces tr
    assertEqual "the skipped row is counted" 1 drops

-- | Build a chain of N final-component symlinks, l0 -> l1 -> ...
-- -> l(N-1) -> end, and return the end path. Resolving l0
-- traverses exactly N links.
buildLinkChain :: FilePath -> Int -> IO FilePath
buildLinkChain dir n = do
  let end = dir ++ "/chain-end"
      link i = dir ++ "/chain-l" ++ show i
  mapM_ (\i -> createSymbolicLink (if i + 1 >= n then end else link (i + 1)) (link i)) [0 .. n - 1]
  pure end

-- ---------------------------------------------------------------------------
-- Renderer pins: the exact (tag, remedy) contract per constructor.
-- ---------------------------------------------------------------------------

allDenials :: [AdmitDeny]
allDenials =
  [ AdmitTokenAbsent, AdmitSessionsFull, AdmitReadOnlyWhileSO
  , AdmitObjectsFull, AdmitTokensFull, AdmitReadOnly
  , AdmitLoginRequired
  ]

-- | Every 'StoreError' constructor.
storeBattery :: [StoreError]
storeBattery =
  [ StoreIO "boom"
  , StoreSecondWriter "store is in use (pid 1): /tmp/x"
  , StoreSchemaVersion 3 "9"
  , StoreQuarantined (TokenId 1) "prior failure"
  , StoreUnknownAttribute "new\1040\nname"
  , StoreCorrupt "bad row"
  , StoreLimit "too big"
  , StoreFull "no space"
  , StoreRevisionConflict "tx 5 vs 7"
  , StoreNeedsMigration 1 3
  , StoreJournalPresent "/tmp/x-wal"
  , StoreJournalCold "/tmp/x-wal"
  , StoreForeignSidecar "/tmp/x-wal"
  ]

caseRendererPins :: IO ()
caseRendererPins = do
  pin StdStoreNoPath "store-no-path" "storage.kind = \"sqlite\" needs storage.path, the file of the store"
  pin StdStoreCommit "store-commit-failed"
    "the new tokens cannot be written: check the disk space and run haskoki-ctl store check"
  pin (StdStoreIdentityRefusal "why") "store-identity-refused" "why"
  pin (StdStoreMigrationRequired [TokenId 7]) "store-migration-required"
    "no PINs are stored for token 7: run haskoki-ctl store migrate"
  pin (StdStoreReload AdmitObjectsFull) "store-reload-refused"
    "the store has more objects than limits.objects allows"
  where pin err tag why = assertEqual tag (tag, why) (renderInitRefusal err)

caseTagAgreement :: IO ()
caseTagAgreement =
  mapM_ (\e -> assertEqual (show e) (renderStoreRefusal e) (renderInitRefusal (StdStoreSQLite e)))
    storeBattery

caseReasonShape :: IO ()
caseReasonShape = do
  let reasons =
        [ snd (renderInitRefusal r)
        | r <- StdStoreNoPath : StdStoreCommit
            : StdStoreIdentityRefusal "x" : StdStoreMigrationRequired [TokenId 1]
            : map StdStoreSeating allDenials ++ map StdStoreReload allDenials
            ++ map StdStoreSQLite storeBattery
        ]
      tags = map (fst . renderInitRefusal)
        [ StdStoreNoPath, StdStoreCommit
        , StdStoreIdentityRefusal "x", StdStoreMigrationRequired [TokenId 1]
        , StdStoreSeating AdmitTokensFull, StdStoreReload AdmitTokensFull
        ] ++ map (fst . renderInitRefusal . StdStoreSQLite) storeBattery
  mapM_ (\t -> assertBool ("tag charset: " ++ t) (all (\c -> isAlphaNum c || c == '-') t)) tags
  mapM_ (\r -> assertBool ("single line: " ++ r) (not ('\n' `elem` r || '\r' `elem` r))) reasons
  -- ASCII-only reasons: they are also shown in a terminal of any locale.
  mapM_ (\r -> assertBool ("ascii only: " ++ r) (all isAscii r)) reasons
  mapM_ (\r -> assertBool ("clean bytes: " ++ take 48 r)
    (all (\c -> ord c >= 0x20) (BC8.unpack (renderJSONL stamp 0 (causeRow r))))) reasons
  where
    stamp = TraceStamp "2026-12-24T10:20:30.123Z" 1
    -- Mirrors the emission-site construction with each remedy in
    -- the reason field (tags are pinned ASCII separately, so the
    -- remedy is the only byte-varying input under test).
    causeRow reason = TraceEvent
      { teFunction = "C_Initialize"
      , teMode = "sync"
      , teJob = Nothing
      , teCkr = 5
      , teDisposition = "rejected"
      , teReason = reason
      , teSlot = Nothing
      , teRuleOrigin = Nothing
      , teRuleKind = Nothing
      , teRuleSelector = Nothing
      , teRuleOrdinal = Nothing
      , teRuleIndex = Nothing
      , teRuleRevision = Nothing
      , teRuleEntryRevision = Nothing
      }

-- ---------------------------------------------------------------------------
-- The tags of the table in docs/operations-notes.md
-- ---------------------------------------------------------------------------

caseDocTags :: IO ()
caseDocTags = do
  doc <- lines <$> readFile "docs/operations-notes.md"
  let table = takeWhile ("|" `isPrefixOf`) (dropWhile (/= "| Tag | Meaning |") doc)
      tags = [takeWhile (/= '`') rest | '|' : ' ' : '`' : rest <- table]
      sqlite = map (fst . renderStoreRefusal) storeBattery
      open = map (fst . renderInitRefusal)
        [ StdStoreSeating AdmitTokensFull, StdStoreNoPath, StdStoreReload AdmitTokensFull, StdStoreCommit
        , StdStoreIdentityRefusal "x", StdStoreMigrationRequired [TokenId 1]
        , StdStoreDemoPinsRefused [TokenId 1] ]
      other = ["config-invalid", "crypto-failed", "start-failed", "store-missing"]
  assertEqual "one row for each tag" (nub (sort (sqlite ++ open ++ other))) (sort tags)
