{- | The store behind an instance: opening it with the configured tokens,
the PINs that it serves, and its write protection. -}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.FFI.Standard.Store
  ( ServingCredential (..)
  , StdStore (..)
  , StdStoreError (..)
  , closeStdStore
  , homeServing
  , homeTokenId
  , homeTokenLabel
  , newServingView
  , openStdStore
  , openStdStoreWith
  , protectStore
  , protectedTokens
  , provisionedSoPin
  , provisionedUserPin
  , renderCryptoFailure
  , renderInitRefusal
  , scBlank
  , seatedIdentities
  , servingFor
  , tokenIdForSlot
  ) where

import Control.Exception
  ( SomeException
  , finally
  , mask_
  , onException
  , try
  , uninterruptibleMask_
  )
import Control.Concurrent (MVar, forkIO, forkIOWithUnmask, newEmptyMVar, putMVar, takeMVar)
import System.Timeout (timeout)
import System.IO (hFlush, hPutStrLn, stderr)
import Control.Monad (unless, void, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Control.Monad.IO.Class (liftIO)
import Control.Monad.Trans.Except (ExceptT (..), except, runExceptT, throwE, withExceptT)
import Data.Bifunctor (bimap)
import Data.Either (isLeft)
import Data.List (find, intercalate)
import Data.IORef (IORef, newIORef)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (mapMaybe)

import Haskoki.Engine.Backend
  ( BackendError (..)
  )
import Haskoki.Runtime.Catalog (catalogCredential, desiredTokens, effectiveCatalog, homeCatalogEntry, identityCatalog, isDemoCredential, renderDemoPinWarning)
import Haskoki.Model
  ( Model (..)
  , tokenProtected
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  )
import Haskoki.Runtime.Lifecycle
  ( Env
  , applyOpenLimitOverrides
  , envTracer
  , restoreStoreState
  , seatToken
  , snapshotModel
  , withHeldModel
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , JobRecord (..)
  , ObjectPut (..)
  , ObjectRecord (orToken)
  , ReconcilePlan (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , raiseCounters
  , TokenRecord (..)
  , defaultLimits
  , emptyDelta
  , noFaults
  , reconcileIdentities
  , renderIdentityRefusal
  , tokensWithoutCredentials
  )
import Haskoki.Runtime.Storage.Preflight (renderDemoPinRefusal, renderStoreRefusal, tooManyObjects)
import Haskoki.Runtime.Storage.SQLite (openSQLiteStoreWith)
import Haskoki.Session
  ( AdmitDeny (..)
  )
import Haskoki.Types
  ( SlotId (..)
  , TokenId (..)
  , redactShown
  )

-- ---------------------------------------------------------------------------
-- Provisioning constants
-- ---------------------------------------------------------------------------

-- | Home token id in the process store (the detached-path
-- convention; store files are single-provider).
homeTokenId :: TokenId
homeTokenId = TokenId 1

-- | Provisioned token label. The model carries no label (token
-- metadata lives outside 'TokenAuth'), so the C token-info record
-- and fresh-store token rows both use exactly this string.
homeTokenLabel :: String
homeTokenLabel = let (label, _, _) = homeCatalogEntry in label

-- | Provisioned user PIN. The home token's INITIAL user PIN,
-- served until the token is provisioned in-band ('C_InitPIN'
-- or 'C_SetPIN' persist a durable credential that wins from
-- then on); every process seeding this token from configuration
-- agrees on it.
provisionedUserPin :: ByteString
provisionedUserPin = let (_, _, pin) = homeCatalogEntry in BC8.pack pin

-- | Provisioned security-officer PIN. The home token's INITIAL
-- SO PIN, served until in-band provisioning ('C_InitToken' or
-- 'C_SetPIN') persists a durable credential.
provisionedSoPin :: ByteString
provisionedSoPin = let (_, pin, _) = homeCatalogEntry in BC8.pack pin

-- | The legacy positional store identity for a catalog slot:
-- slot @i@ owns @TokenId (i+1)@, so slot 0 keeps 'homeTokenId'
-- and every slot is unique by construction. Configs without
-- pinned @token_ids@ read through this mapping
-- ('Haskoki.Runtime.Catalog.identityCatalog'); pinned configs
-- override it per entry, and the reconciled instance layout
-- ('stdTokenIds') is what the publish path resolves.
tokenIdForSlot :: SlotId -> TokenId
tokenIdForSlot (SlotId n) = TokenId (n + 1)

-- | One slot's LIVE serving credential: the effective label
-- plus the effective PINs. On a SQLite store the durable
-- credential row is the only authority (a stored token without
-- one serves no login); memory mode seeds from the catalog. Every
-- granted provisioning call rewrites exactly its slot's entry
-- after its commit lands, so the view tracks durable truth
-- under the single-writer invariant (the store admits one
-- owner, and every credential write in this process rides the
-- gate-held publish that updates this view next).
data ServingCredential = ServingCredential
  { scLabel :: !String
  , scSoPin :: !ByteString
  , scUserPin :: !(Maybe ByteString)
  } deriving (Eq)

-- | A token that C_InitToken has not made ready yet: it has no label.
scBlank :: ServingCredential -> Bool
scBlank = null . scLabel

-- | 'Show' redacts both PINs (kind and length only); the label
-- renders normally. Explicit inspection reads the exported
-- fields (never 'Show').
instance Show ServingCredential where
  show s = "ServingCredential {scLabel = " ++ show (scLabel s)
    ++ ", scSoPin = " ++ redactShown "pin" (BS.length (scSoPin s))
    ++ ", scUserPin = " ++ showPin (scUserPin s) ++ "}"
    where
      showPin Nothing = "Nothing"
      showPin (Just bs) = "Just " ++ redactShown "pin" (BS.length bs)

-- | The home serving credential: the home catalog entry with
-- both PINs set. The fallback for slots without serving data
-- (manually seated test instances) and for the moot verdict
-- behind an unknown session (the plan refuses those anyway).
homeServing :: ServingCredential
homeServing =
  let (label, so, user) = homeCatalogEntry
  in ServingCredential label (BC8.pack so) (Just (BC8.pack user))

-- | Look up a slot's serving credential, falling back to
-- 'homeServing' for instances without serving data.
servingFor :: Map SlotId ServingCredential -> SlotId -> ServingCredential
servingFor serving slot = Map.findWithDefault homeServing slot serving

-- ---------------------------------------------------------------------------
-- Instance
-- ---------------------------------------------------------------------------

-- | The open process store behind a SQLite-backed instance:
-- the store, the home token the detached context borrows, and
-- the reconciled slot-to-identity layout (durable slots for
-- restored tokens plus seed slots for new ones). The object
-- projection resolves serving slots through this map, so a
-- token moved by the explicit slot-move operation keeps its
-- objects under its durable identity instead of the slot's
-- legacy positional id.
data StdStore = StdStore
  { stdStore :: !Store
  , stdToken :: !TokenId
  , stdTokenIds :: !(Map SlotId TokenId)
  }

-- | The serving view of the store: no write for a write-protected
-- token goes through, whichever path asks. The planners refuse
-- first with their own code; this also covers what has no caller to
-- answer to (the close-time counters, the end state of a joined job).
-- What names no token is refused when every token is protected.
protectStore :: Env -> StdStore -> StdStore
protectStore env ss = ss { stdStore = store
  { storeCommit = \delta -> orRefuse NotCommitted (touched delta) (storeCommit store delta)
  , storeResetToken = \tid gen rec ->
      orRefuse NotCommitted [tid] (storeResetToken store tid gen rec)
  , storeReserveJobId = orRefuse Left [] (storeReserveJobId store)
  } }
  where
    store = stdStore ss
    orRefuse :: (StoreError -> a) -> [TokenId] -> IO a -> IO a
    orRefuse refuse tids write = do
      m <- snapshotModel env
      let protected = protectedTokens (stdTokenIds ss) m
      if any (`elem` protected) tids || all (`elem` protected) (Map.elems (stdTokenIds ss))
        then pure (refuse (StoreIO "the token is write-protected"))
        else write
    touched d = map trId (sdPutTokens d) ++ sdDropTokens d
      ++ map (orToken . opRecord) (sdPutObjects d) ++ map jrToken (sdPutJobs d)
      ++ map crToken (sdPutCredentials d) ++ sdDropCredentials d

-- | The tokens that are write-protected right now.
protectedTokens :: Map SlotId TokenId -> Model -> [TokenId]
protectedTokens ids m = [tid | (slot, tid) <- Map.toList ids, tokenProtected m slot]

-- | The instance's slot-to-identity layout: the reconciled store
-- layout where a store is open (restored slots plus seeds), else
-- the configured identity catalog, so pinned @token_ids@ hold for
-- memory instances too (never a positional guess for a pinned
-- slot).
seatedIdentities :: Maybe StdStore -> Config -> Map SlotId TokenId
seatedIdentities mStore cfg = case mStore of
  Just ss -> stdTokenIds ss
  Nothing -> Map.map fst (identityCatalog cfg)

-- | Seed the live serving-credential view. Without a store
-- (memory mode) every catalog slot serves its catalog label and
-- PINs. With a store the token's row has the label, and the durable
-- credential row is the only authority for the PINs: a token's row serves both halves, and a token with
-- no row (a legacy store the open should have refused) is
-- returned as unbacked, so the instance starts with it dirty and
-- authentication against it fails closed instead of falling back
-- to the catalog PINs. A credential load failure fails the whole
-- open loudly, exactly like the detached refusal above: serving
-- must never start on an unknown credential.
newServingView
  :: Maybe StdStore -> Config
  -> IO (IORef (Map SlotId ServingCredential), [SlotId])
newServingView mStore cfg = do
  eRows <- case mStore of
    Nothing -> pure (Right ([], []))
    Just ss -> do
      eTokens <- storeLoadTokens (stdStore ss)
      eCreds <- storeLoadCredentials (stdStore ss)
      pure ((,) <$> (map fst <$> eTokens) <*> eCreds)
  case eRows of
    Left err -> ioError (userError ("standard credential view: " ++ show err))
    Right (tokens, creds) -> do
      ref <- newIORef (Map.fromList
        [ (slot, entry slot triple)
        | (slot, triple) <- Map.toAscList (effectiveCatalog cfg)
        ])
      pure (ref, unbacked)
      where
        ids = case mStore of
          Nothing -> Map.empty
          Just ss -> stdTokenIds ss
        tokenOf slot = Map.findWithDefault (tokenIdForSlot slot) slot ids
        rowOf slot = find ((== tokenOf slot) . crToken) creds
        labelOf slot configured = maybe configured trLabel
          (find ((== tokenOf slot) . trId) tokens)
        entry slot (configured, so, user) = let label = labelOf slot configured in case (mStore, rowOf slot) of
          (_, Just c) -> ServingCredential label (crSoPin c) (crUserPin c)
          (Nothing, Nothing) ->
            ServingCredential label (BC8.pack so)
              (if null label then Nothing else Just (BC8.pack user))
          -- Store-backed and no row: the entry keeps the label only
          -- and is never read for authentication (the slot starts
          -- dirty and its re-sync refuses).
          (Just _, Nothing) -> ServingCredential label BS.empty Nothing
        unbacked = case mStore of
          Nothing -> []
          Just _ ->
            [ slot | slot <- Map.keys (effectiveCatalog cfg)
            , Nothing <- [rowOf slot] ]

-- | Seat every catalog slot in index order. The first refusal
-- (past the seating bound) fails the whole open loudly - catalogs
-- are never truncated silently.
seatAll :: Env -> [SlotId] -> IO (Either AdmitDeny ())
seatAll env = runExceptT . mapM_ (ExceptT . seatToken env)

-- | Resolve the process store from the configuration: memory stays
-- transient (seat every catalog slot); SQLite opens the store
-- file, reloads token state, reconciles the configured catalog
-- against the durable token identities
-- ('Haskoki.Runtime.Storage.reconcileIdentities'), and seats
-- plus commits each seed the reconciler accepts. The config
-- arrives resolved (the open resolves once, up front); an
-- unopenable store, a refused seating, or a refused
-- reconciliation fails the whole open loudly. Pre-seed refusals
-- of a rollback-journal store that perform no recovery writes
-- leave the database bytes unchanged; completed rollback replays
-- first, and past the seed an unknown commit outcome can leave
-- durable rows, while WAL header switches and fresh schema
-- initialization write before later refusals are decided (full
-- accounting on 'openStdStoreWith').
--
-- The store-open failure is TYPED (settling the untyped edge):
-- every consumer maps failures to NULL uniformly, and the
-- typed cases keep any future dispatch honest instead of matching
-- on message strings. The C initialization path still reports every
-- store-open failure generically (NULL, hence CKR_GENERAL_ERROR),
-- and since R-09c it also best-effort emits one JSONL cause row
-- through the acquisition tracer ('renderInitRefusal'); the rollback
-- close drains once, and disabled tracing, overflow, or sink failure
-- loses the row. Haskell callers receive the typed refusal itself
-- through 'openStdStore'.
data StdStoreError
  = StdStoreSeating !AdmitDeny
  | StdStoreNoPath
  | StdStoreSQLite !StoreError
  | StdStoreReload !AdmitDeny
  | StdStoreCommit
  | StdStoreIdentityRefusal !String
  -- | Stored tokens with no durable credential row in a schema-3
  -- store. Lists every such token, ascending; the refusal returns
  -- before the seed commit and never invents a credential from the
  -- catalog PINs (an earlier WAL-to-rollback switch still rewrites
  -- the header, as for any refusal past connection setup).
  -- (An old-schema store never gets this far: it refuses as
  -- @StdStoreSQLite (StoreNeedsMigration n 3)@ before identity.)
  | StdStoreMigrationRequired ![TokenId]
  -- | @refuse_example_pins@ refuses to seed example PINs onto a
  -- persistent store. Lists every affected token, ascending; the
  -- refusal returns before the seed commit, so no rows land.
  | StdStoreDemoPinsRefused ![TokenId]
  deriving (Eq, Show)

-- | Tag and reason for a refused open, in the words of @store check@
-- where it finds the same thing. The tags are listed in
-- @docs/operations-notes.md@.
renderInitRefusal :: StdStoreError -> (String, String)
renderInitRefusal e = case e of
  StdStoreSeating deny -> ("store-seating-refused", "the configured tokens do not fit (" ++ show deny ++ ")")
  StdStoreNoPath -> ("store-no-path", "storage.kind = \"sqlite\" needs storage.path, the file of the store")
  StdStoreSQLite se -> renderStoreRefusal se
  StdStoreReload AdmitObjectsFull -> tooManyObjects
  StdStoreReload deny -> ("store-reload-refused", "the stored tokens do not fit (" ++ show deny ++ ")")
  StdStoreCommit -> ("store-commit-failed"
    , "the new tokens cannot be written: check the disk space and run haskoki-ctl store check")
  StdStoreIdentityRefusal why -> ("store-identity-refused", why)
  StdStoreMigrationRequired tids -> ("store-migration-required"
    , "no PINs are stored for " ++ intercalate ", " ["token " ++ show (unTokenId t) | t <- tids]
      ++ ": run haskoki-ctl store migrate")
  StdStoreDemoPinsRefused tids -> renderDemoPinRefusal tids

-- | The same for the cryptographic part. The usual cause is a module
-- that was copied out of its bundle alone.
renderCryptoFailure :: BackendError -> (String, String)
renderCryptoFailure err = ("crypto-failed", "OpenSSL does not start: " ++ case err of
  BackendNative { beWhy = why } -> why
  _ -> show err)

openStdStore :: Env -> Config -> IO (Either StdStoreError (Maybe StdStore))
openStdStore env cfg =
  openStdStoreWith
    (\p -> openSQLiteStoreWith p defaultLimits noFaults)
    env
    cfg

-- | 'openStdStore' over an injected store opener: fault-injection
-- fixtures pass their own. Load, seat and seed hold the write lock
-- together, so two processes that start on a new store do not both seed
-- it.
--
-- The seed is the only write of rows, and every refusal before it leaves
-- the rows as they were. SQLite itself may have written before that: the
-- schema of a new store, a hot journal that it rolled back, or the header
-- of a store in WAL format. After a seed with an unknown outcome the rows
-- may be there.
--
-- All of it runs masked. Waits stay interruptible, and the handler below
-- closes the store then, so a cancelled open leaves no lock behind.
openStdStoreWith
  :: (FilePath -> IO (Either StoreError Store))
  -> Env
  -> Config
  -> IO (Either StdStoreError (Maybe StdStore))
openStdStoreWith openPath env cfg = mask_ $ case (scKind storage, scPath storage) of
  (StorageMemory, _) ->
    bimap StdStoreSeating (const Nothing) <$> seatAll env (Map.keys (effectiveCatalog cfg))
  (StorageSQLite, Nothing) -> pure (Left StdStoreNoPath)
  (StorageSQLite, Just path) -> openPath path >>= \case
    Left err -> pure (Left (StdStoreSQLite err))
    Right store -> (`onException` closeQuietly store) $ do
      opened <- runExceptT (loadAndSeat store)
      when (isLeft opened) (storeClose store)
      storeEndWrite store
      pure (Just <$> opened)
  where
    storage = cfgStorage cfg
    sqlite = withExceptT StdStoreSQLite . ExceptT
    loadAndSeat store = do
      sqlite (storeBeginWrite store)
      loaded <- sqlite (storeLoadTokens store)
      liftIO (applyOpenLimitOverrides env cfg)
      withExceptT StdStoreReload (ExceptT (restoreStoreState env loaded))
      sqlite (reserveDurableCounters env store)
      -- The configuration must name every stored token at its slot.
      plan <- withExceptT (StdStoreIdentityRefusal . renderIdentityRefusal)
        (except (reconcileIdentities (desiredTokens cfg) (map fst loaded)))
      -- After the identity check, so that a changed catalog is named first.
      -- The PINs of the configuration never stand in for a missing row.
      creds <- sqlite (storeLoadCredentials store)
      case tokensWithoutCredentials (map fst loaded) (map crToken creds) of
        [] -> pure ()
        legacy -> throwE (StdStoreMigrationRequired legacy)
      seed store (planSeeds plan)
      pure (StdStore store homeTokenId
        (Map.fromList [(trSlot t, trId t) | t <- map fst loaded ++ planSeeds plan]))
    -- A new token gets the PINs of the configuration in the same
    -- transaction; a later change of the configuration does not reach it.
    seed store seeds = do
      withExceptT StdStoreSeating (ExceptT (seatAll env (map trSlot seeds)))
      let creds = mapMaybe (catalogCredential cfg . trId) seeds
          demo = [crToken c | c <- creds, isDemoCredential c]
      when (cfgRefuseExamplePins cfg && not (null demo)) $
        throwE (StdStoreDemoPinsRefused demo)
      -- Before the commit: a failed commit leaves a line too many, never
      -- a silent seed.
      unless (null demo) $ liftIO $ do
        hPutStrLn stderr (renderDemoPinWarning demo)
        hFlush stderr
      unless (null seeds) $ do
        res <- liftIO (storeCommit store emptyDelta
          { sdPutTokens = seeds, sdPutCredentials = creds })
        when (res /= Committed) (throwE StdStoreCommit)

-- | Close the store of a cancelled open. A failed close is tried once
-- more, and both attempts together get ten seconds, on a thread of their
-- own: the first exception goes on afterwards, whatever happens here.
closeQuietly :: Store -> IO ()
closeQuietly store = do
  done <- newEmptyMVar :: IO (MVar ())
  _ <- forkIOWithUnmask (\unmask -> unmask supervise `finally` putMVar done ())
  uninterruptibleMask_ (takeMVar done)
  where
    supervise = do
      closed <- newEmptyMVar
      _ <- forkIO (tryTwice >> putMVar closed ())
      void (timeout (10 * 1000000) (takeMVar closed))
    tryTwice = do
      first <- try (storeClose store)
      case first of
        Right () -> pure ()
        Left (_ :: SomeException) -> void (try (storeClose store) :: IO (Either SomeException ()))

-- | Raise the counters of a freshly loaded model past the stored ones
-- ('raiseCounters'). A meta load failure or an unreadable counter
-- refuses the open.
reserveDurableCounters :: Env -> Store -> IO (Either StoreError ())
reserveDurableCounters env store = do
  eMeta <- storeLoadMeta store
  m <- snapshotModel env
  case eMeta >>= (`raiseCounters` m) of
    Left err -> pure (Left err)
    Right raised -> do
      _ <- withHeldModel env (\_ -> pure (Right (Just raised))) (pure ())
      pure (Right ())

-- | Close the process store, if any. Always succeeds (the close
-- path has no error channel).
closeStdStore :: Maybe StdStore -> IO ()
closeStdStore Nothing = pure ()
closeStdStore (Just ss) = storeClose (stdStore ss)
