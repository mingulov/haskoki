{- | Short forms of calls that the product makes with more
arguments. Each one is written with the function that the product
calls, so a test of it tests the served code.
-}
module ServedCalls
  ( saveOperation
  , restoreOperation
  , parseConfig
  , migrateStore
  , messageBuffered
  ) where

import Data.ByteString (ByteString)

import Haskoki.ByteBuffer (bufferLength)
import Haskoki.Model (Model, SessionState)
import Haskoki.Operation (MsgInner (..), MsgState (..), SessionOps, SlotKind)
import Haskoki.Operation.Message (lookupMessage)
import Haskoki.Runtime.Config (Config, ConfigError, parseConfigNoting)
import Haskoki.Runtime.Storage.Preflight
  ( MigrateError
  , MigrateOutcome
  , migrateStoreWith
  , noMigrateHooks
  )
import Haskoki.Snapshot
  ( KeyMac
  , RestoreError (..)
  , SaveError
  , SnapshotQuotas
  , restoreStreaming
  , saveStreaming
  )
import Haskoki.Types (ExternalHandle, Pkcs11Version)

-- | Save one slot without the running state of a live digest.
saveOperation
  :: KeyMac -> SnapshotQuotas -> Model -> SessionState -> Pkcs11Version -> SlotKind
  -> Either SaveError ByteString
saveOperation mac quotas model st profile =
  saveStreaming mac quotas model st profile Nothing

-- | Restore a snapshot that needs no backend context.
restoreOperation
  :: KeyMac -> SnapshotQuotas -> Model -> SessionState -> Pkcs11Version -> Maybe ExternalHandle
  -> ByteString -> Either RestoreError SessionState
restoreOperation mac quotas model st profile mh bytes = do
  (st', pending) <- restoreStreaming mac quotas model st profile mh bytes
  case pending of
    Nothing -> pure st'
    Just _ -> Left (RestoreMalformed "a live digest needs a backend")

-- | Parse a TOML document and drop the notes.
parseConfig :: String -> Either ConfigError Config
parseConfig = fmap fst . parseConfigNoting

-- | Buffered inner bytes of the open message in one slot, if a
-- message context is active there ('Just 0' while idle).
messageBuffered :: SessionOps -> SlotKind -> Maybe Int
messageBuffered ops kind = case lookupMessage ops kind of
  Nothing -> Nothing
  Just ms -> Just $ case msInner ms of
    MsgIdle -> 0
    MsgOpen _ _ buf -> bufferLength buf

-- | A migration without test hooks.
migrateStore :: FilePath -> Config -> FilePath -> IO (Either MigrateError MigrateOutcome)
migrateStore = migrateStoreWith noMigrateHooks
