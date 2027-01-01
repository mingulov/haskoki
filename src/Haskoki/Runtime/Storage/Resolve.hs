-- | How a store settles a commit whose outcome it did not see, and what
-- follows a confirmed one.
module Haskoki.Runtime.Storage.Resolve
  ( Reloaded
  , resolveAmbiguous
  , postCommitTail
  , quarantineTokens
  ) where

import Control.Concurrent.MVar (MVar, modifyMVar_)
import Data.IORef (IORef)

import Haskoki.Runtime.Storage.Commit
import Haskoki.Runtime.Storage.Deltas
import Haskoki.Runtime.Storage.Records
import Haskoki.Runtime.Storage.Stats
import Haskoki.Types (TokenId)

-- | All that a store holds.
type Reloaded =
  ([(TokenRecord, [ObjectRecord])], [JobRecord], [(String, String)], [CredentialRecord])

-- | A reload decides. If it holds the whole delta, the commit happened.
-- Anything else leaves the tokens in quarantine: a reload that does not
-- hold the delta does not prove that no part of it is stored. The delta
-- is what the store wrote, not the raw request.
resolveAmbiguous
  :: FaultInjector -> MVar [(TokenId, String)] -> IORef StoreStats
  -> IO (Either StoreError Reloaded) -> StoreDelta -> [TokenId] -> IO CommitResult
resolveAmbiguous inj quarantine stats reload delta affected = do
  bumpVerifyReloads stats
  verifyFailed <- fiFire inj FaultVerifyReload
  if verifyFailed
    then unknown "commit verification failed" (StoreIO "injected verification failure")
    else reload >>= \case
      Left err -> unknown ("reload failed: " ++ show err) err
      Right loaded
        | holdsDelta delta loaded -> do
            bumpCommits stats
            postCommitTail inj quarantine stats affected
        | otherwise -> unknown (show unresolved) unresolved
  where
    unresolved = StoreIO "ambiguous commit unresolved: the reload does not hold the whole delta"
    unknown why err = do
      quarantineTokens quarantine stats affected why
      pure (CommitUnknown err)

holdsDelta :: StoreDelta -> Reloaded -> Bool
holdsDelta delta (tokens, jobs, meta, credentials) = all (== ReconciledPresent)
  [ reconcileReload delta tokens
  , reconcileJobsReload delta jobs
  , reconcileCredentialsReload delta credentials
  ] && all (`elem` meta) (sdPutMeta delta)

-- | A failure after a confirmed commit puts the tokens in quarantine. The
-- commit stays a commit.
postCommitTail
  :: FaultInjector -> MVar [(TokenId, String)] -> IORef StoreStats -> [TokenId]
  -> IO CommitResult
postCommitTail inj quarantine stats affected = do
  failed <- fiFire inj FaultAfterCommit
  if failed then quarantineTokens quarantine stats affected "post-commit failure" else pure ()
  pure Committed

-- | Put tokens in quarantine with a reason. Each token counts as one event.
quarantineTokens :: MVar [(TokenId, String)] -> IORef StoreStats -> [TokenId] -> String -> IO ()
quarantineTokens quarantine stats tokens why = do
  modifyMVar_ quarantine (\q -> pure (foldr insertOne q tokens))
  bumpQuarantines stats (length tokens)
  where
    insertOne token q = (token, why) : filter ((/= token) . fst) q
