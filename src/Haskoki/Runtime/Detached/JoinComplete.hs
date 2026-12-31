{- | Detached joined completion and cancellation.
-}
module Haskoki.Runtime.Detached.JoinComplete
  ( JoinedComplete (..)
  , completeJoined
  , cancelJoined
  , pollJoined
  , retireLiveTable
  , retireLiveTableFor
  , markState
  , markStateCancel
  , setTerminal
  , execStateOf
  ) where

import Control.Concurrent.STM
  ( atomically
  , readTVar
  , writeTVar
  )
import Control.Exception
  ( SomeAsyncException
  , displayException
  , fromException
  , throwIO
  , try
  )
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import Data.Word (Word64)
import Haskoki.Outcome
  ( ResourceRelease
  )
import Haskoki.Runtime.Async
  ( AsyncTable
  , AsyncTableId
  , CancelOutcome (..)
  , CompleteOutcome (..)
  , Delivery (..)
  , EffectRunner
  , JobFunction (..)
  , PollOutcome (..)
  , TerminalState (..)
  , asyncTableId
  , cancelJob
  , completeJob
  , pollJob
  )
import Haskoki.Runtime.Attach
  ( Attachment (..)
  , ClaimPrior (..)
  , TokenClaims (..)
  )
import Haskoki.Runtime.Detached.Attachments (relinquishActive)
import Haskoki.Runtime.Lifecycle (Env)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , JobExecState (..)
  , JobRecord (..)
  , Reconcile (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoreMark (..)
  , emptyDelta
  , reconcileJobsReload
  )
import Haskoki.Types
  ( JobId (..)
  )
import Haskoki.Runtime.Detached.Context

-- ---------------------------------------------------------------------------
-- Joined completion and cancellation
-- ---------------------------------------------------------------------------

-- | One joined completion: the async outcome plus the durable-mark
-- error, if the fate mark failed to commit. The verdict itself
-- already happened (the job lease decided); a mark error means the
-- durable record lags the live table. A locally-canceled job holds
-- its attachment and claim for the next completion; anything else
-- is terminal in memory either way, so this generation never
-- rejoins a job that ran.
data JoinedComplete = JoinedComplete
  { jcOutcome :: !CompleteOutcome
  , jcMarkError :: !(Maybe StoreError)
  } deriving (Eq, Show)

-- | Complete a possibly-joined job through the job lease, marking
-- the durable record with the observed fate: delivered on delivery,
-- failed or canceled when an already-terminal job is observed.
-- Non-joined jobs pass through untouched (mark clean).
completeJoined
  :: DetachCtx -> Env -> AsyncTable -> JobFunction -> JobId -> Delivery
  -> (ResourceRelease -> IO ()) -> IO JoinedComplete
completeJoined dc env table func jid del release = do
  out <- completeJob env table func jid del release
  case out of
    CompleteDelivered _ -> do
      merr <- markResolved dc table jid JobDelivered
      pure (JoinedComplete out merr)
    CompleteAlready (TermDelivered _) -> do
      merr <- markResolved dc table jid JobDelivered
      pure (JoinedComplete out merr)
    CompleteAlready (TermFailed _ _) -> do
      merr <- markResolved dc table jid JobFailed
      pure (JoinedComplete out merr)
    CompleteAlready TermCanceled -> do
      -- A locally-canceled job resolves with the cancel rule
      -- (the in-memory mark follows the durable write only),
      -- like a cancel or a poll observation: a failed mark holds
      -- the claim for the next completion instead of releasing a
      -- still-live row.
      merr <- markResolvedCancel dc table jid JobCanceled
      pure (JoinedComplete out merr)
    CompleteUnknown -> do
      -- The entry may be missing after a held or settled
      -- cancel; the claim resolves the retry then, but the
      -- selector still validates against the saved function
      -- first (a mismatch marks nothing).
      mFunc <- joinedClaimFunction dc table jid
      case mFunc of
        Just rf | rf /= func ->
          pure (JoinedComplete (CompleteWrongFunction rf func) Nothing)
        _ -> do
          mMerr <- resolveMissingCancel dc table jid
          case mMerr of
            Nothing -> pure (JoinedComplete out Nothing)
            Just merr -> pure (JoinedComplete (CompleteAlready TermCanceled) merr)
    _ -> pure (JoinedComplete out Nothing)

-- | Cancel a possibly-joined job, marking the durable record with
-- the terminal fate. Non-joined jobs pass through untouched.
cancelJoined :: DetachCtx -> AsyncTable -> JobId -> IO (CancelOutcome, Maybe StoreError)
cancelJoined dc table jid = do
  out <- cancelJob table jid
  case out of
    CancelOk -> do
      merr <- markResolvedCancel dc table jid JobCanceled
      pure (out, merr)
    CancelAlready t -> do
      -- A canceled (never-ran) job holds everything for the
      -- retry like a fresh cancel; a job that ran to a terminal
      -- state resolves like a poll observation.
      let mark
            | execStateOf t == JobCanceled = markResolvedCancel
            | otherwise = markResolved
      merr <- mark dc table jid (execStateOf t)
      pure (out, merr)
    CancelUnknown -> do
      -- The entry may be missing after a held or settled
      -- cancel; the claim resolves the retry then.
      mMerr <- resolveMissingCancel dc table jid
      case mMerr of
        Nothing -> pure (out, Nothing)
        Just Nothing -> pure (CancelAlready TermCanceled, Nothing)
        Just merr -> pure (CancelFailed, merr)
    -- The raw table cancel never fails this way (only the
    -- wrapper maps mark failures here); pass through.
    CancelFailed -> pure (out, Nothing)

-- | Poll a possibly-joined job, marking the durable record with
-- the observed terminal fate whenever this poll observes one (a
-- driven failure, or an already-terminal job such as one canceled
-- outside the wrapper). Non-joined jobs pass through untouched
-- (mark clean).
pollJoined
  :: DetachCtx -> EffectRunner -> Env -> AsyncTable -> JobFunction -> JobId
  -> IO (PollOutcome, Maybe StoreError)
pollJoined dc run env table func jid = do
  out <- pollJob run env table func jid
  case out of
    PollTerminal t -> do
      -- A locally-canceled job resolves with the cancel rule
      -- (the in-memory mark follows the durable write only),
      -- so a failed mark holds the claim for the next poll
      -- instead of releasing a still-live row; a job that ran
      -- to a terminal state resolves like before.
      let mark
            | execStateOf t == JobCanceled = markResolvedCancel
            | otherwise = markResolved
      merr <- mark dc table jid (execStateOf t)
      pure (out, merr)
    PollUnknown -> do
      -- The entry may be missing after a held or settled
      -- cancel; the claim resolves the retry then, but the
      -- selector still validates against the saved function
      -- first (a mismatch marks nothing).
      mFunc <- joinedClaimFunction dc table jid
      case mFunc of
        Just rf | rf /= func -> pure (PollWrongFunction rf func, Nothing)
        _ -> do
          mMerr <- resolveMissingCancel dc table jid
          case mMerr of
            Nothing -> pure (out, Nothing)
            Just merr -> pure (PollTerminal TermCanceled, merr)
    _ -> pure (out, Nothing)

-- | Resolve a missing table entry (evicted) through the claim:
-- when the claim still owes the store a canceled mark, re-drive
-- it; when the claim already settled canceled (a competitor's
-- join healed it), report the settled fate without writing.
-- Returns Nothing when there is nothing to resolve (never
-- joined, relinquished, retired, or a ran job whose result the
-- eviction took with the entry).
resolveMissingCancel
  :: DetachCtx -> AsyncTable -> JobId -> IO (Maybe (Maybe StoreError))
resolveMissingCancel dc table jid = do
  rev <- tcReverse <$> atomically (readClaims dc)
  case Map.lookup (asyncTableId table, jid) rev of
    Nothing -> pure Nothing
    Just pid -> do
      pending <- hasPendingCancel dc pid
      if pending
        then do
          merr <- markResolvedCancel dc table jid JobCanceled
          case merr of
            Just err -> pure (Just (Just err))
            -- A clean mark settles unless the claim went away
            -- under us (relinquished or retired): only a terminal
            -- attachment proves the mark.
            Nothing -> do
              mAtt <- lookupAttachment dc pid
              case mAtt of
                Just (AttTerminal _) -> pure (Just Nothing)
                _ -> pure Nothing
        else do
          -- Settled claims stay silent: no mark is owed, so the
          -- retry observes the verdict without writing. Only a
          -- cancellation synthesizes (it carries no bytes); a ran
          -- job's result went with its entry.
          mAtt <- lookupAttachment dc pid
          case mAtt of
            Just (AttTerminal JobCanceled) -> pure (Just Nothing)
            _ -> pure Nothing

-- | Mark a joined live job's durable record resolved, resolving
-- through the reverse map by the job's own table and job
-- identity. Unknown (never joined) jobs report clean with no
-- write; a colliding local job id on a sibling table resolves to
-- that table's own record, never this one. A lookup failure
-- releases like a write failure: the job ran, so this generation
-- never rejoins it.
markResolved :: DetachCtx -> AsyncTable -> JobId -> JobExecState -> IO (Maybe StoreError)
markResolved dc table jid st = markResolvedWith dc table jid st markState False

-- | The cancel flavor of 'markResolved': the in-memory mark
-- follows the durable write only, so a failed mark holds the
-- attachment and the cross-process claim for the retry instead
-- of releasing a still-live row to a sibling join. A lookup
-- failure holds the same way: the row may still be live. Only a
-- lookup that proves the row gone retires, like the resolving
-- flavor: nothing remains for a sibling to join. A claim that
-- already settled canceled with no mark owed reuses its verdict
-- instead of rewriting the row (a rewrite could only fail
-- against a protection the settle predates, or land under a
-- sibling that joined since).
markResolvedCancel :: DetachCtx -> AsyncTable -> JobId -> JobExecState -> IO (Maybe StoreError)
markResolvedCancel dc table jid st = do
  settled <- claimSettledCancel dc table jid
  if settled then pure Nothing
  else markResolvedWith dc table jid st markStateCancel True

markResolvedWith
  :: DetachCtx -> AsyncTable -> JobId -> JobExecState
  -> (DetachCtx -> Word64 -> JobRecord -> JobExecState -> IO (Maybe StoreError))
  -> Bool
  -> IO (Maybe StoreError)
markResolvedWith dc table jid st mark holdOnLookupErr = do
  rev <- tcReverse <$> atomically (readClaims dc)
  case Map.lookup (asyncTableId table, jid) rev of
    Nothing -> pure Nothing
    Just pid -> do
      eJobs <- storeLoadJobs (dcStore dc)
      case eJobs of
        Left err
          | holdOnLookupErr -> do
              notePendingCancel dc pid
              pure (Just err)
          | otherwise -> do
              setTerminal dc pid st
              pure (Just err)
        Right jobs -> case [r | r <- jobs, jrPersistentId r == pid] of
          [] -> do
            -- The row is gone: nothing exists to disagree with
            -- the local fate, so the resolve settles cleanly
            -- (a mark error here would hold-or-loop a retry
            -- against a job that no longer exists anywhere).
            setTerminal dc pid st
            pure Nothing
          (rec : _) -> mark dc pid rec st

-- | Retire every live table this context served (provider close):
-- each active attachment owned by a table this context claimed
-- through resolves canceled, durably and in memory, each of
-- those tables' in-progress claims rolls back to what it
-- replaced, and those tables' opaque marks clear (a new table
-- generation starts unflagged). Tables this context marked but
-- never claimed through have their opaque marks dropped too, and
-- nothing else: no attachment, claim, or retired-set change.
-- Tables this context never claimed through - including a
-- sibling context's tables on the same store - are otherwise
-- untouched, so a refused (losing) context can never retire the
-- winner. Returns one entry per retired
-- attachment with its mark error, if any. This is whole-context
-- retirement for single-table owners (the Standard adapter, whose
-- instance owns exactly one table and one detach context);
-- callers sharing one context across tables retire with
-- 'retireLiveTableFor' so a closing table never cancels a
-- sibling's attachments. A synchronous Store throw during the
-- durable marks reports like a failed load: rows already
-- committed keep their mark errors and the rest carry the
-- throw, and every unmarked attachment relinquishes for
-- adoption instead of settling.
retireLiveTable :: DetachCtx -> IO [(Word64, Maybe StoreError)]
retireLiveTable dc = do
  retireMatching dc Nothing

-- | Retire one live table's attachments (context close on a shared
-- store): only actives owned by the retiring table identity
-- resolve canceled, durably and in memory; that table's
-- in-progress claims roll back to what they replaced, and the
-- table records its retirement so their late commits - and any
-- later claim from it - are refused. Sibling tables'
-- attachments - active, idle, terminal, or mid-claim - are
-- untouched. A table this context never claimed through is not
-- this context's to retire in the shared authority (a losing
-- context cannot retire the winner's table): the call returns
-- @[]@ and only records the table in this context's refused
-- set, so this context's own later claims through it are
-- refused while other contexts are unaffected; if this context
-- marked jobs on the table, the table's opaque marks drop too.
-- Returns one entry per retired attachment with its mark error,
-- if any (rolled-back claims are not retired attachments: their
-- durable jobs stand untouched and joinable). The retiring
-- table's opaque marks drop with it whenever this context served
-- or marked it (see 'retireMatching'); sibling tables' marks
-- stay. A synchronous Store throw during the durable marks
-- reports like a failed load: rows already committed keep
-- their mark errors and the rest carry the throw, and every
-- unmarked attachment relinquishes for adoption instead of
-- settling.
retireLiveTableFor
  :: DetachCtx -> AsyncTableId -> IO [(Word64, Maybe StoreError)]
retireLiveTableFor dc tid = retireMatching dc (Just tid)

-- | Shared retire worker over the tables this context served or
-- marked: 'Nothing' covers all of them (whole context), @'Just'
-- tid@ only that one. When this context never claimed through
-- @tid@, @tid@ joins this context's refused set (its later claims
-- through @tid@ refuse) and, in the shared authority, at most
-- @tid@'s opaque marks drop (when this context marked it): an
-- unserved table is never written into the shared retired set,
-- which would let a loser defeat the winner's in-flight commit.
-- Served tables, in one STM step on the shared authority: the
-- retiring tables record their identity (so the claims' late
-- commits - and any later claim from those tables - are refused
-- rather than publishing a live binding after the drain), their
-- in-progress claims roll back to exactly what they replaced,
-- their opaque marks drop, and their actives are collected; the
-- same step drops the marks of in-scope tables this context
-- marked but never served. The durable cancel marks run after the
-- STM step, outside it, and only when there are actives to mark.
retireMatching
  :: DetachCtx -> Maybe AsyncTableId -> IO [(Word64, Maybe StoreError)]
retireMatching dc mTid = do
  actives <- atomically $ do
    served <- readTVar (dcServed dc)
    marked <- readTVar (dcMarked dc)
    let inScope t = maybe True (== t) mTid
        tids = Set.filter inScope served
        unmark = Set.union tids (Set.filter inScope marked)
    case mTid of
      Just tid | tid `Set.notMember` served -> do
        refused <- readTVar (dcRefused dc)
        writeTVar (dcRefused dc) $! Set.insert tid refused
      _ -> pure ()
    writeTVar (dcMarked dc) $! Set.difference marked unmark
    if Set.null unmark
      then pure []
      else do
        tc <- readClaims dc
        let attach = tcAttach tc
            owned owner = owner `Set.member` tids
            opaque' =
              Map.filterWithKey (\(t, _) _ -> t `Set.notMember` unmark) (tcOpaque tc)
            actives =
              [ (pid, owner, jid)
              | (pid, AttActive owner jid) <- Map.toList attach
              , owned owner
              ]
            claims =
              [ (pid, prior)
              | (pid, AttClaim owner _ _ prior) <- Map.toList attach
              , owned owner
              ]
        if Set.null tids
          then
            -- Marked but never served: drop the marks only; the
            -- shared retired set and every attachment stay as they are.
            writeClaims dc tc { tcOpaque = opaque' }
          else
            writeClaims dc tc
              { tcAttach = foldr rollbackClaimed attach claims
              , tcOpaque = opaque'
              , tcRetired = Set.union tids (tcRetired tc)
              }
        pure actives
  if null actives
    then pure []
    else do
      eJobs <- try (storeLoadJobs (dcStore dc))
      case eJobs of
        Left e -> case (fromException e :: Maybe SomeAsyncException) of
          Just _ -> throwIO e
          -- A synchronous load throw reports like a failed load:
          -- the attachments relinquish for adoption, each
          -- carrying the throw as its mark error, so retirement
          -- never fails a close.
          Nothing -> do
            mapM_ relinquishRetired actives
            let err = StoreIO (displayException e)
            pure [(pid, Just err) | (pid, _, _) <- actives]
        Right (Left err) -> do
          mapM_ relinquishRetired actives
          pure [(pid, Just err) | (pid, _, _) <- actives]
        Right (Right jobs) -> go jobs actives []
  where
    go :: [JobRecord] -> [(Word64, AsyncTableId, JobId)] -> [(Word64, Maybe StoreError)]
      -> IO [(Word64, Maybe StoreError)]
    go _ [] acc = pure (reverse acc)
    go jobs (triple@(pid, _, _) : rest) acc = do
      r <- try (retireOne jobs triple)
      case r of
        Right out -> go jobs rest (out : acc)
        Left e -> case (fromException e :: Maybe SomeAsyncException) of
          Just _ -> throwIO e
          -- A synchronous commit throw keeps the rows already
          -- committed and reports only the rest: the current and
          -- later attachments relinquish for adoption, each
          -- carrying the throw as its mark error.
          Nothing -> do
            mapM_ relinquishRetired (triple : rest)
            let err = StoreIO (displayException e)
            pure (reverse acc ++ [(p, Just err) | (p, _, _) <- triple : rest])
    -- | Roll one retired claim back to what it replaced.
    rollbackClaimed
      :: (Word64, ClaimPrior) -> Map Word64 Attachment -> Map Word64 Attachment
    rollbackClaimed (pid, prior) attach = case prior of
      ClaimHadIdle -> Map.insert pid AttIdle attach
      ClaimHadNone -> Map.delete pid attach
    -- | Relinquish a retired attachment whose durable mark
    -- failed: idle, cleared and unmarked, so the next context on
    -- this store adopts the live row (a terminal entry would
    -- refuse same-box joins even after the lock released).
    relinquishRetired :: (Word64, AsyncTableId, JobId) -> IO ()
    relinquishRetired (pid, tid, jid) =
      relinquishActive dc pid tid jid >> pure ()
    retireOne :: [JobRecord] -> (Word64, AsyncTableId, JobId) -> IO (Word64, Maybe StoreError)
    retireOne jobs triple@(pid, _, _) =
      case [r | r <- jobs, jrPersistentId r == pid] of
        [] -> do
          setTerminal dc pid JobCanceled
          pure (pid, Just (StoreRevisionConflict "durable job is gone"))
        (rec : _) -> do
          -- The cancel flavor holds everything for the retry on a
          -- failed mark; the retirement then relinquishes instead
          -- of settling, so the live row stays adoptable. A landed
          -- mark settles exactly like before.
          merr <- markStateCancel dc pid rec JobCanceled
          case merr of
            Nothing -> pure (pid, Nothing)
            Just err -> relinquishRetired triple >> pure (pid, Just err)

-- | Write one durable terminal state and record it in memory. The
-- in-memory mark lands even when the commit fails, so this context
-- generation never rejoins a resolved job; the returned error tells
-- the caller the durable record lags. For jobs that ran to a
-- terminal state; canceling a job that never ran uses
-- 'markStateCancel' instead.
markState :: DetachCtx -> Word64 -> JobRecord -> JobExecState -> IO (Maybe StoreError)
markState dc pid rec st = markStateWith dc pid rec st True

-- | Cancel a job that never ran: the in-memory mark follows the
-- durable write only. A failed write leaves no mark, so a retry
-- re-drives the write instead of reading a terminal state the
-- store never took (#97 follow-up).
markStateCancel :: DetachCtx -> Word64 -> JobRecord -> JobExecState -> IO (Maybe StoreError)
markStateCancel dc pid rec st = markStateWith dc pid rec st False

markStateWith :: DetachCtx -> Word64 -> JobRecord -> JobExecState -> Bool -> IO (Maybe StoreError)
markStateWith dc pid rec st keepStale = do
  let rec' = rec { jrState = st }
      delta = emptyDelta { sdPutJobs = [rec'] }
      -- The cancel flavor holds everything for the retry on a
      -- failed mark, recording the pending cancel with the claim
      -- so a retry finds it even after the entry's eviction.
      noteHold
        | keepStale = setTerminal dc pid st
        | otherwise = notePendingCancel dc pid
  res <- storeCommit (dcStore dc) delta
  case res of
    Committed -> do
      setTerminal dc pid st
      pure Nothing
    NotCommitted err -> do
      noteHold
      pure (Just err)
    CommitUnknown err -> do
      _ <- storeReload (dcStore dc)
      eJobs <- storeLoadJobs (dcStore dc)
      case eJobs of
        Right jobs | reconcileJobsReload delta jobs == ReconciledPresent -> do
          setTerminal dc pid st
          pure Nothing
        _ -> do
          noteHold
          pure (Just err)

-- | Record a terminal attachment. The mark that kept other processes
-- off the job goes too: from here its record answers them. A
-- settled attachment owes no pending cancel.
setTerminal :: DetachCtx -> Word64 -> JobExecState -> IO ()
setTerminal dc pid st = do
  putAttachment dc pid (AttTerminal st)
  dropPendingCancel dc pid
  storeUnmark (dcStore dc) (WorkingOn pid)

-- | Project a terminal state onto its durable execution state.
execStateOf :: TerminalState -> JobExecState
execStateOf (TermDelivered _) = JobDelivered
execStateOf TermCanceled = JobCanceled
execStateOf (TermFailed _ _) = JobFailed
