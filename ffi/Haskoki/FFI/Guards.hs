{- | Shared @foreign export@ exception boundaries.

No Haskell exception may cross into C (section 03.8). Every
export wraps its body in one of these guards; the single
definitions live here so the four export sites (Standard,
Async, Exports, Instance) cannot drift.
-}
module Haskoki.FFI.Guards
  ( guarded
  , guardedPtr
  , guardedSyncPtr
  , guardedUnit
  , nullStable
  , rvOf
  ) where

import Control.Exception (AsyncException, SomeException, catch, fromException, throwIO, try)
import Foreign (StablePtr, castPtrToStablePtr, nullPtr)
import Foreign.C.Types (CULong (..))

import Haskoki.ReturnCode.Generated (returnCodeToRV)
import Haskoki.Types (ReturnCode (..))

-- | Typed return code to @CK_RV@ (single authority:
-- 'returnCodeToRV'; no literals at use sites).
rvOf :: ReturnCode -> CULong
rvOf = CULong . fromIntegral . returnCodeToRV

-- | Run an export body with the mandatory top-level exception boundary
-- (section 03.8): no Haskell exception may cross into C. Ordinary failure
-- surfaces as 'CKR_GENERAL_ERROR'.
guarded :: IO CULong -> IO CULong
guarded body = do
  r <- try body
  case r of
    Right rv -> pure rv
    Left (_ :: SomeException) -> pure (rvOf CKR_GENERAL_ERROR)

-- | The null stable pointer: open failures report NULL, never dangling.
nullStable :: StablePtr a
nullStable = castPtrToStablePtr nullPtr

-- | Exception boundary for context-returning exports: failure is NULL.
guardedPtr :: IO (StablePtr a) -> IO (StablePtr a)
guardedPtr body = do
  r <- try body
  case r of
    Right p -> pure p
    Left (_ :: SomeException) -> pure nullStable

-- | Sync-failure boundary for the inner opens: an unexpected SYNC
-- exception becomes NULL (explicit sync failures already return
-- NULL directly); ASYNC exceptions propagate after the bracket
-- unwind, so a kill aborts the open instead of being swallowed.
-- The @foreign export@ boundary keeps its catch-all: no Haskell
-- exception crosses into C.
guardedSyncPtr :: IO (StablePtr a) -> IO (StablePtr a)
guardedSyncPtr body = catch body $ \e ->
  case (fromException e :: Maybe AsyncException) of
    Just ae -> throwIO ae
    Nothing -> pure nullStable

-- | Exception boundary for unit exports: failure is silent (the
-- context is already unusable; there is no channel to report on).
guardedUnit :: IO () -> IO ()
guardedUnit body = do
  r <- try body
  case r of
    Right () -> pure ()
    Left (_ :: SomeException) -> pure ()
