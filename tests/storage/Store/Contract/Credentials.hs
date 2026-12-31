{- | Contract credential cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract.Credentials
  ( testAuthDurableOnly
  , testAuthBytesRedacted
  , testCredentialsRoundTrip
  , testCredentialMissingToken
  , testCredentialCascade
  , testResetKeepsCredential
  , testTokenRefreshPreservesCredential
  , testCredentialShowRedacted
  ) where

import Data.List (isInfixOf)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , CredentialRecord (..)
  , Reconcile (..)
  , Store (..)
  , StoreDelta (..)
  , StoreError (..)
  , StoredDoc (..)
  , TokenRecord (..)
  , docTopKeys
  , emptyDelta
  , reconcileCredentialsReload
  )
import Haskoki.Session (ActiveLogin (..), TokenAuth (..), tokenAuthNew)
import Haskoki.Types
  ( Generation (..)
  , SlotId (..)
  , TokenId (..)
  )
import Store.Fixtures
import Store.Contract.Fixtures

-- | A token put carrying a fully populated auth (logged in with
-- a principal, epoch, counters, and a lock) persists the
-- durable half only: loads and close/reopen boundaries show
-- the counters and locks with the transient half cleared, so
-- reopening never restores an authenticated application session.
testAuthDurableOnly :: Opener -> IO ()
testAuthDurableOnly o = withStore o $ \s -> do
  let full = tokenAuthNew
        { taLogin = Just AuthUser
        , taPrincipal = Just "alice"
        , taAuthEpoch = 7
        , taUserAttempts = 2
        , taSoAttempts = 1
        , taUserLocked = True
        }
      tok = TokenRecord
        { trId = TokenId 7
        , trSlot = SlotId 0
        , trGeneration = Generation 1
        , trLabel = "auth-token"
        , trAuth = full
        }
      want = tokenAuthNew
        { taUserAttempts = 2
        , taSoAttempts = 1
        , taUserLocked = True
        }
  r <- storeCommit s emptyDelta { sdPutTokens = [tok] }
  assertEqual "auth put commits" Committed r
  auth1 <- loadTokenAuth s (TokenId 7)
  assertEqual "load clears transient, keeps durable" want auth1
  storeClose s
  eStore2 <- openCurrent o
  s2 <- either (assertFailure . show) pure eStore2
  auth2 <- loadTokenAuth s2 (TokenId 7)
  assertEqual "reopen keeps durable, never the login" want auth2
  storeClose s2

-- | Read one token's loaded auth (fails unless exactly one row).
loadTokenAuth :: Store -> TokenId -> IO TokenAuth
loadTokenAuth s tid = do
  eLoaded <- storeLoadTokens s
  loaded <- either (assertFailure . show) pure eLoaded
  case [trAuth t | (t, _) <- loaded, trId t == tid] of
    [a] -> pure a
    _ -> assertFailure "auth token row missing"

-- | The stored token bytes carry retry counters and lock flags
-- only: no login key, no principal key or bytes, no epoch key.
-- The token-document top-level key set stays pinned, and the
-- 'Show' rendering leaks nothing either (it redacts the body).
testAuthBytesRedacted :: Opener -> IO ()
testAuthBytesRedacted o = withStore o $ \s -> do
  let full = tokenAuthNew
        { taLogin = Just AuthSO
        , taPrincipal = Just "mallory"
        , taAuthEpoch = 9
        , taUserAttempts = 1
        , taSoLocked = True
        }
      tok = TokenRecord
        { trId = TokenId 7
        , trSlot = SlotId 0
        , trGeneration = Generation 1
        , trLabel = "auth-token"
        , trAuth = full
        }
  r <- storeCommit s emptyDelta { sdPutTokens = [tok] }
  assertEqual "auth put commits" Committed r
  docs <- expectInspect s
  case [d | d <- docs, docTable d == "tokens"] of
    [tokDoc] -> do
      let body = docJson tokDoc
      assertEqual "token doc top keys pinned"
        ["auth", "format_version", "generation", "label", "slot", "token_id"]
        (docTopKeys body)
      assertBool "no login key" (not ("\"login\"" `isInfixOf` body))
      assertBool "no principal key" (not ("principal" `isInfixOf` body))
      assertBool "no epoch key" (not ("auth_epoch" `isInfixOf` body))
      assertBool "no principal bytes" (not ("mallory" `isInfixOf` body))
      assertBool "counters present"
        ("user_attempts" `isInfixOf` body && "so_locked" `isInfixOf` body)
      assertBool "show redacts the body"
        (not ("mallory" `isInfixOf` show tokDoc))
    other -> assertFailure ("expected one token doc, got: " ++ show (length other))

-- | Provisioned credentials round-trip byte-exact across
-- close/reopen, for both the set user PIN and the
-- uninitialized (null) user PIN. The credential document key
-- set pins exactly, and the ambiguous-commit reconciliation
-- covers the credential table (a put present reloads
-- present).
testCredentialsRoundTrip :: Opener -> IO ()
testCredentialsRoundTrip o = do
  eStore <- openCurrent o
  s <- either (\e -> assertFailure ("open: " ++ show e)) pure eStore
  (tok, _) <- seedStore s
  let tid = trId tok
      setCred = CredentialRecord tid "so-pin-1" (Just "user-pin-1")
  r <- storeCommit s emptyDelta { sdPutCredentials = [setCred] }
  assertEqual "credential put commits" Committed r
  docs <- expectInspect s
  case [d | d <- docs, docTable d == "credentials"] of
    [credDoc] -> assertEqual "credential doc top keys pinned"
      ["format_version", "so_pin", "token_id", "user_pin"]
      (docTopKeys (docJson credDoc))
    ds -> assertFailure ("expected one credential doc, got " ++ show (length ds))
  storeClose s
  eStore2 <- openCurrent o
  s2 <- either (\e -> assertFailure ("reopen: " ++ show e)) pure eStore2
  eCreds <- storeLoadCredentials s2
  creds <- either (\e -> assertFailure ("load credentials: " ++ show e)) pure eCreds
  assertEqual "credential round-trips" [setCred] creds
  assertEqual "credential put reconciles present" ReconciledPresent
    (reconcileCredentialsReload emptyDelta { sdPutCredentials = [setCred] } creds)
  let unsetCred = CredentialRecord tid "so-pin-2" Nothing
  r2 <- storeCommit s2 emptyDelta { sdPutCredentials = [unsetCred] }
  assertEqual "uninitialized user PIN commits" Committed r2
  storeClose s2
  eStore3 <- openCurrent o
  s3 <- either (\e -> assertFailure ("reopen2: " ++ show e)) pure eStore3
  eCreds3 <- storeLoadCredentials s3
  creds3 <- either (\e -> assertFailure ("load credentials2: " ++ show e)) pure eCreds3
  assertEqual "uninitialized credential round-trips" [unsetCred] creds3
  storeClose s3

-- | A credential put naming a token outside the projected set
-- refuses the whole delta (no orphan credentials), and the
-- store loads empty afterwards.
testCredentialMissingToken :: Opener -> IO ()
testCredentialMissingToken o = withStore o $ \s -> do
  let orphan = CredentialRecord (TokenId 99) "so-pin-1" (Just "user-pin-1")
  r <- storeCommit s emptyDelta { sdPutCredentials = [orphan] }
  case r of
    NotCommitted (StoreRevisionConflict _) -> pure ()
    other -> assertFailure ("expected revision conflict, got " ++ show other)
  eCreds <- storeLoadCredentials s
  creds <- either (\e -> assertFailure ("load credentials: " ++ show e)) pure eCreds
  assertEqual "no credential stored" [] creds

-- | Dropping a token removes its owned credential alongside
-- its objects and jobs (the ownership cascade).
testCredentialCascade :: Opener -> IO ()
testCredentialCascade o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let tid = trId tok
      cred = CredentialRecord tid "so-pin-1" (Just "user-pin-1")
  r <- storeCommit s emptyDelta { sdPutCredentials = [cred] }
  assertEqual "credential put commits" Committed r
  r2 <- storeCommit s emptyDelta { sdDropTokens = [tid] }
  assertEqual "token drop commits" Committed r2
  eCreds <- storeLoadCredentials s
  creds <- either (\e -> assertFailure ("load credentials: " ++ show e)) pure eCreds
  assertEqual "credential cascaded away" [] creds

-- | Reset drops the token's objects and jobs but keeps its
-- credential row: an existing durable credential always wins
-- over the catalog PINs.
testResetKeepsCredential :: Opener -> IO ()
testResetKeepsCredential o = withStore o $ \s -> do
  (tok, _) <- seedStore s
  let tid = trId tok
      cred = CredentialRecord tid "so-pin-1" (Just "user-pin-1")
  r <- storeCommit s emptyDelta { sdPutCredentials = [cred] }
  assertEqual "credential put commits" Committed r
  let replacement = tok { trGeneration = Generation 2, trAuth = tokenAuthNew }
  rr <- storeResetToken s tid (trGeneration tok) replacement
  assertEqual "reset commits" Committed rr
  eCreds <- storeLoadCredentials s
  creds <- either (\e -> assertFailure ("load credentials: " ++ show e)) pure eCreds
  assertEqual "reset keeps the credential" [cred] creds
  eLoaded <- storeLoadTokens s
  loaded <- either (\e -> assertFailure ("load tokens: " ++ show e)) pure eLoaded
  assertEqual "replacement token present" [replacement] (map fst loaded)

-- | C2x: an ordinary same-id token refresh preserves the stored
-- credential, across close/reopen. The ownership rule covers
-- objects, jobs, AND credentials; the C2 cases pin objects and
-- jobs, the cascade case pins the drop half - this pins the
-- refresh half.
testTokenRefreshPreservesCredential :: Opener -> IO ()
testTokenRefreshPreservesCredential o =
  withStore o $ \s -> do
    (tok, _) <- seedStore s
    let tid = trId tok
        cred = CredentialRecord tid "so-pin-1" (Just "user-pin-1")
        tok' = tok { trLabel = "seed-token-relabeled" }
    r <- storeCommit s emptyDelta { sdPutCredentials = [cred] }
    assertEqual "credential put commits" Committed r
    r2 <- storeCommit s emptyDelta { sdPutTokens = [tok'] }
    assertEqual "refresh commits" Committed r2
    eCreds <- storeLoadCredentials s
    creds <- either (assertFailure . show) pure eCreds
    assertEqual "refresh preserves the credential" [cred] creds
    storeClose s
    withStore o $ \s2 -> do
      eCreds2 <- storeLoadCredentials s2
      creds2 <- either (assertFailure . show) pure eCreds2
      assertEqual "credential survives reopen after refresh" [cred] creds2

-- | 'Show' on a credential redacts both PINs (kind and length
-- only); the home token renders normally.
testCredentialShowRedacted :: Opener -> IO ()
testCredentialShowRedacted _ = do
  let cred = CredentialRecord (TokenId 7) "so-pin-1" (Just "user-pin-1")
      redacted :: Int -> String
      redacted n = "{\"redacted\":true,\"kind\":\"pin\",\"length\":" ++ show n ++ "}"
  assertEqual "credential Show redacted"
    ("CredentialRecord {crToken = " ++ show (TokenId 7) ++ ", crSoPin = "
      ++ redacted 8 ++ ", crUserPin = Just " ++ redacted 10 ++ "}")
    (show cred)
  assertEqual "uninitialized Show"
    ("CredentialRecord {crToken = " ++ show (TokenId 7) ++ ", crSoPin = "
      ++ redacted 8 ++ ", crUserPin = Nothing}")
    (show (cred { crUserPin = Nothing }))
