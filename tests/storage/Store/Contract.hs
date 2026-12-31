{- | Store contract cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.Contract
  ( Opener (..)
  , contractSpec
  , expectInspect
  , expectLoaded
  , freshObject
  , idTmpl
  , memoryOpener
  , sqliteOpener
  ) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import Store.Contract.Credentials
import Store.Contract.Fixtures (Opener (..), expectInspect, memoryOpener, sqliteOpener, withOpener)
import Store.Contract.Identity
import Store.Contract.Ownership
import Store.Contract.Persistence
import Store.Contract.Reservations
import Store.Contract.Tokens

-- | The shared backend contract. Every backend runs every case here.
contractSpec :: String -> IO Opener -> TestTree
contractSpec label mkOpener = testGroup label
  [ testCase "persist-close-reload keeps logical data, mints fresh handles" $
      withOpener mkOpener (testPersistReloadFresh . openCurrent)
  , testCase "second writer fails explicitly" $
      withOpener mkOpener testSecondWriter
  , testCase "stale close does not release the new owner" $
      withOpener mkOpener staleCloseDoesNotReleaseNewOwner
  , testCase "close/reopen preserves stored bytes exactly" $
      withOpener mkOpener testBytePreservation
  , testCase "legacy rows reload verbatim and report the key defaults" $
      withOpener mkOpener testLegacyReloadVerbatim
  , testCase "empty store loads empty" $
      withOpener mkOpener testEmptyLoadsEmpty
  , testCase "revision conflict refuses the whole delta atomically" $
      withOpener mkOpener testRevisionAtomic
  , testCase "job records round-trip with recipe or result" $
      withOpener mkOpener testJobsRoundTrip
  , testCase "reset kills old generation ids" $
      withOpener mkOpener testResetKillsOldIds
  , testCase "puts referencing missing tokens refuse" $
      withOpener mkOpener testMissingTokenRefs
  , testCase "stored bytes contain no pointers or handles" $
      withOpener mkOpener testNoPointerBytes
  , testCase "second token on one slot refuses" $
      withOpener mkOpener testSlotUnique
  , testCase "ordinary token refresh preserves owned children" $
      withOpener mkOpener tokenRefreshPreservesChildren
  , testCase "byte-identical token put preserves owned children" $
      withOpener mkOpener unchangedTokenPutPreservesChildren
  , testCase "mixed token and object puts preserve other children" $
      withOpener mkOpener mixedTokenAndObjectPutPreservesOtherChildren
  , testCase "dropped token cannot resurrect children on recreate" $
      withOpener mkOpener dropRecreateCannotResurrectChildren
  , testCase "killed competing openers never strand the identity" $
      withOpener mkOpener testKilledOpener
  , testCase "token slot moves commit identically in either put order" $
      withOpener mkOpener tokenSlotMovesAreOrderIndependent
  , testCase "reservation hands out increasing durable ids" $
      withOpener mkOpener testReserveIncreasing
  , testCase "reservation reconciles with stored jobs without lowering" $
      withOpener mkOpener testReserveReconciles
  , testCase "reset and drop keep the high-water mark" $
      withOpener mkOpener testReserveSurvivesReset
  , testCase "id space refuses before wrap" $
      withOpener mkOpener testReserveExhaustion
  , testCase "claim authority is handle-scoped" $
      withOpener mkOpener testClaimAuthorityHandleScoped
  , testCase "corrupt counter fails closed" $
      withOpener mkOpener testReserveCorrupt
  , testCase "legacy reset before first reservation never reuses" $
      withOpener mkOpener testLegacyResetCovers
  , testCase "legacy token drop before first reservation never reuses" $
      withOpener mkOpener testLegacyDropCovers
  , testCase "legacy job drop before first reservation never reuses" $
      withOpener mkOpener testLegacyJobDropCovers
  , testCase "phantom job drop burns nothing" $
      withOpener mkOpener testPhantomDropBurnsNothing
  , testCase "corrupt mark stays failed-closed across deletes" $
      withOpener mkOpener testCorruptDeleteStaysClosed
  , testCase "identity reconciliation seeds new tokens, keeps durable ones" $
      withOpener mkOpener testIdentitySeedAppend
  , testCase "reordered catalog refuses without touching bytes" $
      withOpener mkOpener testIdentityReorderRefuses
  , testCase "middle insertion refuses, append seeds" $
      withOpener mkOpener testIdentityInsertion
  , testCase "removed entry refuses and preserves durable data" $
      withOpener mkOpener testIdentityRemovalRefuses
  , testCase "relabeled entry refuses, durable label authoritative" $
      withOpener mkOpener testIdentityLabelChangeKeepsStored
  , testCase "explicit slot moves reassign slots atomically" $
      withOpener mkOpener testIdentitySlotMoves
  , testCase "fresh store seeds every configured token" $
      withOpener mkOpener testIdentityFreshSeeds
  , testCase "auth commits persist counters and locks, never the login" $
      withOpener mkOpener testAuthDurableOnly
  , testCase "stored auth bytes carry no principal or session" $
      withOpener mkOpener testAuthBytesRedacted
  , testCase "credentials round-trip across close/reopen" $
      withOpener mkOpener testCredentialsRoundTrip
  , testCase "credential put for a missing token refuses" $
      withOpener mkOpener testCredentialMissingToken
  , testCase "token drop cascades the credential" $
      withOpener mkOpener testCredentialCascade
  , testCase "token refresh preserves the credential" $
      withOpener mkOpener testTokenRefreshPreservesCredential
  , testCase "reset keeps the credential" $
      withOpener mkOpener testResetKeepsCredential
  , testCase "refused commits preserve stored bytes" $
      withOpener mkOpener testRefusedPreservesBytes
  , testCase "credential Show redacts both PINs" $
      withOpener mkOpener testCredentialShowRedacted
  ]
