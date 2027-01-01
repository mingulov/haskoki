{- | ObjectTests Handles: handle guards and the op corpus.
-}
{-# LANGUAGE OverloadedStrings #-}
module ObjectTests.Handles
  ( caseHandleTableStays
  , caseHandleGuard
  ) where

import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Control.Monad (foldM)
import qualified Data.ByteString.Char8 as BC8
import Test.Tasty.HUnit (assertBool)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Model
  ( Model (..)
  )
import Haskoki.Object (resolveHandle)
import Haskoki.Request
  ( FunctionId (..)
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import ObjectTests.Fixtures

-- | A handle that is dead leaves the table, however its object or its
-- binding went: a long-running program makes any number of them, and every
-- search walks the table. Numbers are never given twice all the same.
caseHandleTableStays :: IO ()
caseHandleTableStays = do
  (sid, m1) <- openSession seeded
  (_, m2) <- runCommit m1 (createReq sid [classData, label "stays"])
  mU <- loginAs m2 sid
  (_, m3) <- runCommit mU
    (createReq sid [classData, label "private", (AttrToken, ValBool True), (AttrPrivate, ValBool True)])
  let rounds step = foldM (\m _ -> step m) m3 [1 .. 5 :: Int]
      destroyed m = do
        (pc, a) <- runCommit m (createReq sid [classData, label "gone"])
        h <- commitHandle pc
        snd <$> runCommit a (destroyReq sid h)
      closed m = do
        (sid2, a) <- openSession m
        (_, b) <- runCommit a (createReq sid2 [classData, label "gone"])
        snd <$> runCommit b (mkRequest F_CloseSession (Just sid2))
      loggedOut m = do
        (_, a) <- runCommit m (logoutReq sid)
        b <- loginAs a sid
        snd <$> runCommit b (findReq sid [])
      check name step = do
        m <- rounds step
        assertEqual (name ++ ": bindings") 2 (Handles.size (mHandles m))
        pure m
  mD <- check "destroy" destroyed
  assertBool "numbers go on" (mNextHandle mD > mNextHandle m3)
  _ <- check "close session" closed
  _ <- check "logout" loggedOut
  pure ()

data HOp = HCreate !Int | HDestroy !Int
  deriving (Eq, Show)

-- | Next LCG value (Numerical Recipes constants).
lcgNext :: Word64 -> Word64
lcgNext s = s * 6364136223846793005 + 1442695040888963407

genHOp :: Word64 -> (HOp, Word64)
genHOp s0 =
  let s1 = lcgNext s0
      s2 = lcgNext s1
      n = fromIntegral (s2 `mod` 5) :: Int
  in case s1 `mod` 3 of
    2 -> (HDestroy n, s2)
    _ -> (HCreate n, s2)

genHSeq :: Word64 -> Int -> [HOp]
genHSeq seed n = go seed n []
  where
    go :: Word64 -> Int -> [HOp] -> [HOp]
    go _ 0 acc = reverse acc
    go s k acc = let (op, s') = genHOp s in go s' (k - 1) (op : acc)

hCorpus :: [(Word64, Int)]
hCorpus = [(seed, len) | seed <- [1 .. 40], len <- [1, 5, 12]]

caseHandleGuard :: IO ()
caseHandleGuard = mapM_ check hCorpus
  where
    check :: (Word64, Int) -> IO ()
    check (seed, len) = do
      (sid, m0) <- openSession seeded
      let ops = genHSeq seed len
          tag = " seed=" ++ show seed ++ " len=" ++ show len
      (created, destroyed, mFinal) <- runHOps sid m0 ops [] []
      assertEqual ("handles distinct" ++ tag) (length created)
        (length (Map.fromList [(h, ()) | h <- created] :: Map.Map ExternalHandle ()))
      mapM_ (assertDead tag mFinal) destroyed
      mapM_ (assertLive tag mFinal destroyed) created

runHOps :: SessionId -> Model -> [HOp] -> [ExternalHandle] -> [ExternalHandle]
         -> IO ([ExternalHandle], [ExternalHandle], Model)
runHOps _ m [] created destroyed = pure (created, destroyed, m)
runHOps sid m (op : rest) created destroyed = case op of
  HCreate n -> do
    (pc, m') <- runCommit m (createReq sid [classData, label (BC8.pack (show n))])
    h <- commitHandle pc
    assertBool "fresh handle never reappears" (h `notElem` (created ++ destroyed))
    mapM_ (assertDead "mid-run" m') destroyed
    runHOps sid m' rest (created ++ [h]) destroyed
  HDestroy _k | null created ->
    runHOps sid m rest created destroyed
  HDestroy k -> do
    let h = created !! (k `mod` length created)
    if h `elem` destroyed
      then do
        (code, m') <- runReject m (destroyReq sid h)
        assertEqual "double destroy faults" CKR_OBJECT_HANDLE_INVALID code
        runHOps sid m' rest created destroyed
      else do
        (_, m') <- runCommit m (destroyReq sid h)
        assertDead "after destroy" m' h
        runHOps sid m' rest created (destroyed ++ [h])

assertDead :: String -> Model -> ExternalHandle -> IO ()
assertDead tag m h =
  assertEqual ("destroyed handle faults" ++ tag) Nothing (resolveHandle m h)

assertLive :: String -> Model -> [ExternalHandle] -> ExternalHandle -> IO ()
assertLive tag m destroyed h
  | h `elem` destroyed = pure ()
  | otherwise = case resolveHandle m h of
      Just _ -> pure ()
      Nothing -> assertFailure ("live handle lost" ++ tag ++ ": " ++ show h)

-- ---------------------------------------------------------------------------
-- Part 4 cases: redaction and the partial outcome
-- ---------------------------------------------------------------------------
