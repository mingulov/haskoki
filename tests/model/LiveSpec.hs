{- | The live control file: parser, renderer, call counting, and the
watch that notices a new version. The effects on a loaded module are
driven by @tests/c/consumer_live_control.c@.
-}
module LiveSpec (spec) where

import Data.List (isInfixOf)
import System.Directory (getTemporaryDirectory, removeFile, renameFile)
import System.IO (hClose, openTempFile)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Runtime.Config (Config (..), ControlCfg (..), defaultConfig, parseConfig)
import Haskoki.Runtime.Live

spec :: TestTree
spec = testGroup "Live control"
  [ testCase "the file parses and renders back" caseRoundTrip
  , testCase "whatever is not understood is an error" caseRefused
  , testCase "a rule hits its call and no other" caseCounting
  , testCase "command-line values" caseSet
  , testCase "the watch: absent, new, bad and removed files" caseWatch
  , testCase "control.file is off by default and never empty" caseConfig
  ]

example :: String
example = unlines
  [ "write_protected = true   # comment"
  , "token_present = false"
  , "fail  = [\"C_Sign:3:CKR_DEVICE_ERROR\", \"C_GetSlotList:*:CKR_GENERAL_ERROR\"]"
  , "delay_ms = [\"C_Sign:500\"]"
  , "drop_sessions = 1"
  , "pin_change_required = true"
  , "protected_auth = false"
  , "max_sessions = 2"
  , "max_objects = 10"
  ]

exampleSettings :: LiveSettings
exampleSettings = LiveSettings
  { lsWriteProtected = Just True
  , lsTokenPresent = Just False
  , lsFail =
      [ FailRule "C_Sign" (OnlyCall 3) "CKR_DEVICE_ERROR"
      , FailRule "C_GetSlotList" EveryCall "CKR_GENERAL_ERROR"
      ]
  , lsDelay = [DelayRule "C_Sign" 500]
  , lsDropSessions = 1
  , lsPinChangeRequired = Just True
  , lsProtectedAuth = Just False
  , lsMaxSessions = Just 2
  , lsMaxObjects = Just 10
  }

caseRoundTrip :: Assertion
caseRoundTrip = do
  assertEqual "parsed" (Right exampleSettings) (parseLive example)
  assertEqual "rendered" (Right exampleSettings) (parseLive (renderLive exampleSettings))
  assertEqual "empty" (Right noEffects) (parseLive "")
  assertEqual "nothing to render" "" (renderLive noEffects)

caseRefused :: Assertion
caseRefused = mapM_ refused
  [ ("write_protected = 1", "write_protected")
  , ("write_protect = true", "write_protect")
  , ("[control]\nfail = []", "section")
  , ("fail = [\"C_Sign:CKR_DEVICE_ERROR\"]", "FUNCTION:CALL:CKR_NAME")
  , ("fail = [\"C_Sing:1:CKR_DEVICE_ERROR\"]", "C_Sing")
  , ("fail = [\"C_Sign:1:CKR_DEVICE_EROR\"]", "CKR_DEVICE_EROR")
  , ("fail = [\"C_Sign:1:CKR_OK\"]", "not a failure")
  , ("fail = [\"C_Sign:0:CKR_DEVICE_ERROR\"]", "call number")
  , ("fail = [\"C_Sign:x:CKR_DEVICE_ERROR\"]", "call number")
  , ("fail = [\"C_Finalize:*:CKR_DEVICE_ERROR\"]", "C_Finalize")
  , ("fail = [\"C_GetFunctionList:*:CKR_DEVICE_ERROR\"]", "C_GetFunctionList")
  , ("fail = [\"C_Initialize:2:CKR_DEVICE_ERROR\"]", "C_Initialize")
  , ("delay_ms = [\"C_Sign:600001\"]", "600000")
  , ("delay_ms = [\"C_GetInterface:5\"]", "C_GetInterface")
  , ("drop_sessions = -1", "drop_sessions")
  ]
  where
    refused (text, why) = case parseLive text of
      Left msg -> assertBool (text ++ " says why: " ++ msg) (why `isInfixOf` msg)
      Right s -> assertFailure (text ++ " accepted: " ++ show s)

caseCounting :: Assertion
caseCounting = do
  assertEqual "C_Sign, calls 1 to 4" [(0, 500), (0, 500), (0x30, 500), (0, 500)]
    (map (callEffect exampleSettings "C_Sign") [1 .. 4])
  assertEqual "C_GetSlotList, every call" [(5, 0), (5, 0)]
    (map (callEffect exampleSettings "C_GetSlotList") [1, 77])
  assertEqual "another function" (0, 0) (callEffect exampleSettings "C_Digest" 3)

caseSet :: Assertion
caseSet = do
  let set k v = either error id . setLiveKey k v
      states = set "max_objects" "10" . set "max_sessions" "2"
        . set "protected_auth" "false" . set "pin_change_required" "true"
      s = states $ set "drop_sessions" "1" (set "delay_ms" "C_Sign:500" (set "fail"
        "C_Sign:3:CKR_DEVICE_ERROR, C_GetSlotList:*:CKR_GENERAL_ERROR"
        (set "token_present" "false" (set "write_protected" "true" noEffects))))
  assertEqual "built key by key" exampleSettings s
  assertEqual "a second value replaces the first" [DelayRule "C_Digest" 1]
    (lsDelay (set "delay_ms" "C_Digest:1" s))
  assertEqual "an empty value clears the key" [] (lsFail (set "fail" "" s))
  mapM_ (\(k, v) -> either (const (pure ())) (assertFailure . show) (setLiveKey k v s))
    [("nonsense", "1"), ("write_protected", "yes"), ("drop_sessions", "x"), ("fail", "C_Sign"), ("max_sessions", "0")]

caseWatch :: Assertion
caseWatch = do
  path <- absentPath
  watch <- newWatch path
  news0 <- checkFile watch
  assertEqual "absent" (NewSettings noEffects noEffects) news0
  news1 <- checkFile watch
  assertEqual "still absent" SameFile news1
  replace path example
  news2 <- checkFile watch
  assertEqual "a file appears" (NewSettings noEffects exampleSettings) news2
  effects <- mapM (const (countCall watch "C_Sign")) [1 .. 3 :: Int]
  assertEqual "the third call fails" [0, 0, 0x30] (map fst effects)
  replace path "token_present = maybe\n"
  news3 <- checkFile watch
  case news3 of
    BadFile _ -> pure ()
    other -> assertFailure ("a bad file: " ++ show other)
  news4 <- checkFile watch
  assertEqual "reported once" SameFile news4
  every <- countCall watch "C_GetSlotList"
  assertEqual "the old settings stay" (5, 0) every
  replace path example
  _ <- checkFile watch
  again <- mapM (const (countCall watch "C_Sign")) [1 .. 3 :: Int]
  assertEqual "a new version counts from the start" [0, 0, 0x30] (map fst again)
  removeFile path
  news5 <- checkFile watch
  assertEqual "a removed file ends the effects" (NewSettings exampleSettings noEffects) news5
  where
    absentPath = do
      dir <- getTemporaryDirectory
      (path, h) <- openTempFile dir "haskoki-live.toml"
      hClose h
      removeFile path
      pure path
    replace path text = writeFile (path ++ ".new") text >> renameFile (path ++ ".new") path

caseConfig :: Assertion
caseConfig = do
  assertEqual "default" Nothing (ccFile (cfgControl defaultConfig))
  assertEqual "set" (Right (Just "/run/live.toml"))
    (ccFile . cfgControl <$> parseConfig "[control]\nfile = \"/run/live.toml\"\n")
  case parseConfig "[control]\nfile = \"\"\n" of
    Left _ -> pure ()
    Right _ -> assertFailure "an empty path was accepted"
