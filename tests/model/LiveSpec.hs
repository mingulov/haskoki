{- | The live control file: parser, renderer, call counting, and the
watch that notices a new version. The effects on a loaded module are
driven by @tests/c/consumer_live_control.c@.
-}
module LiveSpec (spec) where

import Data.List (isInfixOf)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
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
  , testCase "a slot table replaces what it names" caseSlots
  , testCase "answers: attributes, mechanisms, lengths" caseAnswers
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
  , "attributes = [\"CKA_LABEL:missing\", \"0x102:stop\", \"CKA_ISSUER:length:0\", \"CKA_SUBJECT:value:00fF\"]"
  , "hide_mechanisms = [\"CKM_AES_GCM\", \"0x80000001\"]"
  , "long_output = [\"C_Sign:8\"]"
  , "[slot.1]"
  , "fail = []"
  , "[slot.12]"
  , "token_present = true"
  , "long_output = [\"C_Digest:1\"]"
  ]

exampleSettings :: LiveSettings
exampleSettings = LiveSettings
  { lsWriteProtected = Just True
  , lsTokenPresent = Just False
  , lsFail = Just
      [ FailRule "C_Sign" (OnlyCall 3) "CKR_DEVICE_ERROR"
      , FailRule "C_GetSlotList" EveryCall "CKR_GENERAL_ERROR"
      ]
  , lsDelay = Just [DelayRule "C_Sign" 500]
  , lsDropSessions = Just 1
  , lsPinChangeRequired = Just True
  , lsProtectedAuth = Just False
  , lsMaxSessions = Just 2
  , lsMaxObjects = Just 10
  , lsAttributes = Just
      [ AttrRule "CKA_LABEL" 3 AnswerMissing
      , AttrRule "0x102" 0x102 AnswerStop
      , AttrRule "CKA_ISSUER" 0x81 (AnswerLength 0)
      , AttrRule "CKA_SUBJECT" 0x101 (AnswerValue (BS.pack [0, 0xFF]))
      ]
  , lsHideMechanisms = Just [("CKM_AES_GCM", 0x1087), ("0x80000001", 0x80000001)]
  , lsLongOutput = Just [LongRule "C_Sign" 8]
  , lsSlots = Map.fromList
      [ (1, noEffects { lsFail = Just [] })
      , (12, noEffects { lsTokenPresent = Just True, lsLongOutput = Just [LongRule "C_Digest" 1] })
      ]
  }

-- | A module with these slots.
parse :: String -> Either String LiveSettings
parse = parseLive [0, 1, 12]

caseRoundTrip :: Assertion
caseRoundTrip = do
  assertEqual "parsed" (Right exampleSettings) (parse example)
  assertEqual "rendered" (Right exampleSettings) (parse (renderLive exampleSettings))
  assertEqual "empty" (Right noEffects) (parse "")
  assertEqual "a list over several lines" (parse "fail = [\"C_Sign:3:CKR_DEVICE_ERROR\"]")
    (parse "fail = [\n  'C_Sign:3:CKR_DEVICE_ERROR', # the third\n]\n")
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
  , ("attributes = [\"CKA_LABEL\"]", ":missing, :stop")
  , ("attributes = [\"CKA_LABLE:missing\"]", "CKA_LABLE")
  , ("attributes = [\"0x:missing\"]", "unknown attribute")
  , ("attributes = [\"CKA_LABEL:gone\"]", ":missing, :stop")
  , ("attributes = [\"CKA_LABEL:length:65537\"]", "65536")
  , ("attributes = [\"CKA_LABEL:length:-1\"]", "65536")
  , ("attributes = [\"CKA_LABEL:value:123\"]", "hexadecimal")
  , ("attributes = [\"CKA_LABEL:value:zz\"]", "hexadecimal")
  , ("attributes = [\"CKA_WRAP_TEMPLATE:length:5\"]", "template")
  , ("hide_mechanisms = [\"CKM_AES_GMC\"]", "CKM_AES_GMC")
  , ("hide_mechanisms = \"CKM_AES_GCM\"", "wrong type")
  , ("long_output = [\"C_GetSlotList:1\"]", "C_GetSlotList")
  , ("long_output = [\"C_SignInit:1\"]", "C_SignInit")
  , ("long_output = [\"C_Sign:0\"]", "1 to 1000000")
  , ("long_output = [\"C_Sign\"]", "FUNCTION:BYTES")
  , ("[slot.1]\nmax_sessions = 2", "max_sessions counts for the whole module")
  , ("[slot.1]\nmax_objects = 2", "max_objects counts for the whole module")
  , ("[slot.1]\nfail = [\"C_GetInfo:*:CKR_DEVICE_ERROR\"]", "C_GetInfo names no slot")
  , ("[slot.1]\ndelay_ms = [\"C_WaitForSlotEvent:5\"]", "C_WaitForSlotEvent names no slot")
  , ("[slot.1]\nwrite_protect = true", "[slot.1]: unknown key")
  , ("[slot.2]\nwrite_protected = true", "no such slot")
  , ("[slot.01]\nwrite_protected = true", "unknown section")
  , ("[slot]\nwrite_protected = true", "unknown section")
  , ("fail = []\nfail = []", "line 2: fail is already in line 1")
  , ("[slot.1]\n[slot.1]", "line 2: [slot.1] is already in line 1")
  ]
  where
    refused (text, why) = case parse text of
      Left msg -> assertBool (text ++ " says why: " ++ msg) (why `isInfixOf` msg)
      Right s -> assertFailure (text ++ " accepted: " ++ show s)

caseCounting :: Assertion
caseCounting = do
  assertEqual "C_Sign, calls 1 to 4" [(0, 500), (0, 500), (0x30, 500), (0, 500)]
    (map (callEffect exampleSettings "C_Sign") [1 .. 4])
  assertEqual "C_GetSlotList, every call" [(5, 0), (5, 0)]
    (map (callEffect exampleSettings "C_GetSlotList") [1, 77])
  assertEqual "another function" (0, 0) (callEffect exampleSettings "C_Digest" 3)

caseSlots :: Assertion
caseSlots = do
  let s = either error id (parse "write_protected = true\ndrop_sessions = 3\nfail = [\"C_Sign:1:CKR_DEVICE_ERROR\"]\nmax_sessions = 5\n[slot.1]\nwrite_protected = false\nfail = []\n")
      view f = map (\slot -> f (forSlot slot s)) [Nothing, Just 0, Just 1]
  assertEqual "replaced" [Just True, Just True, Just False] (view lsWriteProtected)
  assertEqual "taken over" [Just 3, Just 3, Just 3] (view lsDropSessions)
  assertEqual "module bounds" [Just 5, Just 5, Just 5] (view lsMaxSessions)
  assertEqual "an empty list replaces too" [1, 1, 0] (view (maybe 9 length . lsFail))

caseAnswers :: Assertion
caseAnswers = do
  assertEqual "attributes" [Just AnswerMissing, Just AnswerStop, Nothing]
    (map (attributeAnswer exampleSettings) [3, 0x102, 0])
  assertEqual "mechanisms" [True, True, False]
    (map (mechanismHidden exampleSettings) [0x1087, 0x80000001, 0x1085])
  assertEqual "lengths" [8, 0] (map (extraLength exampleSettings) ["C_Sign", "C_Digest"])
  assertEqual "lengths of slot 12" [0, 1]
    (map (extraLength (forSlot (Just 12) exampleSettings)) ["C_Sign", "C_Digest"])

caseSet :: Assertion
caseSet = do
  let setIn slot k v = either error id . setLiveKey [0, 1, 12] slot k v
      set = setIn Nothing
      slots = setIn (Just 12) "long_output" "C_Digest:1" . setIn (Just 12) "token_present" "true"
        . set "attributes" "CKA_LABEL:missing,0x102:stop,CKA_ISSUER:length:0,CKA_SUBJECT:value:00ff"
        . set "hide_mechanisms" "CKM_AES_GCM, 0x80000001" . set "long_output" "C_Sign:8"
      states = set "max_objects" "10" . set "max_sessions" "2"
        . set "protected_auth" "false" . set "pin_change_required" "true"
      s = states $ set "drop_sessions" "1" (set "delay_ms" "C_Sign:500" (set "fail"
        "C_Sign:3:CKR_DEVICE_ERROR, C_GetSlotList:*:CKR_GENERAL_ERROR"
        (set "token_present" "false" (set "write_protected" "true" noEffects))))
  assertEqual "built key by key" exampleSettings { lsSlots = Map.delete 1 (lsSlots exampleSettings) }
    (slots s)
  assertEqual "a second value replaces the first" [DelayRule "C_Digest" 1]
    (concat (lsDelay (set "delay_ms" "C_Digest:1" s)))
  assertEqual "an empty value clears the key" Nothing (lsFail (set "fail" "" s))
  assertEqual "the last key of a slot takes its table along" noEffects
    (setIn (Just 1) "fail" "" (setIn (Just 1) "fail" "C_Sign:1:CKR_DEVICE_ERROR" noEffects))
  let refused slot (k, v) = either (const (pure ())) (assertFailure . show)
        (setLiveKey [0, 1] slot k v s)
  mapM_ (refused (Just 1)) [("max_sessions", "3"), ("fail", "C_GetInfo:*:CKR_HOST_MEMORY")]
  refused (Just 2) ("write_protected", "true")
  mapM_ (refused Nothing)
    [("nonsense", "1"), ("write_protected", "yes"), ("drop_sessions", "x"), ("fail", "C_Sign"), ("max_sessions", "0")]

caseWatch :: Assertion
caseWatch = do
  path <- absentPath
  watch <- newWatch path [0, 1, 12]
  news0 <- checkFile watch
  assertEqual "absent" (NewSettings noEffects noEffects) news0
  news1 <- checkFile watch
  assertEqual "still absent" SameFile news1
  replace path example
  news2 <- checkFile watch
  assertEqual "a file appears" (NewSettings noEffects exampleSettings) news2
  effects <- mapM (const (countCall watch Nothing "C_Sign")) [1 .. 3 :: Int]
  assertEqual "the third call fails" [0, 0, 0x30] [code | (code, _, _) <- effects]
  replace path "token_present = maybe\n"
  news3 <- checkFile watch
  case news3 of
    BadFile _ -> pure ()
    other -> assertFailure ("a bad file: " ++ show other)
  news4 <- checkFile watch
  assertEqual "reported once" SameFile news4
  every <- countCall watch Nothing "C_GetSlotList"
  assertEqual "the old settings stay" (5, 0, 0) every
  replace path example
  _ <- checkFile watch
  again <- mapM (const (countCall watch Nothing "C_Sign")) [1 .. 3 :: Int]
  assertEqual "a new version counts from the start" [0, 0, 0x30] [code | (code, _, _) <- again]
  let rule c = "fail = [\"C_Sign:2:" ++ c ++ "\"]\n"
  replace path (rule "CKR_DEVICE_ERROR" ++ "[slot.1]\n" ++ rule "CKR_HOST_MEMORY")
  _ <- checkFile watch
  counted <- mapM (\slot -> countCall watch (Just slot) "C_Sign") [0, 1, 0, 1]
  assertEqual "a slot table counts its own calls, the top level all"
    [0, 0, 0, 2] [code | (code, _, _) <- counted]
  replace path example
  _ <- checkFile watch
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
