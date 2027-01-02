{- | The live control file: parser, renderer, call counting, and the
watch that notices a new version. The effects on a loaded module are
driven by @tests/c/consumer_live_control.c@.
-}
{-# LANGUAGE OverloadedStrings #-}
module LiveSpec (spec) where

import Data.List (isInfixOf, nub, sort)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, listToMaybe)
import System.Directory (getTemporaryDirectory, removeFile, renameFile)
import System.IO (hClose, openTempFile)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (Assertion, assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Der (curveTable, primeCurveBits)
import Haskoki.Runtime.Config (Config (..), ControlCfg (..), defaultConfig)
import Haskoki.Runtime.Live
import ServedCalls (parseConfig)

spec :: TestTree
spec = testGroup "Live control"
  [ testCase "the file parses and renders back" caseRoundTrip
  , testCase "whatever is not understood is an error" caseRefused
  , testCase "a rule hits its call and no other" caseCounting
  , testCase "which rule wins" caseWinners
  , testCase "the rules of 0.8 mean what they meant" caseOldRules
  , testCase "a slot table replaces what it names" caseSlots
  , testCase "answers: attributes, mechanisms, lengths" caseAnswers
  , testCase "hide and attribute rows keep their entry ordinal" caseEntryOrdinals
  , testCase "delayed rows carry both revisions" caseEntryRevisions
  , testCase "generation allowlists" caseGenAllow
  , testCase "command-line values" caseSet
  , testCase "the example files for real devices" caseDevices
  , testCase "sessions dropped again and again" caseDrop
  , testCase "the watch: absent, new, bad and removed files" caseWatch
  , testCase "control.file is off by default and never empty" caseConfig
  , testCase "one-shot limit read for open and check" caseReadLimits
  , testCase "a file over 64 KiB is ignored, at the limit it counts" caseSizeLimit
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
  , "async_pending_polls = 3"
  , "attributes = [\"CKA_LABEL:missing\", \"0x102:stop\", \"CKA_ISSUER:length:0\", \"CKA_SUBJECT:value:00fF\"]"
  , "mechanisms = [\"CKM_AES_GCM\", \"CKM_ECDSA\"]"
  , "hide_mechanisms = [\"CKM_AES_GCM\", \"0x80000001\"]"
  , "report = [\"C_Verify*:2-:CKR_OK\", \"C_CreateObject:1:0x80000001\"]"
  , "output = [\"C_Sign:longer:8\", \"C_Digest*:length:0\", \"*:flip\"]"
  , "crash = [\"C_Login:3-5\"]"
  , "[slot.1]"
  , "fail = []"
  , "[slot.12]"
  , "token_present = true"
  , "output = [\"C_Digest:longer:1\"]"
  ]

exampleSettings :: LiveSettings
exampleSettings = LiveSettings
  { lsWriteProtected = Just True
  , lsTokenPresent = Just False
  , lsFail = Just
      [ Rule "C_Sign:3:CKR_DEVICE_ERROR" "C_Sign" (Calls 3 (Just 3), 0x30)
      , Rule "C_GetSlotList:*:CKR_GENERAL_ERROR" "C_GetSlotList" (Calls 1 Nothing, 5)
      ]
  , lsReport = Just
      [ Rule "C_Verify*:2-:CKR_OK" "C_Verify*" (Calls 2 Nothing, 0)
      , Rule "C_CreateObject:1:0x80000001" "C_CreateObject" (Calls 1 (Just 1), 0x80000001)
      ]
  , lsOutput = Just
      [ Rule "C_Sign:longer:8" "C_Sign" (Longer 8)
      , Rule "C_Digest*:length:0" "C_Digest*" (Length 0)
      , Rule "*:flip" "*" Flip
      ]
  , lsCrash = Just [Rule "C_Login:3-5" "C_Login" (Calls 3 (Just 5))]
  , lsDelay = Just [Rule "C_Sign:500" "C_Sign" 500]
  , lsDropSessions = Just 1
  , lsPinChangeRequired = Just True
  , lsProtectedAuth = Just False
  , lsMaxSessions = Just 2
  , lsMaxObjects = Just 10
  , lsAsyncPendingPolls = Just 3
  , lsAttributes = Just
      [ AttrRule "CKA_LABEL:missing" 3 AnswerMissing
      , AttrRule "0x102:stop" 0x102 AnswerStop
      , AttrRule "CKA_ISSUER:length:0" 0x81 (AnswerLength 0)
      , AttrRule "CKA_SUBJECT:value:00fF" 0x101 (AnswerValue (BS.pack [0, 0xFF]))
      ]
  , lsMechanisms = Just [("CKM_AES_GCM", 0x1087), ("CKM_ECDSA", 0x1041)]
  , lsHideMechanisms = Just [("CKM_AES_GCM", 0x1087), ("0x80000001", 0x80000001)]
  , lsGenRsaSizes = Nothing
  , lsGenEcCurves = Nothing
  , lsSlots = Map.fromList
      [ (1, noEffects { lsFail = Just [] })
      , (12, noEffects { lsTokenPresent = Just True, lsOutput = Just [Rule "C_Digest:longer:1" "C_Digest" (Longer 1)] })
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
  assertEqual "no pending poll" (Right (Just 0))
    (lsAsyncPendingPolls <$> parse "async_pending_polls = 0\n")
  assertEqual "a thousand pending polls" (Right (Just 1000))
    (lsAsyncPendingPolls <$> parse "async_pending_polls = 1000\n")
  assertEqual "experimental name hides" (Right (Just [("CKM_KMAC128", 0x1e)]))
    (lsHideMechanisms <$> parse "hide_mechanisms = [\"CKM_KMAC128\"]\n")
  assertEqual "experimental hex hides" (Right (Just [("0x1e", 0x1e)]))
    (lsHideMechanisms <$> parse "hide_mechanisms = [\"0x1e\"]\n")

-- | Each file is understood, refuses functions and leaves mechanisms.
caseDevices :: Assertion
caseDevices = mapM_ device ["aws-cloudhsm", "google-cloud-kms", "yubikey"]
  where
    device name = do
      text <- readFile ("examples/devices/" ++ name ++ ".toml")
      case parse text of
        Left why -> assertFailure (name ++ ": " ++ why)
        Right s -> do
          assertBool (name ++ " has CKM_ECDSA")
            (maybe False (any ((== "CKM_ECDSA") . fst)) (lsMechanisms s))
          assertBool (name ++ " refuses C_SeedRandom")
            (maybe False (any (("C_SeedRandom:" `isInfixOf`) . ruleText)) (lsFail s))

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
  , ("fail = [\"C_Initialize:1-:CKR_DEVICE_ERROR\"]", "C_Initialize")
  , ("fail = [\"C_Initial*:*:CKR_DEVICE_ERROR\"]", "does not include C_Initialize")
  , ("fail = [\"C_Sign:5-3:CKR_DEVICE_ERROR\"]", "call 3 comes before call 5")
  , ("fail = [\"C_Sign:-3:CKR_DEVICE_ERROR\"]", "call number")
  , ("fail = [\"C_Sign:0-3:CKR_DEVICE_ERROR\"]", "call number")
  , ("fail = [\"C_Sign:1-2-3:CKR_DEVICE_ERROR\"]", "call number")
  , ("fail = [\"C_Sign:1:0x0\"]", "not a failure")
  , ("fail = [\"C_Sign:1:48\"]", "unknown return code 48")
  , ("fail = [\"C_Sign:1:0x100000000\"]", "unknown return code")
  , ("fail = [\":1:CKR_DEVICE_ERROR\"]", "function is missing")
  , ("fail = [\"C_*Init:1:CKR_DEVICE_ERROR\"]", "at the end")
  , ("fail = [\"C_Sing*:1:CKR_DEVICE_ERROR\"]", "begins with C_Sing")
  , ("delay_ms = [\"C_Finalize*:5\"]", "begins with C_Finalize")
  , ("report = [\"C_Sign:CKR_OK\"]", "report entry \"C_Sign:CKR_OK\"")
  , ("report = [\"C_Finalize:*:CKR_OK\"]", "C_Finalize")
  , ("crash = [\"C_Sign\"]", "FUNCTION:CALL")
  , ("crash = [\"C_Sign:3:CKR_OK\"]", "FUNCTION:CALL")
  , ("delay_ms = [\"C_Sign:600001\"]", "600000")
  , ("delay_ms = [\"C_GetInterface:5\"]", "C_GetInterface")
  , ("drop_sessions = -1", "drop_sessions")
  , ("async_pending_polls = -1", "0 to 1000")
  , ("async_pending_polls = 1001", "0 to 1000")
  , ("async_pending_polls = true", "wrong type")
  , ("async_pending_polls = many", "needs a number")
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
  , ("mechanisms = [\"CKM_AES_GMC\"]", "mechanisms: unknown mechanism CKM_AES_GMC")
  , ("gen_rsa_sizes = []", "at least one entry")
  , ("gen_rsa_sizes = [\"1025\"]", "even, 1024 to 4096")
  , ("gen_rsa_sizes = [\"512\"]", "even, 1024 to 4096")
  , ("gen_rsa_sizes = [\"4097\"]", "even, 1024 to 4096")
  , ("gen_rsa_sizes = [\"many\"]", "not a number")
  , ("gen_rsa_sizes = 2048", "wrong type")
  , ("gen_ec_curves = []", "at least one entry")
  , ("gen_ec_curves = [\"P-999\"]", "not a supported prime curve")
  , ("gen_ec_curves = [\"sect283k1\"]", "not a supported prime curve")
  , ("gen_ec_curves = [\"Ed25519\"]", "not a supported prime curve")
  , ("gen_ec_curves = [\"secp256r1\"]", "not a supported prime curve")
  , ("gen_ec_curves = \"P-256\"", "wrong type")
  , ("long_output = [\"C_Sign:8\"]", "unknown key: long_output")
  , ("output = [\"C_GetSlotList:flip\"]", "C_GetSlotList has no output buffer")
  , ("output = [\"C_Login*:flip\"]", "C_Login* has no output buffer")
  , ("output = [\"C_SignInit:longer:1\"]", "C_SignInit has no output buffer")
  , ("output = [\"C_Sign:longer:0\"]", "1 to 1000000")
  , ("output = [\"C_Sign:length:1000001\"]", "0 to 1000000")
  , ("output = [\"C_Sign:flip:1\"]", ":longer:N, :length:N or :flip")
  , ("output = [\"C_Sign:8\"]", ":longer:N, :length:N or :flip")
  , ("[slot.1]\nreport = [\"C_GetSlotL*:*:CKR_DEVICE_ERROR\"]", "C_GetSlotL* names no slot")
  , ("[slot.1]\ncrash = [\"C_GetInfo:1\"]", "C_GetInfo names no slot")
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

-- | What these calls get, one after the other: the slot and the function.
calls :: String -> [(Maybe Int, String)] -> IO [Effect]
calls text cs = do
  path <- absentPath
  replace path text
  watch <- newWatch path [0, 1, 12]
  news <- checkFile watch
  case news of
    NewSettings _ _ -> mapM (\(slot, f) -> countCall watch slot f Nothing) cs <* removeFile path
    other -> assertFailure (text ++ ": " ++ show other)

caseReadLimits :: Assertion
caseReadLimits = do
  path <- absentPath
  replace path "max_sessions = 2\nmax_objects = 10\n"
  readLiveLimits path [0] >>= assertEqual "limits read" (Just 2, Just 10)
  removeFile path
  readLiveLimits path [0] >>= assertEqual "absent file" (Nothing, Nothing)
  replace path "max_objects = bogus\n"
  readLiveLimits path [0] >>= assertEqual "bad file" (Nothing, Nothing)
  removeFile path

times :: Int -> String -> [(Maybe Int, String)]
times n f = replicate n (Nothing, f)

caseCounting :: Assertion
caseCounting = do
  let failures text cs = map efFail <$> calls text cs
      hit = Just 0x30
      rule who which = "fail = [\"" ++ who ++ ":" ++ which ++ ":CKR_DEVICE_ERROR\"]"
  failures (rule "C_Sign" "2") (times 3 "C_Sign") >>= assertEqual "2" [Nothing, hit, Nothing]
  failures (rule "C_Sign" "2-") (times 4 "C_Sign") >>= assertEqual "2-" [Nothing, hit, hit, hit]
  failures (rule "C_Sign" "2-3") (times 4 "C_Sign") >>= assertEqual "2-3" [Nothing, hit, hit, Nothing]
  failures (rule "C_Sign" "*") (times 2 "C_Sign") >>= assertEqual "*" [hit, hit]
  failures (rule "C_Sign*" "3") (times 1 "C_SignInit" ++ times 1 "C_Digest" ++ times 1 "C_SignUpdate" ++ times 2 "C_SignFinal")
    >>= assertEqual "a * counts the calls of all its functions" [Nothing, Nothing, Nothing, hit, Nothing]
  failures (rule "*" "*") (times 1 "C_Initialize" ++ times 1 "C_GetInfo")
    >>= assertEqual "C_Initialize is not in a *" [Nothing, hit]
  failures (rule "C_Initialize" "*") (times 1 "C_Initialize") >>= assertEqual "C_Initialize" [hit]
  failures ("[slot.1]\n" ++ rule "C_Sign*" "2")
    [(Just 1, "C_SignInit"), (Just 0, "C_Sign"), (Just 0, "C_Sign"), (Just 1, "C_Sign"), (Nothing, "C_Sign")]
    >>= assertEqual "a slot table counts the calls to its slot" [Nothing, Nothing, Nothing, hit, Nothing]
  delays <- calls "delay_ms = [\"C_Sign*:5\"]" (times 1 "C_SignFinal" ++ times 1 "C_Digest")
  assertEqual "delays" [5, 0] (map efDelay delays)

caseWinners :: Assertion
caseWinners = do
  first <- calls "fail = [\"C_Sign:2:0x80000001\", \"*:*:CKR_DEVICE_ERROR\"]" (times 2 "C_Sign")
  assertEqual "the first rule of a list that fits" [Just 0x30, Just 0x80000001] (map efFail first)
  each <- calls (unlines
    [ "delay_ms = [\"C_Sign:7\"]", "crash = [\"C_Sign:1\"]", "fail = [\"C_Sign:1-2:CKR_DEVICE_ERROR\"]"
    , "report = [\"C_Sign:*:CKR_OK\"]", "output = [\"C_Sign:flip\"]" ]) (times 3 "C_Sign")
  let fr k t s n = FiredRule k t s (Just 0) n "global" 1 1
  assertEqual "between the lists: the crash, the failure, then the others together"
    [ Effect 7 True Nothing Nothing Nothing False
        [fr "delay_ms" "C_Sign:7" "C_Sign" 1, fr "crash" "C_Sign:1" "C_Sign" 1] 1 0 1 1
    , Effect 7 False (Just 0x30) Nothing Nothing False
        [fr "delay_ms" "C_Sign:7" "C_Sign" 2, fr "fail" "C_Sign:1-2:CKR_DEVICE_ERROR" "C_Sign" 2] 2 0 2 1
    , Effect 7 False Nothing (Just (Flip, fr "output" "C_Sign:flip" "C_Sign" 3)) (Just 0) False
        [fr "delay_ms" "C_Sign:7" "C_Sign" 3, fr "report" "C_Sign:*:CKR_OK" "C_Sign" 3] 3 0 3 1 ] each
  patterns <- calls "fail = [\"C_Sign*:2:CKR_DEVICE_ERROR\"]\ndelay_ms = [\"C_Digest:0\"]\nmechanisms = []"
    (times 1 "C_SignInit" ++ times 1 "C_Digest" ++ times 1 "C_Sign")
  assertEqual "a row for a rule that hit, with its own count"
    [[], [], ["fail C_Sign*:2:CKR_DEVICE_ERROR, call 2"]] (map (map firedText . efFired) patterns)
  output <- calls "output = [\"*:length:0\"]" (times 1 "C_Sign" ++ times 1 "C_GetSlotList")
  assertEqual "output only where bytes come out" [Just (Length 0), Nothing] (map (fmap fst . efOutput) output)

-- | A call that no rule hits.
noEffect :: Effect
noEffect = Effect 0 False Nothing Nothing Nothing False [] 0 0 0 0

-- | Every rule of the 0.8 pages, with its calls and codes.
caseOldRules :: Assertion
caseOldRules = do
  got <- calls "fail = [\"C_Sign:3:CKR_DEVICE_ERROR\", \"C_GetSlotList:*:CKR_GENERAL_ERROR\"]\ndelay_ms = [\"C_Sign:500\"]"
    (times 4 "C_Sign" ++ times 2 "C_GetSlotList" ++ times 3 "C_Digest")
  assertEqual "codes" ([Nothing, Nothing, Just 0x30, Nothing] ++ replicate 2 (Just 5) ++ replicate 3 Nothing)
    (map efFail got)
  assertEqual "delays" (replicate 4 500 ++ replicate 5 0) (map efDelay got)
  assertEqual "nothing else" (replicate 9 noEffect)
    [e { efFail = Nothing, efDelay = 0, efFired = [], efEntryHide = 0, efEntryAttr = 0, efEntryMech = 0
       , efEntryRevision = 0 } | e <- got]

caseSlots :: Assertion
caseSlots = do
  let s = either error id (parse "write_protected = true\ndrop_sessions = 3\nfail = [\"C_Sign:1:CKR_DEVICE_ERROR\"]\nmax_sessions = 5\n[slot.1]\nwrite_protected = false\nfail = []\n")
      view f = map (\slot -> f (forSlot slot s)) [Nothing, Just 0, Just 1]
  assertEqual "replaced" [Just True, Just True, Just False] (view lsWriteProtected)
  assertEqual "taken over" [Just 3, Just 3, Just 3] (view lsDropSessions)
  assertEqual "module bounds" [Just 5, Just 5, Just 5] (view lsMaxSessions)
  assertEqual "an empty list replaces too" [1, 1, 0] (view (maybe 9 length . lsFail))
  let paced = either error id (parse "async_pending_polls = 3\n[slot.1]\nasync_pending_polls = 0\n")
      pace f = map (\slot -> f (forSlot slot paced)) [Nothing, Just 0, Just 1]
  assertEqual "pending polls replace per slot" [Just 3, Just 3, Just 0] (pace lsAsyncPendingPolls)

caseAnswers :: Assertion
caseAnswers = do
  assertEqual "attributes" [Just AnswerMissing, Just AnswerStop, Nothing]
    (map (fmap fst . attributeAnswer exampleSettings) [3, 0x102, 0])
  assertEqual "not listed" [True, True, True, False]
    (map (mechanismHidden exampleSettings) [0x1087, 0x80000001, 0x1085, 0x1041])
  assertEqual "refused" [False, True, True, False]
    (map (mechanismRefused exampleSettings) [0x1087, 0x80000001, 0x1085, 0x1041])
  assertEqual "without the setting" [True, False]
    (map (mechanismHidden exampleSettings { lsMechanisms = Nothing }) [0x1087, 0x1085])
  path <- absentPath
  replace path "mechanisms = [\"CKM_ECDSA\"]\nfail = [\"C_SignInit:3:CKR_DEVICE_ERROR\"]\nreport = [\"C_SignInit:4:CKR_OK\"]\n"
  watch <- newWatch path [0]
  _ <- checkFile watch
  got <- mapM (countCall watch (Just 0) "C_SignInit") [Just 0x1041, Just 0x1042, Just 0x1042, Just 0x1e, Nothing]
  removeFile path
  assertEqual "a call with another mechanism; fail wins, report replaces it"
    [Nothing, Just 0x70, Just 0x30, Just 0, Nothing] (map efFail got)
  assertEqual "refused, whatever the code says (a fail wins over the refusal)"
    [False, True, False, True, False] (map efRefused got)
  assertEqual "and the trace says why"
    [ [], ["mechanisms without CKM_ECDSA_SHA1, call 2"], ["fail C_SignInit:3:CKR_DEVICE_ERROR, call 3"]
    , ["mechanisms without CKM_KMAC128, call 4", "report C_SignInit:4:CKR_OK, call 4"], [] ]
    (map (map firedText . efFired) got)
  assertEqual "whole-list refusals carry no index; list entries do"
    [ [], [Nothing], [Just 0], [Nothing, Just 0], [] ]
    (map (map frIndex . efFired) got)

-- | The trace callbacks report the calling call's number, not the
-- counter's latest: two overlapping calls must not share an ordinal.
caseEntryOrdinals :: Assertion
caseEntryOrdinals = do
  lists <- calls "hide_mechanisms = [\"CKM_RSA_PKCS\"]" (times 2 "C_GetMechanismList")
  assertEqual "each List call numbers itself at entry" [1, 2] (map efEntryHide lists)
  attrs <- calls "attributes = [\"CKA_LABEL:missing\"]" (times 2 "C_GetAttributeValue")
  assertEqual "each GetAttr call numbers itself at entry" [1, 2] (map efEntryAttr attrs)
  path <- absentPath
  replace path "hide_mechanisms = [\"CKM_RSA_PKCS\"]\nattributes = [\"CKA_LABEL:missing\"]\n"
  watch <- newWatch path [0]
  NewSettings _ s <- checkFile watch
  let code = maybe 0 snd (listToMaybe (fromMaybe [] (lsHideMechanisms (forSlot Nothing s))))
      text = maybe "" (\(AttrRule t _ _) -> t) (listToMaybe (fromMaybe [] (lsAttributes (forSlot Nothing s))))
  _ <- countCall watch Nothing "C_GetMechanismList" Nothing
  _ <- countCall watch Nothing "C_GetMechanismList" Nothing
  mHide <- mechanismFired watch Nothing "C_GetMechanismList" code 1 1 1
  assertEqual "the hide row keeps the first call's number" (Just 1) (frOrdinal <$> mHide)
  _ <- countCall watch Nothing "C_GetAttributeValue" Nothing
  _ <- countCall watch Nothing "C_GetAttributeValue" Nothing
  attr <- attributeFired watch Nothing text 1 1
  assertEqual "the attribute row keeps the first call's number" 1 (frOrdinal attr)
  removeFile path
  path2 <- absentPath
  replace path2 "mechanisms = []\n"
  watch2 <- newWatch path2 [0]
  _ <- checkFile watch2
  _ <- countCall watch2 Nothing "C_GetMechanismInfo" Nothing
  _ <- countCall watch2 Nothing "C_GetMechanismInfo" Nothing
  mRef <- mechanismFired watch2 Nothing "C_GetMechanismInfo" 0x1 9 1 1
  assertEqual "a refused Info row keeps the mechanisms ordinal" (Just 1) (frOrdinal <$> mRef)
  assertEqual "a refused Info row names no entry" (Just Nothing) (frIndex <$> mRef)
  removeFile path2

-- | A call that enters under one revision and traces under a later
-- one reports both: the ordinal alone would collide with a call
-- that entered under the later revision.
caseEntryRevisions :: Assertion
caseEntryRevisions = do
  path <- absentPath
  replace path "hide_mechanisms = [\"CKM_RSA_PKCS\"]\n"
  watch <- newWatch path [0]
  NewSettings _ s1 <- checkFile watch
  let code = maybe 0 snd (listToMaybe (fromMaybe [] (lsHideMechanisms (forSlot Nothing s1))))
  entered <- countCall watch Nothing "C_GetMechanismList" Nothing
  assertEqual "the call numbers itself and notes its revision" (1, 1)
    (efEntryHide entered, efEntryRevision entered)
  replace path "hide_mechanisms = [\"CKM_RSA_PKCS\", \"CKM_SHA256\"]\n"
  news <- checkFile watch
  case news of
    NewSettings _ _ -> pure ()
    _ -> assertFailure "the edit loads as revision 2"
  _ <- countCall watch Nothing "C_GetMechanismList" Nothing
  mHide <- mechanismFired watch Nothing "C_GetMechanismList" code
    (efEntryHide entered) 1 (efEntryRevision entered)
  assertEqual "the delayed row keeps the entry ordinal" (Just 1) (frOrdinal <$> mHide)
  assertEqual "the delayed row notes the entry revision" (Just 1) (frEntryRevision <$> mHide)
  assertEqual "the delayed row notes the deciding revision" (Just 2) (frRevision <$> mHide)
  mLater <- mechanismFired watch Nothing "C_GetMechanismList" code 1 1 2
  assertEqual "the later call shares the ordinal but not the entry revision"
    (Just 1, Just 2) ((frOrdinal <$> mLater), (frEntryRevision <$> mLater))
  removeFile path

-- | Per-slot generation allowlists (#127): RSA sizes and prime
-- curves parse, render back, refuse bad entries and empty lists, and
-- a slot table replaces what it names while the rest falls back to
-- the global lists.
caseGenAllow :: Assertion
caseGenAllow = do
  let sizes = parse "gen_rsa_sizes = [\"1024\", \"2048\"]\n"
  assertEqual "RSA sizes"
    (Right (Just [("1024", 1024), ("2048", 2048)])) (lsGenRsaSizes <$> sizes)
  let curves = parse "gen_ec_curves = [\"P-256\", \"P-384\"]\n"
  assertEqual "EC curves"
    (Right (Just [("P-256", "P-256"), ("P-384", "P-384")])) (lsGenEcCurves <$> curves)
  case (sizes, curves) of
    (Right s, Right c) -> do
      assertEqual "sizes render back" (Right s) (parse (renderLive s))
      assertEqual "curves render back" (Right c) (parse (renderLive c))
    (Left why, _) -> assertFailure why
    (_, Left why) -> assertFailure why
  assertEqual "a repeated entry is harmless"
    (Right (Just [("2048", 2048), ("2048", 2048)]))
    (lsGenRsaSizes <$> parse "gen_rsa_sizes = [\"2048\", \"2048\"]\n")
  let s = either error id
        (parse "gen_rsa_sizes = [\"1024\"]\ngen_ec_curves = [\"P-256\"]\n[slot.1]\ngen_rsa_sizes = [\"2048\"]\n")
      view f = map (\slot -> f (forSlot slot s)) [Nothing, Just 0, Just 1]
  assertEqual "sizes replace per slot"
    [Just [("1024", 1024)], Just [("1024", 1024)], Just [("2048", 2048)]]
    (view lsGenRsaSizes)
  assertEqual "curves fall back to the global list"
    [Just [("P-256", "P-256")], Just [("P-256", "P-256")], Just [("P-256", "P-256")]]
    (view lsGenEcCurves)
  assertEqual "the listable curves are the prime rows of the curve table"
    (sort [n | (n, _, _, _) <- curveTable, not ("sect" `BS.isPrefixOf` n)])
    (sort (map fst primeCurveBits))
  assertEqual "command-line sizes"
    (Right (Just [("1024", 1024), ("2048", 2048)]))
    (lsGenRsaSizes <$> setLiveKey [0, 1, 12] Nothing "gen_rsa_sizes" "1024, 2048" noEffects)
  assertEqual "command-line curves"
    (Right (Just [("P-384", "P-384")]))
    (lsGenEcCurves . forSlot (Just 1)
      <$> setLiveKey [0, 1, 12] (Just 1) "gen_ec_curves" "P-384" noEffects)
  case setLiveKey [0, 1, 12] Nothing "gen_ec_curves" "P-999" noEffects of
    Left _ -> pure ()
    Right bad -> assertFailure ("accepted: " ++ show bad)

caseSet :: Assertion
caseSet = do
  let setIn slot k v = either error id . setLiveKey [0, 1, 12] slot k v
      set = setIn Nothing
      slots = setIn (Just 12) "output" "C_Digest:longer:1" . setIn (Just 12) "token_present" "true"
        . set "attributes" "CKA_LABEL:missing,0x102:stop,CKA_ISSUER:length:0,CKA_SUBJECT:value:00fF"
        . set "mechanisms" "CKM_AES_GCM,CKM_ECDSA" . set "hide_mechanisms" "CKM_AES_GCM, 0x80000001"
        . set "output" "C_Sign:longer:8,C_Digest*:length:0,*:flip" . set "crash" "C_Login:3-5"
        . set "report" "C_Verify*:2-:CKR_OK, C_CreateObject:1:0x80000001"
      states = set "max_objects" "10" . set "max_sessions" "2"
        . set "protected_auth" "false" . set "pin_change_required" "true"
        . set "async_pending_polls" "3"
      s = states $ set "drop_sessions" "1" (set "delay_ms" "C_Sign:500" (set "fail"
        "C_Sign:3:CKR_DEVICE_ERROR, C_GetSlotList:*:CKR_GENERAL_ERROR"
        (set "token_present" "false" (set "write_protected" "true" noEffects))))
  assertEqual "built key by key" exampleSettings { lsSlots = Map.delete 1 (lsSlots exampleSettings) }
    (slots s)
  assertEqual "a second value replaces the first" [Rule "C_Digest:1" "C_Digest" 1]
    (concat (lsDelay (set "delay_ms" "C_Digest:1" s)))
  assertEqual "an empty value clears the key" Nothing (lsFail (set "fail" "" s))
  assertEqual "the last key of a slot takes its table along" noEffects
    (setIn (Just 1) "fail" "" (setIn (Just 1) "fail" "C_Sign:1:CKR_DEVICE_ERROR" noEffects))
  let refused slot (k, v) = either (const (pure ())) (assertFailure . show)
        (setLiveKey [0, 1] slot k v s)
  mapM_ (refused (Just 1)) [("max_sessions", "3"), ("fail", "C_GetInfo:*:CKR_HOST_MEMORY")]
  refused (Just 2) ("write_protected", "true")
  mapM_ (refused Nothing)
    [("nonsense", "1"), ("write_protected", "yes"), ("drop_sessions", "x"), ("fail", "C_Sign"), ("max_sessions", "0")
    , ("async_pending_polls", "1001"), ("async_pending_polls", "-1"), ("async_pending_polls", "many")]

-- | Each time another value for every slot that is meant, and the same for
-- the others.
caseDrop :: Assertion
caseDrop = do
  let again slot clock s = either error id (dropAgain [0, 1] slot clock s)
      view s = [fromMaybe 0 (lsDropSessions (forSlot (Just n) s)) | n <- [0, 1]]
      start = either error id (parseLive [0, 1] "fail = [\"C_Sign:1:CKR_DEVICE_ERROR\"]\ndrop_sessions = 7\n")
      steps = scanl (\s (slot, clock) -> again slot clock s) start
        [(Nothing, 6), (Nothing, 20), (Just 1, 21), (Just 1, 21), (Nothing, 22), (Just 0, 5000000000000)]
  assertEqual "values" [[7, 7], [8, 8], [21, 21], [21, 22], [21, 23], [24, 24]] (map view (take 6 steps))
  assertBool "in range" (all (\n -> n >= 1 && n <= 1000000000) (view (last steps)))
  -- A module may miss a version of the file, so no value comes again.
  let quick = concatMap (take 1 . view) (take 4 (iterate (again Nothing 20) (again Nothing 20 noEffects)))
  assertEqual "in one millisecond" [21, 22, 23, 24] quick
  assertEqual "after the last number" [[21, 21], [22, 22]]
    (map view (take 2 (drop 1 (iterate (again Nothing 20) noEffects { lsDropSessions = Just 1000000000 }))))
  assertEqual "nothing else changes" [lsFail start] (nub (map lsFail steps))
  assertEqual "no empty table stays" noEffects { lsDropSessions = Just 3 }
    (again Nothing 2 (again (Just 1) 1 noEffects))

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
  effects <- mapM (const (countCall watch Nothing "C_Sign" Nothing)) [1 .. 3 :: Int]
  assertEqual "the third call fails" [Nothing, Nothing, Just 0x30] (map efFail effects)
  replace path "token_present = maybe\n"
  news3 <- checkFile watch
  case news3 of
    BadFile _ -> pure ()
    other -> assertFailure ("a bad file: " ++ show other)
  news4 <- checkFile watch
  assertEqual "reported once" SameFile news4
  every <- countCall watch Nothing "C_GetSlotList" Nothing
  assertEqual "the old settings stay" (Just 5) (efFail every)
  replace path example
  _ <- checkFile watch
  again <- mapM (const (countCall watch Nothing "C_Sign" Nothing)) [1 .. 3 :: Int]
  assertEqual "a new version counts from the start" [Nothing, Nothing, Just 0x30] (map efFail again)
  let rule c = "fail = [\"C_Sign:2:" ++ c ++ "\"]\n"
  replace path (rule "CKR_DEVICE_ERROR" ++ "[slot.1]\n" ++ rule "CKR_HOST_MEMORY")
  _ <- checkFile watch
  counted <- mapM (\slot -> countCall watch (Just slot) "C_Sign" Nothing) [0, 1, 0, 1]
  assertEqual "a slot table counts its own calls, the top level all"
    [Nothing, Nothing, Nothing, Just 2] (map efFail counted)
  replace path example
  _ <- checkFile watch
  removeFile path
  news5 <- checkFile watch
  assertEqual "a removed file ends the effects" (NewSettings exampleSettings noEffects) news5

absentPath :: IO FilePath
absentPath = do
  dir <- getTemporaryDirectory
  (path, h) <- openTempFile dir "haskoki-live.toml"
  hClose h
  removeFile path
  pure path

replace :: FilePath -> String -> IO ()
replace path text = writeFile (path ++ ".new") text >> renameFile (path ++ ".new") path

-- | The file-size contract (#104): a file over 64 KiB is ignored,
-- for a client that has settings and for a fresh one, and a file of
-- exactly 64 KiB counts. A comment pads a valid file to the byte.
caseSizeLimit :: Assertion
caseSizeLimit = do
  path <- absentPath
  let padded n = "token_present = false  # " ++ replicate n 'x' ++ "\n"
  assertEqual "65510 pads to the limit" 65536 (length (padded 65510))
  assertEqual "65511 pads one over" 65537 (length (padded 65511))
  watch <- newWatch path [0]
  _ <- checkFile watch
  replace path "fail = [\"C_Sign:*:CKR_DEVICE_ERROR\"]\n"
  news <- checkFile watch
  case news of
    NewSettings _ _ -> pure ()
    other -> assertFailure ("settings: " ++ show other)
  replace path (padded 65511)
  tooBig <- BS.length <$> BS.readFile path
  assertEqual "one byte over on disk" 65537 tooBig
  over <- checkFile watch
  assertEqual "ignored, and the trace says why" (BadFile "larger than 64 KiB") over
  stayed <- countCall watch Nothing "C_Sign" Nothing
  assertEqual "the old settings stay" (Just 0x30) (efFail stayed)
  fresh <- newWatch path [0]
  newsFresh <- checkFile fresh
  assertEqual "ignored for a fresh client too" (BadFile "larger than 64 KiB") newsFresh
  currentSettings fresh Nothing >>= assertEqual "no effects" noEffects
  replace path (padded 65510)
  fit <- BS.length <$> BS.readFile path
  assertEqual "exactly 64 KiB on disk" 65536 fit
  ok <- checkFile fresh
  case ok of
    NewSettings _ now -> assertEqual "token_present" (Just False) (lsTokenPresent now)
    other -> assertFailure ("at the limit: " ++ show other)
  removeFile path

caseConfig :: Assertion
caseConfig = do
  assertEqual "default" Nothing (ccFile (cfgControl defaultConfig))
  assertEqual "set" (Right (Just "/run/live.toml"))
    (ccFile . cfgControl <$> parseConfig "[control]\nfile = \"/run/live.toml\"\n")
  case parseConfig "[control]\nfile = \"\"\n" of
    Left _ -> pure ()
    Right _ -> assertFailure "an empty path was accepted"
