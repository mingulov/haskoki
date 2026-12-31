{-# LANGUAGE OverloadedStrings #-}
module MessageSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import MessageTests.Dialogue
import MessageTests.Vertical
import MessageTests.NativeParams

spec :: TestTree
spec = testGroup "message operations"
  [ testCase "two messages under one outer context, then outer final" caseTwoMessages
  , testCase "null recall re-reports staged length" caseNullRecallReReports
  , testCase "message init conflicts and arg shape" caseMessageInitConflicts
  , testCase "invalid ordering rejected without mutation" caseMessageOrdering
  , testCase "message error keeps the outer context" caseMessageErrorKeepsOuter
  , testCase "oversize part aborts the message only" caseMessageOverflow
  , testCase "unpadded length errors abort the message" caseMessageLengths
  , testCase "oversize abort idles the message, clears staged" caseMessageAbortOversize
  , testCase "auth gate consumes at first begin" caseMessageAuth
  , testCase "aad bound into cipher effects, refused for sign" caseMessageAad
  , testCase "classic and message calls do not mix" caseClassicMessageMixing
  , testCase "decrypt vertical with pad checks" caseDecryptVertical
  , testCase "sign vertical: multipart equals one-shot" caseSignVertical
  , testCase "verify vertical: verdicts end the message" caseVerifyVertical
  , testCase "pre-hash ML message paths use init params" casePrehashMlMessage
  , testCase "pre-hash SLH message paths use init params" casePrehashSlhMessage
  , testCase "family and codec mismatch rejected" caseFamilyCodecMismatch
  , testCase "message params decode with family aad rule" caseMessageParamsDecode
  , testCase "nonce writeback through nested regions" caseNonceWriteback
  , testCase "tag split and writeback" caseTagSplitWriteback
  , testCase "toy aead binds nonce aad and tag" caseToyAeadEndToEnd
  , testCase "message boundary init frames" caseMessageInitFrames
  , testCase "message boundary begin frames" caseMessageBeginFrames
  , testCase "message boundary one-shot frames" caseMessageOneShotFrames
  , testCase "message boundary next frames" caseMessageNextFrames
  , testCase "message boundary decode bounds" caseMessageDecodeBounds
  , testCase "message boundary owned frames" caseMessageOwnedFrames
  , testCase "message boundary request regions" caseMessageRequestRegions
  , testCase "rsa-pkcs message: one-shot plans, begin refuses" caseRsaPkcsMessage
  , testCase "single-part rsa rows refuse per-message params" caseSingleRsaMsgParams
  , testCase "single-part rsa sign rows refuse per-message params" caseSingleRsaSignMsgParams
  , testCase "single-part rsa cipher rows refuse message aad" caseSingleRsaCipherMsgAad
  , testCase "doomed pre-hash one-shot spends no grant" casePrehashOneShotNoGrantSpend
  , testCase "doomed cipher one-shot length spends no grant" caseCipherLengthNoGrantSpend
  , testCase "raw X9.31 message calls name the bad input" caseX931MessageInput
  , testCase "oaep message one-shot keeps per-message params" caseOaepMsgParamsAccepted
  , testCase "empty per-message params keep the init params" caseEmptyMsgParamsKeepInit
  ]

-- ---------------------------------------------------------------------------
-- Fixtures
-- ---------------------------------------------------------------------------
