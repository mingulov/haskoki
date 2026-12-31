{-# LANGUAGE OverloadedStrings #-}
module OperationSpec (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase)

import OperationTests.Admission
import OperationTests.CipherSign
import OperationTests.Dual

spec :: TestTree
spec = testGroup "operation lifecycles"
  [ testCase "gcm encrypt init admits canonical params" caseGcmInit
  , testCase "ccm encrypt init admits canonical params" caseCcmInit
  , testCase "digest/encrypt pair permitted, same-kind rejected" casePairVsConflict
  , testCase "init checks source routes before engine caps" caseInitLegality
  , testCase "init enforces key shape and usage" caseInitKeyPolicy
  , testCase "bad mechanism parameter at init is MECHANISM_PARAM_INVALID" caseMechParamCode
  , testCase "stale or unknown key handle at init is KEY_HANDLE_INVALID" caseKeyHandleCode
  , testCase "context gate consumes only at the first data call" caseGate
  , testCase "digest multipart: update, update, final" caseDigestMultipart
  , testCase "Digest updates stream without buffering" caseDigestStreamsNoBuffer
  , testCase "Digest final consumes the stream" caseDigestFinalConsumes
  , testCase "digest one-shot after update is rejected" caseOneShotAfterUpdate
  , testCase "repeated rejected one-shots release every time" caseOneShotAfterUpdateRepeated
  , testCase "oversize digest one-shot releases the stream" caseDigestOneShotBoundReleases
  , testCase "gate-denied digest calls release the stream" caseDigestGateDenyReleases
  , testCase "digest final short buffer keeps the slot" caseDigestShortRetry
  , testCase "digest failure terminates the slot" caseDigestFailureTerminates
  , testCase "a held grant passes unmarked operations by" casePremature
  , testCase "pending-auth presence gates context admission" caseHasAuthPendingOp
  , testCase "cancel dropping a pending op kills the grant" caseCancelDropsPendingAuth
  , testCase "grant for one key never authorizes the next" caseGrantTwoKey
  , testCase "second pending init refused under grant" caseSecondPendingInitRefused
  , testCase "pkcs7 pad and unpad vectors" casePkcs7
  , testCase "encrypt multipart equals one-shot" caseCipherMultipart
  , testCase "update split table" caseUpdateSplitTable
  , testCase "update short buffer refuses without consuming" caseUpdateShortNoConsume
  , testCase "streamed-but-drained slot still blocks one-shot" caseStreamedDrainedMarker
  , testCase "decrypt update advances the chaining value" caseDecryptChainsRunningIv
  , testCase "ecb decrypt streams without a chaining value" caseEcbDecryptNoChain
  , testCase "encrypt update chains the next chunk from the answer" caseEncryptChainsFromAnswer
  , testCase "encrypt/decrypt roundtrip with padding" caseCipherRoundtrip
  , testCase "unpadded length denies terminate the slot" caseCipherLengths
  , testCase "cts stealing floor and buffer-all" caseCtsFloor
  , testCase "aes stream rows accept any length" caseAesStreamFloor
  , testCase "decrypt bad padding fails terminally" caseCipherBadPad
  , testCase "cipher short buffer retry then failure" caseCipherShortFail
  , testCase "empty-output query stages for the recall" caseEmptyQueryStages
  , testCase "always-auth encrypt consumes at first update" caseAuthConsumeUpdate
  , testCase "grantless first update terminates the slot" caseAuthLateFails
  , testCase "oversized padded block rejected at init" caseCipherBlockRange
  , testCase "cipher spec bounds admit and refuse at init" caseCipherSpecBounds
  , testCase "recover spec bounds admit and refuse at init" caseRecoverSpecBounds
  , testCase "corrupt cipher shape refuses without crashing" caseCipherCorruptShape
  , testCase "sign multipart and verify roundtrip" caseSignRoundtrip
  , testCase "a verify takes the calls of its own init only" caseVerifyForms
  , testCase "Guard: sign updates stay buffered" caseSignStaysBuffered
  , testCase "Guard: verify updates stay buffered" caseVerifyStaysBuffered
  , testCase "verify mismatch frees with SIGNATURE_INVALID" caseVerifyMismatch
  , testCase "verify empty signature fails without effect" caseVerifyEmpty
  , testCase "verify one-shot after update terminates" caseVerifyOneShotAfterUpdate
  , testCase "sign one-shot after update rejected" caseSignOneShotAfterUpdate
  , testCase "sign short buffer retry; failure terminates" caseSignShortFail
  , testCase "raw DSA digest floor refuses short input" caseRawDsaFloor
  , testCase "EdDSA init admits NULL as pure, refuses rest" caseEddsaParams
  , testCase "SSL3 MAC init takes byte lengths 4 to 8" caseSsl3MacParams
  , testCase "X9.31 init takes empty params only" caseX931InitParams
  , testCase "raw X9.31 final refuses with a listed code" caseX931FinalInput
  , testCase "Poly1305 init takes empty params only" casePoly1305InitParams
  , testCase "ML-DSA init admits empty, refuses bad hedge/overlong" caseMldsaParams
  , testCase "recover roundtrip" caseRecoverRoundtrip
  , testCase "recover oversize data fails terminally" caseRecoverOversize
  , testCase "recover over-capacity block reports len-range" caseRecoverOverCapacity
  , testCase "recover tampered block fails" caseRecoverTampered
  , testCase "recovery slots reject multipart" caseRecoverNoMultipart
  , testCase "dual init conflicts with singles and itself" caseDualConflicts
  , testCase "dual update matches separate updates" caseDualUpdate
  , testCase "dual final equals non-combined outputs" caseDualFinal
  , testCase "dual decrypt padded tail matches standalone" caseDualDecryptTail
  , testCase "dual short-output retry replays pending only" caseDualShortRetry
  , testCase "dual failure terminates" caseDualFailure
  , testCase "dual consumes the grant at first update" caseDualAuth
  , testCase "preflight admits and rejects from lengths alone" casePreflightLengths
  , testCase "appendBuffered stores admitted bytes, denies past bound" caseAppendBufferedSlot
  , testCase "preflight rejects oversized cipher updates first" casePreflightCipherUpdate
  , testCase "preflight admits exact-boundary cipher one-shot" casePreflightCipherOneShot
  , testCase "preflight bounds sign updates past the bound" casePreflightSignUpdate
  , testCase "preflight rejects oversized verify one-shot" casePreflightVerifyOneShot
  , testCase "preflight bounds message parts; outer survives" casePreflightMessageNext
  , testCase "preflight rejects oversized dual update" casePreflightDualUpdate
  , testCase "rsa-pkcs cipher: one-shot plans, multipart refuses" caseRsaPkcsCipher
  , testCase "rsa-pkcs cipher: final retry refuses and terminates" caseRsaPkcsCipherFinalRetry
  , testCase "rsa-pkcs cipher: init enforces the public/private key roles" caseRsaPkcsCipherKeyRoles
  , testCase "HMAC sign updates stream without buffering" caseHmacSignStreams
  , testCase "HMAC verify updates stream without buffering" caseHmacVerifyStreams
  , testCase "HMAC final without update one-shots over empty" caseHmacFinalWithoutUpdate
  , testCase "past-bound DSA sign update is DATA_LEN_RANGE" caseHmacSignBound
  , testCase "oversize DSA verify one-shot is DATA_LEN_RANGE" caseHmacVerifyBound
  , testCase "oversize HMAC one-shot is DATA_LEN_RANGE" caseHmacOneShotBound
  ]

-- ---------------------------------------------------------------------------
-- Fixtures
-- ---------------------------------------------------------------------------
