{- | MessageTests Dialogue: message sessions, ordering and errors.
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageTests.Dialogue
  ( caseTwoMessages
  , caseNullRecallReReports
  , caseMessageInitConflicts
  , caseMessageOrdering
  , caseMessageErrorKeepsOuter
  , caseMessageOverflow
  , caseMessageLengths
  , caseMessageAbortOversize
  , caseMessageAuth
  , caseMessageAad
  , caseClassicMessageMixing
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import Haskoki.Model
  ( SessionState (..)
  )
import Haskoki.Operation
  ( CipherDir (..)
  , CipherSpec (..)
  , CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  , InitArgs (..)
  , InitOutcome (..)
  , KeyPolicy (..)
  , MsgFamily (..)
  , MsgInner (..)
  , MsgState (..)
  , OpAuth (..)
  , SlotKind (..)
  , StepOutcome (..)
  , activeSlots
  , emptySessionOps
  , initMessageOperation
  , initOperation
  , maxBuffered
  , retryStaged
  , slotAuth
  , stagedOf
  )
import Haskoki.Operation.Cipher (finishCipher, planCipherOneShot, planCipherUpdate)
import Haskoki.Operation.Message
  ( MsgBegin (..)
  , MsgNext (..)
  , MsgOneShot (..)
  , AbortInput (..)
  , abortMessageFor
  , finalizeMessage
  , finishMessage
  , lookupMessage
  , messageBuffered
  , planMessageBegin
  , planMessageNext
  , planMessageOneShot
  , retryMessageStaged
  )
import Haskoki.Registry
  ( Operation (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , OutputIntent (..)
  )
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( ReturnCode (..)
  )
import TestSession (testSession)
import MessageTests.Fixtures

caseTwoMessages :: IO ()
caseTwoMessages = do
  let (ops0, initOut) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
  assertEqual "message init ok" CKR_OK (ioCode initOut)
  assertEqual "message init takes the encrypt slot" [SlotEncrypt] (activeSlots ops0)
  -- Message 1, multipart: begin, next, end-next, finish.
  let begin1 = MsgBegin { mbParams = BS.replicate 16 1, mbAad = BS.empty }
      (ops1, st1, b1) = planMessageBegin ops0 testSession MsgEncrypt begin1
  assertEqual "begin ok" CKR_OK (soCode b1)
  assertEqual "begin plans no crypto" [] (soEffects b1)
  let (ops2, st2, n1) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty "hello, " False)
  assertEqual "next ok" CKR_OK (soCode n1)
  assertEqual "intermediate next plans no crypto" [] (soEffects n1)
  let (ops3, st3, nEnd) = planMessageNext ops2 st2 MsgEncrypt
        (MsgNextCipher BS.empty "world" True)
  assertEqual "end-next ok" CKR_OK (soCode nEnd)
  ct1 <- case soEffects nEnd of
    [FxMessageCipher dir _ _ _ aad input] -> do
      assertEqual "end-next direction" DirEncrypt dir
      assertEqual "end-next binds empty aad" BS.empty aad
      -- Padded "hello, world" (12 bytes) to one 16-byte block.
      assertEqual "end-next input is padded concat" 16 (BS.length input)
      let (ops4, fin1) = finishMessage F_EncryptMessageNext MsgEncrypt ops3 SlotEncrypt "ct1"
            (runMessageEffect (FxMessageCipher dir aesCbcMech Nothing BS.empty aad input))
            (IntentBuffer 64)
      assertEqual "message-1 finish ok" CKR_OK (soCode fin1)
      -- The message ended but the OUTER context survives for message 2.
      assertEqual "outer slot survives message end" [SlotEncrypt] (activeSlots ops4)
      assertEqual "one delivery counted" (Just 1) (deliveredCount (lookupMessage ops4 SlotEncrypt))
      pure ops4
    other -> assertFailure ("expected one message-cipher effect, got " ++ show other)
  -- Message 2, one-shot with a short first buffer, then retry.
  let one = MsgOneShotCipher
        { moParams = BS.replicate 16 2, moAad = BS.empty, moInput = "second" }
      (ops5, _, o1) = planMessageOneShot ct1 st3 MsgEncrypt "ct2" one
  assertEqual "one-shot plans ok" CKR_OK (soCode o1)
  ops6 <- case soEffects o1 of
    [fx@(FxMessageCipher {})] -> do
      let (opsS, short) = finishMessage F_EncryptMessage MsgEncrypt ops5 SlotEncrypt "ct2"
            (runMessageEffect fx) (IntentBuffer 2)
      assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
      assertEqual "short keeps the outer slot" [SlotEncrypt] (activeSlots opsS)
      let (opsR, retry) = retryMessageStaged MsgEncrypt opsS SlotEncrypt (IntentBuffer 64)
      assertEqual "retry ok" CKR_OK (soCode retry)
      assertEqual "retry keeps the outer slot" [SlotEncrypt] (activeSlots opsR)
      assertEqual "two deliveries counted" (Just 2) (deliveredCount (lookupMessage opsR SlotEncrypt))
      pure opsR
    other -> assertFailure ("expected one one-shot effect, got " ++ show other)
  -- Outer final frees the slot.
  let (ops7, final) = finalizeMessage MsgEncrypt ops6
  assertEqual "outer final ok" CKR_OK (soCode final)
  assertEqual "outer final frees the slot" [] (activeSlots ops7)
  assertEqual "message gone with the slot" Nothing (lookupMessage ops7 SlotEncrypt)

caseNullRecallReReports :: IO ()
caseNullRecallReReports = do
  let (ops0, i0) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
  assertEqual "message init ok" CKR_OK (ioCode i0)
  let one = MsgOneShotCipher (BS.replicate 16 2) BS.empty "second"
      (ops1, _, o1) = planMessageOneShot ops0 testSession MsgEncrypt "ct" one
  assertEqual "one-shot plans ok" CKR_OK (soCode o1)
  case soEffects o1 of
    [fx] -> do
      let (opsS, short) = finishMessage F_EncryptMessage MsgEncrypt ops1 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 2)
      assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (soCode short)
      assertEqual "short keeps the outer slot" [SlotEncrypt] (activeSlots opsS)
      let (opsQ, requ) = retryMessageStaged MsgEncrypt opsS SlotEncrypt IntentNull
      assertEqual "null recall re-reports" CKR_BUFFER_TOO_SMALL (soCode requ)
      assertEqual "null recall keeps outer slot" [SlotEncrypt] (activeSlots opsQ)
      -- A follow-up buffered retry must still deliver: an unstaged
      -- slot would answer NOT_INITIALIZED, so CKR_OK proves the
      -- staged bytes survived the re-query. Byte-identity comes
      -- from a twin one-shot delivered immediately (no retry
      -- involved): both must produce the same payload.
      let (_, follow) = retryMessageStaged MsgEncrypt opsQ SlotEncrypt (IntentBuffer 64)
      assertEqual "staged bytes survive the re-query" CKR_OK (soCode follow)
      let (opsT0, _) =
            initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
          (opsT1, _, oT) = planMessageOneShot opsT0 testSession MsgEncrypt "ct" one
      case soEffects oT of
        [fxT] -> do
          let (_, direct) = finishMessage F_EncryptMessage MsgEncrypt opsT1 SlotEncrypt "ct"
                (runMessageEffect fxT) (IntentBuffer 64)
          assertEqual "twin delivers directly" CKR_OK (soCode direct)
          assertBool "direct twin stages bytes" (stagedPayload direct /= Nothing)
          assertEqual "re-query preserves staged bytes"
            (stagedPayload direct) (stagedPayload follow)
        otherT -> assertFailure ("expected one one-shot effect, got " ++ show otherT)
    other -> assertFailure ("expected one one-shot effect, got " ++ show other)

-- ---------------------------------------------------------------------------
-- Init conflicts and argument shape
-- ---------------------------------------------------------------------------

digestArgs :: InitArgs
digestArgs = InitArgs
  { iaOp = OpDigest
  , iaMech = sha256Mech
  , iaParams = BS.empty
  , iaKey = Nothing
  , iaCipher = Nothing
  , iaRecover = Nothing
  }

caseMessageInitConflicts :: IO ()
caseMessageInitConflicts = do
  let (ops0, i0) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
  assertEqual "message init ok" CKR_OK (ioCode i0)
  -- A second message init in the same slot conflicts; the first survives.
  let (ops1, i1) =
        initMessageOperation MsgEncrypt testEnv ops0 testSession encryptArgs
  assertEqual "second message init conflicts" CKR_OPERATION_ACTIVE (ioCode i1)
  assertEqual "conflict keeps the first" [SlotEncrypt] (activeSlots ops1)
  -- A classic init in a message-held slot conflicts too.
  let (_, ic) = initOperation testEnv ops1 testSession encryptArgs
  assertEqual "classic init on message slot" CKR_OPERATION_ACTIVE (ioCode ic)
  -- And a message init on a classic-held slot.
  let (opsC, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (_, im) = initMessageOperation MsgEncrypt testEnv opsC testSession encryptArgs
  assertEqual "message init on classic slot" CKR_OPERATION_ACTIVE (ioCode im)
  -- A message/digest pair coexists like the classic pair.
  let (ops2, i2) = initOperation testEnv ops1 testSession digestArgs
  assertEqual "digest init beside message" CKR_OK (ioCode i2)
  assertEqual "pair coexists" [SlotDigest, SlotEncrypt] (activeSlots ops2)
  -- Args naming the wrong op are malformed, before any state check.
  let (_, iw) = initMessageOperation MsgEncrypt testEnv emptySessionOps testSession
        (encryptArgs { iaOp = OpDecrypt })
  assertEqual "args op must match family" CKR_ARGUMENTS_BAD (ioCode iw)
  -- Shared key policy still applies: keyed op without a key.
  let (_, ik) = initMessageOperation MsgEncrypt testEnv emptySessionOps testSession
        (encryptArgs { iaKey = Nothing })
  assertEqual "key required" CKR_ARGUMENTS_BAD (ioCode ik)

-- ---------------------------------------------------------------------------
-- Invalid ordering: rejected without mutation
-- ---------------------------------------------------------------------------

caseMessageOrdering :: IO ()
caseMessageOrdering = do
  let (ops0, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
  -- Next before begin.
  let (_, _, nb) = planMessageNext ops0 testSession MsgEncrypt
        (MsgNextCipher BS.empty "part" False)
  assertEqual "next before begin" CKR_OPERATION_NOT_INITIALIZED (soCode nb)
  assertEqual "rejected next plans nothing" [] (soEffects nb)
  -- Begin twice: the first message is preserved.
  let beginA = MsgBegin { mbParams = BS.replicate 16 1, mbAad = BS.empty }
      (ops1, st1, b1) = planMessageBegin ops0 testSession MsgEncrypt beginA
  assertEqual "begin ok" CKR_OK (soCode b1)
  let (ops1b, _, b2) = planMessageBegin ops1 st1 MsgEncrypt beginA
  assertEqual "begin twice" CKR_OPERATION_ACTIVE (soCode b2)
  assertEqual "begin-twice keeps the first idle" (Just 0) (messageBuffered ops1b SlotEncrypt)
  let (ops2, st2, n1) = planMessageNext ops1b st1 MsgEncrypt
        (MsgNextCipher BS.empty "hi" False)
  assertEqual "first message still feeds" CKR_OK (soCode n1)
  assertEqual "buffered" (Just 2) (messageBuffered ops2 SlotEncrypt)
  -- One-shot in the middle of a multipart message.
  let (_, _, mid) = planMessageOneShot ops2 st2 MsgEncrypt "ct"
        (MsgOneShotCipher BS.empty BS.empty "whole")
  assertEqual "one-shot mid-message" CKR_OPERATION_ACTIVE (soCode mid)
  -- Finalize with an open message: rejected, message and context survive.
  let (ops2b, finOpen) = finalizeMessage MsgEncrypt ops2
  assertEqual "finalize with open message" CKR_OPERATION_ACTIVE (soCode finOpen)
  assertEqual "context survives" [SlotEncrypt] (activeSlots ops2b)
  assertEqual "message survives" (Just 2) (messageBuffered ops2b SlotEncrypt)
  -- End and deliver the message, then finalize cleanly.
  let (ops3, _, nEnd) = planMessageNext ops2b st2 MsgEncrypt
        (MsgNextCipher BS.empty BS.empty True)
  assertEqual "end ok" CKR_OK (soCode nEnd)
  ops4 <- case soEffects nEnd of
    [fx] -> do
      let (o, fin) = finishMessage F_EncryptMessageNext MsgEncrypt ops3 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "finish ok" CKR_OK (soCode fin)
      pure o
    other -> assertFailure ("expected one end effect, got " ++ show other)
  -- Staged output also blocks the outer final.
  let (ops5, _, o1) = planMessageOneShot ops4 st2 MsgEncrypt "ct2"
        (MsgOneShotCipher BS.empty BS.empty "second")
  ops6 <- case soEffects o1 of
    [fx] -> do
      let (o, short) = finishMessage F_EncryptMessage MsgEncrypt ops5 SlotEncrypt "ct2"
            (runMessageEffect fx) (IntentBuffer 1)
      assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
      pure o
    other -> assertFailure ("expected one one-shot effect, got " ++ show other)
  let (ops6b, finStaged) = finalizeMessage MsgEncrypt ops6
  assertEqual "finalize with staged output" CKR_OPERATION_ACTIVE (soCode finStaged)
  let (ops7, retry) = retryMessageStaged MsgEncrypt ops6b SlotEncrypt (IntentBuffer 64)
  assertEqual "retry ok" CKR_OK (soCode retry)
  let (ops8, finDone) = finalizeMessage MsgEncrypt ops7
  assertEqual "outer final ok" CKR_OK (soCode finDone)
  assertEqual "outer final frees" [] (activeSlots ops8)
  -- Finalize with nothing initialized.
  let (_, finNone) = finalizeMessage MsgEncrypt ops8
  assertEqual "finalize uninitialized" CKR_OPERATION_NOT_INITIALIZED (soCode finNone)
  -- Finish with no message output pending.
  let (ops9, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (_, finIdle) = finishMessage F_EncryptMessage MsgEncrypt ops9 SlotEncrypt "ct"
        (GotBytes "junk") (IntentBuffer 64)
  assertEqual "finish while idle" CKR_OPERATION_NOT_INITIALIZED (soCode finIdle)
  -- Wrong slot kind for the family.
  let (_, finKind) = finishMessage F_EncryptMessage MsgEncrypt ops9 SlotDecrypt "ct"
        (GotBytes "junk") (IntentBuffer 64)
  assertEqual "finish kind mismatch" CKR_ARGUMENTS_BAD (soCode finKind)
  -- A retry with nothing staged.
  let (_, retryNone) = retryMessageStaged MsgEncrypt ops9 SlotEncrypt (IntentBuffer 64)
  assertEqual "retry unstaged" CKR_OPERATION_NOT_INITIALIZED (soCode retryNone)

-- ---------------------------------------------------------------------------
-- Acceptance 4: a message error terminates the message, not the slot
-- ---------------------------------------------------------------------------

caseMessageErrorKeepsOuter :: IO ()
caseMessageErrorKeepsOuter = do
  let (ops0, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      (ops2, _, nEnd) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty "doomed" True)
  assertEqual "end plans" 1 (length (soEffects nEnd))
  -- The same driver failure that frees a classic slot only ends the message.
  let (ops3, failed) = finishMessage F_EncryptMessageNext MsgEncrypt ops2 SlotEncrypt "ct"
        (GotCryptoError (CryptoFailed "boom")) (IntentBuffer 64)
  assertEqual "message crypto failure code" CKR_GENERAL_ERROR (soCode failed)
  assertEqual "outer slot survives the message error" [SlotEncrypt] (activeSlots ops3)
  assertEqual "message idled" (Just MsgIdle) (innerOf (lookupMessage ops3 SlotEncrypt))
  assertEqual "failures do not count" (Just 0) (deliveredCount (lookupMessage ops3 SlotEncrypt))
  -- No re-init needed: the next message begins on the surviving context.
  let (ops4, st4, b2) = planMessageBegin ops3 st1 MsgEncrypt beginA
  assertEqual "begin after message error" CKR_OK (soCode b2)
  let (ops5, _, nEnd2) = planMessageNext ops4 st4 MsgEncrypt
        (MsgNextCipher BS.empty "recovered" True)
  ops6 <- case soEffects nEnd2 of
    [fx] -> do
      let (o, fin) = finishMessage F_EncryptMessageNext MsgEncrypt ops5 SlotEncrypt "ct2"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "recovery message ok" CKR_OK (soCode fin)
      assertEqual "one delivery counted" (Just 1) (deliveredCount (lookupMessage o SlotEncrypt))
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- A verdict-shaped answer is a driver-protocol violation: same disposition.
  let (ops8, _, o2) = planMessageOneShot ops6 st4 MsgEncrypt "ct3"
        (MsgOneShotCipher BS.empty BS.empty "mismatch")
  case soEffects o2 of
    [fx] -> do
      let (o, bad) = finishMessage F_EncryptMessage MsgEncrypt ops8 SlotEncrypt "ct3"
            (runMessageEffect fx `asVerdict` GotValid True) (IntentBuffer 64)
      assertEqual "verdict on bytes family" CKR_GENERAL_ERROR (soCode bad)
      assertEqual "slot survives violation" [SlotEncrypt] (activeSlots o)
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Classic contrast: the identical driver failure frees a classic slot.
  let (opsC0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (opsC1, _, c1) = planCipherOneShot opsC0 testSession SlotEncrypt "ct" "classic"
  assertEqual "classic one-shot plans" 1 (length (soEffects c1))
  let (opsC2, cFailed) = finishCipher F_Encrypt opsC1 SlotEncrypt "ct"
        (GotCryptoError (CryptoFailed "boom")) (IntentBuffer 64)
  assertEqual "classic failure code" CKR_GENERAL_ERROR (soCode cFailed)
  assertEqual "classic failure frees the slot" [] (activeSlots opsC2)
  where
    asVerdict :: CryptoResult -> CryptoResult -> CryptoResult
    asVerdict _ v = v

-- ---------------------------------------------------------------------------
-- Oversize input aborts the message only
-- ---------------------------------------------------------------------------

caseMessageOverflow :: IO ()
caseMessageOverflow = do
  let (ops0, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      huge = BS.replicate (maxBuffered + 1) 0
      (ops2, _, over) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty huge False)
  assertEqual "oversize part" CKR_ARGUMENTS_BAD (soCode over)
  assertEqual "outer survives overflow" [SlotEncrypt] (activeSlots ops2)
  assertEqual "message aborted" (Just MsgIdle) (innerOf (lookupMessage ops2 SlotEncrypt))
  let (_, _, b2) = planMessageBegin ops2 st1 MsgEncrypt beginA
  assertEqual "begin after overflow" CKR_OK (soCode b2)

-- ---------------------------------------------------------------------------
-- Unpadded lengths: an erroring end aborts the message
-- ---------------------------------------------------------------------------

unpaddedArgs :: InitArgs
unpaddedArgs = encryptArgs { iaCipher = Just (CipherSpec 8 False) }

caseMessageLengths :: IO ()
caseMessageLengths = do
  let (ops0, i0) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession unpaddedArgs
  assertEqual "unpadded message init" CKR_OK (ioCode i0)
  let beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      (ops2, st2, _) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty "abc" False)
      -- 5 bytes against an 8-byte block: denied, and the erroring
      -- end aborts the message (PKCS#11: an erroring Next with
      -- END_OF_MESSAGE terminates the operation).
      (ops3, st3, ragged) = planMessageNext ops2 st2 MsgEncrypt
        (MsgNextCipher BS.empty "de" True)
  assertEqual "ragged end" CKR_DATA_LEN_RANGE (soCode ragged)
  assertEqual "ragged end plans nothing" [] (soEffects ragged)
  assertEqual "message aborted" (Just MsgIdle) (innerOf (lookupMessage ops3 SlotEncrypt))
  assertEqual "outer survives ragged end" [SlotEncrypt] (activeSlots ops3)
  assertEqual "buffer dropped" (Just 0) (messageBuffered ops3 SlotEncrypt)
  -- No message is open to continue: only a fresh begin works.
  let (_, _, nEnd) = planMessageNext ops3 st3 MsgEncrypt
        (MsgNextCipher BS.empty "fgh" True)
  assertEqual "no repair after abort" CKR_OPERATION_NOT_INITIALIZED (soCode nEnd)
  let (_, _, b2) = planMessageBegin ops3 st3 MsgEncrypt beginA
  assertEqual "begin after ragged end" CKR_OK (soCode b2)
  -- A ragged one-shot denies on an idle context: no message opens.
  let (ops5, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession unpaddedArgs
      (ops6, st6, raggedOne) = planMessageOneShot ops5 testSession MsgEncrypt "ct"
        (MsgOneShotCipher BS.empty BS.empty "short")
  assertEqual "ragged one-shot" CKR_DATA_LEN_RANGE (soCode raggedOne)
  assertEqual "no message opened" (Just 0) (messageBuffered ops6 SlotEncrypt)
  let (_, _, bAfter) = planMessageBegin ops6 st6 MsgEncrypt beginA
  assertEqual "begin after ragged one-shot" CKR_OK (soCode bAfter)

caseMessageAbortOversize :: IO ()
caseMessageAbortOversize = do
  let beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops0, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      (ops2, st2, _) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty "abc" False)
      -- An open message aborts: inner idles, outer survives.
      (ops3, _, aborted) = abortMessageFor OversizePart MsgEncrypt ops2 st2
  assertEqual "abort code" CKR_ARGUMENTS_BAD (soCode aborted)
  assertEqual "abort reason" ["multipart input exceeds the buffer bound"]
    (soReasons aborted)
  assertEqual "message aborted" (Just MsgIdle) (innerOf (lookupMessage ops3 SlotEncrypt))
  assertEqual "outer survives abort" [SlotEncrypt] (activeSlots ops3)
  -- A witness refusal reports a bad-length signature, like an
  -- empty witness, while still aborting the message.
  let (opsW, _, witOut) = abortMessageFor OversizeWitness MsgEncrypt ops2 st2
  assertEqual "witness code" CKR_SIGNATURE_LEN_RANGE (soCode witOut)
  assertEqual "witness aborts" (Just MsgIdle) (innerOf (lookupMessage opsW SlotEncrypt))
  -- An idle family reports the same with no state change.
  let (ops4, _, idleOut) = abortMessageFor OversizePart MsgEncrypt ops0 testSession
  assertEqual "idle code" CKR_ARGUMENTS_BAD (soCode idleOut)
  assertEqual "idle unchanged" ops0 ops4
  -- Staged output keeps its retry-first refusal, untouched.
  let (opsS1, _, oS) = planMessageOneShot ops0 testSession MsgEncrypt "ctS"
        (MsgOneShotCipher BS.empty BS.empty "second")
  opsS2 <- case soEffects oS of
    [fx] -> do
      let (o, short) = finishMessage F_EncryptMessage MsgEncrypt opsS1 SlotEncrypt "ctS"
            (runMessageEffect fx) (IntentBuffer 1)
      assertEqual "short stages" CKR_BUFFER_TOO_SMALL (soCode short)
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  let (opsS3, _, stagedOut) = abortMessageFor OversizePart MsgEncrypt opsS2 testSession
  assertEqual "staged terminates with the input code" CKR_ARGUMENTS_BAD (soCode stagedOut)
  assertEqual "staged clears" Nothing (stagedOf . msCommon =<< lookupMessage opsS3 SlotEncrypt)
  assertEqual "staged idles" (Just MsgIdle) (innerOf (lookupMessage opsS3 SlotEncrypt))
  -- A malformed Next aborts like an over-bound one, with its
  -- own reason; idle stays untouched.
  let (opsM, _, malOut) = abortMessageFor MalformedNext MsgEncrypt ops2 st2
  assertEqual "malformed code" CKR_ARGUMENTS_BAD (soCode malOut)
  assertEqual "malformed reason" ["multipart next input is malformed"]
    (soReasons malOut)
  assertEqual "malformed aborts" (Just MsgIdle) (innerOf (lookupMessage opsM SlotEncrypt))
  let (opsM0, _, malIdle) = abortMessageFor MalformedNext MsgEncrypt ops0 testSession
  assertEqual "malformed idle code" CKR_ARGUMENTS_BAD (soCode malIdle)
  assertEqual "malformed idle unchanged" ops0 opsM0

-- ---------------------------------------------------------------------------
-- Auth gate: consumed at the first begin
-- ---------------------------------------------------------------------------

caseMessageAuth :: IO ()
caseMessageAuth = do
  let logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
      authKey = aesKey { kpAlwaysAuth = True }
      authArgs = encryptArgs { iaKey = Just authKey }
      beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
  -- Always-auth init under a user login marks the slot pending.
  let (ops0, i0) = initMessageOperation MsgEncrypt testEnv emptySessionOps logged authArgs
  assertEqual "auth init ok" CKR_OK (ioCode i0)
  assertEqual "slot pending" (Just AuthPending) (slotAuth ops0 SlotEncrypt)
  -- Grantless first begin terminates the whole outer context.
  let (ops1, _, late) = planMessageBegin ops0 logged MsgEncrypt beginA
  assertEqual "grantless begin" CKR_USER_NOT_LOGGED_IN (soCode late)
  assertEqual "grantless begin kills the slot" [] (activeSlots ops1)
  -- With the grant, the first begin consumes it.
  let (ops2, _) = initMessageOperation MsgEncrypt testEnv emptySessionOps logged authArgs
      (ops3, st3, first) = planMessageBegin ops2 granted MsgEncrypt beginA
  assertEqual "granted begin ok" CKR_OK (soCode first)
  assertEqual "grant consumed" LoginUser (ssLogin st3)
  assertEqual "slot satisfied" (Just AuthSatisfied) (slotAuth ops3 SlotEncrypt)
  let (_, _, n1) = planMessageNext ops3 st3 MsgEncrypt
        (MsgNextCipher BS.empty "part" False)
  assertEqual "next under plain login" CKR_OK (soCode n1)
  -- A held grant passes a plain slot by, unconsumed.
  let (ops4, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (ops5, st5, early) = planMessageBegin ops4 granted MsgEncrypt beginA
  assertEqual "plain begin proceeds" CKR_OK (soCode early)
  assertEqual "plain slot survives" [SlotEncrypt] (activeSlots ops5)
  assertEqual "grant unconsumed" LoginContextUser (ssLogin st5)

-- ---------------------------------------------------------------------------
-- AAD binding and per-call parameter override
-- ---------------------------------------------------------------------------

caseMessageAad :: IO ()
caseMessageAad = do
  let (ops0, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      beginA = MsgBegin { mbParams = BS.replicate 16 9, mbAad = "aad-tag" }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      -- Empty next-params keep the begin params; nonempty replace them.
      (ops2, st2, _) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty "half-" False)
      (ops3, _, nEnd) = planMessageNext ops2 st2 MsgEncrypt
        (MsgNextCipher (BS.replicate 16 7) "-message" True)
  case soEffects nEnd of
    [FxMessageCipher _ _ _ params aad input] -> do
      assertEqual "latest params win" (BS.replicate 16 7) params
      assertEqual "aad bound into the effect" "aad-tag" aad
      assertEqual "padded input" 16 (BS.length input)
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Empty params on the end-next keep the begin params: finish the
  -- first message, then begin a fresh one.
  (ops4, st4) <- case soEffects nEnd of
    [fx] -> do
      let (o, fin) = finishMessage F_EncryptMessageNext MsgEncrypt ops3 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "first aad message ok" CKR_OK (soCode fin)
      let (ob, sb, b2) = planMessageBegin o st2 MsgEncrypt beginA
      assertEqual "second begin ok" CKR_OK (soCode b2)
      pure (ob, sb)
    other -> assertFailure ("expected one effect, got " ++ show other)
  let (_ops5, _, nEnd2) = planMessageNext ops4 st4 MsgEncrypt
        (MsgNextCipher BS.empty "0123456789abcdef" True)
  case soEffects nEnd2 of
    [FxMessageCipher _ _ _ params aad _] -> do
      assertEqual "empty keeps begin params" (BS.replicate 16 9) params
      assertEqual "aad still bound" "aad-tag" aad
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Sign/verify families have no AAD channel.
  let (opsS, iS) = initMessageOperation MsgSign testEnv emptySessionOps testSession signArgs
  assertEqual "sign message init" CKR_OK (ioCode iS)
  let (_, _, badAad) = planMessageBegin opsS testSession MsgSign
        (MsgBegin BS.empty "nope")
  assertEqual "sign rejects aad" CKR_ARGUMENTS_BAD (soCode badAad)
  let (_, _, beginOk) = planMessageBegin opsS testSession MsgSign
        (MsgBegin BS.empty BS.empty)
  assertEqual "sign begin without aad" CKR_OK (soCode beginOk)

-- ---------------------------------------------------------------------------
-- Classic and message calls do not mix
-- ---------------------------------------------------------------------------

caseClassicMessageMixing :: IO ()
caseClassicMessageMixing = do
  let (opsM, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      -- Classic update on a message slot: foreign operation.
      (_, _, upd) = planCipherUpdate opsM testSession SlotEncrypt "part" Nothing
  assertEqual "classic update on message slot" CKR_GENERAL_ERROR (soCode upd)
  -- Message begin on a classic slot: message process uninitialized.
  let (opsC, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (_, _, bMsg) = planMessageBegin opsC testSession MsgEncrypt
        (MsgBegin BS.empty BS.empty)
  assertEqual "message begin on classic slot" CKR_OPERATION_NOT_INITIALIZED (soCode bMsg)
  -- The classic retry refuses a staged message output and keeps it intact.
  let (ops2, _, o1) = planMessageOneShot opsM testSession MsgEncrypt "ct"
        (MsgOneShotCipher BS.empty BS.empty "staged")
  case soEffects o1 of
    [fx] -> do
      let (ops3, short) = finishMessage F_EncryptMessage MsgEncrypt ops2 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 1)
      assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
      let (ops4, classic) = retryStaged ops3 SlotEncrypt (IntentBuffer 64)
      assertEqual "classic retry refused" CKR_ARGUMENTS_BAD (soCode classic)
      let (ops5, retry) = retryMessageStaged MsgEncrypt ops4 SlotEncrypt (IntentBuffer 64)
      assertEqual "message retry still ok" CKR_OK (soCode retry)
      assertEqual "slot kept" [SlotEncrypt] (activeSlots ops5)
    other -> assertFailure ("expected one effect, got " ++ show other)

-- ---------------------------------------------------------------------------
-- Part B: decrypt vertical with pad checks
-- ---------------------------------------------------------------------------
