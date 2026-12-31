{- | Message operation tests.

Two messages processed under one initialized outer
context; each message ended correctly; the outer context finalized
after. Part A covers the encrypt vertical end to end (init, begin,
next, end-next, one-shot, finish, short-buffer retry, outer final).
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageSpec (spec) where

import Control.Monad (forM_, unless, when)
import qualified Data.ByteString as BS
import Data.Bits (xor)
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Word (Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , SessionState (..)
  , emptyModel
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
  , OpEnv (..)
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
import Haskoki.FFI.Decode (maxInputBytes)
import Haskoki.FFI.Encode (BoundBuffer (..), EncodeReport (..), encodeWrites)
import Haskoki.FFI.MessageParams
  ( MsgParamError (..)
  , MsgParams (..)
  , decodeMessageParams
  , decodeMessageInitFrame
  , decodeMessageBeginFrame
  , decodeMessageCipherFrame
  , decodeMessageSignFrame
  , decodeMessageVerifyFrame
  , decodeMessageCipherNextFrame
  , decodeMessageSignNextFrame
  , decodeMessageVerifyNextFrame
  , planNonceWriteback
  , planTagWriteback
  , splitTag
  )
import Haskoki.Operation.Cipher (finishCipher, planCipherOneShot, planCipherUpdate)
import Haskoki.Operation.Codec
  ( decodeInitInput
  , decodeMsgBegin
  , decodeMsgNext
  , decodeMsgOneShot
  , encodeMsgNext
  , encodeMsgOneShot
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  , StateDelta (..)
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..), WritePayload (..))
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
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashCkm)
import Haskoki.Recipe.MlDsa
  ( MldsaHedge (..)
  , encodeMldsaParams
  , encodeMldsaPrehashParams
  )
import Haskoki.Recipe.SlhDsa
  ( SlhdsaHedge (..)
  , encodeSlhdsaParams
  , encodeSlhdsaPrehashParams
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , curatedRegistry
  , mkCapabilities
  )
import Haskoki.Recipe.RsaOaep (encodeOaepParams)
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (FunctionId (..), Request (..), OutputIntent (..), OutputRegion (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Session (SessionLogin (..))
import Haskoki.Transition (planCall, publishDelta)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , Pkcs11Version (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )
import TestSession (testSession)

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

aesCbcMech :: MechanismId
aesCbcMech = MechanismId 0x1082

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

testSlot :: SlotId
testSlot = SlotId 7

modelWithKey :: Model
modelWithKey =
  let ost = ObjectState
        { osId = ObjectId 9
        , osRevision = Revision 1
        , osAttrs = Map.fromList
            [ (AttrClass, ValULong 4)
            , (AttrPrivate, ValBool False)
            ]
        , osOwner = Nothing
        , osSlot = testSlot
        }
  in emptyModel
    { mObjects = Map.singleton (ObjectId 9) ost
    , mHandles = Map.singleton (ExternalHandle 3)
        (HandleBinding (ObjectId 9))
    }

testEnv :: OpEnv
testEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (sha256Mech, OpDigest)
      , (hmacMech, OpSign)
      , (hmacMech, OpVerify)
      , (aesCbcMech, OpEncrypt)
      , (aesCbcMech, OpDecrypt)
      , (x931Mech, OpSign)
      , (x931Mech, OpVerify)
      ]
  , oeModel = modelWithKey
  }

aesKey :: KeyPolicy
aesKey = KeyPolicy
  { kpHandle = ExternalHandle 3
  , kpPermits = [OpEncrypt, OpDecrypt]
  , kpAlwaysAuth = False
  }

encryptArgs :: InitArgs
encryptArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }

-- | Toy cipher executor: byte reversal (an involution, so encrypt
-- and decrypt roundtrip through the same driver).
toyCipher :: ByteString -> ByteString
toyCipher = BS.reverse

runMessageEffect :: CryptoEffect -> CryptoResult
runMessageEffect fx = case fx of
  FxMessageCipher _ _ _ _ _ input -> GotBytes (toyCipher input)
  _ -> GotBytes BS.empty

-- | Toy tag executor: byte reversal stands in for the MAC.
toyTag :: ByteString -> ByteString
toyTag = BS.reverse

runMessageSignEffect :: CryptoEffect -> CryptoResult
runMessageSignEffect fx = case fx of
  FxMessageSign _ _ _ input -> GotBytes (toyTag input)
  _ -> GotBytes BS.empty

runMessageVerifyEffect :: CryptoEffect -> CryptoResult
runMessageVerifyEffect fx = case fx of
  FxMessageVerify _ _ _ input sig -> GotValid (toyTag input == sig)
  _ -> GotValid False

decryptArgs :: InitArgs
decryptArgs = InitArgs
  { iaOp = OpDecrypt
  , iaMech = aesCbcMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 True)
  , iaRecover = Nothing
  }

signKey :: KeyPolicy
signKey = aesKey { kpPermits = [OpSign, OpVerify] }

signArgs :: InitArgs
signArgs = InitArgs OpSign hmacMech BS.empty (Just signKey) Nothing Nothing

verifyArgs :: InitArgs
verifyArgs = InitArgs OpVerify hmacMech BS.empty (Just signKey) Nothing Nothing

-- ---------------------------------------------------------------------------
-- Part A: two messages, one outer context, outer final
-- ---------------------------------------------------------------------------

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

deliveredCount :: Maybe MsgState -> Maybe Int
deliveredCount = fmap msMessages

innerOf :: Maybe MsgState -> Maybe MsgInner
innerOf = fmap msInner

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

-- | The staged payload bytes of a finished message step, if the
-- outcome carries exactly one byte write.
stagedPayload :: StepOutcome -> Maybe ByteString
stagedPayload out = case soPlan out of
  Just plan -> case opWrites plan of
    [TypedWrite _ _ (PayloadBytes bs)] -> Just bs
    _ -> Nothing
  Nothing -> Nothing

caseDecryptVertical :: IO ()
caseDecryptVertical = do
  -- Encrypt/decrypt contexts coexist in sibling slots: roundtrip.
  let (opsE, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (opsED, iD) =
        initMessageOperation MsgDecrypt testEnv opsE testSession decryptArgs
  assertEqual "decrypt init ok" CKR_OK (ioCode iD)
  assertEqual "siblings coexist" [SlotEncrypt, SlotDecrypt] (activeSlots opsED)
  let (ops1, _, oE) = planMessageOneShot opsED testSession MsgEncrypt "ct"
        (MsgOneShotCipher BS.empty BS.empty "secret-msg")
  ct <- case soEffects oE of
    [fx] -> do
      let (o, fin) = finishMessage F_EncryptMessage MsgEncrypt ops1 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "encrypt ok" CKR_OK (soCode fin)
      case stagedPayload fin of
        Just bytes -> pure (bytes, o)
        Nothing -> assertFailure "encrypt staged no bytes"
    other -> assertFailure ("expected one effect, got " ++ show other)
  let (ctBytes, ops2) = ct
      (ops3, _, oD) = planMessageOneShot ops2 testSession MsgDecrypt "pt"
        (MsgOneShotCipher BS.empty BS.empty ctBytes)
  assertEqual "decrypt one-shot plans" 1 (length (soEffects oD))
  ops4 <- case soEffects oD of
    [fx@(FxMessageCipher dir _ _ _ _ input)] -> do
      assertEqual "decrypt direction" DirDecrypt dir
      assertEqual "decrypt effect input is raw" ctBytes input
      let (o, fin) = finishMessage F_DecryptMessage MsgDecrypt ops3 SlotDecrypt "pt"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "decrypt ok" CKR_OK (soCode fin)
      assertEqual "roundtrip plaintext" (Just "secret-msg") (stagedPayload fin)
      assertEqual "decrypt keeps its slot" [SlotEncrypt, SlotDecrypt] (activeSlots o)
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Multipart decrypt equals the one-shot.
  let beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops5, st5, _) = planMessageBegin ops4 testSession MsgDecrypt beginA
      (ops6, st6, _) = planMessageNext ops5 st5 MsgDecrypt
        (MsgNextCipher BS.empty (BS.take 8 ctBytes) False)
      (ops7, _, nEnd) = planMessageNext ops6 st6 MsgDecrypt
        (MsgNextCipher BS.empty (BS.drop 8 ctBytes) True)
  case soEffects nEnd of
    [FxMessageCipher _ _ _ _ _ input] ->
      assertEqual "multipart input is the concatenation" ctBytes input
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Corrupt padding terminates the message, never the outer context.
  ops8 <- case soEffects nEnd of
    [_] -> do
      let (o, bad) = finishMessage F_DecryptMessageNext MsgDecrypt ops7 SlotDecrypt "pt"
            (GotBytes "junk!!") (IntentBuffer 64)
      assertEqual "bad pad code" CKR_ENCRYPTED_DATA_INVALID (soCode bad)
      assertEqual "slot survives bad pad" [SlotEncrypt, SlotDecrypt] (activeSlots o)
      assertEqual "message idled" (Just MsgIdle) (innerOf (lookupMessage o SlotDecrypt))
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- A ragged unpadded driver answer is likewise message-terminal.
  let (opsU, stU, _) = planMessageBegin ops8 testSession MsgDecrypt beginA
      (opsV, _, nEndU) = planMessageNext opsU stU MsgDecrypt
        (MsgNextCipher BS.empty ctBytes True)
  assertEqual "end plans" 1 (length (soEffects nEndU))
  let (opsW, ragged) = finishMessage F_DecryptMessageNext MsgDecrypt opsV SlotDecrypt "pt"
        (GotBytes "short!") (IntentBuffer 64)
  -- "short!" is 6 bytes: not block-aligned, and no valid pad framing.
  assertEqual "ragged answer code" CKR_ENCRYPTED_DATA_INVALID (soCode ragged)
  assertEqual "slot survives" [SlotEncrypt, SlotDecrypt] (activeSlots opsW)
  -- Unpadded decrypt: aligned answers stage, ragged answers fail
  -- with the length code while the context survives.
  let (opsP, _) = initMessageOperation MsgDecrypt testEnv emptySessionOps testSession
        (decryptArgs { iaCipher = Just (CipherSpec 8 False) })
      (opsQ, _, oP) = planMessageOneShot opsP testSession MsgDecrypt "pt"
        (MsgOneShotCipher BS.empty BS.empty "12345678")
  assertEqual "unpadded decrypt plans" 1 (length (soEffects oP))
  case soEffects oP of
    [fx] -> do
      let (o, fin) = finishMessage F_DecryptMessage MsgDecrypt opsQ SlotDecrypt "pt"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "aligned ok" CKR_OK (soCode fin)
      assertEqual "aligned staged" (Just "87654321") (stagedPayload fin)
      let (o2, _, oP2) = planMessageOneShot o testSession MsgDecrypt "pt"
            (MsgOneShotCipher BS.empty BS.empty "12345678")
      case soEffects oP2 of
        [_] -> do
          let (o3, rag) = finishMessage F_DecryptMessage MsgDecrypt o2 SlotDecrypt "pt"
                (GotBytes "short") (IntentBuffer 64)
          assertEqual "ragged code" CKR_ENCRYPTED_DATA_LEN_RANGE (soCode rag)
          assertEqual "slot kept" [SlotDecrypt] (activeSlots o3)
        other -> assertFailure ("expected one effect, got " ++ show other)
    other -> assertFailure ("expected one effect, got " ++ show other)

-- ---------------------------------------------------------------------------
-- Part B: sign vertical, multipart equals one-shot
-- ---------------------------------------------------------------------------

caseSignVertical :: IO ()
caseSignVertical = do
  let (ops0, i0) =
        initMessageOperation MsgSign testEnv emptySessionOps testSession signArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  let beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgSign beginA
      (ops2, st2, n1) = planMessageNext ops1 st1 MsgSign
        (MsgNextSign BS.empty "hello, " False)
  assertEqual "sign next ok" CKR_OK (soCode n1)
  assertEqual "intermediate sign next plans nothing" [] (soEffects n1)
  let (ops3, _, nEnd) = planMessageNext ops2 st2 MsgSign
        (MsgNextSign BS.empty "world" True)
  assertEqual "sign end ok" CKR_OK (soCode nEnd)
  (sig, ops4) <- case soEffects nEnd of
    [fx@(FxMessageSign _ _ _ input)] -> do
      assertEqual "sign input is the concatenation" "hello, world" input
      let (o, fin) = finishMessage F_SignMessageNext MsgSign ops3 SlotSign "sig"
            (runMessageSignEffect fx) (IntentBuffer 64)
      assertEqual "sign finish ok" CKR_OK (soCode fin)
      assertEqual "sign keeps the slot" [SlotSign] (activeSlots o)
      case stagedPayload fin of
        Just bytes -> pure (bytes, o)
        Nothing -> assertFailure "sign staged no bytes"
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- The one-shot over the same input produces the same tag.
  let (ops5, _, o1) = planMessageOneShot ops4 st2 MsgSign "sig2"
        (MsgOneShotSign BS.empty "hello, world")
  case soEffects o1 of
    [fx] -> do
      let (o, fin) = finishMessage F_SignMessage MsgSign ops5 SlotSign "sig2"
            (runMessageSignEffect fx) (IntentBuffer 2)
      assertEqual "short sign buffer" CKR_BUFFER_TOO_SMALL (soCode fin)
      let (o2, retry) = retryMessageStaged MsgSign o SlotSign (IntentBuffer 64)
      assertEqual "sign retry ok" CKR_OK (soCode retry)
      assertEqual "one-shot equals multipart" (Just sig) (stagedPayload retry)
      assertEqual "two deliveries" (Just 2) (deliveredCount (lookupMessage o2 SlotSign))
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- A cipher one-shot under sign is refused as a codec mismatch
  -- (malformed call, before any state check).
  let (_, _, o2) = planMessageOneShot ops4 st2 MsgSign "sig3"
        (MsgOneShotCipher BS.empty BS.empty "x")
  assertEqual "wrong codec refused" CKR_ARGUMENTS_BAD (soCode o2)

-- ---------------------------------------------------------------------------
-- Part B: verify vertical, verdicts end the message
-- ---------------------------------------------------------------------------

caseVerifyVertical :: IO ()
caseVerifyVertical = do
  let (ops0, i0) =
        initMessageOperation MsgVerify testEnv emptySessionOps testSession verifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i0)
  let witness = toyTag "attested"
  -- Valid one-shot: CKR_OK with a terminating plan, slot kept.
  let (ops1, _, o1) = planMessageOneShot ops0 testSession MsgVerify "vrf"
        (MsgOneShotVerify BS.empty "attested" witness)
  assertEqual "verify one-shot plans" 1 (length (soEffects o1))
  ops2 <- case soEffects o1 of
    [fx@(FxMessageVerify _ _ _ input sig)] -> do
      assertEqual "verify input" "attested" input
      assertEqual "verify witness" witness sig
      let (o, fin) = finishMessage F_VerifyMessage MsgVerify ops1 SlotVerify "vrf"
            (runMessageVerifyEffect fx) (IntentBuffer 64)
      assertEqual "valid witness" CKR_OK (soCode fin)
      assertEqual "verdict keeps the slot" [SlotVerify] (activeSlots o)
      assertEqual "verdict counted" (Just 1) (deliveredCount (lookupMessage o SlotVerify))
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Invalid one-shot: SIGNATURE_INVALID, slot kept, message counted.
  let (ops3, st3, _) = planMessageBegin ops2 testSession MsgVerify
        (MsgBegin BS.empty BS.empty)
      (ops4, _, nEnd) = planMessageNext ops3 st3 MsgVerify
        (MsgNextVerify BS.empty "attested" (Just "bogus"))
  assertEqual "verify end plans" 1 (length (soEffects nEnd))
  ops5 <- case soEffects nEnd of
    [fx] -> do
      let (o, fin) = finishMessage F_VerifyMessageNext MsgVerify ops4 SlotVerify "vrf"
            (runMessageVerifyEffect fx) (IntentBuffer 64)
      assertEqual "mismatch code" CKR_SIGNATURE_INVALID (soCode fin)
      assertEqual "slot survives mismatch" [SlotVerify] (activeSlots o)
      assertEqual "mismatch counted" (Just 2) (deliveredCount (lookupMessage o SlotVerify))
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Multipart feeding with the witness on the last part.
  let (ops6, st6, _) = planMessageBegin ops5 st3 MsgVerify
        (MsgBegin BS.empty BS.empty)
      (ops7, st7, c1) = planMessageNext ops6 st6 MsgVerify
        (MsgNextVerify BS.empty "att" Nothing)
  assertEqual "continue ok" CKR_OK (soCode c1)
  assertEqual "continue plans nothing" [] (soEffects c1)
  let (_ops8, _, cEnd) = planMessageNext ops7 st7 MsgVerify
        (MsgNextVerify BS.empty "ested" (Just witness))
  case soEffects cEnd of
    [FxMessageVerify _ _ _ input sig] -> do
      assertEqual "multipart input" "attested" input
      assertEqual "multipart witness" witness sig
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- An empty witness is invalid without an effect; the message ends.
  let (ops9, st9, _) = planMessageBegin ops5 st3 MsgVerify
        (MsgBegin BS.empty BS.empty)
      (ops10, _, cEmpty) = planMessageNext ops9 st9 MsgVerify
        (MsgNextVerify BS.empty "attested" (Just BS.empty))
  assertEqual "empty witness has a wrong length" CKR_SIGNATURE_LEN_RANGE (soCode cEmpty)
  assertEqual "empty plans no effect" [] (soEffects cEmpty)
  assertEqual "message ended" (Just MsgIdle) (innerOf (lookupMessage ops10 SlotVerify))
  assertEqual "slot kept" [SlotVerify] (activeSlots ops10)
  -- Bytes where a verdict belongs: protocol violation, slot kept.
  let (ops12, _, o3) = planMessageOneShot ops10 st9 MsgVerify "vrf"
        (MsgOneShotVerify BS.empty "attested" witness)
  case soEffects o3 of
    [_] -> do
      let (o, bad) = finishMessage F_VerifyMessage MsgVerify ops12 SlotVerify "vrf"
            (GotBytes "junk") (IntentBuffer 64)
      assertEqual "bytes on verify" CKR_GENERAL_ERROR (soCode bad)
      assertEqual "slot survives" [SlotVerify] (activeSlots o)
    other -> assertFailure ("expected one effect, got " ++ show other)

-- ---------------------------------------------------------------------------
-- Part B: pre-hash message paths run on the init parameters
-- ---------------------------------------------------------------------------

prehashMlGenMech, prehashMlVarMech, prehashSlhGenMech, prehashSlhVarMech :: MechanismId
prehashMlGenMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA")
prehashMlVarMech = MechanismId (mustGeneratedId "CKM_HASH_ML_DSA_SHA256")
prehashSlhGenMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA")
prehashSlhVarMech = MechanismId (mustGeneratedId "CKM_HASH_SLH_DSA_SHA256")

prehashMsgEnv :: OpEnv
prehashMsgEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities
      [ (m, op)
      | m <- [prehashMlGenMech, prehashMlVarMech, prehashSlhGenMech, prehashSlhVarMech]
      , op <- [OpSign, OpVerify]
      ]
  , oeModel = modelWithKey
  }

casePrehashMlMessage :: IO ()
casePrehashMlMessage = do
  let sha256 = prehashCkm PH_SHA256
      genPa = encodeMldsaPrehashParams HedgePreferred "CTX" sha256
      varPa = encodeMldsaParams HedgePreferred "CTX"
      dig = BS.replicate 32 0xD1
  prehashRowLegs "ml-generic" True prehashMlGenMech genPa dig
  prehashRowLegs "ml-variant" False prehashMlVarMech varPa "hello, world"

casePrehashSlhMessage :: IO ()
casePrehashSlhMessage = do
  let sha256 = prehashCkm PH_SHA256
      genPa = encodeSlhdsaPrehashParams SlhPreferred "CTX" sha256
      varPa = encodeSlhdsaParams SlhPreferred "CTX"
      dig = BS.replicate 32 0xD1
  prehashRowLegs "slh-generic" True prehashSlhGenMech genPa dig
  prehashRowLegs "slh-variant" False prehashSlhVarMech varPa "hello, world"

-- | One pre-hash row (generic or variant) through the sign and
-- verify message paths: one-shot and (variants only) multipart
-- Begin/Next plan their effects over the validated INIT parameters
-- (context honored) exactly like the classic calls, and per-message
-- bytes refuse (pre-hash rows take none). The generic rows are
-- single-part only, so their multipart begin refuses. Message planners do not
-- length-check generic input (the driver width-checks); the
-- assertions here pin parameters and equivalence only.
prehashRowLegs :: String -> Bool -> MechanismId -> ByteString -> ByteString -> IO ()
prehashRowLegs tag generic mech initPa input = do
  let sArgs = InitArgs OpSign mech initPa (Just signKey) Nothing Nothing
      vArgs = InitArgs OpVerify mech initPa (Just signKey) Nothing Nothing
      (partA, partB) = BS.splitAt (BS.length input `div` 2) input
  -- Sign one-shot carries the init params.
  let (ops0, i0) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
  assertEqual (tag ++ ": sign init ok") CKR_OK (ioCode i0)
  let (_, _, o1) = planMessageOneShot ops0 testSession MsgSign "sig" (MsgOneShotSign BS.empty input)
  assertEqual (tag ++ ": sign one-shot ok") CKR_OK (soCode o1)
  onePa <- case soEffects o1 of
    [fx@(FxMessageSign {})] -> do
      assertEqual (tag ++ ": one-shot mech") mech (fxMech fx)
      assertEqual (tag ++ ": one-shot params are init params") initPa (fxParams fx)
      assertEqual (tag ++ ": one-shot input") input (fxInput fx)
      pure (fxParams fx)
    other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)
  unless generic $ do
    -- Multipart Begin/Next ends with the same init params over the
    -- concatenation (Begin/Next equivalence).
    let (opsB, _) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
        (opsC, stC, b) = planMessageBegin opsB testSession MsgSign (MsgBegin BS.empty BS.empty)
    assertEqual (tag ++ ": begin ok") CKR_OK (soCode b)
    let (opsD, stD, n1) = planMessageNext opsC stC MsgSign (MsgNextSign BS.empty partA False)
    assertEqual (tag ++ ": next buffers") CKR_OK (soCode n1)
    assertEqual (tag ++ ": intermediate next plans nothing") [] (soEffects n1)
    let (_, _, nEnd) = planMessageNext opsD stD MsgSign (MsgNextSign BS.empty partB True)
    assertEqual (tag ++ ": end ok") CKR_OK (soCode nEnd)
    case soEffects nEnd of
      [fx@(FxMessageSign {})] -> do
        assertEqual (tag ++ ": end params are init params") initPa (fxParams fx)
        assertEqual (tag ++ ": end input is the concatenation") input (fxInput fx)
        assertEqual (tag ++ ": one-shot equals multipart") onePa (fxParams fx)
      other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)
  -- Verify one-shot carries the init params.
  let (opsV, iV) = initMessageOperation MsgVerify prehashMsgEnv emptySessionOps testSession vArgs
  assertEqual (tag ++ ": verify init ok") CKR_OK (ioCode iV)
  let (_, _, oV) = planMessageOneShot opsV testSession MsgVerify "vrf"
        (MsgOneShotVerify BS.empty input "witness")
  assertEqual (tag ++ ": verify one-shot ok") CKR_OK (soCode oV)
  case soEffects oV of
    [fx@(FxMessageVerify {})] -> do
      assertEqual (tag ++ ": verify params are init params") initPa (fxParams fx)
      assertEqual (tag ++ ": verify input") input (fxInput fx)
      assertEqual (tag ++ ": verify witness") "witness" (fxSig fx)
    other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)
  unless generic $ do
    -- Verify Begin/Next ends with the same init params.
    let (opsVB, _) = initMessageOperation MsgVerify prehashMsgEnv emptySessionOps testSession vArgs
        (opsVC, stVC, _) = planMessageBegin opsVB testSession MsgVerify (MsgBegin BS.empty BS.empty)
        (opsVD, stVD, vn1) = planMessageNext opsVC stVC MsgVerify (MsgNextVerify BS.empty partA Nothing)
    assertEqual (tag ++ ": verify next buffers") CKR_OK (soCode vn1)
    let (_, _, vnEnd) = planMessageNext opsVD stVD MsgVerify (MsgNextVerify BS.empty partB (Just "witness"))
    assertEqual (tag ++ ": verify end ok") CKR_OK (soCode vnEnd)
    case soEffects vnEnd of
      [fx@(FxMessageVerify {})] ->
        assertEqual (tag ++ ": verify end params are init params") initPa (fxParams fx)
      other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)
  -- Per-message bytes refuse at every entry: one-shot (no
  -- mutation), begin (never opens), and next (aborts the message
  -- while the outer context survives).
  let (opsR, _) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
      (_, _, r1) = planMessageOneShot opsR testSession MsgSign "sig" (MsgOneShotSign "junk" input)
  assertEqual (tag ++ ": one-shot params refused") CKR_ARGUMENTS_BAD (soCode r1)
  unless generic $ do
    let (_, _, r2) = planMessageBegin opsR testSession MsgSign (MsgBegin "junk" BS.empty)
    assertEqual (tag ++ ": begin params refused") CKR_ARGUMENTS_BAD (soCode r2)
    let (opsR2, stR2, _) = planMessageBegin opsR testSession MsgSign (MsgBegin BS.empty BS.empty)
        (opsR3, _, r3) = planMessageNext opsR2 stR2 MsgSign (MsgNextSign "junk" partA True)
    assertEqual (tag ++ ": next params refused") CKR_ARGUMENTS_BAD (soCode r3)
    assertEqual (tag ++ ": refused next keeps the slot") [SlotSign] (activeSlots opsR3)
  -- The generic rows are single-part only: a multipart begin
  -- refuses the shape code on both families, with or without a
  -- parameter block, and the outer context survives for the
  -- one-shot messages (variants take Begin/Next above).
  when generic $ do
    let (opsG, _) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
        (opsGV, _) = initMessageOperation MsgVerify prehashMsgEnv emptySessionOps testSession vArgs
    forM_ [BS.empty, "junk"] $ \pa -> do
      let (opsG1, _, g1) = planMessageBegin opsG testSession MsgSign (MsgBegin pa BS.empty)
          (opsGV1, _, gv1) = planMessageBegin opsGV testSession MsgVerify (MsgBegin pa BS.empty)
      assertEqual (tag ++ ": sign begin refuses") CKR_MECHANISM_INVALID (soCode g1)
      assertEqual (tag ++ ": sign begin keeps the outer") [SlotSign] (activeSlots opsG1)
      assertEqual (tag ++ ": verify begin refuses") CKR_MECHANISM_INVALID (soCode gv1)
      assertEqual (tag ++ ": verify begin keeps the outer") [SlotVerify] (activeSlots opsGV1)
      let (_, _, g2) = planMessageOneShot opsG1 testSession MsgSign "sig" (MsgOneShotSign BS.empty input)
      assertEqual (tag ++ ": one-shot after refused begin plans") CKR_OK (soCode g2)
  -- A staged retry carrying per-message bytes refuses WITHOUT
  -- consuming the staged output: the C_SignMessage and
  -- C_SignMessageNext recall paths gate the recall's parameters
  -- exactly like the fresh calls above. A retry with empty
  -- parameters still drains the preserved signature.
  let stagedModel opsS = modelWithKey
        { mSessions = Map.singleton (SessionId 1) (testSession { ssOps = opsS }) }
      retryReq fid frame = Request Pkcs11_3_2 fid (Just (SessionId 1)) Nothing frame
        [RegionBytes "message-sign" (IntentBuffer 64)]
      checkStagedRetry label fid badFrame goodFrame opsS = do
        case planCall defaultRules (stagedModel opsS) (retryReq fid badFrame) of
          Reject r -> do
            assertEqual (label ++ " params refused") CKR_ARGUMENTS_BAD (rejCode r)
            assertEqual (label ++ " refusal carries no delta") (StateDelta []) (rejDelta r)
          other -> assertFailure (label ++ " expected refusal, got " ++ show other)
        case planCall defaultRules (stagedModel opsS) (retryReq fid goodFrame) of
          Immediate pc -> do
            assertEqual (label ++ " empty retry drains") CKR_OK (pcCode pc)
            assertEqual (label ++ " drained bytes are the staged signature")
              [toyTag input] (map outBytes (pcOutputs pc))
          other -> assertFailure (label ++ " expected drain, got " ++ show other)
  -- One-shot leg: stage with a short buffer, then retry.
  let (opsO, _) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
      (opsP, _, oP) = planMessageOneShot opsO testSession MsgSign "sig"
        (MsgOneShotSign BS.empty input)
  case soEffects oP of
    [fx] -> do
      let (opsS, short) = finishMessage F_SignMessage MsgSign opsP SlotSign "sig"
            (runMessageSignEffect fx) (IntentBuffer 2)
      assertEqual (tag ++ ": one-shot short stages") CKR_BUFFER_TOO_SMALL (soCode short)
      checkStagedRetry (tag ++ ": staged one-shot") F_SignMessage
        (encodeMsgOneShot (MsgOneShotSign "junk" input))
        (encodeMsgOneShot (MsgOneShotSign BS.empty input))
        opsS
    other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)
  unless generic $ do
    -- Next leg: a multipart end stages, then the same retry contract.
    let (opsN0, _) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps testSession sArgs
        (opsN1, stN1, _) = planMessageBegin opsN0 testSession MsgSign (MsgBegin BS.empty BS.empty)
        (opsN2, _, nN) = planMessageNext opsN1 stN1 MsgSign (MsgNextSign BS.empty input True)
    case soEffects nN of
      [fx] -> do
        let (opsNS, shortN) = finishMessage F_SignMessageNext MsgSign opsN2 SlotSign "sig"
              (runMessageSignEffect fx) (IntentBuffer 2)
        assertEqual (tag ++ ": next short stages") CKR_BUFFER_TOO_SMALL (soCode shortN)
        checkStagedRetry (tag ++ ": staged next") F_SignMessageNext
          (encodeMsgNext (MsgNextSign "junk" input True))
          (encodeMsgNext (MsgNextSign BS.empty input True))
          opsNS
      other -> assertFailure (tag ++ ": expected one effect, got " ++ show other)

-- ---------------------------------------------------------------------------
-- Part B: family and codec mismatch
-- ---------------------------------------------------------------------------

caseFamilyCodecMismatch :: IO ()
caseFamilyCodecMismatch = do
  let (opsE, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (_, _, m1) = planMessageNext opsE testSession MsgEncrypt
        (MsgNextSign BS.empty "x" False)
  assertEqual "sign codec under encrypt" CKR_ARGUMENTS_BAD (soCode m1)
  let (opsS, _) =
        initMessageOperation MsgSign testEnv emptySessionOps testSession signArgs
      (_, _, m2) = planMessageNext opsS testSession MsgSign
        (MsgNextCipher BS.empty "x" False)
  assertEqual "cipher codec under sign" CKR_ARGUMENTS_BAD (soCode m2)
  let (_, _, m3) = planMessageOneShot opsS testSession MsgSign "s"
        (MsgOneShotVerify BS.empty "x" "w")
  assertEqual "verify one-shot under sign" CKR_ARGUMENTS_BAD (soCode m3)

-- ---------------------------------------------------------------------------
-- Part C: message parameter decode with the family AAD rule
-- ---------------------------------------------------------------------------

-- | Fill a fresh buffer with the given bytes and hand its pointer on.
withInputBytes :: [Word8] -> (Ptr Word8 -> Word64 -> IO a) -> IO a
withInputBytes bytes k =
  allocaBytes (length bytes) $ \ptr -> do
    pokeArray ptr bytes
    k ptr (fromIntegral (length bytes))

caseMessageParamsDecode :: IO ()
caseMessageParamsDecode = do
  -- Cipher families decode params and AAD into owned bytes.
  withInputBytes [1 .. 12] $ \pPtr pLen ->
    withInputBytes [21, 22, 23] $ \aPtr aLen -> do
      decoded <- decodeMessageParams MsgEncrypt pPtr pLen aPtr aLen
      case decoded of
        Right mp -> do
          assertEqual "params copied" (BS.pack [1 .. 12]) (mpParams mp)
          assertEqual "aad copied" (BS.pack [21, 22, 23]) (mpAad mp)
        Left err -> assertFailure ("expected params, got " ++ show err)
  -- Null with zero length decodes to empty on both halves.
  decodedNull <- decodeMessageParams MsgDecrypt nullPtr 0 nullPtr 0
  case decodedNull of
    Right mp -> do
      assertEqual "null params empty" BS.empty (mpParams mp)
      assertEqual "null aad empty" BS.empty (mpAad mp)
    Left err -> assertFailure ("expected empty, got " ++ show err)
  -- Null with a nonzero length rejects before any dereference.
  badNull <- decodeMessageParams MsgEncrypt nullPtr 4 nullPtr 0
  assertEqual "null with length" (Left (MsgParamBadPointer 4)) badNull
  -- Past-bound lengths reject even from null.
  tooLarge <- decodeMessageParams MsgEncrypt nullPtr (maxInputBytes + 1) nullPtr 0
  assertEqual "oversize rejects" (Left (MsgParamTooLarge (maxInputBytes + 1))) tooLarge
  -- Sign/verify families have no AAD channel: nonzero AAD rejects.
  withInputBytes [9] $ \pPtr pLen ->
    withInputBytes [8] $ \aPtr aLen -> do
      rejected <- decodeMessageParams MsgSign pPtr pLen aPtr aLen
      assertEqual "sign aad rejected" (Left MsgParamAadRejected) rejected
      ok <- decodeMessageParams MsgSign pPtr pLen nullPtr 0
      case ok of
        Right mp -> assertEqual "sign params kept" (BS.pack [9]) (mpParams mp)
        Left err -> assertFailure ("expected params, got " ++ show err)

-- ---------------------------------------------------------------------------
-- Part C: nonce writeback through nested regions
-- ---------------------------------------------------------------------------

caseNonceWriteback :: IO ()
caseNonceWriteback = do
  let nonce = BS.pack [1 .. 12]
      plan = planNonceWriteback "msgparams" 12 nonce (IntentBuffer 12)
  assertEqual "nonce plan ok" CKR_OK (opCode plan)
  -- The write lands at its nested path; a trailing canary survives.
  allocaBytes 13 $ \ptr -> do
    pokeArray ptr (replicate 13 (0 :: Word8))
    let bufs = [BoundBuffer ["msgparams", "nonce"] ptr 12]
    reports <- encodeWrites bufs (opWrites plan)
    case reports of
      [r] -> do
        assertEqual "write ok" CKR_OK (erCode r)
        assertEqual "twelve written" 12 (erWritten r)
      other -> assertFailure ("expected one report, got " ++ show other)
    landed <- peekArray 13 ptr
    assertEqual "nonce bytes land" ([1 .. 12] ++ [0]) landed
  -- A wrong-length nonce rejects with no writes.
  let bad = planNonceWriteback "msgparams" 12 (BS.pack [1, 2]) (IntentBuffer 12)
  assertEqual "wrong length" CKR_ARGUMENTS_BAD (opCode bad)
  assertEqual "no writes planned" [] (opWrites bad)
  -- A short caller buffer reports short with the required length.
  let short = planNonceWriteback "msgparams" 12 nonce (IntentBuffer 4)
  assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (opCode short)
  assertEqual "required length" [(["msgparams", "nonce"], 12)] (opLengths short)
  assertEqual "no short writes" [] (opWrites short)

-- ---------------------------------------------------------------------------
-- Part C: tag split and writeback
-- ---------------------------------------------------------------------------

caseTagSplitWriteback :: IO ()
caseTagSplitWriteback = do
  let blob = BS.pack [1 .. 20] <> BS.pack [101 .. 116]
  case splitTag 16 blob of
    Right (ct, tag) -> do
      assertEqual "ciphertext head" (BS.pack [1 .. 20]) ct
      assertEqual "tag tail" (BS.pack [101 .. 116]) tag
    Left err -> assertFailure ("expected split, got " ++ show err)
  assertEqual "short blob" (Left MsgParamShortTag) (splitTag 16 (BS.pack [1, 2]))
  -- The tag writes back through its nested region like the nonce.
  let tag = BS.pack [101 .. 116]
      plan = planTagWriteback "msgparams" 16 tag (IntentBuffer 16)
  assertEqual "tag plan ok" CKR_OK (opCode plan)
  allocaBytes 16 $ \ptr -> do
    let bufs = [BoundBuffer ["msgparams", "tag"] ptr 16]
    reports <- encodeWrites bufs (opWrites plan)
    case reports of
      [r] -> assertEqual "tag write ok" CKR_OK (erCode r)
      other -> assertFailure ("expected one report, got " ++ show other)
    landed <- peekArray 16 ptr
    assertEqual "tag bytes land" [101 .. 116] landed

-- ---------------------------------------------------------------------------
-- Part C: toy AEAD binds nonce, AAD, and tag end to end
-- ---------------------------------------------------------------------------

tagLen :: Int
tagLen = 16

-- | Toy AEAD tag over (nonce, AAD, ciphertext): every blob byte
-- folds into one of 16 lanes, so a change anywhere in the triple
-- moves the tag.
toyAeadTag :: ByteString -> ByteString -> ByteString -> ByteString
toyAeadTag nonce aad ct = BS.pack [lane i | i <- [0 .. tagLen - 1]]
  where
    blob = "AEADv1" <> nonce <> BS.singleton 0 <> aad <> BS.singleton 1 <> ct
    lane i = BS.foldl' xor (fromIntegral (i * 31 + BS.length blob)) (strided i)
    strided i = BS.pack [b | (j, b) <- zip [0 ..] (BS.unpack blob), j `mod` tagLen == i]

toyAeadEncrypt :: ByteString -> ByteString -> ByteString -> ByteString
toyAeadEncrypt nonce aad input =
  let ct = BS.reverse input in ct <> toyAeadTag nonce aad ct

toyAeadDecrypt :: ByteString -> ByteString -> ByteString -> Either String ByteString
toyAeadDecrypt nonce aad blob
  | BS.length blob < tagLen = Left "blob shorter than the tag"
  | tag /= toyAeadTag nonce aad ct = Left "tag mismatch"
  | otherwise = Right (BS.reverse ct)
  where
    (ct, tag) = BS.splitAt (BS.length blob - tagLen) blob

runToyAeadEncrypt :: CryptoEffect -> CryptoResult
runToyAeadEncrypt fx = case fx of
  FxMessageCipher _ _ _ params aad input ->
    GotBytes (toyAeadEncrypt params aad input)
  _ -> GotCryptoError (CryptoFailed "unexpected effect")

runToyAeadDecrypt :: CryptoEffect -> CryptoResult
runToyAeadDecrypt fx = case fx of
  FxMessageCipher _ _ _ params aad input ->
    either (GotCryptoError . CryptoFailed) GotBytes (toyAeadDecrypt params aad input)
  _ -> GotCryptoError (CryptoFailed "unexpected effect")

caseToyAeadEndToEnd :: IO ()
caseToyAeadEndToEnd = do
  let nonce = BS.pack [1 .. 12]
      aad = "header-bytes"
      (opsE, _) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
      (opsED, _) =
        initMessageOperation MsgDecrypt testEnv opsE testSession decryptArgs
      (ops1, _, oE) = planMessageOneShot opsED testSession MsgEncrypt "ct"
        (MsgOneShotCipher nonce aad "payload-data")
  blob <- case soEffects oE of
    [fx@(FxMessageCipher _ _ _ params boundAad input)] -> do
      assertEqual "nonce bound" nonce params
      assertEqual "aad bound" aad boundAad
      assertEqual "input bound padded" ("payload-data" <> BS.replicate 4 4) input
      let (o, fin) = finishMessage F_EncryptMessage MsgEncrypt ops1 SlotEncrypt "ct"
            (runToyAeadEncrypt fx) (IntentBuffer 64)
      assertEqual "aead encrypt ok" CKR_OK (soCode fin)
      case stagedPayload fin of
        Just bytes -> pure (bytes, o)
        Nothing -> assertFailure "encrypt staged no bytes"
    other -> assertFailure ("expected one effect, got " ++ show other)
  let (blobBytes, ops2) = blob
  -- "payload-data" pads to one 16-byte block; the blob appends the tag.
  assertEqual "blob holds ct plus tag" (16 + tagLen) (BS.length blobBytes)
  -- The tag splits off the tail and the head decrypts with the same
  -- nonce and AAD.
  (ctBytes, tagBytes) <- case splitTag (fromIntegral tagLen) blobBytes of
    Right parts -> pure parts
    Left err -> assertFailure ("expected split, got " ++ show err)
  let (ops3, _, oD) = planMessageOneShot ops2 testSession MsgDecrypt "pt"
        (MsgOneShotCipher nonce aad blobBytes)
  ops4 <- case soEffects oD of
    [fx] -> do
      let (o, fin) = finishMessage F_DecryptMessage MsgDecrypt ops3 SlotDecrypt "pt"
            (runToyAeadDecrypt fx) (IntentBuffer 64)
      assertEqual "aead decrypt ok" CKR_OK (soCode fin)
      assertEqual "roundtrip" (Just "payload-data") (stagedPayload fin)
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- A tampered tag fails authentication; the context survives.
  let tampered = ctBytes <> BS.pack (map (+ 1) (BS.unpack tagBytes))
      (ops5, _, oT) = planMessageOneShot ops4 testSession MsgDecrypt "pt"
        (MsgOneShotCipher nonce aad tampered)
  ops6 <- case soEffects oT of
    [fx] -> do
      let (o, bad) = finishMessage F_DecryptMessage MsgDecrypt ops5 SlotDecrypt "pt"
            (runToyAeadDecrypt fx) (IntentBuffer 64)
      assertEqual "tag mismatch code" CKR_GENERAL_ERROR (soCode bad)
      assertEqual "context survives" [SlotEncrypt, SlotDecrypt] (activeSlots o)
      pure o
    other -> assertFailure ("expected one effect, got " ++ show other)
  -- Changed AAD authenticates nothing: the tag no longer verifies.
  let (ops7, _, oA) = planMessageOneShot ops6 testSession MsgDecrypt "pt"
        (MsgOneShotCipher nonce "forged-header" blobBytes)
  case soEffects oA of
    [fx] -> do
      let (o, bad) = finishMessage F_DecryptMessage MsgDecrypt ops7 SlotDecrypt "pt"
            (runToyAeadDecrypt fx) (IntentBuffer 64)
      assertEqual "aad mismatch code" CKR_GENERAL_ERROR (soCode bad)
      assertEqual "context survives aad" [SlotEncrypt, SlotDecrypt] (activeSlots o)
      assertBool "tag differs under changed aad"
        (toyAeadTag nonce aad ctBytes /= toyAeadTag nonce "forged-header" ctBytes)
      assertBool "tag differs under changed nonce"
        (toyAeadTag nonce aad ctBytes /= toyAeadTag (BS.pack [9 .. 20]) aad ctBytes)
    other -> assertFailure ("expected one effect, got " ++ show other)

frameRight :: Either MsgParamError ByteString -> IO ByteString
frameRight = either (fail . show) pure

caseMessageInitFrames :: IO ()
caseMessageInitFrames = do
  withInputBytes [0..15] $ \p n -> do
    e <- decodeMessageInitFrame MsgEncrypt 0x1082 p n >>= frameRight
    d <- decodeMessageInitFrame MsgDecrypt 0x1082 p n >>= frameRight
    assertEqual "encrypt init byte order" (BS.pack [0,0,0,0,0,0,16,130,0,4,0] <> BS.pack [0..15]) e
    assertEqual "decrypt init byte order" (BS.pack [0,0,0,0,0,0,16,130,0,8,0] <> BS.pack [0..15]) d
    assertEqual "encrypt init" (Just (aesCbcMech, [OpEncrypt], False, BS.pack [0..15])) (decodeInitInput e)
    assertEqual "decrypt init" (Just (aesCbcMech, [OpDecrypt], False, BS.pack [0..15])) (decodeInitInput d)
  s <- decodeMessageInitFrame MsgSign 0x251 nullPtr 0 >>= frameRight
  v <- decodeMessageInitFrame MsgVerify 0x251 nullPtr 0 >>= frameRight
  assertEqual "sign init byte order" (BS.pack [0,0,0,0,0,0,2,81,0,1,0]) s
  assertEqual "verify init byte order" (BS.pack [0,0,0,0,0,0,2,81,0,2,0]) v
  assertEqual "sign init" (Just (hmacMech, [OpSign], False, BS.empty)) (decodeInitInput s)
  assertEqual "verify init" (Just (hmacMech, [OpVerify], False, BS.empty)) (decodeInitInput v)

caseMessageBeginFrames :: IO ()
caseMessageBeginFrames = withInputBytes [17] $ \p pn ->
  withInputBytes [33,34] $ \a an -> do
    e <- decodeMessageBeginFrame MsgEncrypt p pn a an >>= frameRight
    d <- decodeMessageBeginFrame MsgDecrypt p pn a an >>= frameRight
    s <- decodeMessageBeginFrame MsgSign p pn nullPtr 0 >>= frameRight
    v <- decodeMessageBeginFrame MsgVerify p pn nullPtr 0 >>= frameRight
    assertEqual "encrypt layout" (BS.pack [0,0,0,1,17,33,34]) e
    assertEqual "decrypt layout" (BS.pack [0,0,0,1,17,33,34]) d
    assertEqual "sign layout" (BS.pack [0,0,0,1,17]) s
    assertEqual "verify layout" (BS.pack [0,0,0,1,17]) v
    assertEqual "cipher begin" (Just (MsgBegin (BS.pack [17]) (BS.pack [33,34]))) (decodeMsgBegin e)
    assertEqual "signature begin" (Just (MsgBegin (BS.pack [17]) BS.empty)) (decodeMsgBegin s)
    assertEqual "truncated prefix" Nothing (decodeMsgBegin (BS.pack [0,0,0]))

caseMessageOneShotFrames :: IO ()
caseMessageOneShotFrames = withInputBytes [17] $ \p pn ->
  withInputBytes [33,34] $ \a an ->
  withInputBytes [49,50,51] $ \d dn ->
  withInputBytes [65,66] $ \w wn -> do
    e <- decodeMessageCipherFrame MsgEncrypt p pn a an d dn >>= frameRight
    c <- decodeMessageCipherFrame MsgDecrypt p pn a an d dn >>= frameRight
    s <- decodeMessageSignFrame p pn d dn >>= frameRight
    v <- decodeMessageVerifyFrame p pn d dn w wn >>= frameRight
    assertEqual "cipher bytes" (BS.pack [0,0,0,0,1,17,0,0,0,2,33,34,49,50,51]) e
    assertEqual "decrypt bytes" e c
    assertEqual "sign bytes" (BS.pack [1,0,0,0,1,17,49,50,51]) s
    assertEqual "verify witness before data" (BS.pack [2,0,0,0,1,17,0,0,0,2,65,66,49,50,51]) v
    assertEqual "encrypt decode" (Just (MsgOneShotCipher (BS.pack [17]) (BS.pack [33,34]) (BS.pack [49,50,51]))) (decodeMsgOneShot MsgEncrypt e)
    assertEqual "decrypt decode" (Just (MsgOneShotCipher (BS.pack [17]) (BS.pack [33,34]) (BS.pack [49,50,51]))) (decodeMsgOneShot MsgDecrypt c)
    assertEqual "sign decode" (Just (MsgOneShotSign (BS.pack [17]) (BS.pack [49,50,51]))) (decodeMsgOneShot MsgSign s)
    assertEqual "verify decode" (Just (MsgOneShotVerify (BS.pack [17]) (BS.pack [49,50,51]) (BS.pack [65,66]))) (decodeMsgOneShot MsgVerify v)
    assertEqual "wrong family" Nothing (decodeMsgOneShot MsgSign e)
    assertEqual "wrong witness family" Nothing (decodeMsgOneShot MsgEncrypt v)
    assertEqual "truncated witness" Nothing (decodeMsgOneShot MsgVerify (BS.take 11 v))
    unit <- decodeMessageCipherFrame MsgEncrypt p 1 a 1 d 1 >>= frameRight
    assertEqual "single byte fields" (BS.pack [0,0,0,0,1,17,0,0,0,1,33,49]) unit
    unitV <- decodeMessageVerifyFrame p 1 d 1 w 1 >>= frameRight
    assertEqual "single byte witness" (BS.pack [2,0,0,0,1,17,0,0,0,1,65,49]) unitV

caseMessageNextFrames :: IO ()
caseMessageNextFrames = withInputBytes [17] $ \p pn ->
  withInputBytes [49,50,51] $ \d dn ->
  withInputBytes [65,66] $ \w wn -> do
    forM_ [False, True] $ \end -> do
      e <- decodeMessageCipherNextFrame MsgEncrypt p pn d dn end >>= frameRight
      c <- decodeMessageCipherNextFrame MsgDecrypt p pn d dn end >>= frameRight
      s <- decodeMessageSignNextFrame p pn d dn end >>= frameRight
      let flag = if end then 1 else 0
      assertEqual "encrypt next bytes" (BS.pack [0,0,0,0,1,17,flag,49,50,51]) e
      assertEqual "decrypt next bytes" e c
      assertEqual "sign next bytes" (BS.pack [1,0,0,0,1,17,flag,49,50,51]) s
      assertEqual "cipher next" (Just (MsgNextCipher (BS.pack [17]) (BS.pack [49,50,51]) end)) (decodeMsgNext MsgDecrypt c)
      assertEqual "sign next" (Just (MsgNextSign (BS.pack [17]) (BS.pack [49,50,51]) end)) (decodeMsgNext MsgSign s)
    absent <- decodeMessageVerifyNextFrame p pn d dn nullPtr 0 >>= frameRight
    empty <- decodeMessageVerifyNextFrame p pn d dn w 0 >>= frameRight
    witness <- decodeMessageVerifyNextFrame p pn d dn w wn >>= frameRight
    assertEqual "absent bytes" (BS.pack [2,0,0,0,1,17,0,49,50,51]) absent
    assertEqual "present empty bytes" (BS.pack [2,0,0,0,1,17,1,0,0,0,0,49,50,51]) empty
    assertEqual "present witness bytes" (BS.pack [2,0,0,0,1,17,1,0,0,0,2,65,66,49,50,51]) witness
    assertEqual "absent witness" (Just (MsgNextVerify (BS.pack [17]) (BS.pack [49,50,51]) Nothing)) (decodeMsgNext MsgVerify absent)
    assertEqual "empty witness" (Just (MsgNextVerify (BS.pack [17]) (BS.pack [49,50,51]) (Just BS.empty))) (decodeMsgNext MsgVerify empty)
    assertEqual "witness" (Just (MsgNextVerify (BS.pack [17]) (BS.pack [49,50,51]) (Just (BS.pack [65,66])))) (decodeMsgNext MsgVerify witness)
    assertEqual "bad cipher end" Nothing (decodeMsgNext MsgEncrypt (BS.pack [0,0,0,0,0,2]))
    assertEqual "bad sign end" Nothing (decodeMsgNext MsgSign (BS.pack [1,0,0,0,0,2]))
    assertEqual "bad witness presence" Nothing (decodeMsgNext MsgVerify (BS.pack [2,0,0,0,0,2]))
    assertEqual "wrong next family" Nothing (decodeMsgNext MsgVerify (BS.pack [1,0,0,0,0,0]))

boundaryComponents :: [(String, Ptr Word8 -> Word64 -> IO (Either MsgParamError ByteString))]
boundaryComponents =
  [ ("Encrypt init parameter", \p n -> decodeMessageInitFrame MsgEncrypt 0x1082 p n)
  , ("Decrypt init parameter", \p n -> decodeMessageInitFrame MsgDecrypt 0x1082 p n)
  , ("Sign init parameter", \p n -> decodeMessageInitFrame MsgSign 0x251 p n)
  , ("Verify init parameter", \p n -> decodeMessageInitFrame MsgVerify 0x251 p n)
  , ("Encrypt begin parameter", \p n -> decodeMessageBeginFrame MsgEncrypt p n nullPtr 0)
  , ("Encrypt begin aad", \p n -> decodeMessageBeginFrame MsgEncrypt nullPtr 0 p n)
  , ("Decrypt begin parameter", \p n -> decodeMessageBeginFrame MsgDecrypt p n nullPtr 0)
  , ("Decrypt begin aad", \p n -> decodeMessageBeginFrame MsgDecrypt nullPtr 0 p n)
  , ("Sign begin parameter", \p n -> decodeMessageBeginFrame MsgSign p n nullPtr 0)
  , ("Sign begin aad", \p n -> decodeMessageBeginFrame MsgSign nullPtr 0 p n)
  , ("Verify begin parameter", \p n -> decodeMessageBeginFrame MsgVerify p n nullPtr 0)
  , ("Verify begin aad", \p n -> decodeMessageBeginFrame MsgVerify nullPtr 0 p n)
  , ("Encrypt one parameter", \p n -> decodeMessageCipherFrame MsgEncrypt p n nullPtr 0 nullPtr 0)
  , ("Encrypt one aad", \p n -> decodeMessageCipherFrame MsgEncrypt nullPtr 0 p n nullPtr 0)
  , ("Encrypt one input", \p n -> decodeMessageCipherFrame MsgEncrypt nullPtr 0 nullPtr 0 p n)
  , ("Decrypt one parameter", \p n -> decodeMessageCipherFrame MsgDecrypt p n nullPtr 0 nullPtr 0)
  , ("Decrypt one aad", \p n -> decodeMessageCipherFrame MsgDecrypt nullPtr 0 p n nullPtr 0)
  , ("Decrypt one input", \p n -> decodeMessageCipherFrame MsgDecrypt nullPtr 0 nullPtr 0 p n)
  , ("Sign one component 1", \p n -> decodeMessageSignFrame p n nullPtr 0)
  , ("Sign one component 2", \p n -> decodeMessageSignFrame nullPtr 0 p n)
  , ("Verify one component 1", \p n -> decodeMessageVerifyFrame p n nullPtr 0 nullPtr 0)
  , ("Verify one component 2", \p n -> decodeMessageVerifyFrame nullPtr 0 p n nullPtr 0)
  , ("Verify one component 3", \p n -> decodeMessageVerifyFrame nullPtr 0 nullPtr 0 p n)
  , ("Encrypt next parameter", \p n -> decodeMessageCipherNextFrame MsgEncrypt p n nullPtr 0 False)
  , ("Encrypt next part", \p n -> decodeMessageCipherNextFrame MsgEncrypt nullPtr 0 p n False)
  , ("Decrypt next parameter", \p n -> decodeMessageCipherNextFrame MsgDecrypt p n nullPtr 0 False)
  , ("Decrypt next part", \p n -> decodeMessageCipherNextFrame MsgDecrypt nullPtr 0 p n False)
  , ("Sign next component 1", \p n -> decodeMessageSignNextFrame p n nullPtr 0 False)
  , ("Sign next component 2", \p n -> decodeMessageSignNextFrame nullPtr 0 p n False)
  , ("Verify next component 1", \p n -> decodeMessageVerifyNextFrame p n nullPtr 0 nullPtr 0)
  , ("Verify next component 2", \p n -> decodeMessageVerifyNextFrame nullPtr 0 p n nullPtr 0)
  , ("Verify next component 3", \p n -> decodeMessageVerifyNextFrame nullPtr 0 nullPtr 0 p n)
  ]

caseMessageDecodeBounds :: IO ()
caseMessageDecodeBounds = withInputBytes [7] $ \tiny _ -> do
  forM_ boundaryComponents $ \(label, decode) -> do
    emptyNull <- decode nullPtr 0
    emptyPresent <- decode tiny 0
    assertBool (label ++ " empty null") (either (const False) (const True) emptyNull)
    assertBool (label ++ " empty present") (either (const False) (const True) emptyPresent)
    decode nullPtr 1 >>= assertEqual (label ++ " null nonzero") (Left (MsgParamBadPointer 1))
    decode tiny (maxInputBytes + 1) >>= assertEqual (label ++ " oversize tiny") (Left (MsgParamTooLarge (maxInputBytes + 1)))
  let large = BS.replicate (fromIntegral maxInputBytes) 97
  BS.useAsCStringLen large $ \(raw, n) -> do
    frame <- decodeMessageSignFrame nullPtr 0 (castPtr raw) (fromIntegral n) >>= frameRight
    assertEqual "legal component plus framing" (fromIntegral maxInputBytes + 5) (BS.length frame)
    cipherFrame <- decodeMessageCipherFrame MsgEncrypt (castPtr raw) (fromIntegral n) (castPtr raw) (fromIntegral n) (castPtr raw) (fromIntegral n) >>= frameRight
    assertEqual "three legal cipher components" (3 * fromIntegral maxInputBytes + 9) (BS.length cipherFrame)
    verifyFrame <- decodeMessageVerifyFrame (castPtr raw) (fromIntegral n) (castPtr raw) (fromIntegral n) (castPtr raw) (fromIntegral n) >>= frameRight
    assertEqual "three legal verify components" (3 * fromIntegral maxInputBytes + 9) (BS.length verifyFrame)

caseMessageOwnedFrames :: IO ()
caseMessageOwnedFrames = withInputBytes [17] $ \p pn ->
  withInputBytes [33,34] $ \a an ->
  withInputBytes [49,50,51] $ \d dn ->
  withInputBytes [65,66] $ \w wn -> do
    frames <- sequence
      [ decodeMessageInitFrame MsgSign 0x251 p pn
      , decodeMessageBeginFrame MsgEncrypt p pn a an
      , decodeMessageCipherFrame MsgDecrypt p pn a an d dn
      , decodeMessageSignFrame p pn d dn
      , decodeMessageVerifyFrame p pn d dn w wn
      , decodeMessageCipherNextFrame MsgEncrypt p pn d dn False
      , decodeMessageSignNextFrame p pn d dn True
      , decodeMessageVerifyNextFrame p pn d dn w wn
      ] >>= traverse frameRight
    let copies = map BS.copy frames
    forM_ copies $ \b -> BS.length b `seq` pure ()
    pokeArray p [255]
    pokeArray a [255,255]
    pokeArray d [255,255,255]
    pokeArray w [255,255]
    assertEqual "caller overwrite cannot alter owned frames" copies frames

commitFrame :: Model -> Request -> IO Model
commitFrame m req = case planCall defaultRules m req of
  Immediate pc -> do
    assertEqual "immediate code" CKR_OK (pcCode pc)
    either (fail . show) pure (publishDelta m (pcDelta pc))
  other -> fail ("expected immediate: " ++ show other)

caseMessageRequestRegions :: IO ()
caseMessageRequestRegions = withInputBytes [0..15] $ \iv ivn ->
  withInputBytes [1..16] $ \d dn ->
  withInputBytes [9] $ \w wn -> do
    let m = modelWithKey { mSessions = Map.singleton (SessionId 1) testSession }
        request fid frame regions = Request Pkcs11_3_2 fid (Just (SessionId 1)) Nothing frame regions
        checkRefusal req state = case planCall defaultRules state req of
          Reject r -> assertEqual "region omission" CKR_ARGUMENTS_BAD (rejCode r)
          other -> assertFailure ("expected region refusal: " ++ show other)
        checkAccepted req state = case planCall defaultRules state req of
          Reject r -> assertFailure ("unexpected refusal: " ++ show (rejCode r))
          _ -> pure ()
    encryptInit <- decodeMessageInitFrame MsgEncrypt 0x1082 iv ivn >>= frameRight
    let encryptInitReq = (request F_MessageEncryptInit encryptInit []) { reqHandle = Just (ExternalHandle 3) }
    assertEqual "Encrypt key outside frame" (Just (ExternalHandle 3)) (reqHandle encryptInitReq)
    assertEqual "Encrypt init route" F_MessageEncryptInit (reqFunction encryptInitReq)
    encryptIdle <- commitFrame m encryptInitReq
    encryptOne <- decodeMessageCipherFrame MsgEncrypt iv ivn nullPtr 0 d dn >>= frameRight
    checkRefusal (request F_EncryptMessage encryptOne []) encryptIdle
    checkAccepted (request F_EncryptMessage encryptOne [RegionBytes "message-encrypt" (IntentBuffer 64)]) encryptIdle
    encryptBegin <- decodeMessageBeginFrame MsgEncrypt iv ivn nullPtr 0 >>= frameRight
    encryptOpen <- commitFrame encryptIdle (request F_EncryptMessageBegin encryptBegin [])
    encryptNext <- decodeMessageCipherNextFrame MsgEncrypt nullPtr 0 d dn False >>= frameRight
    checkRefusal (request F_EncryptMessageNext encryptNext []) encryptOpen
    checkAccepted (request F_EncryptMessageNext encryptNext [RegionBytes "message-encrypt" (IntentBuffer 0)]) encryptOpen
    encryptDone <- commitFrame encryptIdle (request F_MessageEncryptFinal BS.empty [])
    assertEqual "Encrypt final removes idle context" [] (activeSlots (ssOps ((mSessions encryptDone) Map.! SessionId 1)))
    decryptInit <- decodeMessageInitFrame MsgDecrypt 0x1082 iv ivn >>= frameRight
    let decryptInitReq = (request F_MessageDecryptInit decryptInit []) { reqHandle = Just (ExternalHandle 3) }
    assertEqual "Decrypt key outside frame" (Just (ExternalHandle 3)) (reqHandle decryptInitReq)
    assertEqual "Decrypt init route" F_MessageDecryptInit (reqFunction decryptInitReq)
    decryptIdle <- commitFrame m decryptInitReq
    decryptOne <- decodeMessageCipherFrame MsgDecrypt iv ivn nullPtr 0 d dn >>= frameRight
    checkRefusal (request F_DecryptMessage decryptOne []) decryptIdle
    checkAccepted (request F_DecryptMessage decryptOne [RegionBytes "message-decrypt" (IntentBuffer 64)]) decryptIdle
    decryptBegin <- decodeMessageBeginFrame MsgDecrypt iv ivn nullPtr 0 >>= frameRight
    decryptOpen <- commitFrame decryptIdle (request F_DecryptMessageBegin decryptBegin [])
    decryptNext <- decodeMessageCipherNextFrame MsgDecrypt nullPtr 0 d dn False >>= frameRight
    checkRefusal (request F_DecryptMessageNext decryptNext []) decryptOpen
    checkAccepted (request F_DecryptMessageNext decryptNext [RegionBytes "message-decrypt" (IntentBuffer 0)]) decryptOpen
    decryptDone <- commitFrame decryptIdle (request F_MessageDecryptFinal BS.empty [])
    assertEqual "Decrypt final removes idle context" [] (activeSlots (ssOps ((mSessions decryptDone) Map.! SessionId 1)))
    signInit <- decodeMessageInitFrame MsgSign 0x251 nullPtr 0 >>= frameRight
    let signInitReq = (request F_MessageSignInit signInit []) { reqHandle = Just (ExternalHandle 3) }
    assertEqual "Sign key outside frame" (Just (ExternalHandle 3)) (reqHandle signInitReq)
    assertEqual "Sign init route" F_MessageSignInit (reqFunction signInitReq)
    signIdle <- commitFrame m signInitReq
    signOne <- decodeMessageSignFrame nullPtr 0 d dn >>= frameRight
    checkRefusal (request F_SignMessage signOne []) signIdle
    checkAccepted (request F_SignMessage signOne [RegionBytes "message-sign" (IntentBuffer 64)]) signIdle
    signBegin <- decodeMessageBeginFrame MsgSign nullPtr 0 nullPtr 0 >>= frameRight
    signOpen <- commitFrame signIdle (request F_SignMessageBegin signBegin [])
    signNext <- decodeMessageSignNextFrame nullPtr 0 d dn False >>= frameRight
    checkRefusal (request F_SignMessageNext signNext []) signOpen
    checkAccepted (request F_SignMessageNext signNext [RegionBytes "message-sign" (IntentBuffer 0)]) signOpen
    signDone <- commitFrame signIdle (request F_MessageSignFinal BS.empty [])
    assertEqual "Sign final removes idle context" [] (activeSlots (ssOps ((mSessions signDone) Map.! SessionId 1)))
    verifyInit <- decodeMessageInitFrame MsgVerify 0x251 nullPtr 0 >>= frameRight
    let verifyInitReq = (request F_MessageVerifyInit verifyInit []) { reqHandle = Just (ExternalHandle 3) }
    assertEqual "Verify key outside frame" (Just (ExternalHandle 3)) (reqHandle verifyInitReq)
    assertEqual "Verify init route" F_MessageVerifyInit (reqFunction verifyInitReq)
    verifyIdle <- commitFrame m verifyInitReq
    verifyOne <- decodeMessageVerifyFrame nullPtr 0 d dn w wn >>= frameRight
    checkRefusal (request F_VerifyMessage verifyOne []) verifyIdle
    checkAccepted (request F_VerifyMessage verifyOne [RegionBytes "message-verify" (IntentBuffer 64)]) verifyIdle
    verifyBegin <- decodeMessageBeginFrame MsgVerify nullPtr 0 nullPtr 0 >>= frameRight
    verifyOpen <- commitFrame verifyIdle (request F_VerifyMessageBegin verifyBegin [])
    verifyNext <- decodeMessageVerifyNextFrame nullPtr 0 d dn nullPtr 0 >>= frameRight
    checkRefusal (request F_VerifyMessageNext verifyNext []) verifyOpen
    checkAccepted (request F_VerifyMessageNext verifyNext [RegionBytes "message-verify" (IntentBuffer 0)]) verifyOpen
    verifyDone <- commitFrame verifyIdle (request F_MessageVerifyFinal BS.empty [])
    assertEqual "Verify final removes idle context" [] (activeSlots (ssOps ((mSessions verifyDone) Map.! SessionId 1)))

-- ---------------------------------------------------------------------------
-- RSA PKCS#1 v1.5 single-part message cipher
-- ---------------------------------------------------------------------------

pkcsMech :: MechanismId
pkcsMech = MechanismId 0x1

pkcsEnv :: OpEnv
pkcsEnv = testEnv
  { oeCaps = mkCapabilities
      [ (pkcsMech, OpEncrypt)
      , (pkcsMech, OpDecrypt)
      ]
  }

pkcsKey :: KeyPolicy
pkcsKey = KeyPolicy
  { kpHandle = ExternalHandle 3
  , kpPermits = [OpEncrypt, OpDecrypt]
  , kpAlwaysAuth = False
  }

pkcsEncArgs, pkcsDecArgs :: InitArgs
pkcsEncArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = pkcsMech
  , iaParams = BS.empty
  , iaKey = Just pkcsKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }
pkcsDecArgs = pkcsEncArgs { iaOp = OpDecrypt }

-- | The raw v1.5 row serves single-part message cipher only: outer
-- inits admit the unpadded vestigial shape, one-shot messages plan
-- one raw effect over the input, and multipart begins refuse
-- CKR_MECHANISM_INVALID (the operation-shape mismatch code) while
-- the outer context survives for one-shot messages.
caseRsaPkcsMessage :: IO ()
caseRsaPkcsMessage = do
  let (ops0, i0) =
        initMessageOperation MsgEncrypt pkcsEnv emptySessionOps testSession pkcsEncArgs
  assertEqual "pkcs message init ok" CKR_OK (ioCode i0)
  assertEqual "message init takes the encrypt slot" [SlotEncrypt] (activeSlots ops0)
  -- Multipart begin refuses; the outer context survives.
  let begin1 = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, _, b1) = planMessageBegin ops0 testSession MsgEncrypt begin1
  assertEqual "pkcs begin code" CKR_MECHANISM_INVALID (soCode b1)
  assertEqual "outer survives begin refusal" [SlotEncrypt] (activeSlots ops1)
  -- One-shot message plans one raw effect over the input.
  let one = MsgOneShotCipher
        { moParams = BS.empty, moAad = BS.empty, moInput = "hello-v15" }
      (ops2, _, o1) = planMessageOneShot ops1 testSession MsgEncrypt "ct" one
  assertEqual "pkcs one-shot plans" CKR_OK (soCode o1)
  case soEffects o1 of
    [fx@(FxMessageCipher DirEncrypt mech _ params aad input)] -> do
      assertEqual "one-shot mech" pkcsMech mech
      assertEqual "one-shot params" BS.empty params
      assertEqual "one-shot aad" BS.empty aad
      assertEqual "one-shot input unframed" "hello-v15" input
      let (ops3, fin) = finishMessage F_EncryptMessage MsgEncrypt ops2 SlotEncrypt "ct"
            (runMessageEffect fx) (IntentBuffer 64)
      assertEqual "pkcs one-shot finish ok" CKR_OK (soCode fin)
      assertEqual "outer survives message end" [SlotEncrypt] (activeSlots ops3)
    other -> assertFailure ("one message-cipher effect, got " ++ show other)
  -- Decrypt side likewise: init admits, begin refuses.
  let (opsD, iD) =
        initMessageOperation MsgDecrypt pkcsEnv emptySessionOps testSession pkcsDecArgs
  assertEqual "pkcs message decrypt init ok" CKR_OK (ioCode iD)
  let (opsD1, _, bD) = planMessageBegin opsD testSession MsgDecrypt begin1
  assertEqual "pkcs decrypt begin code" CKR_MECHANISM_INVALID (soCode bD)
  assertEqual "decrypt outer survives" [SlotDecrypt] (activeSlots opsD1)

-- ---------------------------------------------------------------------------
-- Single-part RSA rows refuse per-message parameters at plan time
-- ---------------------------------------------------------------------------

-- | A nonempty per-message parameter block on the raw RSA rows
-- (v1.5 and X.509 take none) refuses 'CKR_ARGUMENTS_BAD' at plan
-- time instead of reaching the driver as 'CKR_GENERAL_ERROR'; the
-- refused call keeps the outer context. Control: the empty-parameter
-- one-shot plans unchanged.
caseSingleRsaMsgParams :: IO ()
caseSingleRsaMsgParams = mapM_ leg [("rsa-pkcs", MechanismId 0x1), ("rsa-x509", MechanismId 0x3)]
  where
    leg (tag, mech) = do
      let env = testEnv { oeCaps = mkCapabilities [(mech, OpEncrypt), (mech, OpDecrypt)] }
          args = pkcsEncArgs { iaMech = mech }
          (ops0, i0) = initMessageOperation MsgEncrypt env emptySessionOps testSession args
      assertEqual (tag ++ ": init ok") CKR_OK (ioCode i0)
      let (ops1, _, bad) = planMessageOneShot ops0 testSession MsgEncrypt "ct"
            (MsgOneShotCipher "per-message" BS.empty "hello")
      assertEqual (tag ++ ": params refused") CKR_ARGUMENTS_BAD (soCode bad)
      assertEqual (tag ++ ": no effect") [] (soEffects bad)
      assertEqual (tag ++ ": outer survives") [SlotEncrypt] (activeSlots ops1)
      let (_, _, ok) = planMessageOneShot ops1 testSession MsgEncrypt "ct"
            (MsgOneShotCipher BS.empty BS.empty "hello")
      assertEqual (tag ++ ": empty params control") CKR_OK (soCode ok)

-- | A nonempty per-message parameter block on the parameterless
-- sign and verify message rows (raw v1.5, hash-bound v1.5, X.509,
-- X9.31) refuses 'CKR_ARGUMENTS_BAD' at plan time on the one-shot
-- and next paths instead of reaching the driver as
-- 'CKR_GENERAL_ERROR'; the outer context survives the refusal.
-- Controls: the empty-parameter one-shot plans, and a row that
-- takes per-message parameters (HMAC) still plans with them.
caseSingleRsaSignMsgParams :: IO ()
caseSingleRsaSignMsgParams = do
  mapM_ leg
    [ ("rsa-pkcs", MechanismId (mustGeneratedId "CKM_RSA_PKCS"))
    , ("sha256-rsa-pkcs", MechanismId (mustGeneratedId "CKM_SHA256_RSA_PKCS"))
    , ("rsa-x509", MechanismId (mustGeneratedId "CKM_RSA_X_509"))
    , ("rsa-x931", MechanismId (mustGeneratedId "CKM_RSA_X9_31"))
    ]
  -- Control: a mechanism that takes per-message parameters.
  let (opsH, iH) = initMessageOperation MsgSign testEnv emptySessionOps testSession signArgs
  assertEqual "hmac init ok" CKR_OK (ioCode iH)
  let (_, _, okH) = planMessageOneShot opsH testSession MsgSign "sig"
        (MsgOneShotSign "per-message" "hello")
  assertEqual "hmac per-message params unchanged" CKR_OK (soCode okH)
  where
    leg (tag, mech) = do
      let env = testEnv { oeCaps = mkCapabilities [(mech, OpSign), (mech, OpVerify)] }
          sArgs = InitArgs OpSign mech BS.empty (Just signKey) Nothing Nothing
          vArgs = InitArgs OpVerify mech BS.empty (Just signKey) Nothing Nothing
          (ops0, i0) = initMessageOperation MsgSign env emptySessionOps testSession sArgs
          (opsV0, iV0) = initMessageOperation MsgVerify env emptySessionOps testSession vArgs
      assertEqual (tag ++ ": sign init ok") CKR_OK (ioCode i0)
      assertEqual (tag ++ ": verify init ok") CKR_OK (ioCode iV0)
      let (ops1, _, bad) = planMessageOneShot ops0 testSession MsgSign "sig"
            (MsgOneShotSign "per-message" "hello")
      assertEqual (tag ++ ": sign params refused") CKR_ARGUMENTS_BAD (soCode bad)
      assertEqual (tag ++ ": sign no effect") [] (soEffects bad)
      assertEqual (tag ++ ": sign outer survives") [SlotSign] (activeSlots ops1)
      let (opsV1, _, badV) = planMessageOneShot opsV0 testSession MsgVerify "vrf"
            (MsgOneShotVerify "per-message" "hello" "witness")
      assertEqual (tag ++ ": verify params refused") CKR_ARGUMENTS_BAD (soCode badV)
      assertEqual (tag ++ ": verify no effect") [] (soEffects badV)
      assertEqual (tag ++ ": verify outer survives") [SlotVerify] (activeSlots opsV1)
      -- Next path: an open message refuses the block too.
      let (ops2, st2, b) = planMessageBegin ops1 testSession MsgSign (MsgBegin BS.empty BS.empty)
      assertEqual (tag ++ ": begin ok") CKR_OK (soCode b)
      let (_, _, badN) = planMessageNext ops2 st2 MsgSign (MsgNextSign "per-message" "hello" True)
      assertEqual (tag ++ ": next params refused") CKR_ARGUMENTS_BAD (soCode badN)
      assertEqual (tag ++ ": next no effect") [] (soEffects badN)
      let (opsV2, stV2, bV) = planMessageBegin opsV1 testSession MsgVerify (MsgBegin BS.empty BS.empty)
      assertEqual (tag ++ ": verify begin ok") CKR_OK (soCode bV)
      let (_, _, badVN) = planMessageNext opsV2 stV2 MsgVerify
            (MsgNextVerify "per-message" "hello" (Just "witness"))
      assertEqual (tag ++ ": verify next params refused") CKR_ARGUMENTS_BAD (soCode badVN)
      -- Control: empty-parameter one-shots plan. Raw X9.31 takes a
      -- digest only.
      let input
            | tag == "rsa-x931" = BS.replicate 32 0x42
            | otherwise = "hello"
      let (_, _, ok) = planMessageOneShot ops1 testSession MsgSign "sig"
            (MsgOneShotSign BS.empty input)
      assertEqual (tag ++ ": empty sign params control") CKR_OK (soCode ok)
      let (_, _, okV) = planMessageOneShot opsV1 testSession MsgVerify "vrf"
            (MsgOneShotVerify BS.empty input "witness")
      assertEqual (tag ++ ": empty verify params control") CKR_OK (soCode okV)

-- | A nonempty AAD on the non-AEAD raw RSA cipher message rows
-- (v1.5, X.509, OAEP) refuses 'CKR_ARGUMENTS_BAD' at plan time on
-- the one-shot and begin paths, before the auth gate, instead of
-- reaching the driver as 'CKR_MECHANISM_INVALID'; the outer context
-- survives. Control: the empty-AAD one-shot plans.
caseSingleRsaCipherMsgAad :: IO ()
caseSingleRsaCipherMsgAad = mapM_ leg
  [ ("rsa-pkcs", MechanismId (mustGeneratedId "CKM_RSA_PKCS"))
  , ("rsa-x509", MechanismId (mustGeneratedId "CKM_RSA_X_509"))
  , ("rsa-oaep", MechanismId (mustGeneratedId "CKM_RSA_PKCS_OAEP"))
  ]
  where
    leg (tag, mech) = do
      let env = testEnv { oeCaps = mkCapabilities [(mech, OpEncrypt), (mech, OpDecrypt)] }
          params = if tag == "rsa-oaep" then encodeOaepParams "SHA_1" "SHA_1" BS.empty else BS.empty
          args = pkcsEncArgs { iaMech = mech, iaParams = params }
          (ops0, i0) = initMessageOperation MsgEncrypt env emptySessionOps testSession args
      assertEqual (tag ++ ": init ok") CKR_OK (ioCode i0)
      let (ops1, _, bad) = planMessageOneShot ops0 testSession MsgEncrypt "ct"
            (MsgOneShotCipher BS.empty "aad" "hello")
      assertEqual (tag ++ ": one-shot aad refused") CKR_ARGUMENTS_BAD (soCode bad)
      assertEqual (tag ++ ": no effect") [] (soEffects bad)
      assertEqual (tag ++ ": outer survives") [SlotEncrypt] (activeSlots ops1)
      let (ops2, _, badB) = planMessageBegin ops1 testSession MsgEncrypt (MsgBegin BS.empty "aad")
      assertEqual (tag ++ ": begin aad refused") CKR_ARGUMENTS_BAD (soCode badB)
      assertEqual (tag ++ ": begin keeps the outer") [SlotEncrypt] (activeSlots ops2)
      let (_, _, ok) = planMessageOneShot ops2 testSession MsgEncrypt "ct"
            (MsgOneShotCipher BS.empty BS.empty "hello")
      assertEqual (tag ++ ": empty aad control") CKR_OK (soCode ok)

-- ---------------------------------------------------------------------------
-- A doomed pre-hash one-shot spends no context-specific grant
-- ---------------------------------------------------------------------------

casePrehashOneShotNoGrantSpend :: IO ()
casePrehashOneShotNoGrantSpend = do
  let pa = encodeMldsaParams HedgePreferred "CTX"
      mech = prehashMlVarMech
      authKey = signKey { kpAlwaysAuth = True }
      logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
      sArgs = InitArgs OpSign mech pa (Just authKey) Nothing Nothing
      vArgs = InitArgs OpVerify mech pa (Just authKey) Nothing Nothing
  -- Sign.
  let (ops0, i0) = initMessageOperation MsgSign prehashMsgEnv emptySessionOps logged sArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  assertEqual "sign slot pending" (Just AuthPending) (slotAuth ops0 SlotSign)
  let (ops1, st1, bad) = planMessageOneShot ops0 granted MsgSign "sig"
        (MsgOneShotSign "junk" "hello")
  assertEqual "sign doomed call" CKR_ARGUMENTS_BAD (soCode bad)
  assertEqual "sign grant kept" LoginContextUser (ssLogin st1)
  assertEqual "sign slot still pending" (Just AuthPending) (slotAuth ops1 SlotSign)
  let (_, st2, ok) = planMessageOneShot ops1 st1 MsgSign "sig"
        (MsgOneShotSign BS.empty "hello")
  assertEqual "sign corrected call" CKR_OK (soCode ok)
  assertEqual "sign control spends the grant" LoginUser (ssLogin st2)
  -- Verify.
  let (opsV0, iV) = initMessageOperation MsgVerify prehashMsgEnv emptySessionOps logged vArgs
  assertEqual "verify init ok" CKR_OK (ioCode iV)
  let (opsV1, stV1, badV) = planMessageOneShot opsV0 granted MsgVerify "vrf"
        (MsgOneShotVerify "junk" "hello" "witness")
  assertEqual "verify doomed call" CKR_ARGUMENTS_BAD (soCode badV)
  assertEqual "verify grant kept" LoginContextUser (ssLogin stV1)
  assertEqual "verify slot still pending" (Just AuthPending) (slotAuth opsV1 SlotVerify)
  let (_, stV2, okV) = planMessageOneShot opsV1 stV1 MsgVerify "vrf"
        (MsgOneShotVerify BS.empty "hello" "witness")
  assertEqual "verify corrected call" CKR_OK (soCode okV)
  assertEqual "verify control spends the grant" LoginUser (ssLogin stV2)

-- ---------------------------------------------------------------------------
-- A doomed cipher one-shot length refusal spends no grant
-- ---------------------------------------------------------------------------

-- | An always-authenticate key, a context-specific grant, and a
-- 15-byte message the unpadded or CTS row cannot take: the refusal
-- keeps the grant and the pending slot, and a valid message then
-- plans without a new login (and spends the grant). Control: a
-- padded CBC row takes the same ragged input.
caseCipherLengthNoGrantSpend :: IO ()
caseCipherLengthNoGrantSpend = mapM_ leg
  [ ("cbc unpadded ragged", aesCbcMech, CipherSpec 16 False)
  , ("cts floor", ctsMech, CipherSpec 16 False)
  ]
  >> control
  where
    ctsMech = MechanismId (mustGeneratedId "CKM_AES_CTS")
    authKey = aesKey { kpAlwaysAuth = True }
    logged = testSession { ssLogin = LoginUser }
    granted = testSession { ssLogin = LoginContextUser }
    envFor mech = testEnv { oeCaps = mkCapabilities [(mech, OpEncrypt)] }
    one n = MsgOneShotCipher BS.empty BS.empty (BS.replicate n 0x41)
    leg (tag, mech, cspec) = do
      let args = encryptArgs { iaMech = mech, iaKey = Just authKey, iaCipher = Just cspec }
          (ops0, i0) = initMessageOperation MsgEncrypt (envFor mech) emptySessionOps logged args
      assertEqual (tag ++ ": init ok") CKR_OK (ioCode i0)
      assertEqual (tag ++ ": slot pending") (Just AuthPending) (slotAuth ops0 SlotEncrypt)
      let (ops1, st1, bad) = planMessageOneShot ops0 granted MsgEncrypt "ct" (one 15)
      assertEqual (tag ++ ": short refused") CKR_DATA_LEN_RANGE (soCode bad)
      assertEqual (tag ++ ": grant kept") LoginContextUser (ssLogin st1)
      assertEqual (tag ++ ": slot still pending") (Just AuthPending) (slotAuth ops1 SlotEncrypt)
      let (_, st2, ok) = planMessageOneShot ops1 st1 MsgEncrypt "ct" (one 16)
      assertEqual (tag ++ ": valid length plans") CKR_OK (soCode ok)
      assertEqual (tag ++ ": valid call spends the grant") LoginUser (ssLogin st2)
    control = do
      let (ops0, _) = initMessageOperation MsgEncrypt testEnv emptySessionOps logged
            (encryptArgs { iaKey = Just authKey })
          (_, st1, ok) = planMessageOneShot ops0 granted MsgEncrypt "ct" (one 15)
      assertEqual "padded cbc takes ragged input" CKR_OK (soCode ok)
      assertEqual "padded control spends the grant" LoginUser (ssLogin st1)

-- ---------------------------------------------------------------------------
-- OAEP message rows carry real per-message parameters
-- ---------------------------------------------------------------------------

-- | The planner must not refuse a nonempty per-message block on the
-- OAEP row (the driver parses it as OAEP parameters), unlike the raw
-- RSA rows.
caseOaepMsgParamsAccepted :: IO ()
caseOaepMsgParamsAccepted = do
  let mech = MechanismId (mustGeneratedId "CKM_RSA_PKCS_OAEP")
      env = testEnv { oeCaps = mkCapabilities [(mech, OpEncrypt)] }
      oaepPa = encodeOaepParams "SHA_1" "SHA_1" BS.empty
      args = pkcsEncArgs { iaMech = mech, iaParams = oaepPa }
      (ops0, i0) = initMessageOperation MsgEncrypt env emptySessionOps testSession args
  assertEqual "oaep init ok" CKR_OK (ioCode i0)
  let (_, _, o) = planMessageOneShot ops0 testSession MsgEncrypt "ct"
        (MsgOneShotCipher (encodeOaepParams "SHA_1" "SHA_1" "label") BS.empty "hello")
  assertEqual "nonempty per-message params plan" CKR_OK (soCode o)

-- | A sign or verify message call without parameters runs with the
-- parameters of the init call (the tag length of a MAC, for one).
caseEmptyMsgParamsKeepInit :: IO ()
caseEmptyMsgParamsKeepInit = do
  let mech = MechanismId (mustGeneratedId "CKM_BLAKE2B_160_HMAC_GENERAL")
      env = testEnv { oeCaps = mkCapabilities [(mech, OpSign), (mech, OpVerify)] }
      macLen = BS.pack [16, 0, 0, 0, 0, 0, 0, 0]
      args = signArgs { iaMech = mech, iaParams = macLen }
      (opsS, iS) = initMessageOperation MsgSign env emptySessionOps testSession args
      (opsV, iV) = initMessageOperation MsgVerify env emptySessionOps testSession
        args { iaOp = OpVerify }
  assertEqual "sign init" CKR_OK (ioCode iS)
  assertEqual "verify init" CKR_OK (ioCode iV)
  let paramsOf o = [ pa | fx <- soEffects o, pa <- case fx of
        FxMessageSign _ _ pa _ -> [pa]
        FxMessageVerify _ _ pa _ _ -> [pa]
        _ -> [] ]
      (_, _, signed) = planMessageOneShot opsS testSession MsgSign "s"
        (MsgOneShotSign BS.empty "input")
      (_, _, verified) = planMessageOneShot opsV testSession MsgVerify "v"
        (MsgOneShotVerify BS.empty "input" "signature")
      (opsB, stB, _) = planMessageBegin opsS testSession MsgSign
        (MsgBegin BS.empty BS.empty)
      (_, _, ended) = planMessageNext opsB stB MsgSign
        (MsgNextSign BS.empty "input" True)
      (opsW, stW, _) = planMessageBegin opsV testSession MsgVerify
        (MsgBegin BS.empty BS.empty)
      (_, _, checked) = planMessageNext opsW stW MsgVerify
        (MsgNextVerify BS.empty "input" (Just "signature"))
  mapM_ (\(label, o) -> assertEqual label [macLen] (paramsOf o))
    [ ("one-shot sign", signed), ("one-shot verify", verified)
    , ("multipart sign", ended), ("multipart verify", checked) ]

x931Mech :: MechanismId
x931Mech = MechanismId 0x0B

-- | The message forms refuse the same raw X9.31 inputs as C_Sign.
caseX931MessageInput :: IO ()
caseX931MessageInput = do
  let args = signArgs { iaMech = x931Mech }
      digest = BS.replicate 32 0x42
      long = BS.replicate 34 0x42
      wrongId = BS.snoc digest 0x33
      (opsS, iS) = initMessageOperation MsgSign testEnv emptySessionOps testSession args
      (opsV, iV) = initMessageOperation MsgVerify testEnv emptySessionOps testSession
        args { iaOp = OpVerify }
  assertEqual "sign init" CKR_OK (ioCode iS)
  assertEqual "verify init" CKR_OK (ioCode iV)
  mapM_ (\(label, input, code, nextCode) -> do
      let (_, _, signed) = planMessageOneShot opsS testSession MsgSign "s"
            (MsgOneShotSign BS.empty input)
          (_, _, verified) = planMessageOneShot opsV testSession MsgVerify "v"
            (MsgOneShotVerify BS.empty input "signature")
          (opsB, stB, _) = planMessageBegin opsS testSession MsgSign
            (MsgBegin BS.empty BS.empty)
          (_, _, ended) = planMessageNext opsB stB MsgSign
            (MsgNextSign BS.empty input True)
          (opsW, stW, _) = planMessageBegin opsV testSession MsgVerify
            (MsgBegin BS.empty BS.empty)
          (_, _, checked) = planMessageNext opsW stW MsgVerify
            (MsgNextVerify BS.empty input (Just "signature"))
      assertEqual (label ++ " one-shot sign") code (soCode signed)
      assertEqual (label ++ " one-shot verify") code (soCode verified)
      assertEqual (label ++ " multipart sign") nextCode (soCode ended)
      assertEqual (label ++ " multipart verify") nextCode (soCode checked))
    [ ("digest", digest, CKR_OK, CKR_OK)
    , ("too long", long, CKR_DATA_LEN_RANGE, CKR_DATA_LEN_RANGE)
    -- The Next calls do not list CKR_DATA_INVALID.
    , ("wrong identifier", wrongId, CKR_DATA_INVALID, CKR_DATA_LEN_RANGE)
    ]
