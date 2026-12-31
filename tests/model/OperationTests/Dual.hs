{- | OperationTests Dual: dual operations, preflight, RSA-PKCS and HMAC.
-}
{-# LANGUAGE OverloadedStrings #-}
module OperationTests.Dual
  ( caseDualConflicts
  , caseDualUpdate
  , caseDualFinal
  , caseDualDecryptTail
  , caseDualShortRetry
  , caseDualFailure
  , caseDualAuth
  , casePreflightLengths
  , caseAppendBufferedSlot
  , casePreflightCipherUpdate
  , casePreflightCipherOneShot
  , casePreflightSignUpdate
  , casePreflightVerifyOneShot
  , casePreflightMessageNext
  , casePreflightDualUpdate
  , caseRsaPkcsCipher
  , caseRsaPkcsCipherFinalRetry
  , caseRsaPkcsCipherKeyRoles
  , caseHmacSignStreams
  , caseHmacVerifyStreams
  , caseHmacFinalWithoutUpdate
  , caseHmacSignBound
  , caseHmacVerifyBound
  , caseHmacOneShotBound
  ) where

import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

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
  , OpAuth (..)
  , OpEnv (..)
  , SessionOps
  , SlotKind (..)
  , StepDeny (..)
  , StepOutcome (..)
  , activeSlots
  , appendBuffered
  , bufferedLength
  , bufferedOf
  , commonOf
  , emptySessionOps
  , hasDual
  , initDualOperation
  , initMessageOperation
  , initOperation
  , insertOp
  , lookupSingle
  , maxBuffered
  , mkActiveSign
  , mkActiveVerify
  , mkSlotCommon
  , retryStaged
  , sdReason
  , setBuffered
  , setHmacLive
  , validateOperationIn
  )
import Haskoki.Operation.Cipher
  ( finishCipher
  , finishCipherUpdate
  , planCipherFinal
  , planCipherOneShot
  , planCipherUpdate
  , retryCipherFinal
  , validateCipherIn
  )
import Haskoki.Operation.Dual
  ( dualAuth
  , dualBuffered
  , finishDual
  , planDualFinal
  , planDualUpdate
  , retryDualFinal
  )
import Haskoki.Operation.Digest
  ( finishDigest
  , planDigestFinal
  , planDigestOneShot
  , planDigestUpdate
  )
import Haskoki.Operation.KeyManagement (ckkRsa, ckoPrivateKey, ckoPublicKey)
import Haskoki.Operation.Message
  ( MsgBegin (..)
  , MsgNext (..)
  , messageBuffered
  , planMessageBegin
  , planMessageNext
  , validateMessageIn
  )
import Haskoki.Operation.Signature
  ( finishSign
  , finishVerify
  , planSignFinal
  , planSignOneShot
  , planSignUpdate
  , planVerifyFinal
  , planVerifyOneShot
  , planVerifyUpdate
  , validateSignatureIn
  )
import Haskoki.Output (OutputPlan (..), TypedWrite (..), WritePayload (..))
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , mkCapabilities
  )
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  )
import TestSession (testSession)
import OperationTests.Fixtures

-- | Both staged payloads of a merged dual plan, in plan order.
stagedPair :: StepOutcome -> Maybe (ByteString, ByteString)
stagedPair out = case soPlan out of
  Just plan -> case opWrites plan of
    [TypedWrite _ _ (PayloadBytes a), TypedWrite _ _ (PayloadBytes b)] ->
      Just (a, b)
    _ -> Nothing
  Nothing -> Nothing

caseDualConflicts :: IO ()
caseDualConflicts = do
  let (ops0, i0) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  assertEqual "dual init ok" CKR_OK (ioCode i0)
  assertBool "dual present" (hasDual ops0)
  assertEqual "dual occupies both slots" [SlotDigest, SlotEncrypt] (activeSlots ops0)
  let (_, i1) = initOperation testEnv ops0 testSession digestArgs
  assertEqual "digest conflicts with dual" CKR_OPERATION_ACTIVE (ioCode i1)
  let (_, i2) = initOperation testEnv ops0 testSession encryptArgs
  assertEqual "encrypt conflicts with dual" CKR_OPERATION_ACTIVE (ioCode i2)
  let (_, i3) = initDualOperation testEnv ops0 testSession digestArgs encryptArgs
  assertEqual "dual conflicts with dual" CKR_OPERATION_ACTIVE (ioCode i3)
  -- Unoccupied slots still admit singles alongside the dual.
  let (ops4, i4) = initOperation testEnv ops0 testSession decryptArgs
  assertEqual "decrypt coexists" CKR_OK (ioCode i4)
  assertEqual "dual plus decrypt" [SlotDigest, SlotEncrypt, SlotDecrypt]
    (activeSlots ops4)
  -- A digest single blocks a later dual init.
  let (ops5, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (_, i5) = initDualOperation testEnv ops5 testSession digestArgs encryptArgs
  assertEqual "dual needs a free digest slot" CKR_OPERATION_ACTIVE (ioCode i5)

caseDualUpdate :: IO ()
caseDualUpdate = do
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  let (ops1, _, u1) = planDualUpdate ops0 testSession "part-1"
  assertEqual "dual update 1 ok" CKR_OK (soCode u1)
  assertEqual "update plans no crypto" [] (soEffects u1)
  assertEqual "both sides buffered" (Just (6, 6)) (dualBuffered ops1)
  let (ops2, _, u2) = planDualUpdate ops1 testSession "part-2!!"
  assertEqual "dual update 2 ok" CKR_OK (soCode u2)
  assertEqual "both sides grow together" (Just (14, 14)) (dualBuffered ops2)
  -- The supported non-combined sequence: the single digest
  -- streams its parts while the dual buffers both sides.
  let (dOps0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (dOps1, _, du1) = planDigestUpdate (withDigestStream dOps0) testSession "part-1"
  let (dOps2, _, du2) = planDigestUpdate dOps1 testSession "part-2!!"
  let (cOps0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (cOps1, _, _) = planCipherUpdate cOps0 testSession SlotEncrypt "part-1" Nothing
  let (cOps2, _, _) = planCipherUpdate cOps1 testSession SlotEncrypt "part-2!!" Nothing
  assertEqual "single digest streams part 1"
    [FxDigestFeed streamRid "part-1"] (soEffects du1)
  assertEqual "single digest streams part 2"
    [FxDigestFeed streamRid "part-2!!"] (soEffects du2)
  assertEqual "single digest buffers nothing" (Just 0) (bufferedLength dOps2 SlotDigest)
  assertEqual "cipher side matches" (Just 14) (bufferedLength cOps2 SlotEncrypt)

caseDualFinal :: IO ()
caseDualFinal = do
  let msg = "hello, world, this is padded"
      -- Bytewise toy: dual buffers everything while the streamed
      -- single cipher emits per chunk, so only a
      -- position-independent cipher keeps the pair equal.
      runStream (FxCipher _ _ _ _ input) =
        GotBytes (BS.map complement input)
      runStream fx = GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  let (ops1, _, _) = planDualUpdate ops0 testSession "hello, "
  let (ops2, _, _) = planDualUpdate ops1 testSession "world, this is padded"
  let (ops3, _, fout) = planDualFinal ops2 testSession
  assertEqual "dual final plans" CKR_OK (soCode fout)
  dualPair <- case soEffects fout of
    [FxDigest dMech dIn, FxCipher DirEncrypt cMech _ _ cIn] -> do
      assertEqual "digest mechanism" sha256Mech dMech
      assertEqual "digest input" msg dIn
      assertEqual "cipher mechanism" aesCbcMech cMech
      assertEqual "cipher input padded" 32 (BS.length cIn)
      let (ops4, fin) = finishDual F_DigestEncryptUpdate ops3 "digest" "cipher"
            (runDigestEffect (FxDigest dMech dIn))
            (runStream (FxCipher DirEncrypt cMech Nothing BS.empty cIn))
            (IntentBuffer 64) (IntentBuffer 128)
      assertEqual "dual final ok" CKR_OK (soCode fin)
      assertBool "dual freed" (not (hasDual ops4))
      assertEqual "all slots freed" [] (activeSlots ops4)
      case stagedPair fin of
        Just p -> pure p
        Nothing -> assertFailure "expected two staged outputs"
    other -> assertFailure ("expected two effects, got " ++ show other)
  -- The non-combined sequence produces the identical pair.
  let (dOps0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (dOps1, _, _) = planDigestUpdate (withDigestStream dOps0) testSession "hello, "
  let (dOps2, _, _) = planDigestUpdate dOps1 testSession "world, this is padded"
  let (dOps3, _, df) = planDigestFinal dOps2 testSession "digest"
  dOut <- case soEffects df of
    [FxDigestConsume rid] -> do
      assertEqual "single final consumes the stream" streamRid rid
      let (_, fin) = finishDigest F_DigestFinal dOps3 SlotDigest "digest"
            (GotBytes (toyDigest msg)) (IntentBuffer 64)
      case stagedBytes fin of
        Just b -> pure b
        Nothing -> assertFailure "expected digest bytes"
    other -> assertFailure ("expected one consume effect, got " ++ show other)
  let (cOps0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (cOps1, _, _) = planCipherUpdate cOps0 testSession SlotEncrypt "hello, " Nothing
  let (cOps2, _, cu) = planCipherUpdate cOps1 testSession SlotEncrypt "world, this is padded" Nothing
  streamOut <- case soEffects cu of
    [fx@(FxCipher DirEncrypt _ _ _ input)] -> do
      assertEqual "update streams one block" 16 (BS.length input)
      let (cOpsU, finU) = finishCipherUpdate F_EncryptUpdate cOps2 SlotEncrypt "cipher"
            (runStream fx) (IntentBuffer 128)
      assertEqual "update finish ok" CKR_OK (soCode finU)
      case stagedBytes finU of
        Just b -> pure (cOpsU, b)
        Nothing -> assertFailure "expected streamed bytes"
    other -> assertFailure ("expected one update effect, got " ++ show other)
  let (cOpsU, updBytes) = streamOut
  let (cOps3, _, cf) = planCipherFinal cOpsU testSession SlotEncrypt "cipher"
  cOut <- case soEffects cf of
    [fx@(FxCipher DirEncrypt _ _ _ _)] -> do
      let (_, fin) = finishCipher F_EncryptFinal cOps3 SlotEncrypt "cipher"
            (runStream fx) (IntentBuffer 128)
      case stagedBytes fin of
        Just b -> pure (updBytes <> b)
        Nothing -> assertFailure "expected cipher bytes"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  assertEqual "dual equals non-combined" (dOut, cOut) dualPair

caseDualDecryptTail :: IO ()
caseDualDecryptTail = do
  let msg = "dual decrypt tail!"
  -- Standalone encrypt first, so a real padded tail exists.
  let (eOps0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (eOps1, _, eo) = planCipherOneShot eOps0 testSession SlotEncrypt "cipher" msg
  ct <- case soEffects eo of
    [fx@(FxCipher DirEncrypt _ _ _ _)] -> do
      let (_, fin) = finishCipher F_Encrypt eOps1 SlotEncrypt "cipher"
            (runCipherEffect fx) (IntentBuffer 128)
      case stagedBytes fin of
        Just b -> pure b
        Nothing -> assertFailure "expected ciphertext"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  assertEqual "padded tail present" 32 (BS.length ct)
  -- Dual digest+decrypt over the ciphertext.
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs decryptArgs
  let (ops1, _, _) = planDualUpdate ops0 testSession (BS.take 20 ct)
  let (ops2, _, _) = planDualUpdate ops1 testSession (BS.drop 20 ct)
  let (ops3, _, fout) = planDualFinal ops2 testSession
  dualPair <- case soEffects fout of
    [FxDigest _ dIn, FxCipher DirDecrypt _ _ _ cIn] -> do
      assertEqual "digest covers all ct" ct dIn
      assertEqual "decrypt covers all ct" ct cIn
      let (_, fin) = finishDual F_DecryptDigestUpdate ops3 "digest" "plain"
            (runDigestEffect (FxDigest sha256Mech dIn))
            (runCipherEffect (FxCipher DirDecrypt aesCbcMech Nothing BS.empty cIn))
            (IntentBuffer 64) (IntentBuffer 128)
      assertEqual "dual decrypt ok" CKR_OK (soCode fin)
      case stagedPair fin of
        Just p -> pure p
        Nothing -> assertFailure "expected two staged outputs"
    other -> assertFailure ("expected two effects, got " ++ show other)
  -- Standalone: digest over ct plus decrypt with pad-strip.
  let (dOps0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (dOps1, _, do_) = planDigestOneShot dOps0 testSession "digest" ct
  dOut <- case soEffects do_ of
    [fx@(FxDigest _ _)] -> do
      let (_, fin) = finishDigest F_Digest dOps1 SlotDigest "digest"
            (runDigestEffect fx) (IntentBuffer 64)
      case stagedBytes fin of
        Just b -> pure b
        Nothing -> assertFailure "expected digest bytes"
    other -> assertFailure ("expected one digest effect, got " ++ show other)
  let (cOps0, _) = initOperation testEnv emptySessionOps testSession decryptArgs
  let (cOps1, _, co) = planCipherOneShot cOps0 testSession SlotDecrypt "plain" ct
  cOut <- case soEffects co of
    [fx@(FxCipher DirDecrypt _ _ _ _)] -> do
      let (_, fin) = finishCipher F_Decrypt cOps1 SlotDecrypt "plain"
            (runCipherEffect fx) (IntentBuffer 128)
      case stagedBytes fin of
        Just b -> pure b
        Nothing -> assertFailure "expected plain bytes"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  assertEqual "padded tail matches standalone" (dOut, cOut) dualPair
  assertEqual "tail strips to the message" msg cOut

caseDualShortRetry :: IO ()
caseDualShortRetry = do
  let msg = "short retry dual output"
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  let (ops1, _, _) = planDualUpdate ops0 testSession msg
  let (ops2, _, fout) = planDualFinal ops1 testSession
  (dRes, cRes, expectD, expectC) <- case soEffects fout of
    [fxD@(FxDigest _ _), fxC@(FxCipher DirEncrypt _ _ _ _)] -> do
      let dRes = runDigestEffect fxD
          cRes = runCipherEffect fxC
      pure (dRes, cRes, expectBytes dRes, expectBytes cRes)
    other -> assertFailure ("expected two effects, got " ++ show other)
  -- Digest fits; the cipher tail does not.
  let (ops3, short) = finishDual F_DigestEncryptUpdate ops2 "digest" "cipher" dRes cRes
        (IntentBuffer 64) (IntentBuffer 4)
  assertEqual "short code" CKR_BUFFER_TOO_SMALL (soCode short)
  assertBool "dual kept" (hasDual ops3)
  -- Retry replays only the pending cipher side.
  let (ops4, retry) = retryDualFinal ops3 (IntentBuffer 64) (IntentBuffer 128)
  assertEqual "retry ok" CKR_OK (soCode retry)
  assertBool "retry frees the dual" (not (hasDual ops4))
  case soPlan retry of
    Just plan -> case opWrites plan of
      [TypedWrite _ _ (PayloadBytes only)] ->
        assertEqual "only the pending side replays" expectC only
      other -> assertFailure ("expected one replayed write, got " ++ show other)
    Nothing -> assertFailure "expected a retry plan"
  -- And the first plan already delivered the digest bytes.
  case soPlan short of
    Just plan -> case opWrites plan of
      [TypedWrite _ _ (PayloadBytes d)] ->
        assertEqual "digest delivered first" expectD d
      other -> assertFailure ("expected one digest write, got " ++ show other)
    Nothing -> assertFailure "expected a short plan"
  where
    expectBytes (GotBytes b) = b
    expectBytes r = error ("expected bytes, got " ++ show r)

caseDualFailure :: IO ()
caseDualFailure = do
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
  let (ops1, _, _) = planDualUpdate ops0 testSession "data"
  let (ops2, _, fout) = planDualFinal ops1 testSession
  assertEqual "dual plans two" 2 (length (soEffects fout))
  let (ops3, failed) = finishDual F_DigestEncryptUpdate ops2 "digest" "cipher"
        (GotCryptoError (CryptoFailed "boom")) (GotBytes "ct")
        (IntentBuffer 64) (IntentBuffer 64)
  assertEqual "digest failure code" CKR_GENERAL_ERROR (soCode failed)
  assertBool "failure frees the dual" (not (hasDual ops3))
  -- A corrupt decrypt pad through the dual fails the same way.
  let (ops4, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs decryptArgs
  let (ops5, _, _) = planDualUpdate ops4 testSession (BS.replicate 16 0)
  let (ops6, _, f2) = planDualFinal ops5 testSession
  assertEqual "dual decrypt plans two" 2 (length (soEffects f2))
  let (ops7, badPad) = finishDual F_DecryptDigestUpdate ops6 "digest" "plain"
        (GotBytes "digest") (GotBytes (BS.replicate 15 1 <> BS.singleton 0))
        (IntentBuffer 64) (IntentBuffer 64)
  assertEqual "dual bad pad code" CKR_ENCRYPTED_DATA_INVALID (soCode badPad)
  assertBool "bad pad frees the dual" (not (hasDual ops7))

caseDualAuth :: IO ()
caseDualAuth = do
  let authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
  let (ops0, i0) = initDualOperation testEnv emptySessionOps logged
        digestArgs authArgs
  assertEqual "dual init ok" CKR_OK (ioCode i0)
  assertEqual "dual pending" (Just AuthPending) (dualAuth ops0)
  let (ops1, st1, u1) = planDualUpdate ops0 granted "part-1"
  assertEqual "first dual update ok" CKR_OK (soCode u1)
  assertEqual "grant consumed" LoginUser (ssLogin st1)
  assertEqual "dual satisfied" (Just AuthSatisfied) (dualAuth ops1)
  assertEqual "both buffered" (Just (6, 6)) (dualBuffered ops1)

-- ---------------------------------------------------------------------------
-- Part D: accumulation length preflight
-- ---------------------------------------------------------------------------

-- | The shared accumulation refusal pins its historic code and
-- reason, so every preflighted entry point keeps its disposition.
assertBoundDenied :: String -> Either StepDeny ByteString -> IO ()
assertBoundDenied label res = case res of
  Left d -> do
    assertEqual (label ++ " code") CKR_ARGUMENTS_BAD (sdCode d)
    assertEqual (label ++ " reason")
      "multipart input exceeds the buffer bound" (sdReason d)
  Right _ -> assertFailure (label ++ ": admitted over-limit input")

-- | The shared preflight admits exactly the pairs whose joined
-- bytes fit the bound: empty pairs, exact-boundary pairs, and a
-- full buffer with an empty part admit with the joined bytes; any
-- pair past the bound rejects with the pinned refusal.
casePreflightLengths :: IO ()
casePreflightLengths = do
  case validateOperationIn BS.empty BS.empty of
    Right joined -> assertEqual "empty joins empty" BS.empty joined
    Left d -> assertFailure ("empty pair rejected: " ++ show d)
  let nearFull = BS.replicate (maxBuffered - 1) 0x41
  case validateOperationIn nearFull (BS.singleton 0x42) of
    Right joined -> do
      assertEqual "boundary length" maxBuffered (BS.length joined)
      assertEqual "boundary bytes" (nearFull <> BS.singleton 0x42) joined
    Left d -> assertFailure ("boundary pair rejected: " ++ show d)
  case validateOperationIn (BS.replicate maxBuffered 0x41) BS.empty of
    Right joined ->
      assertEqual "full buffer with empty part" maxBuffered (BS.length joined)
    Left d -> assertFailure ("full buffer with empty part rejected: " ++ show d)
  assertBoundDenied "one past the bound" $
    validateOperationIn (BS.replicate maxBuffered 0x41) (BS.singleton 0x42)
  assertBoundDenied "oversized part on empty buffer" $
    validateOperationIn BS.empty (BS.replicate (maxBuffered + 1) 0)
  assertBoundDenied "oversized pair" $
    validateOperationIn (BS.replicate maxBuffered 0x41)
      (BS.replicate maxBuffered 0x42)
  -- Each monomorphic family entry decides identically: the cipher
  -- and message entries reject an over-limit pair, the signature
  -- entry admits the empty pair.
  let sc0 = mkSlotCommon aesCbcMech OpEncrypt Nothing BS.empty AuthNone
  case validateCipherIn sc0 (BS.replicate (maxBuffered + 1) 0) of
    Left d -> assertEqual "cipher entry code" CKR_ARGUMENTS_BAD (sdCode d)
    Right _ -> assertFailure "cipher entry admitted over-limit input"
  case validateSignatureIn sc0 BS.empty of
    Right joined -> assertEqual "signature entry admits empty" BS.empty joined
    Left d -> assertFailure ("signature entry rejected empty: " ++ show d)
  case validateMessageIn (BS.replicate maxBuffered 0x41) (BS.singleton 0x42) of
    Left d -> assertEqual "message entry code" CKR_ARGUMENTS_BAD (sdCode d)
    Right _ -> assertFailure "message entry admitted over-limit input"

-- | 'appendBuffered' stores the joined bytes on the slot on the
-- admitted path and reports the pinned bound refusal past it, so a
-- dropped slot argument (or any mis-routing of the validated bytes)
-- fails loudly instead of stranding the slot update.
caseAppendBufferedSlot :: IO ()
caseAppendBufferedSlot = do
  let sc0 = mkSlotCommon aesCbcMech OpEncrypt Nothing BS.empty AuthNone
  case appendBuffered sc0 (BS.singleton 0x42) of
    Right sc1 ->
      assertEqual "admitted bytes stored" (BS.singleton 0x42) (bufferedOf sc1)
    Left d -> assertFailure ("admitted append rejected: " ++ show d)
  let full = setBuffered (BS.replicate maxBuffered 0x41) sc0
  case appendBuffered full (BS.singleton 0x42) of
    Left d -> do
      assertEqual "deny code" CKR_ARGUMENTS_BAD (sdCode d)
      assertEqual "deny reason"
        "multipart input exceeds the buffer bound" (sdReason d)
    Right _ -> assertFailure "over-limit append admitted"

-- | An over-limit cipher update terminates the slot, and the bound
-- refusal still precedes the short-buffer check: a zero-cap intent
-- reports the bound denial, not BUFFER_TOO_SMALL. Both directions
-- share the entry point.
casePreflightCipherUpdate :: IO ()
casePreflightCipherUpdate = do
  let huge = BS.replicate (maxBuffered + 1) 0
      (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (ops1, _, over) = planCipherUpdate ops0 testSession SlotEncrypt huge Nothing
  assertEqual "oversize update code" CKR_ARGUMENTS_BAD (soCode over)
  assertEqual "oversize update terminates" [] (activeSlots ops1)
  let (ops2, _, capped) = planCipherUpdate ops0 testSession SlotEncrypt huge
        (Just (IntentBuffer 0))
  assertEqual "bound precedes the cap check" CKR_ARGUMENTS_BAD (soCode capped)
  assertEqual "capped oversize terminates" [] (activeSlots ops2)
  let (ops3, _) = initOperation testEnv emptySessionOps testSession decryptArgs
      (ops4, _, overD) = planCipherUpdate ops3 testSession SlotDecrypt huge Nothing
  assertEqual "oversize decrypt code" CKR_ARGUMENTS_BAD (soCode overD)
  assertEqual "oversize decrypt terminates" [] (activeSlots ops4)

-- | An exact-boundary cipher one-shot plans normally and stages
-- through the short-buffer dialogue: the preflight admit feeds the
-- unchanged stage/retry path. One byte past the bound terminates
-- instead.
casePreflightCipherOneShot :: IO ()
casePreflightCipherOneShot = do
  let full = BS.replicate maxBuffered 0x41
      (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (ops1, _, one) = planCipherOneShot ops0 testSession SlotEncrypt "ct" full
  assertEqual "boundary one-shot plans" CKR_OK (soCode one)
  assertEqual "boundary plans one effect" 1 (length (soEffects one))
  let (ops2, short) = finishCipher F_Encrypt ops1 SlotEncrypt "ct"
        (GotBytes (BS.replicate 32 0xAB)) (IntentBuffer 2)
  assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (soCode short)
  let (ops3, retry) = retryStaged ops2 SlotEncrypt (IntentBuffer 64)
  assertEqual "retry completes" CKR_OK (soCode retry)
  assertEqual "retry frees the slot" [] (activeSlots ops3)
  let (ops4, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (ops5, _, over) = planCipherOneShot ops4 testSession SlotEncrypt "ct"
        (BS.replicate (maxBuffered + 1) 0)
  assertEqual "oversize one-shot code" CKR_ARGUMENTS_BAD (soCode over)
  assertEqual "oversize one-shot terminates" [] (activeSlots ops5)

-- | Non-HMAC sign updates buffer exactly to the bound; the next
-- byte terminates the slot with the bound denial, which names the
-- data. (HMAC streams instead; see Part E.)
casePreflightSignUpdate :: IO ()
casePreflightSignUpdate = do
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSha256SignArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planSignUpdate ops0 testSession
        (BS.replicate maxBuffered 0x41)
  assertEqual "boundary sign update ok" CKR_OK (soCode u1)
  assertEqual "boundary fills the buffer"
    (Just maxBuffered) (bufferedLength ops1 SlotSign)
  let (ops2, _, u2) = planSignUpdate ops1 testSession (BS.singleton 0x42)
  assertEqual "past-bound sign code" CKR_DATA_LEN_RANGE (soCode u2)
  assertEqual "past-bound sign terminates" [] (activeSlots ops2)

-- | Verify one-shots admit exactly to the bound and terminate one
-- byte past it with the bound denial, which names the data.
casePreflightVerifyOneShot :: IO ()
casePreflightVerifyOneShot = do
  let (ops0, i0) = initOperation signEnv emptySessionOps testSession verifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i0)
  let (_, _, one) = planVerifyOneShot ops0 testSession "verify"
        (BS.replicate maxBuffered 0x41) "tag"
  assertEqual "boundary verify plans" CKR_OK (soCode one)
  assertEqual "boundary plans one effect" 1 (length (soEffects one))
  let (ops2, _) = initOperation signEnv emptySessionOps testSession verifyArgs
      (ops3, _, over) = planVerifyOneShot ops2 testSession "verify"
        (BS.replicate (maxBuffered + 1) 0) "tag"
  assertEqual "oversize verify code" CKR_DATA_LEN_RANGE (soCode over)
  assertEqual "oversize verify terminates" [] (activeSlots ops3)

-- | Message parts buffer exactly to the bound; the next byte aborts
-- the open message while the outer context survives for the next
-- message.
casePreflightMessageNext :: IO ()
casePreflightMessageNext = do
  let (ops0, i0) =
        initMessageOperation MsgEncrypt testEnv emptySessionOps testSession encryptArgs
  assertEqual "message init ok" CKR_OK (ioCode i0)
  let beginA = MsgBegin { mbParams = BS.empty, mbAad = BS.empty }
      (ops1, st1, _) = planMessageBegin ops0 testSession MsgEncrypt beginA
      (ops2, st2, buffered) = planMessageNext ops1 st1 MsgEncrypt
        (MsgNextCipher BS.empty (BS.replicate maxBuffered 0x41) False)
  assertEqual "boundary message part ok" CKR_OK (soCode buffered)
  assertEqual "boundary fills the message"
    (Just maxBuffered) (messageBuffered ops2 SlotEncrypt)
  let (ops3, st3, over) = planMessageNext ops2 st2 MsgEncrypt
        (MsgNextCipher BS.empty (BS.singleton 0x42) False)
  assertEqual "past-bound message code" CKR_ARGUMENTS_BAD (soCode over)
  assertEqual "outer survives overflow" [SlotEncrypt] (activeSlots ops3)
  assertEqual "message aborted" (Just 0) (messageBuffered ops3 SlotEncrypt)
  let (_, _, b2) = planMessageBegin ops3 st3 MsgEncrypt beginA
  assertEqual "begin after overflow" CKR_OK (soCode b2)

-- | Dual updates buffer exactly to the bound on both sides; one
-- byte past the bound frees the whole dual with the bound denial.
casePreflightDualUpdate :: IO ()
casePreflightDualUpdate = do
  let (ops0, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
      (ops1, _, u1) = planDualUpdate ops0 testSession
        (BS.replicate maxBuffered 0x41)
  assertEqual "boundary dual update ok" CKR_OK (soCode u1)
  assertEqual "both sides fill together"
    (Just (maxBuffered, maxBuffered)) (dualBuffered ops1)
  let (ops2, _) = initDualOperation testEnv emptySessionOps testSession
        digestArgs encryptArgs
      (ops3, _, over) = planDualUpdate ops2 testSession
        (BS.replicate (maxBuffered + 1) 0)
  assertEqual "oversize dual code" CKR_ARGUMENTS_BAD (soCode over)
  assertEqual "oversize dual frees" [] (activeSlots ops3)
  assertEqual "no dual buffered" Nothing (dualBuffered ops3)

-- ---------------------------------------------------------------------------
-- RSA PKCS#1 v1.5 single-part cipher
-- ---------------------------------------------------------------------------

pkcsEnv :: OpEnv
pkcsEnv = testEnv
  { oeCaps = mkCapabilities
      [ (sha256Mech, OpDigest)
      , (pkcsMech, OpEncrypt)
      , (pkcsMech, OpDecrypt)
      ]
  }

-- | The raw v1.5 row serves single-part cipher only: inits admit
-- the unpadded vestigial shape, one-shots plan one raw effect over
-- the input (no framing: the backend owns the k-11 bound), and
-- every multipart entry - updates, finals, and dual admission -
-- refuses CKR_MECHANISM_INVALID (the operation-shape mismatch
-- code, the generic pre-hash precedent) and frees the slot.
caseRsaPkcsCipher :: IO ()
caseRsaPkcsCipher = do
  let (opsE, iE) = initOperation pkcsEnv emptySessionOps testSession pkcsEncArgs
  assertEqual "pkcs encrypt init ok" CKR_OK (ioCode iE)
  let (_, iD) = initOperation pkcsEnv emptySessionOps testSession pkcsDecArgs
  assertEqual "pkcs decrypt init ok" CKR_OK (ioCode iD)
  -- One-shot encrypt plans one raw effect over the input.
  let (ops1, _, one) = planCipherOneShot opsE testSession SlotEncrypt
        "cipher" "hello-v15"
  assertEqual "pkcs one-shot plans" CKR_OK (soCode one)
  case soEffects one of
    [FxCipher DirEncrypt mech (Just (ObjectId 9)) params input] -> do
      assertEqual "one-shot mech" pkcsMech mech
      assertEqual "one-shot params" BS.empty params
      assertEqual "one-shot input unframed" "hello-v15" input
    other -> assertFailure ("one cipher effect, got " ++ show other)
  assertEqual "one-shot holds the slot" [SlotEncrypt] (activeSlots ops1)
  -- Multipart update refuses and frees the slot.
  let (ops2, _) = initOperation pkcsEnv emptySessionOps testSession pkcsEncArgs
      (ops3, _, upd) = planCipherUpdate ops2 testSession SlotEncrypt
        "hello-v15" (Just (IntentBuffer 512))
  assertEqual "pkcs update code" CKR_MECHANISM_INVALID (soCode upd)
  assertEqual "pkcs update frees" [] (activeSlots ops3)
  -- Multipart final refuses and frees the slot.
  let (ops4, _) = initOperation pkcsEnv emptySessionOps testSession pkcsEncArgs
      (ops5, _, fin) = planCipherFinal ops4 testSession SlotEncrypt "cipher"
  assertEqual "pkcs final code" CKR_MECHANISM_INVALID (soCode fin)
  assertEqual "pkcs final frees" [] (activeSlots ops5)
  -- Decrypt side likewise: updates and finals refuse.
  let (ops6, _) = initOperation pkcsEnv emptySessionOps testSession pkcsDecArgs
      (ops7, _, updD) = planCipherUpdate ops6 testSession SlotDecrypt
        "ciphertext" (Just (IntentBuffer 512))
  assertEqual "pkcs decrypt update code" CKR_MECHANISM_INVALID (soCode updD)
  assertEqual "pkcs decrypt update frees" [] (activeSlots ops7)
  let (ops8, _) = initOperation pkcsEnv emptySessionOps testSession pkcsDecArgs
      (ops9, _, finD) = planCipherFinal ops8 testSession SlotDecrypt "cipher"
  assertEqual "pkcs decrypt final code" CKR_MECHANISM_INVALID (soCode finD)
  assertEqual "pkcs decrypt final frees" [] (activeSlots ops9)
  -- A dual operation is multipart by construction: the raw row
  -- cannot join one.
  let (_, iDual) = initDualOperation pkcsEnv emptySessionOps testSession
        digestArgs pkcsEncArgs
  assertEqual "pkcs dual init code" CKR_MECHANISM_INVALID (ioCode iDual)

-- | A final recall against staged one-shot output on the raw v1.5
-- row refuses the single-part shape code and terminates the
-- operation, as every erroring final does: a size query stages
-- through 'IntentNull' and a short buffer through a small
-- 'IntentBuffer', and in both cases the proper one-shot retry
-- (not a final) still drains the output from the staged state
-- (the generic pre-hash 'retrySignFinal' precedent). Non-P-04 rows keep the
-- classic recall: a staged AES final drains through the final
-- retry.
caseRsaPkcsCipherFinalRetry :: IO ()
caseRsaPkcsCipherFinalRetry = do
  -- Encrypt side after a one-shot size query: the final refuses
  -- and frees the slot; the one-shot retry on the staged state
  -- (control) drains the bytes.
  let (opsE, _) = initOperation pkcsEnv emptySessionOps testSession pkcsEncArgs
      (ops1, _, o1) = planCipherOneShot opsE testSession SlotEncrypt
        "cipher" "hello-v15"
  assertEqual "pkcs one-shot plans" CKR_OK (soCode o1)
  let ct = BS.replicate 256 0xAB
      (ops2, fin) = finishCipher F_Encrypt ops1 SlotEncrypt "cipher"
        (GotBytes ct) IntentNull
  assertEqual "size query stages" CKR_BUFFER_TOO_SMALL (soCode fin)
  let (ops3, retry) = retryCipherFinal SlotEncrypt ops2 (IntentBuffer 512)
  assertEqual "staged final code" CKR_MECHANISM_INVALID (soCode retry)
  assertEqual "staged final terminates the slot" [] (activeSlots ops3)
  let (ops4, drain) = retryStaged ops2 SlotEncrypt (IntentBuffer 512)
  assertEqual "one-shot retry still drains" CKR_OK (soCode drain)
  assertEqual "drained bytes" (Just ct) (stagedBytes drain)
  assertEqual "drain frees" [] (activeSlots ops4)
  -- Decrypt side after a short buffer: the same refusal, the same
  -- termination, the same one-shot drain control.
  let (opsD, _) = initOperation pkcsEnv emptySessionOps testSession pkcsDecArgs
      (ops5, _, o5) = planCipherOneShot opsD testSession SlotDecrypt
        "cipher" ct
  assertEqual "pkcs decrypt one-shot plans" CKR_OK (soCode o5)
  let pt = "hello-v15"
      (ops6, finD) = finishCipher F_Decrypt ops5 SlotDecrypt "cipher"
        (GotBytes pt) (IntentBuffer 2)
  assertEqual "short buffer stages" CKR_BUFFER_TOO_SMALL (soCode finD)
  let (ops7, retryD) = retryCipherFinal SlotDecrypt ops6 (IntentBuffer 512)
  assertEqual "staged decrypt final code" CKR_MECHANISM_INVALID (soCode retryD)
  assertEqual "staged decrypt final terminates the slot" [] (activeSlots ops7)
  let (ops8, drainD) = retryStaged ops6 SlotDecrypt (IntentBuffer 512)
  assertEqual "decrypt one-shot retry still drains" CKR_OK (soCode drainD)
  assertEqual "decrypt drained bytes" (Just pt) (stagedBytes drainD)
  assertEqual "decrypt drain frees" [] (activeSlots ops8)
  -- Non-P-04 rows keep the classic recall: a staged AES final
  -- drains through the final retry.
  let (opsA, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      (opsB, _, _) = planCipherOneShot opsA testSession SlotEncrypt
        "cipher" "0123456789abcdef"
      (opsC, _) = finishCipher F_Encrypt opsB SlotEncrypt "cipher"
        (GotBytes (BS.replicate 32 0xCD)) (IntentBuffer 2)
      (opsF, drainA) = retryCipherFinal SlotEncrypt opsC (IntentBuffer 128)
  assertEqual "aes staged final drains" CKR_OK (soCode drainA)
  assertEqual "aes drain frees" [] (activeSlots opsF)

-- | A typed RSA pair for the P-04 key-role check: the public half
-- (handle 21) and the private half (handle 22) both carry class,
-- key type and usage flags, so the object policy - not the
-- caller-derived 'KeyPolicy' - decides. Both halves carry the
-- generation-time default-true encrypt flag the oracle omits
-- (isolating the role check from the usage gate); both stay
-- session-visible so the logged-out fixture session sees them
-- (visibility is orthogonal to the role check).
pkcsRoleModel :: Model
pkcsRoleModel =
  let mkOst oid attrs = ObjectState
        { osId = oid
        , osRevision = Revision 1
        , osAttrs = Map.fromList attrs
        , osOwner = Nothing
        , osSlot = testSlot
        }
      pubOst = mkOst (ObjectId 31)
        [ (AttrClass, ValULong ckoPublicKey)
        , (AttrKeyType, ValULong ckkRsa)
        , (AttrPrivate, ValBool False)
        , (AttrEncrypt, ValBool True)
        , (AttrDecrypt, ValBool True)
        , (AttrVerify, ValBool True)
        ]
      privOst = mkOst (ObjectId 32)
        [ (AttrClass, ValULong ckoPrivateKey)
        , (AttrKeyType, ValULong ckkRsa)
        , (AttrPrivate, ValBool False)
        , (AttrEncrypt, ValBool True)
        , (AttrDecrypt, ValBool True)
        , (AttrSign, ValBool True)
        ]
  in emptyModel
    { mObjects = Map.fromList [(ObjectId 31, pubOst), (ObjectId 32, privOst)]
    , mHandles = Map.fromList
        [ (ExternalHandle 21, HandleBinding (ObjectId 31))
        , (ExternalHandle 22, HandleBinding (ObjectId 32))
        ]
    }

pkcsRoleEnv :: OpEnv
pkcsRoleEnv = pkcsEnv
  { oeCaps = mkCapabilities
      [ (pkcsMech, OpEncrypt)
      , (pkcsMech, OpDecrypt)
      , (x509RoleMech, OpEncrypt)
      ]
  , oeModel = pkcsRoleModel
  }

x509RoleMech :: MechanismId
x509RoleMech = MechanismId 0x3

pkcsPubKeyP, pkcsPrivKeyP :: KeyPolicy
pkcsPubKeyP = KeyPolicy (ExternalHandle 21) [OpEncrypt] False
pkcsPrivKeyP = KeyPolicy (ExternalHandle 22) [OpDecrypt, OpSign] False

-- | P-04 key-role validation at init: RSA PKCS encryption takes a
-- public key and decryption takes a private key (PKCS#11 assigns
-- the operation to the key half), so a role-swapped init refuses
-- 'CKR_KEY_TYPE_INCONSISTENT' (the KEM peer-key precedent) even
-- when the usage flags would permit the operation. Correct roles
-- proceed; the dual-function X.509 row keeps accepting a private
-- key (the role check is scoped to the new P-04 route, never the
-- shared keygen defaults).
caseRsaPkcsCipherKeyRoles :: IO ()
caseRsaPkcsCipherKeyRoles = do
  let shape = Just (CipherSpec 16 False)
      encArgs kp = InitArgs OpEncrypt pkcsMech BS.empty (Just kp) shape Nothing
      decArgs kp = InitArgs OpDecrypt pkcsMech BS.empty (Just kp) shape Nothing
      runInit args = ioCode (snd (initOperation pkcsRoleEnv emptySessionOps testSession args))
  assertEqual "encrypt with public proceeds" CKR_OK
    (runInit (encArgs pkcsPubKeyP))
  assertEqual "decrypt with private proceeds" CKR_OK
    (runInit (decArgs pkcsPrivKeyP))
  assertEqual "encrypt with private refuses" CKR_KEY_TYPE_INCONSISTENT
    (runInit (encArgs pkcsPrivKeyP))
  assertEqual "decrypt with public refuses" CKR_KEY_TYPE_INCONSISTENT
    (runInit (decArgs pkcsPubKeyP))
  -- The X.509 dual-function row is out of scope: a private key
  -- still inits encrypt there.
  assertEqual "x509 private encrypt proceeds" CKR_OK
    (runInit (InitArgs OpEncrypt x509RoleMech BS.empty
      (Just pkcsPrivKeyP) shape Nothing))

-- ---------------------------------------------------------------------------
-- Part E: HMAC streaming (#96)
-- ---------------------------------------------------------------------------

-- | Install a fake live HMAC context on a sign/verify slot.
withHmacStream :: SlotKind -> SessionOps -> SessionOps
withHmacStream kind ops = case lookupSingle ops kind of
  Just active ->
    let sc' = setHmacLive streamRid (commonOf active)
        active' = case kind of
          SlotSign -> mkActiveSign sc'
          SlotVerify -> mkActiveVerify sc'
          _ -> active
    in insertOp active' ops
  Nothing -> ops

-- | HMAC sign multipart streams: the first update starts the backend
-- context (allocation plus first feed in one effect) without
-- buffering, later updates feed it, and the final consumes it.
caseHmacSignStreams :: IO ()
caseHmacSignStreams = do
  let (ops0, i0) = initOperation signEnv emptySessionOps testSession signArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planSignUpdate ops0 testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode u1)
  case soEffects u1 of
    [FxHmacStart mech key params part] -> do
      assertEqual "start mechanism" hmacMech mech
      assertEqual "start key" (Just (ObjectId 9)) key
      assertEqual "start params" BS.empty params
      assertEqual "start part" "hello, " part
    other -> assertFailure ("expected one HMAC start, got " ++ show other)
  assertEqual "update 1 buffers nothing" (Just 0) (bufferedLength ops1 SlotSign)
  let live = withHmacStream SlotSign ops1
      (ops2, _, u2) = planSignUpdate live testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode u2)
  assertEqual "update 2 feeds the stream"
    [FxHmacFeed streamRid "world"] (soEffects u2)
  assertEqual "update 2 buffers nothing" (Just 0) (bufferedLength ops2 SlotSign)
  let (ops3, _, finPlan) = planSignFinal ops2 testSession "signature"
  assertEqual "final plans ok" CKR_OK (soCode finPlan)
  case soEffects finPlan of
    [FxHmacSign rid] -> do
      assertEqual "final consumes the stream" streamRid rid
      let (ops4, finOut) = finishSign F_SignFinal ops3 SlotSign "signature"
            (GotBytes (toyTag "hello, world")) (IntentBuffer 64)
      assertEqual "final ok" CKR_OK (soCode finOut)
      assertEqual "final frees the slot" [] (activeSlots ops4)
      assertEqual "consumed stream needs no release" [] (soReleases finOut)
    other -> assertFailure ("expected one HMAC sign effect, got " ++ show other)

-- | HMAC verify multipart streams like sign, and the final consumes
-- the stream through a verdict effect.
caseHmacVerifyStreams :: IO ()
caseHmacVerifyStreams = do
  let (ops0, i0) = initOperation signEnv emptySessionOps testSession verifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planVerifyUpdate ops0 testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode u1)
  case soEffects u1 of
    [FxHmacStart mech _ _ part] -> do
      assertEqual "start mechanism" hmacMech mech
      assertEqual "start part" "hello, " part
    other -> assertFailure ("expected one HMAC start, got " ++ show other)
  assertEqual "update 1 buffers nothing" (Just 0) (bufferedLength ops1 SlotVerify)
  let live = withHmacStream SlotVerify ops1
      (ops2, _, u2) = planVerifyUpdate live testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode u2)
  assertEqual "update 2 feeds the stream"
    [FxHmacFeed streamRid "world"] (soEffects u2)
  let (ops3, _, finPlan) = planVerifyFinal ops2 testSession "verify" "tag"
  assertEqual "final plans ok" CKR_OK (soCode finPlan)
  case soEffects finPlan of
    [FxHmacVerify rid sig] -> do
      assertEqual "final consumes the stream" streamRid rid
      assertEqual "final carries the witness" "tag" sig
      let (ops4, finOut) = finishVerify F_VerifyFinal ops3 SlotVerify "verify"
            (GotValid True) (IntentBuffer 0)
      assertEqual "final ok" CKR_OK (soCode finOut)
      assertEqual "final frees the slot" [] (activeSlots ops4)
    other -> assertFailure ("expected one HMAC verify effect, got " ++ show other)

-- | A final without any update keeps the one-shot HMAC over the
-- empty input: no stream is ever allocated.
caseHmacFinalWithoutUpdate :: IO ()
caseHmacFinalWithoutUpdate = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession signArgs
      (_, _, finPlan) = planSignFinal ops0 testSession "signature"
  assertEqual "final plans ok" CKR_OK (soCode finPlan)
  case soEffects finPlan of
    [FxSign mech _ _ input] -> do
      assertEqual "one-shot mechanism" hmacMech mech
      assertEqual "one-shot over empty" BS.empty input
    other -> assertFailure ("expected one sign effect, got " ++ show other)
  let (ops1, _) = initOperation signEnv emptySessionOps testSession verifyArgs
      (_, _, vPlan) = planVerifyFinal ops1 testSession "verify" "tag"
  assertEqual "verify final plans ok" CKR_OK (soCode vPlan)
  case soEffects vPlan of
    [FxVerify mech _ _ input sig] -> do
      assertEqual "one-shot mechanism" hmacMech mech
      assertEqual "one-shot over empty" BS.empty input
      assertEqual "witness carried" "tag" sig
    other -> assertFailure ("expected one verify effect, got " ++ show other)

-- | Non-HMAC sign multipart still buffers, and the byte past the
-- bound terminates with the length code that names the data.
caseHmacSignBound :: IO ()
caseHmacSignBound = do
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSignArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planSignUpdate ops0 testSession
        (BS.replicate maxBuffered 0x41)
  assertEqual "boundary sign update ok" CKR_OK (soCode u1)
  assertEqual "boundary sign plans no crypto" [] (soEffects u1)
  let (ops2, _, u2) = planSignUpdate ops1 testSession (BS.singleton 0x42)
  assertEqual "past-bound sign code" CKR_DATA_LEN_RANGE (soCode u2)
  assertEqual "past-bound sign terminates" [] (activeSlots ops2)

-- | An oversize verify one-shot terminates with the length code
-- that names the data.
caseHmacVerifyBound :: IO ()
caseHmacVerifyBound = do
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaVerifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i0)
  let (_, _, one) = planVerifyOneShot ops0 testSession "verify"
        (BS.replicate maxBuffered 0x41) "tag"
  assertEqual "boundary verify plans" CKR_OK (soCode one)
  let (ops2, _) = initOperation dsaSignEnv emptySessionOps testSession dsaVerifyArgs
      (ops3, _, over) = planVerifyOneShot ops2 testSession "verify"
        (BS.replicate (maxBuffered + 1) 0) "tag"
  assertEqual "oversize verify code" CKR_DATA_LEN_RANGE (soCode over)
  assertEqual "oversize verify terminates" [] (activeSlots ops3)

-- | An oversize HMAC one-shot input terminates with the length code
-- that names the data (one-shots keep the per-call bound).
caseHmacOneShotBound :: IO ()
caseHmacOneShotBound = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession signArgs
      (ops1, _, over) = planSignOneShot ops0 testSession "signature"
        (BS.replicate (maxBuffered + 1) 0)
  assertEqual "oversize one-shot code" CKR_DATA_LEN_RANGE (soCode over)
  assertEqual "oversize one-shot terminates" [] (activeSlots ops1)
