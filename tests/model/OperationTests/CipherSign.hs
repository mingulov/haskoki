{- | OperationTests CipherSign: digest, cipher, sign and recover flows.
-}
{-# LANGUAGE OverloadedStrings #-}
module OperationTests.CipherSign
  ( caseDigestMultipart
  , caseDigestStreamsNoBuffer
  , caseDigestFinalConsumes
  , caseOneShotAfterUpdate
  , caseOneShotAfterUpdateRepeated
  , caseDigestOneShotBoundReleases
  , caseDigestGateDenyReleases
  , caseDigestShortRetry
  , caseDigestFailureTerminates
  , casePremature
  , casePkcs7
  , caseCipherMultipart
  , caseUpdateSplitTable
  , caseUpdateShortNoConsume
  , caseStreamedDrainedMarker
  , caseDecryptChainsRunningIv
  , caseEcbDecryptNoChain
  , caseEncryptChainsFromAnswer
  , caseCipherRoundtrip
  , caseCipherLengths
  , caseCtsFloor
  , caseAesStreamFloor
  , caseCipherBadPad
  , caseCipherShortFail
  , caseEmptyQueryStages
  , caseAuthConsumeUpdate
  , caseAuthLateFails
  , caseCipherBlockRange
  , caseCipherSpecBounds
  , caseRecoverSpecBounds
  , caseCipherCorruptShape
  , caseEddsaParams
  , caseSsl3MacParams
  , caseX931InitParams
  , caseX931FinalInput
  , casePoly1305InitParams
  , caseMldsaParams
  , caseRawDsaFloor
  , caseSignRoundtrip
  , caseVerifyForms
  , caseSignStaysBuffered
  , caseVerifyStaysBuffered
  , caseVerifyMismatch
  , caseVerifyEmpty
  , caseVerifyOneShotAfterUpdate
  , caseSignOneShotAfterUpdate
  , caseSignShortFail
  , caseRecoverRoundtrip
  , caseRecoverOversize
  , caseRecoverOverCapacity
  , caseRecoverTampered
  , caseRecoverNoMultipart
  ) where

import Data.Bits (complement)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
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
  , OpAuth (..)
  , OpEnv (..)
  , RecoverSpec (..)
  , SessionOps
  , SlotKind (..)
  , StepOutcome (..)
  , activeCipher
  , activeDigest
  , activeSlots
  , bufferedLength
  , bufferedOf
  , chainIvOf
  , commonOf
  , emptySessionOps
  , hasStreamed
  , initOperation
  , insertOp
  , lookupSingle
  , maxBuffered
  , mkActiveCipher
  , mkActiveDigest
  , mkSlotCommon
  , retryStaged
  , setCommon
  , setCommonAuth
  , setSignature
  , liveResourceOf
  , slotAuth
  , validCipherSpec
  , validRecoverSpec
  )
import Haskoki.Operation.Cipher
  ( cipherUpdateSplit
  , finishCipher
  , finishCipherUpdate
  , pkcs7Pad
  , pkcs7Unpad
  , planCipherFinal
  , planCipherOneShot
  , planCipherUpdate
  )
import Haskoki.Operation.Digest
  ( finishDigest
  , planDigestFinal
  , planDigestOneShot
  , planDigestUpdate
  )
import Haskoki.Operation.Signature
  ( finishHmacUpdate
  , finishSign
  , finishSignRecover
  , finishVerify
  , finishVerifyRecover
  , planSignFinal
  , planSignOneShot
  , planSignRecoverOneShot
  , planSignUpdate
  , planVerifyFinal
  , planVerifyOneShot
  , planVerifyRecoverOneShot
  , planVerifySignature
  , planVerifySignatureFinal
  , planVerifySignatureUpdate
  , planVerifyUpdate
  )
import Haskoki.Outcome (ResourceRelease (..))
import Haskoki.Recipe.Eddsa (encodeEddsaParams)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.MlDsa (MldsaHedge (..), encodeMldsaParams)
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , mkCapabilities
  )
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( ObjectId (..)
  , ReturnCode (..)
  )
import TestSession (testSession)
import OperationTests.Fixtures

aesEcbMech :: MechanismId
aesEcbMech = MechanismId 0x1081

aesCtsMech :: MechanismId
aesCtsMech = MechanismId 0x1089

aesXtsMech :: MechanismId
aesXtsMech = MechanismId 0x1071

aesCfb128Mech, aesCfb8Mech, aesCfb1Mech, aesOfbMech :: MechanismId
aesCfb128Mech = MechanismId 0x2107
aesCfb8Mech = MechanismId 0x2106
aesCfb1Mech = MechanismId 0x2108
aesOfbMech = MechanismId 0x2104

eddsaMech :: MechanismId
eddsaMech = MechanismId 0x1057

ssl3Md5Mech :: MechanismId
ssl3Md5Mech = MechanismId 0x380

ssl3Sha1Mech :: MechanismId
ssl3Sha1Mech = MechanismId 0x381

x931Mech :: MechanismId
x931Mech = MechanismId 0xb

x931Sha1Mech :: MechanismId
x931Sha1Mech = MechanismId 0xc

poly1305Mech :: MechanismId
poly1305Mech = MechanismId 0x1228

mldsaMech :: MechanismId
mldsaMech = MechanismId 0x1D

caseDigestMultipart :: IO ()
caseDigestMultipart = do
  let (ops0, initOut) = initOperation testEnv emptySessionOps testSession digestArgs
  assertEqual "init ok" CKR_OK (ioCode initOut)
  let opsS = withDigestStream ops0
  let (ops1, _, upd1) = planDigestUpdate opsS testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode upd1)
  assertEqual "update 1 feeds the stream"
    [FxDigestFeed streamRid "hello, "] (soEffects upd1)
  assertEqual "update 1 buffers nothing" (Just 0) (bufferedLength ops1 SlotDigest)
  let (ops2, _, upd2) = planDigestUpdate ops1 testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode upd2)
  assertEqual "update 2 feeds the stream"
    [FxDigestFeed streamRid "world"] (soEffects upd2)
  assertEqual "update 2 buffers nothing" (Just 0) (bufferedLength ops2 SlotDigest)
  let (ops3, _, finPlan) = planDigestFinal ops2 testSession "digest"
  assertEqual "final plans ok" CKR_OK (soCode finPlan)
  case soEffects finPlan of
    [FxDigestConsume rid] -> do
      assertEqual "final consumes the stream" streamRid rid
      let (ops4, finOut) = finishDigest F_DigestFinal ops3 SlotDigest "digest"
            (GotBytes (toyDigest "hello, world")) (IntentBuffer 64)
      assertEqual "final ok" CKR_OK (soCode finOut)
      assertEqual "final frees the slot" [] (activeSlots ops4)
      assertEqual "final releases the stream"
        [ReleaseEngineResource streamRid] (soReleases finOut)
      let (_, _, upd3) = planDigestUpdate ops4 testSession "late"
      assertEqual "update after final" CKR_OPERATION_NOT_INITIALIZED (soCode upd3)
    other -> assertFailure ("expected one consume effect, got " ++ show other)

-- | Streamed updates plan one feed effect each and
-- leave the slot buffer empty.
caseDigestStreamsNoBuffer :: IO ()
caseDigestStreamsNoBuffer = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let opsS = withDigestStream ops0
  let (ops1, _, upd1) = planDigestUpdate opsS testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode upd1)
  assertEqual "update 1 plans one feed effect"
    [FxDigestFeed streamRid "hello, "] (soEffects upd1)
  assertEqual "update 1 buffers nothing" (Just 0) (bufferedLength ops1 SlotDigest)
  let (ops2, _, upd2) = planDigestUpdate ops1 testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode upd2)
  assertEqual "update 2 plans one feed effect"
    [FxDigestFeed streamRid "world"] (soEffects upd2)
  assertEqual "update 2 buffers nothing" (Just 0) (bufferedLength ops2 SlotDigest)

-- | The final consumes the backend stream instead of
-- planning a one-shot over a buffered concatenation, and the
-- finisher releases the stream.
caseDigestFinalConsumes :: IO ()
caseDigestFinalConsumes = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let opsS = withDigestStream ops0
  let (ops1, _, _) = planDigestUpdate opsS testSession "hello, "
  let (ops2, _, _) = planDigestUpdate ops1 testSession "world"
  let (ops3, _, finPlan) = planDigestFinal ops2 testSession "digest"
  assertEqual "final plans ok" CKR_OK (soCode finPlan)
  case soEffects finPlan of
    [FxDigestConsume rid] -> do
      assertEqual "final consumes the stream" streamRid rid
      let (ops4, finOut) = finishDigest F_DigestFinal ops3 SlotDigest "digest"
            (GotBytes (toyDigest "hello, world")) (IntentBuffer 64)
      assertEqual "final ok" CKR_OK (soCode finOut)
      assertEqual "final frees the slot" [] (activeSlots ops4)
      assertEqual "final releases the stream"
        [ReleaseEngineResource streamRid] (soReleases finOut)
    other -> assertFailure ("expected one consume effect, got " ++ show other)

caseOneShotAfterUpdate :: IO ()
caseOneShotAfterUpdate = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (ops1, _, upd) = planDigestUpdate (withDigestStream ops0) testSession "part"
  assertEqual "update ok" CKR_OK (soCode upd)
  let (ops2, _, one) = planDigestOneShot ops1 testSession "digest" "whole"
  assertEqual "one-shot after update rejected" CKR_OPERATION_ACTIVE (soCode one)
  assertEqual "rejected one-shot plans nothing" [] (soEffects one)
  assertEqual "rejected one-shot terminates" [] (activeSlots ops2)
  assertEqual "rejected one-shot releases the stream"
    [ReleaseEngineResource streamRid] (soReleases one)

-- | #107: repeating the invalid sequence must release the streaming
-- context every time, so no backend context stays outstanding.
caseOneShotAfterUpdateRepeated :: IO ()
caseOneShotAfterUpdateRepeated = do
  rels <- mapM (const once) [1 .. 5 :: Int]
  assertEqual "every round released its stream"
    (replicate 5 [ReleaseEngineResource streamRid]) rels
  where
    once = do
      let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
      let (ops1, _, upd) = planDigestUpdate (withDigestStream ops0) testSession "part"
      assertEqual "update ok" CKR_OK (soCode upd)
      let (ops2, _, one) = planDigestOneShot ops1 testSession "digest" "whole"
      assertEqual "one-shot after update rejected" CKR_OPERATION_ACTIVE (soCode one)
      assertEqual "rejected one-shot terminates" [] (activeSlots ops2)
      pure (soReleases one)

-- | #107, same branch: an oversize one-shot input refuses and drops
-- the allocated (unfed) stream with its release.
caseDigestOneShotBoundReleases :: IO ()
caseDigestOneShotBoundReleases = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
      big = BS.replicate (maxBuffered + 1) 0
      (ops1, _, one) = planDigestOneShot (withDigestStream ops0) testSession "digest" big
  assertEqual "oversize one-shot refused" CKR_ARGUMENTS_BAD (soCode one)
  assertEqual "refusal terminates" [] (activeSlots ops1)
  assertEqual "refusal releases the stream"
    [ReleaseEngineResource streamRid] (soReleases one)

-- | #107, same branch: a gate-denied digest call drops the slot with
-- its stream release on every entry point. White-box: digest init is
-- unkeyed, so a pending slot is constructed directly.
caseDigestGateDenyReleases :: IO ()
caseDigestGateDenyReleases = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
      opsP = case lookupSingle (withDigestStream ops0) SlotDigest of
        Just active -> case activeDigest active of
          Just sc -> insertOp
            (mkActiveDigest (setCommonAuth AuthPending sc)) (withDigestStream ops0)
          Nothing -> error "caseDigestGateDenyReleases: no digest slot"
        Nothing -> error "caseDigestGateDenyReleases: no digest slot"
  let (opsU, _, upd) = planDigestUpdate opsP testSession "part"
  assertEqual "update gate code" CKR_USER_NOT_LOGGED_IN (soCode upd)
  assertEqual "update gate terminates" [] (activeSlots opsU)
  assertEqual "update gate releases the stream"
    [ReleaseEngineResource streamRid] (soReleases upd)
  let (opsO, _, one) = planDigestOneShot opsP testSession "digest" "whole"
  assertEqual "one-shot gate code" CKR_USER_NOT_LOGGED_IN (soCode one)
  assertEqual "one-shot gate terminates" [] (activeSlots opsO)
  assertEqual "one-shot gate releases the stream"
    [ReleaseEngineResource streamRid] (soReleases one)
  let (opsF, _, fin) = planDigestFinal opsP testSession "digest"
  assertEqual "final gate code" CKR_USER_NOT_LOGGED_IN (soCode fin)
  assertEqual "final gate terminates" [] (activeSlots opsF)
  assertEqual "final gate releases the stream"
    [ReleaseEngineResource streamRid] (soReleases fin)

caseDigestShortRetry :: IO ()
caseDigestShortRetry = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (ops1, _, one) = planDigestOneShot ops0 testSession "digest" "abc"
  res <- case soEffects one of
    [fx@(FxDigest _ _)] -> pure (runDigestEffect fx)
    other -> assertFailure ("expected one digest effect, got " ++ show other)
  -- toyDigest "abc" is 4 bytes; a 2-byte buffer is short.
  let (ops2, short) = finishDigest F_Digest ops1 SlotDigest "digest" res (IntentBuffer 2)
  assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
  assertEqual "short buffer keeps the slot" [SlotDigest] (activeSlots ops2)
  let (ops3, retry) = retryStaged ops2 SlotDigest (IntentBuffer 64)
  assertEqual "retry ok" CKR_OK (soCode retry)
  assertEqual "retry frees the slot" [] (activeSlots ops3)

caseDigestFailureTerminates :: IO ()
caseDigestFailureTerminates = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (ops1, _, one) = planDigestOneShot ops0 testSession "digest" "abc"
  assertEqual "one-shot plans" 1 (length (soEffects one))
  let (ops2, failed) = finishDigest F_Digest ops1 SlotDigest "digest"
        (GotCryptoError (CryptoFailed "boom")) (IntentBuffer 64)
  assertEqual "failure code" CKR_GENERAL_ERROR (soCode failed)
  assertEqual "failure frees the slot" [] (activeSlots ops2)
  -- A verdict-shaped result is a driver protocol violation: same end.
  let (ops3, _) = initOperation testEnv emptySessionOps testSession digestArgs
  let (ops4, _, one2) = planDigestOneShot ops3 testSession "digest" "abc"
  assertEqual "one-shot plans again" 1 (length (soEffects one2))
  let (ops5, bad) = finishDigest F_Digest ops4 SlotDigest "digest"
        (GotValid True) (IntentBuffer 64)
  assertEqual "verdict for digest fails" CKR_GENERAL_ERROR (soCode bad)
  assertEqual "violation frees the slot" [] (activeSlots ops5)

casePremature :: IO ()
casePremature = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession digestArgs
      granted = testSession { ssLogin = LoginContextUser }
      (ops1, granted', upd) =
        planDigestUpdate (withDigestStream ops0) granted "data"
  assertEqual "unmarked update proceeds" CKR_OK (soCode upd)
  assertEqual "grant not consumed" LoginContextUser (ssLogin granted')
  assertEqual "slot stays active" [SlotDigest] (activeSlots ops1)

-- ---------------------------------------------------------------------------
-- Part B: cipher lifecycle
-- ---------------------------------------------------------------------------

encryptNoPadArgs :: InitArgs
encryptNoPadArgs = encryptArgs { iaCipher = Just (CipherSpec 16 False) }

-- | CTS init environment and arguments: the 16-byte shape with raw
-- IV parameters, encrypt and decrypt routed.
ctsEnv :: OpEnv
ctsEnv = testEnv
  { oeCaps = mkCapabilities [(aesCtsMech, OpEncrypt), (aesCtsMech, OpDecrypt)] }

ctsEncArgs :: InitArgs
ctsEncArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesCtsMech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }

ctsDecArgs :: InitArgs
ctsDecArgs = ctsEncArgs { iaOp = OpDecrypt }

-- | AES stream init environment and arguments: the 16-byte shape
-- with raw IV parameters.
streamEnv :: OpEnv
streamEnv = testEnv
  { oeCaps = mkCapabilities
      [ (m, op)
      | m <- [aesCfb128Mech, aesCfb8Mech, aesCfb1Mech, aesOfbMech]
      , op <- [OpEncrypt, OpDecrypt]
      ]
  }

streamArgs :: MechanismId -> InitArgs
streamArgs mech = InitArgs
  { iaOp = OpEncrypt
  , iaMech = mech
  , iaParams = BS.replicate 16 0
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }

casePkcs7 :: IO ()
casePkcs7 = do
  assertEqual "pad short" (Just "AB\x06\x06\x06\x06\x06\x06") (pkcs7Pad 8 "AB")
  assertEqual "pad full block appended" (Just ("12345678" <> BS.replicate 8 8))
    (pkcs7Pad 8 "12345678")
  assertEqual "pad empty" (Just (BS.replicate 16 16)) (pkcs7Pad 16 BS.empty)
  assertEqual "pad rejects wide block" Nothing (pkcs7Pad 300 "AB")
  assertEqual "pad rejects zero block" Nothing (pkcs7Pad 0 "AB")
  assertEqual "unpad roundtrip" (Just "AB") (pkcs7Unpad 8 "AB\x06\x06\x06\x06\x06\x06")
  assertEqual "unpad zero pad" Nothing (pkcs7Unpad 8 "ABCDEFG\x00")
  assertEqual "unpad overlong" Nothing (pkcs7Unpad 8 "ABCDEFG\x09")
  assertEqual "unpad ragged" Nothing (pkcs7Unpad 8 "ABC")
  assertEqual "unpad empty" Nothing (pkcs7Unpad 8 BS.empty)

caseCipherMultipart :: IO ()
caseCipherMultipart = do
  let msg = "hello, world, this is padded"
      -- A bytewise toy (streaming preserves one-shot equivalence
      -- exactly when the cipher is position-independent; the
      -- reversing toy cannot express that).
      streamCrypt = BS.map complement
      runStream (FxCipher _ _ _ _ input) = GotBytes (streamCrypt input)
      runStream fx = GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))
  -- Multipart: two updates plus final. The first update buffers
  -- (7 bytes release nothing); the second streams 16 and retains
  -- 12; the final pads the retained 12.
  let (ops0, i0) = initOperation testEnv emptySessionOps testSession encryptArgs
  assertEqual "encrypt init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planCipherUpdate ops0 testSession SlotEncrypt "hello, " Nothing
  assertEqual "update 1 ok" CKR_OK (soCode u1)
  assertEqual "update 1 plans no crypto" [] (soEffects u1)
  let (ops2, _, u2) = planCipherUpdate ops1 testSession SlotEncrypt "world, this is padded" Nothing
  assertEqual "update 2 ok" CKR_OK (soCode u2)
  updCt <- case soEffects u2 of
    [fx@(FxCipher DirEncrypt mech _ _ input)] -> do
      assertEqual "update mechanism" aesCbcMech mech
      assertEqual "update streams one block" 16 (BS.length input)
      let (opsU, finU) = finishCipherUpdate F_EncryptUpdate ops2 SlotEncrypt "cipher"
            (runStream fx) (IntentBuffer 128)
      assertEqual "update finish ok" CKR_OK (soCode finU)
      assertEqual "update keeps the slot" [SlotEncrypt] (activeSlots opsU)
      case stagedBytes finU of
        Just ct -> pure (opsU, ct)
        Nothing -> assertFailure "expected streamed ciphertext"
    other -> assertFailure ("expected one update effect, got " ++ show other)
  let (opsU, updBytes) = updCt
  let (ops3, _, f0) = planCipherFinal opsU testSession SlotEncrypt "cipher"
  assertEqual "final plans" CKR_OK (soCode f0)
  multiCt <- case soEffects f0 of
    [FxCipher DirEncrypt mech _ _ input] -> do
      assertEqual "effect mechanism" aesCbcMech mech
      assertEqual "final input is padded retained" 16 (BS.length input)
      assertBool "block aligned" (BS.length input `mod` 16 == 0)
      let (ops4, fin) = finishCipher F_EncryptFinal ops3 SlotEncrypt "cipher"
            (runStream (FxCipher DirEncrypt mech Nothing BS.empty input))
            (IntentBuffer 128)
      assertEqual "final ok" CKR_OK (soCode fin)
      assertEqual "final frees the slot" [] (activeSlots ops4)
      case stagedBytes fin of
        Just ct -> pure (updBytes <> ct)
        Nothing -> assertFailure "expected staged ciphertext"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  -- One-shot over the same message gives identical bytes.
  let (ops5, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (ops6, _, o1) = planCipherOneShot ops5 testSession SlotEncrypt "cipher" msg
  oneCt <- case soEffects o1 of
    [fx@(FxCipher DirEncrypt _ _ _ _)] -> do
      let (_, fin) = finishCipher F_Encrypt ops6 SlotEncrypt "cipher"
            (runStream fx) (IntentBuffer 128)
      case stagedBytes fin of
        Just ct -> pure ct
        Nothing -> assertFailure "expected staged ciphertext"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  assertEqual "multipart equals one-shot" oneCt multiCt
  -- One-shot after an update is rejected on cipher slots too.
  let (ops7, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (ops8, _, _) = planCipherUpdate ops7 testSession SlotEncrypt "part" Nothing
  let (_, _, bad) = planCipherOneShot ops8 testSession SlotEncrypt "cipher" msg
  assertEqual "one-shot after update" CKR_OPERATION_ACTIVE (soCode bad)

caseUpdateSplitTable :: IO ()
caseUpdateSplitTable = do
  let cbc = aesCbcMech
      ecb = aesEcbMech
      gcm = aesGcmMech
      oaep = MechanismId 0x0009
      plain = CipherSpec 16 False
      padded = CipherSpec 16 True
  -- Unpadded modes stream every full block, both directions.
  mapM_ (\(total, want) -> do
      assertEqual ("ecb enc " ++ show total) want
        (cipherUpdateSplit ecb plain DirEncrypt total)
      assertEqual ("ecb dec " ++ show total) want
        (cipherUpdateSplit ecb plain DirDecrypt total)
      assertEqual ("cbc enc " ++ show total) want
        (cipherUpdateSplit cbc plain DirEncrypt total)
      assertEqual ("cbc dec " ++ show total) want
        (cipherUpdateSplit cbc plain DirDecrypt total)
    ) [(0, (0, 0)), (15, (0, 15)), (16, (16, 0)), (31, (16, 15)), (32, (32, 0))]
  -- Padded encrypt gives out every full block at once: the pad
  -- block follows them whether or not the input ends aligned.
  mapM_ (\(total, want) -> assertEqual ("pad enc " ++ show total) want
    (cipherUpdateSplit cbc padded DirEncrypt total)
    ) [(0, (0, 0)), (15, (0, 15)), (16, (16, 0)), (31, (16, 15)), (32, (32, 0)), (33, (32, 1))]
  -- Padded decrypt always holds the last block (it carries the pad).
  mapM_ (\(total, want) -> assertEqual ("pad dec " ++ show total) want
    (cipherUpdateSplit cbc padded DirDecrypt total)
    ) [(0, (0, 0)), (16, (0, 16)), (31, (0, 31)), (32, (16, 16)), (40, (16, 24)), (48, (32, 16))]
  -- Unframed ciphers never stream; degenerate specs buffer too.
  assertEqual "gcm buffers" (0, 100)
    (cipherUpdateSplit gcm (CipherSpec 1 False) DirEncrypt 100)
  assertEqual "gcm decrypt buffers" (0, 100)
    (cipherUpdateSplit gcm (CipherSpec 1 False) DirDecrypt 100)
  assertEqual "oaep buffers" (0, 64)
    (cipherUpdateSplit oaep (CipherSpec 16 False) DirEncrypt 64)
  assertEqual "zero block buffers" (0, 32)
    (cipherUpdateSplit cbc (CipherSpec 0 False) DirEncrypt 32)
  -- CTS buffers whole input by haskoki's choice (CBC-CS1 could
  -- stream the prefix as ordinary CBC): every update buffers and
  -- only the final runs the effect over the whole input.
  let cts = aesCtsMech
  mapM_ (\(total, want) -> do
      assertEqual ("cts enc " ++ show total) want
        (cipherUpdateSplit cts plain DirEncrypt total)
      assertEqual ("cts dec " ++ show total) want
        (cipherUpdateSplit cts plain DirDecrypt total)
    ) [(0, (0, 0)), (5, (0, 5)), (16, (0, 16)), (19, (0, 19)), (32, (0, 32)), (37, (0, 37))]
  -- Stream ciphers give out everything; RC4 buffers everything (its
  -- state is no parameter to start from).
  let des8 = CipherSpec 8 False
      desCfb64Mech = MechanismId 0x0152
      desCfb8Mech = MechanismId 0x0153
      desOfb64Mech = MechanismId 0x0150
      rc4Mech = MechanismId 0x0111
      rc4shape = CipherSpec 1 False
  mapM_ (\(name, mech, shape) -> mapM_ (\total -> do
      assertEqual (name ++ " enc " ++ show total) (total, 0)
        (cipherUpdateSplit mech shape DirEncrypt total)
      assertEqual (name ++ " dec " ++ show total) (total, 0)
        (cipherUpdateSplit mech shape DirDecrypt total)
      ) [0, 1, 7, 8, 15, 16, 20, 32])
    [ ("ctr", MechanismId 0x1086, CipherSpec 1 False)
    , ("camellia-ctr", MechanismId 0x0558, CipherSpec 1 False)
    , ("chacha20", MechanismId 0x1226, CipherSpec 1 False)
    , ("cfb128", aesCfb128Mech, plain)
    , ("cfb8", aesCfb8Mech, plain)
    , ("cfb1", aesCfb1Mech, plain)
    , ("ofb", aesOfbMech, plain)
    , ("des-cfb64", desCfb64Mech, des8)
    , ("des-cfb8", desCfb8Mech, des8)
    , ("des-ofb64", desOfb64Mech, des8)
    ]
  mapM_ (\(total, want) -> do
      assertEqual ("rc4 enc " ++ show total) want
        (cipherUpdateSplit rc4Mech rc4shape DirEncrypt total)
      assertEqual ("rc4 dec " ++ show total) want
        (cipherUpdateSplit rc4Mech rc4shape DirDecrypt total)
    ) [(0, (0, 0)), (1, (0, 1)), (7, (0, 7)), (8, (0, 8)), (19, (0, 19))]
  -- XTS never streams: within-call tweak evolution is GF doubling
  -- per block, so every update buffers and only the final runs the
  -- effect over the whole data unit.
  mapM_ (\(total, want) -> do
      assertEqual ("xts enc " ++ show total) want
        (cipherUpdateSplit aesXtsMech plain DirEncrypt total)
      assertEqual ("xts dec " ++ show total) want
        (cipherUpdateSplit aesXtsMech plain DirDecrypt total)
    ) [(0, (0, 0)), (15, (0, 15)), (16, (0, 16)), (20, (0, 20)), (32, (0, 32))]
  -- KW-PKCS7 never streams despite its padded shape: one-shot
  -- integrity covers the whole padded buffer like the KW rows.
  let kwp7 = MechanismId 0x210C
      kwp7shape = CipherSpec 8 True
  mapM_ (\(total, want) -> do
      assertEqual ("kwpkcs7 enc " ++ show total) want
        (cipherUpdateSplit kwp7 kwp7shape DirEncrypt total)
      assertEqual ("kwpkcs7 dec " ++ show total) want
        (cipherUpdateSplit kwp7 kwp7shape DirDecrypt total)
    ) [(0, (0, 0)), (7, (0, 7)), (8, (0, 8)), (16, (0, 16)), (24, (0, 24))]

caseUpdateShortNoConsume :: IO ()
caseUpdateShortNoConsume = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
      part = BS.replicate 31 0x41
      -- 31 bytes release 16; a 1-byte buffer refuses cleanly.
      (ops1, st1, short) = planCipherUpdate ops0 testSession SlotEncrypt part
        (Just (IntentBuffer 1))
  assertEqual "short update refuses" CKR_BUFFER_TOO_SMALL (soCode short)
  assertEqual "short update changes no slot state"
    (lookupSingle ops0 SlotEncrypt) (lookupSingle ops1 SlotEncrypt)
  assertEqual "short update spends no gate" (ssLogin testSession) (ssLogin st1)
  -- The same part with room streams; the slot was untouched, so
  -- this plans exactly as a first call.
  let (ops2, _, full) = planCipherUpdate ops0 testSession SlotEncrypt part
        (Just (IntentBuffer 128))
  assertEqual "roomy update ok" CKR_OK (soCode full)
  case soEffects full of
    [FxCipher DirEncrypt _ _ _ input] ->
      assertEqual "streams one block" 16 (BS.length input)
    other -> assertFailure ("expected one update effect, got " ++ show other)
  assertEqual "retained suffix" (Just 15) (bufferedLength ops2 SlotEncrypt)

ecbEncryptArgs :: InitArgs
ecbEncryptArgs = InitArgs
  { iaOp = OpEncrypt
  , iaMech = aesEcbMech
  , iaParams = BS.empty
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }

ecbDecryptArgs :: InitArgs
ecbDecryptArgs = InitArgs
  { iaOp = OpDecrypt
  , iaMech = aesEcbMech
  , iaParams = BS.empty
  , iaKey = Just aesKey
  , iaCipher = Just (CipherSpec 16 False)
  , iaRecover = Nothing
  }

ecbTestEnv :: OpEnv
ecbTestEnv = testEnv
  { oeCaps = mkCapabilities [(aesEcbMech, OpEncrypt), (aesEcbMech, OpDecrypt)] }

caseStreamedDrainedMarker :: IO ()
caseStreamedDrainedMarker = do
  let (ops0, i0) = initOperation ecbTestEnv emptySessionOps testSession ecbEncryptArgs
  assertEqual "ecb init ok" CKR_OK (ioCode i0)
  -- One full block streams and drains the buffer - yet the slot
  -- still counts as multipart-started.
  let (ops1, _, u1) = planCipherUpdate ops0 testSession SlotEncrypt
        (BS.replicate 16 0x42) Nothing
  assertEqual "update ok" CKR_OK (soCode u1)
  assertEqual "buffer drained" (Just 0) (bufferedLength ops1 SlotEncrypt)
  case lookupSingle ops1 SlotEncrypt >>= activeCipher of
    Just (_, sc, _) -> do
      assertBool "stream marker set" (hasStreamed sc)
      assertEqual "ecb marker is empty" (Just BS.empty) (chainIvOf sc)
    Nothing -> assertFailure "expected cipher slot"
  let (_, _, bad) = planCipherOneShot ops1 testSession SlotEncrypt "cipher" "x"
  assertEqual "one-shot after streamed update" CKR_OPERATION_ACTIVE (soCode bad)

caseDecryptChainsRunningIv :: IO ()
caseDecryptChainsRunningIv = do
  let (ops0, i0) = initOperation testEnv emptySessionOps testSession decryptArgs
  assertEqual "decrypt init ok" CKR_OK (ioCode i0)
  -- 32 bytes of padded-decrypt input release the first block; the
  -- chaining value advances to it at plan time (ciphertext input
  -- is known before the effect runs).
  let ct = BS.pack [0 .. 31]
      (ops1, _, u1) = planCipherUpdate ops0 testSession SlotDecrypt ct Nothing
  assertEqual "update ok" CKR_OK (soCode u1)
  case soEffects u1 of
    [FxCipher DirDecrypt mech _ params input] -> do
      assertEqual "update mechanism" aesCbcMech mech
      assertEqual "streams one block" 16 (BS.length input)
      assertEqual "first chunk chains the init IV" (BS.replicate 16 0) params
    other -> assertFailure ("expected one update effect, got " ++ show other)
  sc1 <- case lookupSingle ops1 SlotDecrypt >>= activeCipher of
    Just (_, sc, _) -> pure sc
    Nothing -> assertFailure "expected decrypt slot"
  assertEqual "chaining value is the first block"
    (Just (BS.pack [0 .. 15])) (chainIvOf sc1)
  assertEqual "retained suffix" 16 (BS.length (bufferedOf sc1))
  -- The final chains from the running value, not the init IV.
  let (_, _, f0) = planCipherFinal ops1 testSession SlotDecrypt "cipher"
  case soEffects f0 of
    [FxCipher DirDecrypt _ _ params _] ->
      assertEqual "final chains the running IV" (BS.pack [0 .. 15]) params
    other -> assertFailure ("expected one final effect, got " ++ show other)

caseEcbDecryptNoChain :: IO ()
caseEcbDecryptNoChain = do
  let (ops0, i0) = initOperation ecbTestEnv emptySessionOps testSession ecbDecryptArgs
  assertEqual "ecb decrypt init ok" CKR_OK (ioCode i0)
  -- ECB has no IV: the streamed block must NOT become a chaining
  -- value, or the final effect would carry a 16-byte "IV" the ECB
  -- recipe rejects (GENERAL_ERROR at the driver).
  let ct = BS.pack [0 .. 15]
      (ops1, _, u1) = planCipherUpdate ops0 testSession SlotDecrypt ct Nothing
  assertEqual "update ok" CKR_OK (soCode u1)
  case lookupSingle ops1 SlotDecrypt >>= activeCipher of
    Just (_, sc, _) -> do
      assertBool "stream marker set" (hasStreamed sc)
      assertEqual "ecb marker is empty" (Just BS.empty) (chainIvOf sc)
    Nothing -> assertFailure "expected decrypt slot"
  let (_, _, f0) = planCipherFinal ops1 testSession SlotDecrypt "cipher"
  case soEffects f0 of
    [FxCipher DirDecrypt mech _ params input] -> do
      assertEqual "final mechanism" aesEcbMech mech
      assertEqual "final chains empty params" BS.empty params
      assertEqual "final input drained" BS.empty input
    other -> assertFailure ("expected one final effect, got " ++ show other)

caseEncryptChainsFromAnswer :: IO ()
caseEncryptChainsFromAnswer = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  -- Nothing is known at plan time (the chaining block is ciphertext
  -- the driver has not produced yet).
  let (ops1, _, u1) = planCipherUpdate ops0 testSession SlotEncrypt
        (BS.replicate 31 0x43) Nothing
  case soEffects u1 of
    [FxCipher DirEncrypt _ _ _ input] ->
      assertEqual "streams one block" 16 (BS.length input)
    other -> assertFailure ("expected one update effect, got " ++ show other)
  case lookupSingle ops1 SlotEncrypt >>= activeCipher of
    Just (_, sc, _) -> assertEqual "no chaining value yet" Nothing (chainIvOf sc)
    Nothing -> assertFailure "expected cipher slot"
  -- The finisher advances the chaining value from the answer and
  -- keeps the slot open on the retained suffix.
  let answer = BS.pack [100 .. 115]
      (ops2, fin) = finishCipherUpdate F_EncryptUpdate ops1 SlotEncrypt "cipher"
        (GotBytes answer) (IntentBuffer 128)
  assertEqual "update finish ok" CKR_OK (soCode fin)
  assertEqual "update keeps the slot" [SlotEncrypt] (activeSlots ops2)
  sc2 <- case lookupSingle ops2 SlotEncrypt >>= activeCipher of
    Just (_, sc, _) -> pure sc
    Nothing -> assertFailure "expected cipher slot"
  assertEqual "chaining value is the answer block" (Just answer) (chainIvOf sc2)
  assertEqual "retained suffix" 15 (BS.length (bufferedOf sc2))
  -- A short answer terminates instead of chaining garbage.
  let (ops3, badFin) = finishCipherUpdate F_EncryptUpdate ops1 SlotEncrypt "cipher"
        (GotBytes "short") (IntentBuffer 128)
  assertEqual "short answer fails closed" CKR_GENERAL_ERROR (soCode badFin)
  assertEqual "short answer terminates" [] (activeSlots ops3)

caseCipherRoundtrip :: IO ()
caseCipherRoundtrip = do
  let msg = "roundtrip me"
  let (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (ops1, _, o1) = planCipherOneShot ops0 testSession SlotEncrypt "cipher" msg
  ct <- case soEffects o1 of
    [fx@(FxCipher DirEncrypt _ _ _ _)] -> do
      let (_, fin) = finishCipher F_Encrypt ops1 SlotEncrypt "cipher"
            (runCipherEffect fx) (IntentBuffer 128)
      case stagedBytes fin of
        Just ct -> pure ct
        Nothing -> assertFailure "expected ciphertext"
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  assertEqual "padded to one block" 16 (BS.length ct)
  let (ops2, i2) = initOperation testEnv emptySessionOps testSession decryptArgs
  assertEqual "decrypt init ok" CKR_OK (ioCode i2)
  let (ops3, _, o2) = planCipherOneShot ops2 testSession SlotDecrypt "plain" ct
  case soEffects o2 of
    [fx@(FxCipher DirDecrypt _ _ _ input)] -> do
      assertEqual "decrypt input is the full block" ct input
      let (ops4, fin) = finishCipher F_Decrypt ops3 SlotDecrypt "plain"
            (runCipherEffect fx) (IntentBuffer 128)
      assertEqual "decrypt ok" CKR_OK (soCode fin)
      assertEqual "roundtrip recovers" (Just msg) (stagedBytes fin)
      assertEqual "decrypt slot freed" [] (activeSlots ops4)
    other -> assertFailure ("expected one cipher effect, got " ++ show other)

caseCipherLengths :: IO ()
caseCipherLengths = do
  -- Unpadded encrypt of a ragged length denies AND terminates the
  -- slot (spec: every error other than BUFFER_TOO_SMALL terminates);
  -- no repair update can follow a denied final.
  let (ops0, _) = initOperation testEnv emptySessionOps testSession encryptNoPadArgs
  let (ops1, _, _) = planCipherUpdate ops0 testSession SlotEncrypt "twelve bytes" Nothing
  assertEqual "buffered" (Just 12) (bufferedLength ops1 SlotEncrypt)
  let (ops2, _, fout) = planCipherFinal ops1 testSession SlotEncrypt "cipher"
  assertEqual "ragged unpadded denied" CKR_DATA_LEN_RANGE (soCode fout)
  assertEqual "length deny frees the slot" [] (activeSlots ops2)
  let (_, _, upd) = planCipherUpdate ops2 testSession SlotEncrypt "1234" Nothing
  assertEqual "no repair after denied final"
    CKR_OPERATION_NOT_INITIALIZED (soCode upd)
  -- The ragged one-shot terminates the same way.
  let (opsA, _) = initOperation testEnv emptySessionOps testSession encryptNoPadArgs
  let (opsB, _, one) = planCipherOneShot opsA testSession SlotEncrypt "cipher" "short"
  assertEqual "ragged one-shot denied" CKR_DATA_LEN_RANGE (soCode one)
  assertEqual "one-shot deny frees the slot" [] (activeSlots opsB)
  -- One-shot over buffered multipart input denies ACTIVE and
  -- terminates (a re-init, not a final, follows).
  let (opsC, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (opsD, _, _) = planCipherUpdate opsC testSession SlotEncrypt "abc" Nothing
  let (opsE, _, mid) = planCipherOneShot opsD testSession SlotEncrypt "cipher" "d"
  assertEqual "one-shot over buffered" CKR_OPERATION_ACTIVE (soCode mid)
  assertEqual "mid-stream deny frees the slot" [] (activeSlots opsE)
  -- Unpadded decrypt of a ragged driver answer fails at finish.
  let noPadDec = decryptArgs { iaCipher = Just (CipherSpec 16 False) }
  let (ops5, _) = initOperation testEnv emptySessionOps testSession noPadDec
  let (ops6, _, _) = planCipherOneShot ops5 testSession SlotDecrypt "plain" "short"
  let (ops7, fin) = finishCipher F_Decrypt ops6 SlotDecrypt "plain"
        (GotBytes "short") (IntentBuffer 128)
  assertEqual "ragged decrypt answer" CKR_ENCRYPTED_DATA_LEN_RANGE (soCode fin)
  assertEqual "length failure frees" [] (activeSlots ops7)

-- | CTS replaces block alignment with the stealing floor: ragged
-- input at/above one block plans (one-shot and multipart final),
-- sub-block input denies DATA_LEN_RANGE and terminates, updates
-- buffer everything, and decrypt finish stages ragged answers at
-- the floor while refusing short ones.
caseCtsFloor :: IO ()
caseCtsFloor = do
  let ragged21 = "0123456789abcdefghijk" :: ByteString
  -- Ragged one-shot encrypt plans with the raw bytes as effect input.
  let (ops0, i0) = initOperation ctsEnv emptySessionOps testSession ctsEncArgs
  assertEqual "cts init ok" CKR_OK (ioCode i0)
  let (ops1, _, one) = planCipherOneShot ops0 testSession SlotEncrypt "cipher" ragged21
  assertEqual "cts ragged one-shot plans" CKR_OK (soCode one)
  case soEffects one of
    [FxCipher DirEncrypt mech _ _ input] -> do
      assertEqual "cts effect mechanism" aesCtsMech mech
      assertEqual "cts effect carries ragged bytes" ragged21 input
    other -> assertFailure ("expected one cts effect, got " ++ show other)
  assertEqual "cts one-shot keeps the slot" [SlotEncrypt] (activeSlots ops1)
  -- Sub-block one-shot denies and terminates.
  let (opsA, _) = initOperation ctsEnv emptySessionOps testSession ctsEncArgs
  let (opsB, _, short) = planCipherOneShot opsA testSession SlotEncrypt "cipher" "short"
  assertEqual "cts short one-shot denied" CKR_DATA_LEN_RANGE (soCode short)
  assertEqual "cts short deny frees the slot" [] (activeSlots opsB)
  -- Multipart buffers everything: updates plan no crypto, the
  -- final sees the whole 37-byte buffer.
  let (opsC, _) = initOperation ctsEnv emptySessionOps testSession ctsEncArgs
  let (opsD, _, u1) = planCipherUpdate opsC testSession SlotEncrypt "0123456789abcdef" Nothing
  assertEqual "cts update 1 ok" CKR_OK (soCode u1)
  assertEqual "cts update 1 plans no crypto" [] (soEffects u1)
  let (opsE, _, u2) = planCipherUpdate opsD testSession SlotEncrypt "0123456789abcdef01234" Nothing
  assertEqual "cts update 2 ok" CKR_OK (soCode u2)
  assertEqual "cts update 2 plans no crypto" [] (soEffects u2)
  assertEqual "cts buffered all" (Just 37) (bufferedLength opsE SlotEncrypt)
  let (_, _, f0) = planCipherFinal opsE testSession SlotEncrypt "cipher"
  assertEqual "cts final plans" CKR_OK (soCode f0)
  case soEffects f0 of
    [FxCipher DirEncrypt _ _ _ input] ->
      assertEqual "cts final input is the whole buffer" 37 (BS.length input)
    other -> assertFailure ("expected one cts final effect, got " ++ show other)
  -- Decrypt finish stages ragged answers at/above the floor.
  let (opsG, _) = initOperation ctsEnv emptySessionOps testSession ctsDecArgs
  let (opsH, _, _) = planCipherOneShot opsG testSession SlotDecrypt "plain" ragged21
  let (opsI, fin) = finishCipher F_Decrypt opsH SlotDecrypt "plain"
        (GotBytes ragged21) (IntentBuffer 128)
  assertEqual "cts ragged decrypt stages" CKR_OK (soCode fin)
  assertEqual "cts decrypt stages bytes" (Just ragged21) (stagedBytes fin)
  assertEqual "cts decrypt frees the slot" [] (activeSlots opsI)
  -- ... and refuses answers below the floor.
  let (opsJ, _) = initOperation ctsEnv emptySessionOps testSession ctsDecArgs
  let (opsK, _, _) = planCipherOneShot opsJ testSession SlotDecrypt "plain" "short"
  let (opsL, finS) = finishCipher F_Decrypt opsK SlotDecrypt "plain"
        (GotBytes "short") (IntentBuffer 128)
  assertEqual "cts short decrypt refused" CKR_ENCRYPTED_DATA_LEN_RANGE (soCode finS)
  assertEqual "cts short decrypt frees" [] (activeSlots opsL)

-- | AES stream rows (CFB128/CFB8/CFB1/OFB) accept any input length,
-- empty included: ragged one-shots plan, updates give out every byte,
-- and decrypt finish stages ragged answers.
caseAesStreamFloor :: IO ()
caseAesStreamFloor = do
  let ragged20 = "0123456789abcdefghij" :: ByteString
  -- Ragged one-shot encrypt plans on all four rows.
  mapM_ (\mech -> do
      let (ops0, i0) = initOperation streamEnv emptySessionOps testSession (streamArgs mech)
      assertEqual ("stream init ok " ++ show mech) CKR_OK (ioCode i0)
      let (_, _, one) = planCipherOneShot ops0 testSession SlotEncrypt "cipher" ragged20
      assertEqual ("ragged one-shot plans " ++ show mech) CKR_OK (soCode one)
      case soEffects one of
        [FxCipher DirEncrypt _ _ _ input] ->
          assertEqual ("effect carries ragged bytes " ++ show mech) ragged20 input
        other -> assertFailure ("expected one stream effect, got " ++ show other)
    ) [aesCfb128Mech, aesCfb8Mech, aesCfb1Mech, aesOfbMech]
  -- Empty one-shot plans too (length-preserving, 0 -> 0).
  let (opsE, _) = initOperation streamEnv emptySessionOps testSession (streamArgs aesCfb128Mech)
  let (_, _, empty) = planCipherOneShot opsE testSession SlotEncrypt "cipher" BS.empty
  assertEqual "empty one-shot plans" CKR_OK (soCode empty)
  -- CFB128 and OFB in parts: each update gives out its length. The
  -- second starts inside the first block, so it runs from the IV over
  -- both parts; the third starts after that block.
  mapM_ (\(mech, chain) -> do
      let (ops0, _) = initOperation streamEnv emptySessionOps testSession (streamArgs mech)
          flipped = BS.map complement
          update ops part = do
            let (opsP, _, up) = planCipherUpdate ops testSession SlotEncrypt part Nothing
            assertEqual "update plans" CKR_OK (soCode up)
            case soEffects up of
              [FxCipher DirEncrypt _ _ params input] -> do
                let (opsF, fin) = finishCipherUpdate F_EncryptUpdate opsP SlotEncrypt
                      "cipher" (GotBytes (flipped input))
                      (IntentBuffer (fromIntegral (BS.length part)))
                assertEqual "update finishes" CKR_OK (soCode fin)
                assertEqual "update gives out its part" (Just (flipped part)) (stagedBytes fin)
                pure (opsF, params, input)
              other -> assertFailure ("expected one update effect, got " ++ show other)
      (ops1, p1, i1) <- update ops0 "0123"
      assertEqual "first run" (BS.replicate 16 0, "0123") (p1, i1)
      (ops2, p2, i2) <- update ops1 "456789abcdefg"
      assertEqual "second run repeats the open block"
        (BS.replicate 16 0, "0123456789abcdefg") (p2, i2)
      (ops3, p3, i3) <- update ops2 "h"
      assertEqual "third run starts at the block" (chain "0123456789abcdef", "gh") (p3, i3)
      let (_, _, f0) = planCipherFinal ops3 testSession SlotEncrypt "cipher"
      assertEqual "final plans" CKR_OK (soCode f0)
      case soEffects f0 of
        [FxCipher DirEncrypt _ _ _ input] ->
          assertEqual "final has nothing left" BS.empty input
        other -> assertFailure ("expected one final effect, got " ++ show other)
      -- A short buffer uses nothing up.
      let (opsS, _, short) = planCipherUpdate ops2 testSession SlotEncrypt "hij" (Just (IntentBuffer 2))
      assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
      assertEqual "short buffer keeps the slot" ops2 opsS
    ) [ (aesCfb128Mech, BS.map complement)
      , (aesOfbMech, BS.map (const 0xff))
      ]
  -- Decrypt finish stages ragged answers (even 1-byte CFB8).
  let (opsD, _) = initOperation streamEnv emptySessionOps testSession
        ((streamArgs aesCfb8Mech) { iaOp = OpDecrypt })
  let (opsF, _, _) = planCipherOneShot opsD testSession SlotDecrypt "plain" "X"
  let (opsG, fin) = finishCipher F_Decrypt opsF SlotDecrypt "plain"
        (GotBytes "X") (IntentBuffer 128)
  assertEqual "cfb8 1-byte decrypt stages" CKR_OK (soCode fin)
  assertEqual "decrypt stages bytes" (Just "X") (stagedBytes fin)
  assertEqual "decrypt frees the slot" [] (activeSlots opsG)

caseCipherBadPad :: IO ()
caseCipherBadPad = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession decryptArgs
  let (ops1, _, o1) = planCipherOneShot ops0 testSession SlotDecrypt "plain"
        (BS.replicate 16 0)
  assertEqual "decrypt plans" 1 (length (soEffects o1))
  -- A zero last byte is never valid PKCS#7.
  let (ops2, fin) = finishCipher F_Decrypt ops1 SlotDecrypt "plain"
        (GotBytes (BS.replicate 15 0x41 <> BS.singleton 0)) (IntentBuffer 128)
  assertEqual "bad pad code" CKR_ENCRYPTED_DATA_INVALID (soCode fin)
  assertEqual "bad pad frees the slot" [] (activeSlots ops2)

caseCipherShortFail :: IO ()
caseCipherShortFail = do
  let (ops0, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (ops1, _, o1) = planCipherOneShot ops0 testSession SlotEncrypt "cipher" "0123456789abcdef0123"
  res <- case soEffects o1 of
    [fx@(FxCipher DirEncrypt _ _ _ _)] -> pure (runCipherEffect fx)
    other -> assertFailure ("expected one cipher effect, got " ++ show other)
  let (ops2, short) = finishCipher F_Encrypt ops1 SlotEncrypt "cipher" res (IntentBuffer 4)
  assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
  assertEqual "short keeps the slot" [SlotEncrypt] (activeSlots ops2)
  let (ops3, retry) = retryStaged ops2 SlotEncrypt (IntentBuffer 128)
  assertEqual "retry ok" CKR_OK (soCode retry)
  assertEqual "retry frees" [] (activeSlots ops3)
  -- Crypto failure terminates.
  let (ops4, _) = initOperation testEnv emptySessionOps testSession encryptArgs
  let (ops5, _, o2) = planCipherOneShot ops4 testSession SlotEncrypt "cipher" "data"
  assertEqual "plans" 1 (length (soEffects o2))
  let (ops6, failed) = finishCipher F_Encrypt ops5 SlotEncrypt "cipher"
        (GotCryptoError (CryptoFailed "boom")) (IntentBuffer 128)
  assertEqual "failure code" CKR_GENERAL_ERROR (soCode failed)
  assertEqual "failure frees" [] (activeSlots ops6)

-- | A size query always stages - even an empty output, which would
-- otherwise "fit" a zero cap and free the slot before the recall
-- (the wycheproof empty-message OAEP legs).
caseEmptyQueryStages :: IO ()
caseEmptyQueryStages = do
  let noPadDec = decryptArgs { iaCipher = Just (CipherSpec 16 False) }
  let (ops0, _) = initOperation testEnv emptySessionOps testSession noPadDec
  let (ops1, _, o1) = planCipherOneShot ops0 testSession SlotDecrypt "plain" BS.empty
  assertEqual "empty plans" 1 (length (soEffects o1))
  let (ops2, query) = finishCipher F_Decrypt ops1 SlotDecrypt "plain"
        (GotBytes BS.empty) IntentNull
  assertEqual "query stages" CKR_BUFFER_TOO_SMALL (soCode query)
  assertEqual "query keeps the slot" [SlotDecrypt] (activeSlots ops2)
  let (ops3, recall) = retryStaged ops2 SlotDecrypt (IntentBuffer 0)
  assertEqual "recall completes" CKR_OK (soCode recall)
  assertEqual "recall frees" [] (activeSlots ops3)
  -- A re-query re-reports instead of completing.
  let (ops4, _) = initOperation testEnv emptySessionOps testSession noPadDec
  let (ops5, _, _) = planCipherOneShot ops4 testSession SlotDecrypt "plain" BS.empty
  let (ops6, q2) = finishCipher F_Decrypt ops5 SlotDecrypt "plain"
        (GotBytes BS.empty) IntentNull
  assertEqual "second query stages" CKR_BUFFER_TOO_SMALL (soCode q2)
  let (ops7, q3) = retryStaged ops6 SlotDecrypt IntentNull
  assertEqual "re-query re-reports" CKR_BUFFER_TOO_SMALL (soCode q3)
  assertEqual "re-query keeps the slot" [SlotDecrypt] (activeSlots ops7)

caseAuthConsumeUpdate :: IO ()
caseAuthConsumeUpdate = do
  let authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
  let (ops0, i0) = initOperation testEnv emptySessionOps logged authArgs
  assertEqual "init ok" CKR_OK (ioCode i0)
  assertEqual "pending" (Just AuthPending) (slotAuth ops0 SlotEncrypt)
  -- First data call spends the grant and returns to a plain login.
  let (ops1, st1, u1) = planCipherUpdate ops0 granted SlotEncrypt "part-1" Nothing
  assertEqual "first update ok" CKR_OK (soCode u1)
  assertEqual "grant consumed" LoginUser (ssLogin st1)
  assertEqual "slot satisfied" (Just AuthSatisfied) (slotAuth ops1 SlotEncrypt)
  -- Later updates proceed under the plain login.
  let (ops2, st2, u2) = planCipherUpdate ops1 st1 SlotEncrypt "part-2" Nothing
  assertEqual "second update ok" CKR_OK (soCode u2)
  assertEqual "still plain login" LoginUser (ssLogin st2)
  assertEqual "buffered both" (Just 12) (bufferedLength ops2 SlotEncrypt)

caseAuthLateFails :: IO ()
caseAuthLateFails = do
  let authArgs = encryptArgs { iaKey = Just aesKey { kpAlwaysAuth = True } }
      logged = testSession { ssLogin = LoginUser }
      granted = testSession { ssLogin = LoginContextUser }
  let (ops0, _) = initOperation testEnv emptySessionOps logged authArgs
  -- Grantless first data call denies and terminates the pending slot.
  let (ops1, st1, u1) = planCipherUpdate ops0 logged SlotEncrypt "part-1" Nothing
  assertEqual "grantless denied" CKR_USER_NOT_LOGGED_IN (soCode u1)
  assertEqual "pending slot terminated" [] (activeSlots ops1)
  assertEqual "login untouched" LoginUser (ssLogin st1)
  -- The late grant finds no operation to spend on.
  let (_, _, u2) = planCipherUpdate ops1 granted SlotEncrypt "part-1" Nothing
  assertEqual "late use fails" CKR_OPERATION_NOT_INITIALIZED (soCode u2)

caseCipherBlockRange :: IO ()
caseCipherBlockRange = do
  let wide = encryptArgs { iaCipher = Just (CipherSpec 300 True) }
      (_, o1) = initOperation testEnv emptySessionOps testSession wide
  assertEqual "padded wide block rejected" CKR_ARGUMENTS_BAD (ioCode o1)
  let narrow = encryptArgs { iaCipher = Just (CipherSpec 0 True) }
      (_, o2) = initOperation testEnv emptySessionOps testSession narrow
  assertEqual "zero block rejected" CKR_ARGUMENTS_BAD (ioCode o2)

-- | Init and the shared cipher predicate agree on the geometry
-- bounds: 1\/16\/255\/1024 admit unpadded, 1\/16\/255 admit padded,
-- and 0\/1025\/padded-256\/padded-1024 refuse with
-- 'CKR_ARGUMENTS_BAD'.
caseCipherSpecBounds :: IO ()
caseCipherSpecBounds = mapM_ check table
  where
    table =
      [ (CipherSpec 1 False, True)
      , (CipherSpec 16 False, True)
      , (CipherSpec 255 False, True)
      , (CipherSpec 1024 False, True)
      , (CipherSpec 1 True, True)
      , (CipherSpec 16 True, True)
      , (CipherSpec 255 True, True)
      , (CipherSpec 0 False, False)
      , (CipherSpec 1025 False, False)
      , (CipherSpec 256 True, False)
      , (CipherSpec 1024 True, False)
      ]
    check (cspec, valid) = do
      assertEqual ("predicate " ++ show cspec) valid (validCipherSpec cspec)
      let (_, out) = initOperation testEnv emptySessionOps testSession
            (encryptArgs { iaCipher = Just cspec })
          want = if valid then CKR_OK else CKR_ARGUMENTS_BAD
      assertEqual ("init " ++ show cspec) want (ioCode out)

-- | Init and the shared recovery predicate agree on the length
-- bounds: capacity and tag width at least 1 byte, the tag no wider
-- than the capacity.
caseRecoverSpecBounds :: IO ()
caseRecoverSpecBounds = mapM_ check table
  where
    table =
      [ (RecoverSpec 64 32, True)
      , (RecoverSpec 1 1, True)
      , (RecoverSpec 128 16, True)
      , (RecoverSpec 0 16, False)
      , (RecoverSpec 64 0, False)
      , (RecoverSpec 16 32, False)
      , (RecoverSpec 0 0, False)
      ]
    check (rspec, valid) = do
      assertEqual ("predicate " ++ show rspec) valid (validRecoverSpec rspec)
      let args = InitArgs OpSignRecover recMech BS.empty
            (Just aesKey { kpPermits = [OpSignRecover] }) Nothing (Just rspec)
          (_, out) = initOperation recEnv emptySessionOps testSession args
          want = if valid then CKR_OK else CKR_ARGUMENTS_BAD
      assertEqual ("init " ++ show rspec) want (ioCode out)

-- | A corrupt cipher width that somehow reaches a live slot (init
-- and restore both refuse it) still refuses terminally instead of
-- crashing the unpadded planner: one-shot, final, and the decrypt
-- finisher all deny with 'CKR_GENERAL_ERROR' and free the slot,
-- while an update buffers without streaming.
caseCipherCorruptShape :: IO ()
caseCipherCorruptShape = do
  let bad = CipherSpec 0 False
      mkBad op dir = insertOp
        (mkActiveCipher dir
          (mkSlotCommon aesCbcMech op (Just (ObjectId 9))
            (BS.replicate 16 0) AuthNone)
          bad)
        emptySessionOps
      encOps = mkBad OpEncrypt DirEncrypt
      decOps = mkBad OpDecrypt DirDecrypt
  let (ops1, _, oneOut) =
        planCipherOneShot encOps testSession SlotEncrypt "cipher" "input-bytes"
  assertEqual "one-shot code" CKR_GENERAL_ERROR (soCode oneOut)
  assertEqual "one-shot frees the slot" [] (activeSlots ops1)
  let (ops2, _, finOut) = planCipherFinal encOps testSession SlotEncrypt "cipher"
  assertEqual "final code" CKR_GENERAL_ERROR (soCode finOut)
  assertEqual "final frees the slot" [] (activeSlots ops2)
  let (ops3, decOut) = finishCipher F_Decrypt decOps SlotDecrypt "cipher"
        (GotBytes (BS.replicate 16 0x44)) (IntentBuffer 64)
  assertEqual "decrypt finish code" CKR_GENERAL_ERROR (soCode decOut)
  assertEqual "decrypt finish frees the slot" [] (activeSlots ops3)
  let (ops4, _, updOut) =
        planCipherUpdate encOps testSession SlotEncrypt "part-bytes" Nothing
  assertEqual "update code" CKR_OK (soCode updOut)
  assertEqual "update keeps the slot" [SlotEncrypt] (activeSlots ops4)
  assertEqual "update buffers" (Just 10) (bufferedLength ops4 SlotEncrypt)

-- ---------------------------------------------------------------------------
-- Part C: signature and recovery lifecycles
-- ---------------------------------------------------------------------------

dsaSha256VerifyArgs :: InitArgs
dsaSha256VerifyArgs = InitArgs OpVerify dsaSha256Mech BS.empty (Just signKey) Nothing Nothing

eddsaSignEnv :: OpEnv
eddsaSignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (eddsaMech, OpSign), (eddsaMech, OpVerify)
      ]
  }

-- Parameter refusals below are CKR_MECHANISM_PARAM_INVALID: PKCS#11
-- v3.1 section 5.1.6 defines it as invalid parameters supplied to the
-- mechanism (CKR_ARGUMENTS_BAD is the generic function-argument code).
caseEddsaParams :: IO ()
caseEddsaParams = do
  -- The key has no curveName, so it takes pure mode only (v3.2 section
  -- 6.3.14); RecipeEddsaSpec has the table for both forms.
  let (_, i0) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpSign eddsaMech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "eddsa NULL admits" CKR_OK (ioCode i0)
  let (_, i0v) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpVerify eddsaMech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "eddsa verify NULL admits" CKR_OK (ioCode i0v)
  -- Pure explicit struct admits.
  let (_, i1) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpSign eddsaMech (encodeEddsaParams False BS.empty)
          (Just signKey) Nothing Nothing)
  assertEqual "eddsa pure init ok" CKR_OK (ioCode i1)
  -- The prehash flag refuses.
  let (_, i2) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpSign eddsaMech (encodeEddsaParams True BS.empty)
          (Just signKey) Nothing Nothing)
  assertEqual "eddsa prehash refused" CKR_MECHANISM_PARAM_INVALID (ioCode i2)
  -- Non-empty context refuses the same way.
  let (_, i3) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpSign eddsaMech (encodeEddsaParams False "CTX")
          (Just signKey) Nothing Nothing)
  assertEqual "eddsa context refused" CKR_MECHANISM_PARAM_INVALID (ioCode i3)
  -- Verify init follows the same params gate.
  let (_, i4) = initOperation eddsaSignEnv emptySessionOps testSession
        (InitArgs OpVerify eddsaMech (encodeEddsaParams True BS.empty)
          (Just signKey) Nothing Nothing)
  assertEqual "eddsa verify prehash refused" CKR_MECHANISM_PARAM_INVALID (ioCode i4)

ssl3MacSignEnv :: OpEnv
ssl3MacSignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (ssl3Md5Mech, OpSign), (ssl3Md5Mech, OpVerify)
      , (ssl3Sha1Mech, OpSign), (ssl3Sha1Mech, OpVerify)
      ]
  }

caseSsl3MacParams :: IO ()
caseSsl3MacParams = do
  -- NULL params refuse: the length is required (PARAM_INVALID, exact).
  let (_, i0) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpSign ssl3Md5Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "ssl3 NULL refused" CKR_MECHANISM_PARAM_INVALID (ioCode i0)
  let (_, i0v) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpVerify ssl3Md5Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "ssl3 verify NULL refused" CKR_MECHANISM_PARAM_INVALID (ioCode i0v)
  -- Byte lengths 4 to 8 admit.
  let (_, i1) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpSign ssl3Md5Mech (encodeMacGeneral 8)
          (Just signKey) Nothing Nothing)
  assertEqual "ssl3 md5 8 admits" CKR_OK (ioCode i1)
  let (_, i2) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpSign ssl3Sha1Mech (encodeMacGeneral 4)
          (Just signKey) Nothing Nothing)
  assertEqual "ssl3 sha1 4 admits" CKR_OK (ioCode i2)
  -- Outside the range refuses with the recipe code.
  let (_, i3) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpSign ssl3Md5Mech (encodeMacGeneral 3)
          (Just signKey) Nothing Nothing)
  assertEqual "ssl3 md5 3 refused" CKR_MECHANISM_PARAM_INVALID (ioCode i3)
  let (_, i4) = initOperation ssl3MacSignEnv emptySessionOps testSession
        (InitArgs OpSign ssl3Sha1Mech (encodeMacGeneral 9)
          (Just signKey) Nothing Nothing)
  assertEqual "ssl3 sha1 9 refused" CKR_MECHANISM_PARAM_INVALID (ioCode i4)

x931SignEnv :: OpEnv
x931SignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (x931Mech, OpSign), (x931Mech, OpVerify)
      , (x931Sha1Mech, OpSign), (x931Sha1Mech, OpVerify)
      ]
  }

-- Parameter refusals below are CKR_MECHANISM_PARAM_INVALID: PKCS#11
-- v3.1 section 5.1.6 defines it as invalid parameters supplied to the
-- mechanism (CKR_ARGUMENTS_BAD is the generic function-argument code).
caseX931InitParams :: IO ()
caseX931InitParams = do
  -- Empty params admit on both rows, sign and verify.
  let (_, i0) = initOperation x931SignEnv emptySessionOps testSession
        (InitArgs OpSign x931Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "x931 NULL admits" CKR_OK (ioCode i0)
  let (_, i0v) = initOperation x931SignEnv emptySessionOps testSession
        (InitArgs OpVerify x931Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "x931 verify NULL admits" CKR_OK (ioCode i0v)
  let (_, i1) = initOperation x931SignEnv emptySessionOps testSession
        (InitArgs OpSign x931Sha1Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "x931 sha1 NULL admits" CKR_OK (ioCode i1)
  -- Non-empty params refuse with the recipe code.
  let (_, i2) = initOperation x931SignEnv emptySessionOps testSession
        (InitArgs OpSign x931Mech (BS.pack [0]) (Just signKey) Nothing Nothing)
  assertEqual "x931 params refused" CKR_MECHANISM_PARAM_INVALID (ioCode i2)
  let (_, i3) = initOperation x931SignEnv emptySessionOps testSession
        (InitArgs OpVerify x931Sha1Mech (BS.pack [0]) (Just signKey) Nothing Nothing)
  assertEqual "x931 sha1 verify params refused" CKR_MECHANISM_PARAM_INVALID (ioCode i3)

-- | C_SignFinal and C_VerifyFinal do not list CKR_DATA_INVALID, so a
-- wrong hash identifier is a length refusal there.
caseX931FinalInput :: IO ()
caseX931FinalInput = do
  let wrongId = BS.snoc (BS.replicate 32 0x42) 0x33
      start op = fst (initOperation x931SignEnv emptySessionOps testSession
        (InitArgs op x931Mech BS.empty (Just signKey) Nothing Nothing))
      (signing, _, _) = planSignUpdate (start OpSign) testSession wrongId
      (_, _, signed) = planSignFinal signing testSession "signature"
      (verifying, _, _) = planVerifyUpdate (start OpVerify) testSession wrongId
      (_, _, checked) = planVerifyFinal verifying testSession "verify" "witness"
  assertEqual "sign final" CKR_DATA_LEN_RANGE (soCode signed)
  assertEqual "verify final" CKR_DATA_LEN_RANGE (soCode checked)

poly1305SignEnv :: OpEnv
poly1305SignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (poly1305Mech, OpSign), (poly1305Mech, OpVerify)
      ]
  }

-- Parameter refusals below are CKR_MECHANISM_PARAM_INVALID: PKCS#11
-- v3.1 section 5.1.6 defines it as invalid parameters supplied to the
-- mechanism (CKR_ARGUMENTS_BAD is the generic function-argument code).
casePoly1305InitParams :: IO ()
casePoly1305InitParams = do
  -- Empty params admit, sign and verify.
  let (_, i0) = initOperation poly1305SignEnv emptySessionOps testSession
        (InitArgs OpSign poly1305Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "poly1305 NULL admits" CKR_OK (ioCode i0)
  let (_, i0v) = initOperation poly1305SignEnv emptySessionOps testSession
        (InitArgs OpVerify poly1305Mech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "poly1305 verify NULL admits" CKR_OK (ioCode i0v)
  -- Non-empty params refuse with the recipe code.
  let (_, i1) = initOperation poly1305SignEnv emptySessionOps testSession
        (InitArgs OpSign poly1305Mech (BS.pack [0]) (Just signKey) Nothing Nothing)
  assertEqual "poly1305 params refused" CKR_MECHANISM_PARAM_INVALID (ioCode i1)

mldsaSignEnv :: OpEnv
mldsaSignEnv = testEnv
  { oeCaps = mkCapabilities
      [ (mldsaMech, OpSign), (mldsaMech, OpVerify)
      ]
  }

-- Parameter refusals below are CKR_MECHANISM_PARAM_INVALID: PKCS#11
-- v3.1 section 5.1.6 defines it as invalid parameters supplied to the
-- mechanism (CKR_ARGUMENTS_BAD is the generic function-argument code).
caseMldsaParams :: IO ()
caseMldsaParams = do
  -- NULL params admit (the struct is optional; empty means
  -- hedge-preferred, empty context) - the opposite of EdDSA.
  let (_, i0) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpSign mldsaMech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "mldsa NULL admits" CKR_OK (ioCode i0)
  let (_, i0v) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpVerify mldsaMech BS.empty (Just signKey) Nothing Nothing)
  assertEqual "mldsa verify NULL admits" CKR_OK (ioCode i0v)
  -- Explicit structs admit (context and deterministic included).
  let (_, i1) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpSign mldsaMech (encodeMldsaParams HedgePreferred "CTX")
          (Just signKey) Nothing Nothing)
  assertEqual "mldsa context init ok" CKR_OK (ioCode i1)
  let (_, i1d) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpSign mldsaMech (encodeMldsaParams HedgeDeterministic BS.empty)
          (Just signKey) Nothing Nothing)
  assertEqual "mldsa deterministic init ok" CKR_OK (ioCode i1d)
  -- Unmapped hedge words refuse with the recipe code.
  let (_, i2) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpSign mldsaMech (BS.replicate 15 0 <> BS.singleton 3 <> BS.replicate 8 0)
          (Just signKey) Nothing Nothing)
  assertEqual "mldsa bad hedge refused" CKR_MECHANISM_PARAM_INVALID (ioCode i2)
  -- Overlong contexts refuse the same way.
  let (_, i3) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpSign mldsaMech (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41))
          (Just signKey) Nothing Nothing)
  assertEqual "mldsa overlong context refused" CKR_MECHANISM_PARAM_INVALID (ioCode i3)
  -- Verify init follows the same params gate.
  let (_, i4) = initOperation mldsaSignEnv emptySessionOps testSession
        (InitArgs OpVerify mldsaMech (encodeMldsaParams HedgePreferred (BS.replicate 256 0x41))
          (Just signKey) Nothing Nothing)
  assertEqual "mldsa verify overlong refused" CKR_MECHANISM_PARAM_INVALID (ioCode i4)

caseRawDsaFloor :: IO ()
caseRawDsaFloor = do
  -- Sign one-shot under the floor refuses and terminates.
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSignArgs
  assertEqual "raw DSA sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, o1) = planSignOneShot ops0 testSession "signature" (BS.replicate 7 0)
  assertEqual "short digest code" CKR_DATA_LEN_RANGE (soCode o1)
  assertEqual "short digest plans nothing" [] (soEffects o1)
  assertEqual "short digest frees" [] (activeSlots ops1)
  -- A 20-byte digest plans one effect.
  let (ops2, _) = initOperation dsaSignEnv emptySessionOps testSession dsaSignArgs
      (_, _, o2) = planSignOneShot ops2 testSession "signature" (BS.replicate 20 0)
  assertEqual "floor digest plans" 1 (length (soEffects o2))
  -- Sign final under the floor refuses too.
  let (ops3, _) = initOperation dsaSignEnv emptySessionOps testSession dsaSignArgs
      (ops4, _, _) = planSignUpdate ops3 testSession (BS.replicate 7 0)
      (ops5, _, o3) = planSignFinal ops4 testSession "signature"
  assertEqual "short final code" CKR_DATA_LEN_RANGE (soCode o3)
  assertEqual "short final frees" [] (activeSlots ops5)
  -- Verify one-shot under the floor refuses and terminates.
  let (ops6, i6) = initOperation dsaSignEnv emptySessionOps testSession dsaVerifyArgs
  assertEqual "raw DSA verify init ok" CKR_OK (ioCode i6)
  let (ops7, _, o4) = planVerifyOneShot ops6 testSession "verify"
        (BS.replicate 7 0) "sig-witness"
  assertEqual "short verify code" CKR_DATA_LEN_RANGE (soCode o4)
  assertEqual "short verify plans nothing" [] (soEffects o4)
  assertEqual "short verify frees" [] (activeSlots ops7)
  -- Verify final under the floor refuses.
  let (ops8, _) = initOperation dsaSignEnv emptySessionOps testSession dsaVerifyArgs
      (ops9, _, _) = planVerifyUpdate ops8 testSession (BS.replicate 7 0)
      (ops10, _, o5) = planVerifyFinal ops9 testSession "verify" "sig-witness"
  assertEqual "short verify final code" CKR_DATA_LEN_RANGE (soCode o5)
  assertEqual "short verify final frees" [] (activeSlots ops10)
  -- Hash-and-sign rows carry no floor: short messages plan.
  let (ops11, i11) = initOperation dsaSignEnv emptySessionOps testSession dsaSha256SignArgs
  assertEqual "DSA-SHA256 init ok" CKR_OK (ioCode i11)
  let (_, _, o6) = planSignOneShot ops11 testSession "signature" (BS.replicate 7 0)
  assertEqual "hash row plans short input" 1 (length (soEffects o6))

runSignEffect :: CryptoEffect -> CryptoResult
runSignEffect (FxSign _ _ _ input) = GotBytes (toyTag input)
runSignEffect fx = GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))

-- | Toy recovery tag: fixed-width bytes derived from the input.
toyRecTag :: Int -> ByteString -> ByteString
toyRecTag tagLen bs = BS.take tagLen (BS.reverse bs <> BS.replicate tagLen 0)

runSignRecoverEffect :: CryptoEffect -> CryptoResult
runSignRecoverEffect (FxSignRecover _ _ _ input tagLen) =
  GotBytes (toyRecTag tagLen input)
runSignRecoverEffect fx =
  GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))

runVerifyRecoverEffect :: CryptoEffect -> CryptoResult
runVerifyRecoverEffect (FxVerifyRecover _ _ _ sig tagLen)
  | BS.length sig <= tagLen = GotValid False
  | otherwise =
      let (dat, tag) = BS.splitAt (BS.length sig - tagLen) sig
      in if tag == toyRecTag tagLen dat then GotBytes dat else GotValid False
runVerifyRecoverEffect fx =
  GotCryptoError (CryptoFailed ("unexpected effect: " ++ show fx))

signRecoverArgs :: InitArgs
signRecoverArgs = InitArgs OpSignRecover recMech BS.empty
  (Just aesKey { kpPermits = [OpSignRecover] })
  Nothing (Just (RecoverSpec 64 32))

verifyRecoverArgs :: InitArgs
verifyRecoverArgs = InitArgs OpVerifyRecover recMech BS.empty
  (Just aesKey { kpPermits = [OpVerifyRecover] })
  Nothing (Just (RecoverSpec 64 32))

caseSignRoundtrip :: IO ()
caseSignRoundtrip = do
  let (ops0, i0) = initOperation signEnv emptySessionOps testSession signArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  -- HMAC multipart streams: the first update starts the backend
  -- context, the second feeds it, and the final consumes it.
  let (ops1, _, u1) = planSignUpdate ops0 testSession "hello, "
  assertEqual "sign update ok" CKR_OK (soCode u1)
  case soEffects u1 of
    [FxHmacStart mech _ _ part] -> do
      assertEqual "start mechanism" hmacMech mech
      assertEqual "start part" "hello, " part
    other -> assertFailure ("expected one HMAC start, got " ++ show other)
  let (live1, f1) = finishHmacUpdate F_SignUpdate ops1 SlotSign "sign"
        (GotResource streamRid) (IntentBuffer 0)
  assertEqual "start recorded" CKR_OK (soCode f1)
  let (ops2, _, u2) = planSignUpdate live1 testSession "world"
  assertEqual "sign update 2 ok" CKR_OK (soCode u2)
  assertEqual "update 2 feeds the stream"
    [FxHmacFeed streamRid "world"] (soEffects u2)
  let (_, fu) = finishHmacUpdate F_SignUpdate ops2 SlotSign "sign"
        (GotBytes BS.empty) (IntentBuffer 0)
  assertEqual "feed ok" CKR_OK (soCode fu)
  let (ops3, _, fout) = planSignFinal ops2 testSession "signature"
  sig <- case soEffects fout of
    [FxHmacSign rid] -> do
      assertEqual "final consumes the stream" streamRid rid
      let (ops4, fin) = finishSign F_SignFinal ops3 SlotSign "signature"
            (GotBytes (toyTag "hello, world")) (IntentBuffer 64)
      assertEqual "sign ok" CKR_OK (soCode fin)
      assertEqual "sign frees" [] (activeSlots ops4)
      case stagedBytes fin of
        Just s -> pure s
        Nothing -> assertFailure "expected staged signature"
    other -> assertFailure ("expected one HMAC sign effect, got " ++ show other)
  assertEqual "toy tag width" 8 (BS.length sig)
  -- Verify the multipart message against the staged tag.
  let (ops5, i5) = initOperation signEnv emptySessionOps testSession verifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i5)
  let (ops6, _, v1) = planVerifyUpdate ops5 testSession "hello, "
  assertEqual "verify update ok" CKR_OK (soCode v1)
  case soEffects v1 of
    [FxHmacStart {}] -> pure ()
    other -> assertFailure ("expected one HMAC start, got " ++ show other)
  let (vlive, vf1) = finishHmacUpdate F_VerifyUpdate ops6 SlotVerify "verify"
        (GotResource streamRid) (IntentBuffer 0)
  assertEqual "verify start recorded" CKR_OK (soCode vf1)
  let (ops7, _, v2) = planVerifyUpdate vlive testSession "world"
  assertEqual "verify update 2 ok" CKR_OK (soCode v2)
  assertEqual "verify update 2 feeds the stream"
    [FxHmacFeed streamRid "world"] (soEffects v2)
  let (ops8, _, f2) = planVerifyFinal ops7 testSession "verify" sig
  case soEffects f2 of
    [FxHmacVerify rid wit] -> do
      assertEqual "verify consumes the stream" streamRid rid
      assertEqual "verify witness carried" sig wit
      let (ops9, fin) = finishVerify F_VerifyFinal ops8 SlotVerify "verify"
            (GotValid True) (IntentBuffer 0)
      assertEqual "verify ok" CKR_OK (soCode fin)
      assertEqual "verify frees" [] (activeSlots ops9)
    other -> assertFailure ("expected one HMAC verify effect, got " ++ show other)

-- | A verify that got its signature at init takes the
-- C_VerifySignature* calls, any other the C_Verify* ones. The wrong
-- form changes nothing; a one-shot after an update ends the operation.
-- Runs over DSA-SHA256 (buffered, no raw floor): HMAC streams
-- instead of accumulating.
caseVerifyForms :: IO ()
caseVerifyForms = do
  let (classic, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSha256VerifyArgs
      given = case lookupSingle classic SlotVerify of
        Just active -> insertOp
          (setCommon active (setSignature "tag" (commonOf active))) classic
        Nothing -> classic
      kept label ops (ops', _, out) = do
        assertEqual (label ++ " code") CKR_OPERATION_NOT_INITIALIZED (soCode out)
        assertEqual (label ++ " keeps the operation") ops ops'
      ended label code (ops', _, out) = do
        assertEqual (label ++ " code") code (soCode out)
        assertEqual (label ++ " ends the operation") [] (activeSlots ops')
      verifies input sig (_, _, out) = case soEffects out of
        [FxVerify _ _ _ input' sig'] ->
          assertEqual "effect" (input, sig) (input', sig')
        other -> assertFailure ("expected one verify effect, got " ++ show other)
  assertEqual "init" CKR_OK (ioCode i0)
  kept "C_Verify" given (planVerifyOneShot given testSession "" "data" "tag")
  kept "C_VerifyUpdate" given (planVerifyUpdate given testSession "data")
  kept "C_VerifyFinal" given (planVerifyFinal given testSession "" "tag")
  kept "C_VerifySignature" classic (planVerifySignature classic testSession "data")
  kept "C_VerifySignatureUpdate" classic
    (planVerifySignatureUpdate classic testSession "data")
  kept "C_VerifySignatureFinal" classic (planVerifySignatureFinal classic testSession)
  verifies "data" "tag" (planVerifySignature given testSession "data")
  let (part, _, _) = planVerifySignatureUpdate given testSession "da"
      (parts, _, _) = planVerifySignatureUpdate part testSession "ta"
  verifies "data" "tag" (planVerifySignatureFinal parts testSession)
  ended "C_VerifySignature after an update" CKR_OPERATION_NOT_INITIALIZED
    (planVerifySignature part testSession "ta")
  let (classicPart, _, _) = planVerifyUpdate classic testSession "da"
  ended "C_Verify after an update" CKR_OPERATION_ACTIVE
    (planVerifyOneShot classicPart testSession "" "ta" "tag")
  let empty = case lookupSingle classic SlotVerify of
        Just active -> insertOp
          (setCommon active (setSignature "" (commonOf active))) classic
        Nothing -> classic
  ended "empty signature" CKR_SIGNATURE_LEN_RANGE
    (planVerifySignature empty testSession "data")

-- | No live backend context on the slot: buffered operations
-- never allocate one (neither a digest stream nor an HMAC
-- context).
assertNoStream :: SessionOps -> SlotKind -> IO ()
assertNoStream ops kind = case lookupSingle ops kind of
  Just active ->
    assertEqual "no stream allocated" Nothing (liveResourceOf (commonOf active))
  Nothing -> assertFailure "slot missing"

-- | Guard: non-HMAC sign stays buffered - updates plan no effects,
-- accumulate in the buffer, and allocate no stream. (Verdict: the
-- backend signs/verifies one-shot only, except HMAC which streams;
-- see the walkthrough.)
caseSignStaysBuffered :: IO ()
caseSignStaysBuffered = do
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSha256SignArgs
  assertEqual "sign init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planSignUpdate ops0 testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode u1)
  assertEqual "update 1 plans no crypto" [] (soEffects u1)
  assertEqual "update 1 buffered" (Just 7) (bufferedLength ops1 SlotSign)
  assertNoStream ops1 SlotSign
  let (ops2, _, u2) = planSignUpdate ops1 testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode u2)
  assertEqual "update 2 plans no crypto" [] (soEffects u2)
  assertEqual "update 2 buffered" (Just 12) (bufferedLength ops2 SlotSign)
  assertNoStream ops2 SlotSign

-- | Guard: non-HMAC verify stays buffered - updates plan no
-- effects, accumulate in the buffer, and allocate no stream.
-- (Verdict: the backend signs/verifies one-shot only, except HMAC
-- which streams; see the walkthrough.)
caseVerifyStaysBuffered :: IO ()
caseVerifyStaysBuffered = do
  let (ops0, i0) = initOperation dsaSignEnv emptySessionOps testSession dsaSha256VerifyArgs
  assertEqual "verify init ok" CKR_OK (ioCode i0)
  let (ops1, _, u1) = planVerifyUpdate ops0 testSession "hello, "
  assertEqual "update 1 ok" CKR_OK (soCode u1)
  assertEqual "update 1 plans no crypto" [] (soEffects u1)
  assertEqual "update 1 buffered" (Just 7) (bufferedLength ops1 SlotVerify)
  assertNoStream ops1 SlotVerify
  let (ops2, _, u2) = planVerifyUpdate ops1 testSession "world"
  assertEqual "update 2 ok" CKR_OK (soCode u2)
  assertEqual "update 2 plans no crypto" [] (soEffects u2)
  assertEqual "update 2 buffered" (Just 12) (bufferedLength ops2 SlotVerify)
  assertNoStream ops2 SlotVerify

caseVerifyMismatch :: IO ()
caseVerifyMismatch = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession verifyArgs
  let (ops1, _, o1) = planVerifyOneShot ops0 testSession "verify" "data" "wrong!!"
  assertEqual "verify plans" 1 (length (soEffects o1))
  let (ops2, fin) = finishVerify F_Verify ops1 SlotVerify "verify"
        (GotValid False) (IntentBuffer 0)
  assertEqual "mismatch code" CKR_SIGNATURE_INVALID (soCode fin)
  assertEqual "mismatch frees" [] (activeSlots ops2)

caseVerifyEmpty :: IO ()
caseVerifyEmpty = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession verifyArgs
  let (ops1, _, o1) = planVerifyOneShot ops0 testSession "verify" "data" BS.empty
  assertEqual "empty sig has a wrong length" CKR_SIGNATURE_LEN_RANGE (soCode o1)
  assertEqual "empty sig plans nothing" [] (soEffects o1)
  assertEqual "empty sig frees" [] (activeSlots ops1)

caseVerifyOneShotAfterUpdate :: IO ()
caseVerifyOneShotAfterUpdate = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession verifyArgs
  let (ops1, _, _) = planVerifyUpdate ops0 testSession "part"
  let (live, _) = finishHmacUpdate F_VerifyUpdate ops1 SlotVerify "verify"
        (GotResource streamRid) (IntentBuffer 0)
  let (ops2, _, one) =
        planVerifyOneShot live testSession "verify" "whole" "sig-witness"
  assertEqual "one-shot after update" CKR_OPERATION_ACTIVE (soCode one)
  assertEqual "rejected one-shot terminates" [] (activeSlots ops2)
  assertEqual "rejected one-shot releases the stream"
    [ReleaseEngineResource streamRid] (soReleases one)

caseSignOneShotAfterUpdate :: IO ()
caseSignOneShotAfterUpdate = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession signArgs
  let (ops1, _, _) = planSignUpdate ops0 testSession "part"
  let (live, _) = finishHmacUpdate F_SignUpdate ops1 SlotSign "sign"
        (GotResource streamRid) (IntentBuffer 0)
  let (ops2, _, one) = planSignOneShot live testSession "signature" "whole"
  assertEqual "one-shot after update" CKR_OPERATION_ACTIVE (soCode one)
  assertEqual "rejected one-shot terminates" [] (activeSlots ops2)
  assertEqual "rejected one-shot releases the stream"
    [ReleaseEngineResource streamRid] (soReleases one)

caseSignShortFail :: IO ()
caseSignShortFail = do
  let (ops0, _) = initOperation signEnv emptySessionOps testSession signArgs
  let (ops1, _, o1) = planSignOneShot ops0 testSession "signature" "message"
  res <- case soEffects o1 of
    [fx@(FxSign {})] -> pure (runSignEffect fx)
    other -> assertFailure ("expected one sign effect, got " ++ show other)
  let (ops2, short) = finishSign F_Sign ops1 SlotSign "signature" res (IntentBuffer 2)
  assertEqual "short buffer" CKR_BUFFER_TOO_SMALL (soCode short)
  assertEqual "short keeps" [SlotSign] (activeSlots ops2)
  let (ops3, retry) = retryStaged ops2 SlotSign (IntentBuffer 64)
  assertEqual "retry ok" CKR_OK (soCode retry)
  assertEqual "retry frees" [] (activeSlots ops3)
  let (ops4, _) = initOperation signEnv emptySessionOps testSession signArgs
  let (ops5, _, o2) = planSignOneShot ops4 testSession "signature" "message"
  assertEqual "plans" 1 (length (soEffects o2))
  let (ops6, failed) = finishSign F_Sign ops5 SlotSign "signature"
        (GotCryptoError (CryptoFailed "boom")) (IntentBuffer 64)
  assertEqual "failure code" CKR_GENERAL_ERROR (soCode failed)
  assertEqual "failure frees" [] (activeSlots ops6)

caseRecoverRoundtrip :: IO ()
caseRecoverRoundtrip = do
  let msg = "recover me"
  let (ops0, i0) = initOperation recEnv emptySessionOps testSession signRecoverArgs
  assertEqual "sign-recover init ok" CKR_OK (ioCode i0)
  let (ops1, _, o1) = planSignRecoverOneShot ops0 testSession "block" msg
  block <- case soEffects o1 of
    [fx@(FxSignRecover _ _ _ input tagLen)] -> do
      assertEqual "effect input" msg input
      assertEqual "effect tag width" 32 tagLen
      let (ops2, fin) = finishSignRecover F_SignRecover ops1 SlotSign "block"
            (runSignRecoverEffect fx) (IntentBuffer 128)
      assertEqual "sign-recover ok" CKR_OK (soCode fin)
      assertEqual "sign-recover frees" [] (activeSlots ops2)
      case stagedBytes fin of
        Just b -> pure b
        Nothing -> assertFailure "expected staged block"
    other -> assertFailure ("expected one recover effect, got " ++ show other)
  assertEqual "block is data||tag" (BS.length msg + 32) (BS.length block)
  let (ops3, i3) = initOperation recEnv emptySessionOps testSession verifyRecoverArgs
  assertEqual "verify-recover init ok" CKR_OK (ioCode i3)
  let (ops4, _, o2) = planVerifyRecoverOneShot ops3 testSession "data" block
  case soEffects o2 of
    [fx@(FxVerifyRecover _ _ _ sig tagLen)] -> do
      assertEqual "effect sig" block sig
      assertEqual "effect tag width" 32 tagLen
      let (ops5, fin) = finishVerifyRecover F_VerifyRecover ops4 SlotVerify "data"
            (runVerifyRecoverEffect fx) (IntentBuffer 128)
      assertEqual "verify-recover ok" CKR_OK (soCode fin)
      assertEqual "data recovered" (Just msg) (stagedBytes fin)
      assertEqual "verify-recover frees" [] (activeSlots ops5)
    other -> assertFailure ("expected one recover effect, got " ++ show other)

caseRecoverOversize :: IO ()
caseRecoverOversize = do
  -- 33 data bytes plus the 32-byte tag exceed the 64-byte capacity.
  let (ops0, _) = initOperation recEnv emptySessionOps testSession signRecoverArgs
  let (ops1, _, o1) = planSignRecoverOneShot ops0 testSession "block"
        (BS.replicate 33 0x41)
  assertEqual "oversize code" CKR_DATA_LEN_RANGE (soCode o1)
  assertEqual "oversize plans nothing" [] (soEffects o1)
  assertEqual "oversize frees" [] (activeSlots ops1)

-- | Section 5.15.6: a recovery block invalid purely by length
-- reports 'CKR_SIGNATURE_LEN_RANGE' on every row (generic
-- data||tag rows share the over-capacity arm with the RSA pair).
caseRecoverOverCapacity :: IO ()
caseRecoverOverCapacity = do
  -- 65 bytes exceed the 64-byte capacity (non-RSA row).
  let (ops0, _) = initOperation recEnv emptySessionOps testSession verifyRecoverArgs
  let (ops1, _, o1) = planVerifyRecoverOneShot ops0 testSession "data"
        (BS.replicate 65 0x41)
  assertEqual "over-capacity code" CKR_SIGNATURE_LEN_RANGE (soCode o1)
  assertEqual "over-capacity plans nothing" [] (soEffects o1)
  assertEqual "over-capacity frees" [] (activeSlots ops1)

caseRecoverTampered :: IO ()
caseRecoverTampered = do
  let (ops0, _) = initOperation recEnv emptySessionOps testSession verifyRecoverArgs
  let block = "some-data" <> BS.replicate 32 0xFF
  let (ops1, _, o1) = planVerifyRecoverOneShot ops0 testSession "data" block
  assertEqual "tampered plans" 1 (length (soEffects o1))
  let (ops2, fin) = finishVerifyRecover F_VerifyRecover ops1 SlotVerify "data"
        (GotValid False) (IntentBuffer 128)
  assertEqual "tampered code" CKR_SIGNATURE_INVALID (soCode fin)
  assertEqual "tampered frees" [] (activeSlots ops2)
  -- A block shorter than the tag alone is invalid without an effect.
  let (ops3, _) = initOperation recEnv emptySessionOps testSession verifyRecoverArgs
  let (ops4, _, o2) = planVerifyRecoverOneShot ops3 testSession "data" "tiny"
  assertEqual "tiny block has a wrong length" CKR_SIGNATURE_LEN_RANGE (soCode o2)
  assertEqual "tiny plans nothing" [] (soEffects o2)
  assertEqual "tiny frees" [] (activeSlots ops4)

caseRecoverNoMultipart :: IO ()
caseRecoverNoMultipart = do
  let (ops0, _) = initOperation recEnv emptySessionOps testSession signRecoverArgs
  let (_, _, u1) = planSignUpdate ops0 testSession "part"
  assertEqual "recover takes no updates" CKR_OPERATION_NOT_INITIALIZED (soCode u1)
  let (_, _, fout) = planSignFinal ops0 testSession "signature"
  assertEqual "recover takes no final" CKR_OPERATION_NOT_INITIALIZED (soCode fout)
  let (_, _, o1) = planSignOneShot ops0 testSession "signature" "data"
  assertEqual "plain one-shot refused on recover" CKR_OPERATION_NOT_INITIALIZED (soCode o1)
  -- And the mirror: recover one-shot on a plain sign slot.
  let (ops1, _) = initOperation signEnv emptySessionOps testSession signArgs
  let (_, _, o2) = planSignRecoverOneShot ops1 testSession "block" "data"
  assertEqual "recover refused on plain slot" CKR_OPERATION_NOT_INITIALIZED (soCode o2)

-- ---------------------------------------------------------------------------
-- Part D: dual operations
-- ---------------------------------------------------------------------------
