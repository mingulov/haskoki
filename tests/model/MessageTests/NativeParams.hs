{- | MessageTests NativeParams: params, codecs, frames and RSA.
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageTests.NativeParams
  ( casePrehashMlMessage
  , casePrehashSlhMessage
  , caseFamilyCodecMismatch
  , caseMessageParamsDecode
  , caseNonceWriteback
  , caseTagSplitWriteback
  , caseToyAeadEndToEnd
  , caseMessageInitFrames
  , caseMessageBeginFrames
  , caseMessageOneShotFrames
  , caseMessageNextFrames
  , caseMessageDecodeBounds
  , caseMessageOwnedFrames
  , caseMessageRequestRegions
  , caseRsaPkcsMessage
  , caseSingleRsaMsgParams
  , caseSingleRsaSignMsgParams
  , caseSingleRsaCipherMsgAad
  , casePrehashOneShotNoGrantSpend
  , caseCipherLengthNoGrantSpend
  , caseOaepMsgParamsAccepted
  , caseEmptyMsgParamsKeepInit
  , caseX931MessageInput
  ) where

import Control.Monad (forM_, unless, when)
import qualified Data.ByteString as BS
import Data.Bits (xor)
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Word (Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Array (peekArray, pokeArray)
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Test.Tasty.HUnit
  ( assertBool
  , assertEqual
  , assertFailure
  )

import Haskoki.Model
  ( Model (..)
  , SessionState (..)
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
  , SlotKind (..)
  , StepOutcome (..)
  , activeSlots
  , emptySessionOps
  , initMessageOperation
  , slotAuth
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
import Haskoki.Output
  ( OutputPlan (..)
  )
import Haskoki.Operation.Message
  ( MsgBegin (..)
  , MsgNext (..)
  , MsgOneShot (..)
  , finishMessage
  , planMessageBegin
  , planMessageNext
  , planMessageOneShot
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
  , Pkcs11Version (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import TestSession (testSession)
import MessageTests.Fixtures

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

pkcsEnv :: OpEnv
pkcsEnv = testEnv
  { oeCaps = mkCapabilities
      [ (pkcsMech, OpEncrypt)
      , (pkcsMech, OpDecrypt)
      ]
  }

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
