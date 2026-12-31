{- | MessageTests Vertical: decrypt, sign and verify verticals.
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageTests.Vertical
  ( caseDecryptVertical
  , caseSignVertical
  , caseVerifyVertical
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Operation
  ( CipherDir (..)
  , CipherSpec (..)
  , CryptoEffect (..)
  , CryptoResult (..)
  , InitArgs (..)
  , InitOutcome (..)
  , MsgFamily (..)
  , MsgInner (..)
  , SlotKind (..)
  , StepOutcome (..)
  , activeSlots
  , emptySessionOps
  , initMessageOperation
  )
import Haskoki.Operation.Message
  ( MsgBegin (..)
  , MsgNext (..)
  , MsgOneShot (..)
  , finishMessage
  , lookupMessage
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
import Haskoki.Types
  ( ReturnCode (..)
  )
import TestSession (testSession)
import MessageTests.Fixtures

runMessageVerifyEffect :: CryptoEffect -> CryptoResult
runMessageVerifyEffect fx = case fx of
  FxMessageVerify _ _ _ input sig -> GotValid (toyTag input == sig)
  _ -> GotValid False

verifyArgs :: InitArgs
verifyArgs = InitArgs OpVerify hmacMech BS.empty (Just signKey) Nothing Nothing

-- ---------------------------------------------------------------------------
-- Part A: two messages, one outer context, outer final
-- ---------------------------------------------------------------------------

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
