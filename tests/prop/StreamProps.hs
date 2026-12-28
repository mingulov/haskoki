{- | Streaming laws: digest init-feed*-final equals the one-shot
over random chunkings on both backends, and illegal backend orders
(feed/final without init, double final) reject with the pinned
resource-gone failure. HMAC streams under the same laws, with the
stream starting lazily at the first update.
-}
{-# LANGUAGE OverloadedStrings #-}
module StreamProps (spec) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Gen (chunking, lcgBytes, maxChunks)
import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.Engine.Synthetic (Synthetic)
import Haskoki.Operation
  ( CryptoEffect (..)
  , CryptoError (..)
  , CryptoResult (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Types (EngineResourceId (..), ObjectId (..))

sha256Mech :: MechanismId
sha256Mech = MechanismId 0x250

hmacMech :: MechanismId
hmacMech = MechanismId 0x251

-- | Digests bind no key.
noKeys :: ObjectId -> Maybe a
noKeys _ = Nothing

-- | HMAC binds a raw key: the resolver answers it for any handle.
hmacKeys :: ByteString -> ObjectId -> Maybe KeyMaterial
hmacKeys kb _ = Just (KeyBytes kb)

openSynth :: IO (BackendEnv Synthetic)
openSynth = do
  res <- openBackend "0" :: IO (EngineResult (BackendEnv Synthetic))
  case res of
    EngineOk env -> pure env
    EngineFail err -> assertFailure ("synth open: " ++ show err) >> undefined

openOssl :: IO (BackendEnv OpenSSL4)
openOssl = do
  res <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case res of
    EngineOk env -> pure env
    EngineFail err -> assertFailure ("ossl4 open: " ++ show err) >> undefined

withBackends :: (BackendEnv Synthetic -> BackendEnv OpenSSL4 -> IO ()) -> IO ()
withBackends action = do
  synth <- openSynth
  ossl <- openOssl
  action synth ossl
  closeBackend synth
  closeBackend ossl

spec :: Int -> TestTree
spec count =
  testGroup
    "streaming laws"
    [ testCase "streamed equals one-shot" (caseStreamed count)
    , testCase "feed/final without init reject" caseUnknown
    , testCase "double final rejects" caseDoubleFinal
    , testCase "driver consume without init rejects" caseConsumeGhost
    , testCase "HMAC streamed equals one-shot" (caseHmacStreamed count)
    , testCase "HMAC feed/final/verify without init reject" caseHmacUnknown
    , testCase "HMAC double final rejects" caseHmacDoubleFinal
    , testCase "HMAC streamed verify decides" caseHmacVerify
    ]

expectBytes :: String -> CryptoResult -> IO ByteString
expectBytes label res = case res of
  GotBytes b -> pure b
  other -> assertFailure (label ++ ": wanted bytes, got " ++ show other) >> undefined

expectResource :: String -> CryptoResult -> IO EngineResourceId
expectResource label res = case res of
  GotResource rid -> pure rid
  other -> assertFailure (label ++ ": wanted resource, got " ++ show other) >> undefined

-- | Feed answers keep their unit shape through the driver
-- helpers (no longer collapsing to empty bytes at 'toUnit').
expectUnit :: String -> CryptoResult -> IO ()
expectUnit label res = case res of
  GotUnit -> pure ()
  other -> assertFailure (label ++ ": wanted unit, got " ++ show other) >> undefined

-- | Stream one input through init-feed*-consume; the bytes must equal
-- the one-shot over the same input.
streamEqualsOneShot
  :: CryptoBackend b => BackendEnv b -> ByteString -> [ByteString] -> IO ()
streamEqualsOneShot be input chunks = do
  one <- runEffect be noKeys (FxDigest sha256Mech input) >>= expectBytes "one-shot"
  rid <- runEffect be noKeys (FxDigestInit sha256Mech) >>= expectResource "init"
  mapM_ (feed rid) chunks
  multi <- runEffect be noKeys (FxDigestConsume rid) >>= expectBytes "consume"
  assertEqual "streamed == one-shot" one multi
  where
    feed :: EngineResourceId -> ByteString -> IO ()
    feed rid part = do
      _ <- runEffect be noKeys (FxDigestFeed rid part) >>= expectUnit "feed"
      pure ()

-- | Generated inputs (sizes 0..128 cycling) plus explicit empty and
-- single-byte edges, each over every chunk count 1..maxChunks.
caseStreamed :: Int -> IO ()
caseStreamed count = withBackends $ \synth ossl ->
  mapM_ (checkInput synth ossl) (edgeInputs ++ genInputs)
  where
    genInputs :: [(Word64, ByteString)]
    genInputs =
      [ (s, lcgBytes s (fromIntegral (s `mod` 129)))
      | s <- [1 .. fromIntegral count]
      ]
    edgeInputs :: [(Word64, ByteString)]
    edgeInputs = [(100001, BS.empty), (100002, BS.singleton 0x00)]
    checkInput
      :: BackendEnv Synthetic -> BackendEnv OpenSSL4 -> (Word64, ByteString) -> IO ()
    checkInput synth ossl (seed, input) =
      mapM_ (checkCount synth ossl seed input) [1 .. maxChunks]
    checkCount
      :: BackendEnv Synthetic
      -> BackendEnv OpenSSL4
      -> Word64
      -> ByteString
      -> Int
      -> IO ()
    checkCount synth ossl seed input j = do
      let chunks = chunking seed j input
      streamEqualsOneShot synth input chunks
      streamEqualsOneShot ossl input chunks

ghostRid :: EngineResourceId
ghostRid = EngineResourceId 9999

assertGone :: Show a => String -> EngineResult a -> IO ()
assertGone op res = case res of
  EngineFail (BackendResourceGone gotOp gotRid) -> do
    assertEqual "gone op" op gotOp
    assertEqual "gone rid" ghostRid gotRid
  other -> assertFailure (op ++ ": wanted ResourceGone, got " ++ show other)

-- | Feed/final on a never-allocated stream reject on both backends.
caseUnknown :: IO ()
caseUnknown = withBackends $ \synth ossl -> do
  digestUpdate synth ghostRid "x" >>= assertGone "digestUpdate"
  digestFinal synth ghostRid >>= assertGone "digestFinal"
  digestUpdate ossl ghostRid "x" >>= assertGone "digestUpdate"
  digestFinal ossl ghostRid >>= assertGone "digestFinal"

-- | A second final on a consumed stream rejects on both backends.
caseDoubleFinal :: IO ()
caseDoubleFinal = withBackends $ \synth ossl -> do
  checkBackend synth
  checkBackend ossl
  where
    checkBackend :: CryptoBackend b => BackendEnv b -> IO ()
    checkBackend be = do
      rid <- digestInit be D_SHA256 >>= expectInit
      _ <- digestFinal be rid >>= expectFinal
      digestFinal be rid >>= assertGoneFinal rid
    expectInit :: EngineResult EngineResourceId -> IO EngineResourceId
    expectInit res = case res of
      EngineOk rid -> pure rid
      other -> assertFailure ("init: " ++ show other) >> undefined
    expectFinal :: EngineResult ByteString -> IO ByteString
    expectFinal res = case res of
      EngineOk b -> pure b
      other -> assertFailure ("final: " ++ show other) >> undefined
    assertGoneFinal :: EngineResourceId -> EngineResult ByteString -> IO ()
    assertGoneFinal rid res = case res of
      EngineFail (BackendResourceGone gotOp gotRid) -> do
        assertEqual "gone op" "digestFinal" gotOp
        assertEqual "gone rid" rid gotRid
      other -> assertFailure ("refinal: wanted ResourceGone, got " ++ show other)

-- | The driver maps a consume without init to the typed
-- resource-gone failure on both backends.
caseConsumeGhost :: IO ()
caseConsumeGhost = withBackends $ \synth ossl -> do
  checkBackend synth
  checkBackend ossl
  where
    checkBackend :: CryptoBackend b => BackendEnv b -> IO ()
    checkBackend be = do
      res <- runEffect be noKeys (FxDigestConsume ghostRid)
      case res of
        GotCryptoError (CryptoResourceGone _ gotRid) ->
          assertEqual "gone rid" ghostRid gotRid
        other -> assertFailure ("consume ghost: wanted CryptoResourceGone, got " ++ show other)

-- ---------------------------------------------------------------------------
-- HMAC streaming laws
-- ---------------------------------------------------------------------------

hmacKey :: ByteString
hmacKey = "streaming-law-key"

hmacSpec :: MacSpec
hmacSpec = MacHMAC D_SHA256 Nothing

-- | Stream one input through start-feed*-sign; the tag must equal
-- the one-shot over the same input. The first chunk rides the
-- start (allocation plus first feed in one effect).
hmacStreamEqualsOneShot
  :: CryptoBackend b => BackendEnv b -> ByteString -> [ByteString] -> IO ()
hmacStreamEqualsOneShot _ _ [] =
  assertFailure "hmacStreamEqualsOneShot: chunkings are never empty"
hmacStreamEqualsOneShot be input (first : rest) = do
  let keys = hmacKeys hmacKey
      key = Just (ObjectId 1)
  one <- runEffect be keys (FxSign hmacMech key BS.empty input)
    >>= expectBytes "one-shot"
  rid <- runEffect be keys (FxHmacStart hmacMech key BS.empty first)
    >>= expectResource "start"
  mapM_ (feed rid) rest
  multi <- runEffect be keys (FxHmacSign rid) >>= expectBytes "sign"
  assertEqual "streamed == one-shot" one multi
  where
    feed :: EngineResourceId -> ByteString -> IO ()
    feed rid part = do
      _ <- runEffect be (hmacKeys hmacKey) (FxHmacFeed rid part)
        >>= expectUnit "feed"
      pure ()

-- | HMAC streamed equals one-shot over the same generated inputs
-- and chunkings as the digest law, on both backends.
caseHmacStreamed :: Int -> IO ()
caseHmacStreamed count = withBackends $ \synth ossl ->
  mapM_ (checkInput synth ossl) (edgeInputs ++ genInputs)
  where
    genInputs :: [(Word64, ByteString)]
    genInputs =
      [ (s, lcgBytes s (fromIntegral (s `mod` 129)))
      | s <- [1 .. fromIntegral count]
      ]
    edgeInputs :: [(Word64, ByteString)]
    edgeInputs = [(100001, BS.empty), (100002, BS.singleton 0x00)]
    checkInput
      :: BackendEnv Synthetic -> BackendEnv OpenSSL4 -> (Word64, ByteString) -> IO ()
    checkInput synth ossl (seed, input) =
      mapM_ (checkCount synth ossl seed input) [1 .. maxChunks]
    checkCount
      :: BackendEnv Synthetic
      -> BackendEnv OpenSSL4
      -> Word64
      -> ByteString
      -> Int
      -> IO ()
    checkCount synth ossl seed input j = do
      let chunks = chunking seed j input
      hmacStreamEqualsOneShot synth input chunks
      hmacStreamEqualsOneShot ossl input chunks

-- | Feed/final/verify on a never-allocated HMAC context reject on
-- both backends.
caseHmacUnknown :: IO ()
caseHmacUnknown = withBackends $ \synth ossl -> do
  hmacUpdate synth ghostRid "x" >>= assertGone "hmacUpdate"
  hmacFinal synth ghostRid >>= assertGone "hmacFinal"
  hmacVerify synth ghostRid "tag" >>= assertGone "hmacVerify"
  hmacUpdate ossl ghostRid "x" >>= assertGone "hmacUpdate"
  hmacFinal ossl ghostRid >>= assertGone "hmacFinal"
  hmacVerify ossl ghostRid "tag" >>= assertGone "hmacVerify"

-- | A second final - or a feed - on a consumed HMAC context
-- rejects on both backends.
caseHmacDoubleFinal :: IO ()
caseHmacDoubleFinal = withBackends $ \synth ossl -> do
  checkBackend synth
  checkBackend ossl
  where
    checkBackend :: CryptoBackend b => BackendEnv b -> IO ()
    checkBackend be = do
      rid <- hmacInit be hmacSpec (KeyBytes hmacKey) >>= expectInit
      _ <- hmacFinal be rid >>= expectFinal
      hmacFinal be rid >>= assertGoneFinal "hmacFinal" rid
      hmacUpdate be rid "x" >>= assertGoneUpdate rid
    expectInit :: EngineResult EngineResourceId -> IO EngineResourceId
    expectInit res = case res of
      EngineOk rid -> pure rid
      other -> assertFailure ("init: " ++ show other) >> undefined
    expectFinal :: EngineResult ByteString -> IO ByteString
    expectFinal res = case res of
      EngineOk b -> pure b
      other -> assertFailure ("final: " ++ show other) >> undefined
    assertGoneFinal :: String -> EngineResourceId -> EngineResult ByteString -> IO ()
    assertGoneFinal op rid res = case res of
      EngineFail (BackendResourceGone gotOp gotRid) -> do
        assertEqual "gone op" op gotOp
        assertEqual "gone rid" rid gotRid
      other -> assertFailure ("refinal: wanted ResourceGone, got " ++ show other)
    assertGoneUpdate :: EngineResourceId -> EngineResult () -> IO ()
    assertGoneUpdate rid res = case res of
      EngineFail (BackendResourceGone gotOp gotRid) -> do
        assertEqual "gone op" "hmacUpdate" gotOp
        assertEqual "gone rid" rid gotRid
      other -> assertFailure ("feed after final: wanted ResourceGone, got " ++ show other)

-- | A streamed verify decides: the one-shot tag verifies, a
-- tampered tag does not, and a wrong-width witness is a length
-- error rather than a verdict.
caseHmacVerify :: IO ()
caseHmacVerify = withBackends $ \synth ossl -> do
  checkBackend synth
  checkBackend ossl
  where
    checkBackend :: CryptoBackend b => BackendEnv b -> IO ()
    checkBackend be = do
      let keys = hmacKeys hmacKey
          key = Just (ObjectId 1)
          input = "verify me in two parts"
      tag <- runEffect be keys (FxSign hmacMech key BS.empty input)
        >>= expectBytes "one-shot"
      let streamVerify witness = do
            rid <- runEffect be keys
              (FxHmacStart hmacMech key BS.empty "verify me ")
              >>= expectResource "start"
            feed rid "in two parts"
            runEffect be keys (FxHmacVerify rid witness)
          feed rid part = do
            _ <- runEffect be keys (FxHmacFeed rid part) >>= expectUnit "feed"
            pure ()
      streamVerify tag >>= expectValid True "tag"
      streamVerify (tamper tag) >>= expectValid False "tampered"
      streamVerify (BS.take 31 tag) >>= expectSigLenRange
    expectValid :: Bool -> String -> CryptoResult -> IO ()
    expectValid want label res = case res of
      GotValid got -> assertEqual ("verify " ++ label) want got
      other -> assertFailure ("verify " ++ label ++ ": wanted verdict, got " ++ show other)
    expectSigLenRange :: CryptoResult -> IO ()
    expectSigLenRange res = case res of
      GotCryptoError (CryptoSigLenRange _) -> pure ()
      other -> assertFailure ("short witness: wanted SigLenRange, got " ++ show other)
    tamper :: ByteString -> ByteString
    tamper bs = case BS.uncons bs of
      Nothing -> BS.singleton 0xFF
      Just (b, rest) -> BS.cons (b + 1) rest
