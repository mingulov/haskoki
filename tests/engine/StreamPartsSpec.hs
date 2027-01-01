{- | Stream ciphers in parts: every update gives out as many bytes as
it got, the final gives none, and the parts join to the one-part
result, wherever the message is cut.
-}
{-# LANGUAGE OverloadedStrings #-}
module StreamPartsSpec (spec) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertEqual, assertFailure, testCase)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver (runEffect)
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.Model (SessionState (..), initialOpRevs)
import Haskoki.Operation
  ( CipherDir (..)
  , OpAuth (AuthNone)
  , SessionOps
  , SlotKind (..)
  , StepOutcome (..)
  , emptySessionOps
  , insertOp
  , mkActiveCipher
  , mkSlotCommon
  )
import Haskoki.Operation.Cipher
  ( finishCipher
  , finishCipherUpdate
  , planCipherFinal
  , planCipherUpdate
  )
import Haskoki.Operation.Codec (cipherShapeFor)
import Haskoki.Operation.Effect (CryptoEffect (..), CryptoResult (..))
import Haskoki.Output (OutputPlan (..), TypedWrite (..))
import Haskoki.Recipe.Chacha20 (encodeChachaStreamParams)
import Haskoki.Recipe.Cipher (encodeCtrParams)
import Haskoki.Registry (MechanismId (..), MechanismName, Operation (..))
import Haskoki.Registry.Generated (mustGeneratedId)
import Haskoki.Request (FunctionId (..), OutputIntent (..))
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( Generation (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )

spec :: TestTree
spec = testGroup "stream ciphers in parts"
  [ testCase (label ++ " " ++ show dir) (everySplit mech keyLen params dir)
  | (label, mech, keyLen, params) <- rows
  , dir <- [DirEncrypt, DirDecrypt]
  ]

-- | Every served stream mode that can start at a block. The narrow
-- counter runs from its fifth last value to its last one, so does
-- the ChaCha20 one, and the original over the end of its first word.
rows :: [(String, MechanismName, Int, ByteString)]
rows =
  [ ("AES-CTR 128", "CKM_AES_CTR", 16, encodeCtrParams 128 (BS.replicate 15 0xff <> "\xfb"))
  , ("AES-CTR carry", "CKM_AES_CTR", 32, encodeCtrParams 128 (BS.replicate 14 7 <> "\xff\xfe"))
  , ("AES-CTR 9", "CKM_AES_CTR", 24, encodeCtrParams 9 (BS.replicate 15 0xa5 <> "\xfb"))
  , ("CAMELLIA-CTR", "CKM_CAMELLIA_CTR", 16, encodeCtrParams 64 iv16)
  , ("AES-OFB", "CKM_AES_OFB", 16, iv16)
  , ("AES-CFB128", "CKM_AES_CFB128", 24, iv16)
  , ("AES-CFB8", "CKM_AES_CFB8", 16, iv16)
  , ("AES-CFB1", "CKM_AES_CFB1", 32, iv16)
  , ("DES-OFB64", "CKM_DES_OFB64", 8, BS.take 8 iv16)
  , ("DES-CFB64", "CKM_DES_CFB64", 8, BS.take 8 iv16)
  , ("DES-CFB8", "CKM_DES_CFB8", 8, BS.take 8 iv16)
  , ("ChaCha20", "CKM_CHACHA20", 32, encodeChachaStreamParams 0xfffffffe (BS.replicate 12 0xff))
  , ("ChaCha20 original", "CKM_CHACHA20", 32, encodeChachaStreamParams 0xffffffff (BS.replicate 8 0xff))
  ]
  where
    iv16 = BS.pack [0x20 .. 0x2f]

-- | Two ChaCha20 blocks at least partly, five AES blocks.
message :: ByteString
message = BS.pack [fromIntegral (i * 31 + 7) | i <- [0 .. 69 :: Int]]

everySplit :: MechanismName -> Int -> ByteString -> CipherDir -> IO ()
everySplit name keyLen params dir = withOssl $ \env -> do
  let mech = MechanismId (mustGeneratedId name)
      len = BS.length message
      run = runEffect env (const (Just (KeyBytes (BS.pack (take keyLen [3 ..])))))
  whole <- run (FxCipher dir mech (Just (ObjectId 9)) params message) >>= \case
    GotBytes b -> pure b
    other -> assertFailure ("one part: " ++ show other)
  let check cuts = do
        out <- inParts run mech params dir (pieces cuts message)
        assertEqual ("cut " ++ show cuts) whole out
  mapM_ (\i -> check [i]) [0 .. len]
  mapM_ (\i -> check [i, 1]) [0 .. len - 1]
  check (replicate len 1)

-- | The message in pieces of the given lengths, then the rest.
pieces :: [Int] -> ByteString -> [ByteString]
pieces [] bs = [bs]
pieces (n : ns) bs = let (a, b) = BS.splitAt n bs in a : pieces ns b

inParts
  :: (CryptoEffect -> IO CryptoResult) -> MechanismId -> ByteString
  -> CipherDir -> [ByteString] -> IO ByteString
inParts run mech params dir = go start session BS.empty
  where
    session = SessionState
      { ssId = SessionId 1
      , ssSlot = SlotId 0
      , ssRevision = Revision 1
      , ssGeneration = Generation 1
      , ssReadOnly = False
      , ssLogin = LoginPublic
      , ssOps = emptySessionOps
      , ssOpRevs = initialOpRevs (Revision 1)
      }
    (kind, op, updateFn, finalFn) = case dir of
      DirEncrypt -> (SlotEncrypt, OpEncrypt, F_EncryptUpdate, F_EncryptFinal)
      DirDecrypt -> (SlotDecrypt, OpDecrypt, F_DecryptUpdate, F_DecryptFinal)
    start = case cipherShapeFor mech of
      Just shape -> insertOp
        (mkActiveCipher dir
          (mkSlotCommon mech op (Just (ObjectId 9)) params AuthNone) shape)
        emptySessionOps
      Nothing -> emptySessionOps
    go :: SessionOps -> SessionState -> ByteString -> [ByteString] -> IO ByteString
    go ops st acc (part : rest) = do
      -- Room for exactly the part, as a caller of a stream mode has.
      let room = IntentBuffer (fromIntegral (BS.length part))
          (ops1, st1, planned) = planCipherUpdate ops st kind part (Just room)
      assertEqual "update plans" CKR_OK (soCode planned)
      (ops2, out) <- step planned ops1 $ \o res ->
        finishCipherUpdate updateFn o kind "out" res room
      assertEqual "update length" (BS.length part) (BS.length out)
      go ops2 st1 (acc <> out) rest
    go ops st acc [] = do
      let (ops1, _, planned) = planCipherFinal ops st kind "out"
      assertEqual "final plans" CKR_OK (soCode planned)
      (_, out) <- step planned ops1 $ \o res ->
        finishCipher finalFn o kind "out" res (IntentBuffer 0)
      assertEqual "final gives nothing" BS.empty out
      pure acc
    step planned ops finish = case soEffects planned of
      [] -> pure (ops, BS.empty)
      [fx] -> do
        res <- run fx
        let (ops', fin) = finish ops res
        assertEqual ("step finishes: " ++ show (soReasons fin)) CKR_OK (soCode fin)
        case opWrites <$> soPlan fin of
          Just [TypedWrite _ _ bs] -> pure (ops', bs)
          Just [] -> pure (ops', BS.empty)
          other -> assertFailure ("unexpected output: " ++ show other)
      other -> assertFailure ("expected one effect, got " ++ show other)

withOssl :: (BackendEnv OpenSSL4 -> IO ()) -> IO ()
withOssl action = do
  r <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case r of
    EngineFail err -> assertFailure ("openBackend failed: " ++ show err)
    EngineOk env -> action env >> closeBackend env
