{- | The catalog projection, the one-key fixtures and the valid
parameters that the mechanism batteries share.
-}
{-# LANGUAGE OverloadedStrings #-}
module MechanismBattery
  ( MechRow (..)
  , opByLabel
  , packageRoot
  , parseHex
  , fixtureSession
  , fullEnv
  , classicOps
  , paramsFor
  , argsFor
  , assertNoMismatches
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T
import Data.Text (Text)
import Data.Word (Word64)
import System.Directory (doesFileExist, getCurrentDirectory)
import System.Environment (getExecutablePath)
import System.FilePath (takeDirectory, (</>))
import Test.Tasty.HUnit (assertFailure)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , SessionState (..)
  , emptyModel
  , initialOpRevs
  )
import Haskoki.Operation
  ( CipherSpec (..)
  , InitArgs (..)
  , KeyPolicy (..)
  , OpEnv (..)
  , RecoverSpec (..)
  , cipherDirOf
  , emptySessionOps
  , isRsaPkcsCipherMech
  , recoverRoleOf
  , slotOf
  )
import Haskoki.Recipe.Ccm (ccmRecipeFor, encodeCcmParams)
import Haskoki.Recipe.Chacha20
  ( chachaRecipeFor
  , encodeChachaPolyParams
  , encodeChachaStreamParams
  )
import Haskoki.Recipe.Cipher (BlockCipherRecipe (..), cipherRecipeFor, encodeCtrParams, encodeRc2CbcParams)
import Haskoki.Recipe.Eddsa (encodeEddsaParams)
import Haskoki.Operation.Prehash (PrehashDigest (..), prehashCkm)
import Haskoki.Recipe.PqcSign (Hedge (..), encodeSignContext, encodeHashSignContext)
import Haskoki.Recipe.Gcm (encodeGcmParams, gcmRecipeFor)
import Haskoki.Recipe.Hmac (encodeMacGeneral)
import Haskoki.Recipe.Otp (encodeHotpParams)
import Haskoki.Recipe.RsaOaep (encodeOaepParams, rsaOaepRecipeFor)
import Haskoki.Recipe.RsaX509 (rsaX509RecipeFor)
import Haskoki.Recipe.RsaPss
  ( RsaPssRecipe (..)
  , encodePssParams
  , rsaPssRecipeFor
  )
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , behaviorRoutes
  , curatedRegistry
  , mkCapabilities
  , operationName
  )
import Haskoki.Session (SessionLogin (..))
import Haskoki.Types
  ( ExternalHandle (..)
  , Generation (..)
  , ObjectId (..)
  , Revision (..)
  , SessionId (..)
  , SlotId (..)
  )

-- | Every classic operation (the 'slotOf' set): the fixture key
-- permits each, so key binding never decides a battery outcome.
classicOps :: [Operation]
classicOps = [op | op <- [minBound .. maxBound], isJust (slotOf op)]

-- | The key at handle 3 with the given permits.
fixtureKey :: [Operation] -> KeyPolicy
fixtureKey permits = KeyPolicy
  { kpHandle = ExternalHandle 3
  , kpPermits = permits
  , kpAlwaysAuth = False
  }

-- | One allowed row: @mech|id|name|aliases|family|codec|bounds|routes@.
data MechRow = MechRow
  { mrId :: !Word64
  , mrName :: !Text
  , mrCodec :: !Text
  , mrOps :: ![Operation]
  } deriving (Eq, Show)

-- | Operation labels are the canonical 'operationName' spellings.
opByLabel :: Map Text Operation
opByLabel = Map.fromList
  [(operationName op, op) | op <- [minBound .. maxBound]]

-- | The package root, resolved CWD-independently (same funnel-cwd
-- hardening as ErrorInterpSpec: the test binary always lives under
-- the root's dist-newstyle, with a CWD walk-up fallback).
packageRoot :: IO FilePath
packageRoot = do
  exeDir <- takeDirectory <$> getExecutablePath
  fromExe <- ascend exeDir
  case fromExe of
    Just root -> pure root
    Nothing -> do
      fromCwd <- ascend =<< getCurrentDirectory
      case fromCwd of
        Just root -> pure root
        Nothing -> assertFailure
          "mechanism battery: haskoki.cabal not found above executable or CWD"
  where
    ascend dir = do
      here <- doesFileExist (dir </> "haskoki.cabal")
      if here
        then pure (Just dir)
        else let parent = takeDirectory dir
             in if parent == dir
                  then pure Nothing
                  else ascend parent

-- | Parse a @0x%08X@ id cell.
parseHex :: Text -> Maybe Word64
parseHex w = case reads (T.unpack w) :: [(Word, String)] of
  [(n, "")] -> Just (fromIntegral n)
  _ -> Nothing

fixtureSlot :: SlotId
fixtureSlot = SlotId 7

fixtureSession :: SessionState
fixtureSession = SessionState
  { ssId = SessionId 1
  , ssSlot = fixtureSlot
  , ssRevision = Revision 1
  , ssGeneration = Generation 1
  , ssReadOnly = False
  , ssLogin = LoginPublic
  , ssOps = emptySessionOps
  , ssOpRevs = initialOpRevs (Revision 1)
  }

-- | Model holding one public key object bound to handle 3. The
-- object carries no key-policy attributes, so 'policyFromObject'
-- yields 'Nothing' and the caller 'KeyPolicy' permits govern -
-- exactly the OperationSpec seam, with all classic ops permitted.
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
        , osSlot = fixtureSlot
        }
  in emptyModel
    { mObjects = Map.singleton (ObjectId 9) ost
    , mHandles = Handles.singleton (ExternalHandle 3)
        ((ObjectId 9))
    }

-- | Full engine: every behavior-backed pair executable.
fullEnv :: OpEnv
fullEnv = OpEnv
  { oeRegistry = curatedRegistry
  , oeCaps = mkCapabilities (behaviorRoutes curatedRegistry)
  , oeModel = modelWithKey
  }

-- | Valid mechanism parameters for one cataloged (codec, id). 'Left'
-- is a battery mismatch (no constructor for a classic route's
-- codec), never a silent default: unknown codecs fail loudly.
paramsFor :: Text -> MechanismId -> Either String ByteString
paramsFor codec mid = case codec of
  "no-params/1" -> Right BS.empty
  "sig-encoding/1" -> Right BS.empty
  "eddsa-params/1" -> Right (encodeEddsaParams False BS.empty)
  "mldsa-params/1" -> Right (encodeSignContext HedgePreferred BS.empty)
  "mldsa-prehash-params/1" -> Right
    (encodeHashSignContext HedgePreferred BS.empty (prehashCkm PH_SHA256))
  "slhdsa-params/1" -> Right (encodeSignContext HedgePreferred BS.empty)
  "slhdsa-prehash-params/1" -> Right
    (encodeHashSignContext HedgePreferred BS.empty (prehashCkm PH_SHA256))
  "mac-general/1" -> Right (encodeMacGeneral 8)
  "pss-params/1" -> case rsaPssRecipeFor mid of
    Just r ->
      let stem = fromMaybe "SHA256" (rpDigestStem r)
      in Right (encodePssParams stem stem 20)
    Nothing -> Left ("no PSS recipe for " ++ show mid)
  "iv-bytes/1" -> case cipherRecipeFor mid of
    Just r -> Right (BS.replicate (crIvBytes r) 0)
    Nothing -> Left ("no cipher recipe for " ++ show mid)
  "ctr-params/1" -> case cipherRecipeFor mid of
    Just r -> Right (encodeCtrParams 128 (BS.replicate (crIvBytes r) 0))
    Nothing -> Left ("no cipher recipe for " ++ show mid)
  "rc2-params/1" -> case cipherRecipeFor mid of
    Just r -> Right (encodeRc2CbcParams 128 (BS.replicate (crIvBytes r) 0))
    Nothing -> Left ("no cipher recipe for " ++ show mid)
  "optional-wrap-iv/1" -> Right BS.empty
  "oaep-params/1" -> Right (encodeOaepParams "SHA_1" "SHA_1" BS.empty)
  "hotp-params/1" -> Right (encodeHotpParams 0 6)
  "gcm-params/1" -> Right (encodeGcmParams "0123456789ab" "AD" 16)
  "ccm-params/1" -> case ccmRecipeFor mid of
    Just _ -> Right (encodeCcmParams "0123456789ab" "AD" 16 0)
    Nothing -> Left ("no CCM recipe for " ++ show mid)
  "chacha20poly1305-params/1" -> case chachaRecipeFor mid of
    Just _ -> Right (encodeChachaPolyParams "0123456789ab" "AD" 16)
    Nothing -> Left ("no ChaCha recipe for " ++ show mid)
  "chacha20-params/1" -> case chachaRecipeFor mid of
    Just _ -> Right (encodeChachaStreamParams 0 "0123456789ab")
    Nothing -> Left ("no ChaCha recipe for " ++ show mid)
  _ -> Left ("no params constructor for codec "
             ++ T.unpack codec ++ " at " ++ show mid)

-- | Whether an operation takes a key. Mirrors 'Haskoki.Operation'
-- 'opKeyed' (unexported; only digest is unkeyed): any drift fails
-- loudly below as a key-shape mismatch, never silently.
isKeyed :: Operation -> Bool
isKeyed OpDigest = False
isKeyed _ = True

-- | Init arguments for one cataloged route: the fixture key for
-- keyed ops, an unpadded cipher spec on OAEP/X.509/raw-v1.5/AEAD/
-- stream rows (the planner forbids padded specs there) and a
-- padded one elsewhere, and a recover spec on recovery ops.
argsFor :: [Operation] -> Operation -> MechanismId -> ByteString -> InitArgs
argsFor permits op mid params = InitArgs
  { iaOp = op
  , iaMech = mid
  , iaParams = params
  , iaKey = if isKeyed op then Just (fixtureKey permits) else Nothing
  , iaCipher = case cipherDirOf op of
      Nothing -> Nothing
      Just _
        | isJust (rsaOaepRecipeFor mid) -> Just (CipherSpec 16 False)
        | isJust (rsaX509RecipeFor mid) -> Just (CipherSpec 16 False)
        | isRsaPkcsCipherMech mid -> Just (CipherSpec 16 False)
        | isJust (gcmRecipeFor mid) -> Just (CipherSpec 1 False)
        | isJust (ccmRecipeFor mid) -> Just (CipherSpec 1 False)
        | isJust (chachaRecipeFor mid) -> Just (CipherSpec 1 False)
        | otherwise -> Just (CipherSpec 16 True)
  , iaRecover = case recoverRoleOf op of
      Nothing -> Nothing
      Just _ -> Just (RecoverSpec 64 32)
  }

-- | Fail with the full mismatch list (truncated display, exact
-- count): every row is checked, nothing aborts early.
assertNoMismatches :: String -> [String] -> IO ()
assertNoMismatches label mm
  | null mm = pure ()
  | otherwise = assertFailure
      (label ++ ": " ++ show (length mm) ++ " mismatches:\n"
       ++ unlines (take 40 mm))
