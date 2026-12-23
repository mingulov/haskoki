{- | Driver SP 800-108 dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Sp800
  ( Sp800Exec (..)
  , Sp800Prf (..)
  , sp800ParamsFor
  , isSp800Mech
  , runSp800
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Monad (guard)

import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CipherSpec (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , digestOutLen
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Cmac (cmacTag)
import Haskoki.Engine.Driver.Common (rsaDigest)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.Kdf (kdfCodeDigest)
import Haskoki.Recipe.Sp800108
  ( Sp800Mode (..)
  , Sp800Params (..)
  , Sp800Recipe (..)
  , decodeSp800Params
  , maxSp800Total
  , sp800CmacPrf
  , sp800ParamsValid
  , sp800RecipeFor
  )
import Haskoki.Registry (MechanismId (..))


-- | The PRF of one expansion.
data Sp800Prf = Sp800Hmac !DigestAlg | Sp800Cmac
  deriving (Eq, Show)

-- | SP 800-108 execution tuple: the mode, the PRF plus
-- its width, the counter and length widths, the IV, and the
-- flattened fixed input.
data Sp800Exec = Sp800Exec
  { seMode :: !Sp800Mode
  , sePrf :: !Sp800Prf
  , seHashLen :: !Int
  , seCounterBits :: !Int
  , seLengthBits :: !Int
  , seIv :: !ByteString
  , seFixed :: !ByteString
  } deriving (Eq, Show)

-- | SP 800-108 dispatch: the covered (mechanism, params) pair to
-- its execution tuple (pinned by RecipeSp800108Spec).
-- 'Nothing' means uncovered (non-SP-800-108 mechanism) or
-- malformed parameters.
sp800ParamsFor :: MechanismId -> ByteString -> Maybe Sp800Exec
sp800ParamsFor mech params = do
  r <- sp800RecipeFor mech
  guard (sp800ParamsValid r params)
  p <- decodeSp800Params params
  (prf, hashLen) <- if spPrf p == sp800CmacPrf
    then Just (Sp800Cmac, 16)
    else do
      stem <- kdfCodeDigest (fromIntegral (spPrf p))
      alg <- rsaDigest stem
      (,) (Sp800Hmac alg) <$> digestOutLen alg
  pure (Sp800Exec (rsMode r) prf hashLen
    (spCounterBits p) (spLengthBits p) (spIv p) (spFixed p))

-- | An SP 800-108 mechanism (drives the parameter-refusal
-- branches).
isSp800Mech :: MechanismId -> Bool
isSp800Mech mech = case sp800RecipeFor mech of
  Just _ -> True
  Nothing -> False

-- | SP 800-108 effects: the mode expansion over the HMAC
-- route, truncated to the planned length (capped by
-- 'maxSp800Total' with the L-fit check - the planner caps
-- honestly, so off-range fires only for hand-built
-- effects). A non-bytes key is 'CryptoBadKey'.
runSp800 :: CryptoBackend b => BackendEnv b -> Sp800Exec -> KeyMaterial -> Int -> IO CryptoResult
runSp800 env ex key outLen = case key of
  KeyBytes kb
    | outLen >= 1 && outLen <= maxSp800Total
    , seLengthBits ex == 0 || toInteger outLen * 8 < 2 ^ seLengthBits ex
    , seMode ex /= Sp800Counter
      || toInteger ((outLen + seHashLen ex - 1) `div` seHashLen ex)
         <= 2 ^ seCounterBits ex - 1 -> do
        r <- sp800Expand env ex kb outLen
        pure $ case r of
          EngineFail err -> GotCryptoError (toCryptoError err)
          EngineOk d -> GotBytes (BS.take outLen d)
    | otherwise -> pure (GotCryptoError (CryptoFailed
        "driver: SP800-108 length out of range or widths do not fit"))
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "key derivation needs raw secret bytes"))

-- | SP 800-108 expansion (NIST SP 800-108 section 5.1\/5.2\/5.3)
-- over the HMAC route: counter @K(i) = PRF(KI, [i]_r ||
-- fixed || [L]_l)@, feedback @K(i) = PRF(KI, K(i-1) ||
-- fixed || [L]_l)@ with @K(0) = IV@, double-pipeline @A(i)
-- = PRF(KI, A(i-1))@, @K(i) = PRF(KI, A(i) || fixed ||
-- [L]_l)@ with @A(0) = fixed || [L]_l@. L is the derived
-- bit-length by construction; counter mode refuses past
-- @2^r - 1@ iterations (never wraps).
sp800Expand :: CryptoBackend b => BackendEnv b -> Sp800Exec -> ByteString -> Int -> IO (EngineResult ByteString)
sp800Expand env ex kb outLen
  | seMode ex == Sp800Counter
  , toInteger n > 2 ^ seCounterBits ex - 1 = pure (EngineFail (BackendBadParam "sp800Expand"
      "iteration count exceeds the counter width"))
  | otherwise = case seMode ex of
      Sp800Counter -> goCounter 1 []
      Sp800Feedback -> goFeedback n (seIv ex) []
      Sp800DoublePipeline -> goPipeline n suffix []
  where
    key = KeyBytes kb
    prf msg = case sePrf ex of
      Sp800Hmac alg -> macSign env (MacHMAC alg Nothing) key msg
      Sp800Cmac -> case lookup (BS.length kb)
          [(16, C_AES128_ECB), (24, C_AES192_ECB), (32, C_AES256_ECB)] of
        Just spec -> cmacTag env spec key msg
        Nothing -> pure (EngineFail (BackendBadKey "sp800Expand"
          "AES-CMAC needs a 16, 24 or 32 byte key"))
    h = seHashLen ex
    n = (outLen + h - 1) `div` h
    suffix = seFixed ex <> encodeW (seLengthBits ex `div` 8) (outLen * 8)
    rBytes = seCounterBits ex `div` 8
    encodeW w v = BS.pack [fromIntegral ((v `div` 256 ^ i) `mod` 256) | i <- [w - 1, w - 2 .. 0]]
    goCounter i acc
      | i > n = pure (EngineOk (BS.take outLen (BS.concat (reverse acc))))
      | otherwise = do
          t <- prf (encodeW rBytes i <> suffix)
          case t of
            EngineFail err -> pure (EngineFail err)
            EngineOk blk -> goCounter (i + 1) (blk : acc)
    goFeedback 0 _ acc = pure (EngineOk (BS.take outLen (BS.concat (reverse acc))))
    goFeedback k prev acc = do
      t <- prf (prev <> suffix)
      case t of
        EngineFail err -> pure (EngineFail err)
        EngineOk blk -> goFeedback (k - 1) blk (blk : acc)
    goPipeline 0 _ acc = pure (EngineOk (BS.take outLen (BS.concat (reverse acc))))
    goPipeline k aPrev acc = do
      aNext <- prf aPrev
      case aNext of
        EngineFail err -> pure (EngineFail err)
        EngineOk a -> do
          p <- prf (a <> suffix)
          case p of
            EngineFail err -> pure (EngineFail err)
            EngineOk blk -> goPipeline (k - 1) a (blk : acc)
