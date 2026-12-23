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
  ( Sp800Int (..)
  , Sp800LengthOf (..)
  , Sp800Mode (..)
  , Sp800Params (..)
  , Sp800Recipe (..)
  , Sp800Segment (..)
  , decodeSp800Params
  , maxSp800Total
  , sp800Blocks
  , sp800LengthFits
  , sp800CmacPrf
  , sp800ParamsValid
  , sp800RecipeFor
  )
import Haskoki.Registry (MechanismId (..))


-- | The PRF of one expansion.
data Sp800Prf = Sp800Hmac !DigestAlg | Sp800Cmac
  deriving (Eq, Show)

-- | SP 800-108 execution tuple: the mode, the PRF plus
-- its width, the IV, and the PRF input in order.
data Sp800Exec = Sp800Exec
  { seMode :: !Sp800Mode
  , sePrf :: !Sp800Prf
  , seHashLen :: !Int
  , seIv :: !ByteString
  , seInput :: ![Sp800Segment]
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
  pure (Sp800Exec (rsMode r) prf hashLen (spIv p) (spInput p))

-- | An SP 800-108 mechanism (drives the parameter-refusal
-- branches).
isSp800Mech :: MechanismId -> Bool
isSp800Mech mech = case sp800RecipeFor mech of
  Just _ -> True
  Nothing -> False

-- | SP 800-108 effects: the mode expansion over the PRF. Every key
-- starts at a new PRF output (PKCS#11 section 6.42.6), so the result
-- is each key's bytes without the unused rest of its last output. The
-- planner checks the ceiling and the widths; off-range fires only for
-- hand-built effects. A non-bytes key is 'CryptoBadKey'.
runSp800 :: CryptoBackend b => BackendEnv b -> Sp800Exec -> KeyMaterial -> [Int] -> IO CryptoResult
runSp800 env ex key lens = case key of
  KeyBytes kb
    | all (>= 1) lens && sum lens <= maxSp800Total
    , sp800LengthFits (Sp800Params 0 BS.empty (seInput ex)) h (map toInteger lens) -> do
        r <- sp800Expand env ex kb lens
        pure $ case r of
          EngineFail err -> GotCryptoError (toCryptoError err)
          EngineOk out -> GotBytes (perKey lens out)
    | otherwise -> pure (GotCryptoError (CryptoFailed
        "driver: SP800-108 length out of range or widths do not fit"))
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "key derivation needs raw secret bytes"))
  where
    h = seHashLen ex
    perKey [] _ = BS.empty
    perKey (n : ns) out =
      BS.take n out <> perKey ns (BS.drop (h * sp800Blocks h n) out)

-- | All PRF outputs for keys of these lengths (NIST SP 800-108
-- section 5.1\/5.2\/5.3): @K(i) = PRF(KI, input)@, where the input is
-- the caller's list with the iteration variable filled in: the counter
-- @i@, or @K(i-1)@ with @K(0) = IV@ in feedback mode, or
-- @A(i) = PRF(KI, A(i-1))@ in double-pipeline mode, where @A(0)@ is the
-- list without its iteration variable and counter.
sp800Expand :: CryptoBackend b => BackendEnv b -> Sp800Exec -> ByteString -> [Int] -> IO (EngineResult ByteString)
sp800Expand env ex kb lens = case seMode ex of
  Sp800DoublePipeline -> go 1 (foldMap (segment 0 BS.empty) (filter fixedPart (seInput ex))) []
  _ -> go 1 (seIv ex) []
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
    blocks = sum (map (sp800Blocks h) lens)
    fixedPart seg = case seg of
      Sp800Iteration _ -> False
      Sp800Count _ -> False
      _ -> True
    segment i running seg = case seg of
      Sp800Iteration (Just f) -> encodeInt f i
      Sp800Iteration Nothing -> running
      Sp800Count f -> encodeInt f i
      Sp800Length Sp800Keys f -> encodeInt f (sum lens * 8)
      Sp800Length Sp800Segments f -> encodeInt f (blocks * h * 8)
      Sp800Bytes b -> b
    encodeInt f v =
      let le = [fromIntegral ((v `div` 256 ^ i) `mod` 256) | i <- [0 .. siBits f `div` 8 - 1]]
      in BS.pack (if siLittleEndian f then le else reverse le)
    go i running acc
      | i > blocks = pure (EngineOk (BS.concat (reverse acc)))
      | otherwise = do
          stepped <- if seMode ex == Sp800DoublePipeline
            then prf running else pure (EngineOk running)
          case stepped of
            EngineFail err -> pure (EngineFail err)
            EngineOk v -> do
              out <- prf (foldMap (segment i v) (seInput ex))
              case out of
                EngineFail err -> pure (EngineFail err)
                EngineOk blk -> go (i + 1)
                  (if seMode ex == Sp800DoublePipeline then v else blk) (blk : acc)
