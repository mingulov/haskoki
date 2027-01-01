{- | Driver SSL3 derive and MAC dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Ssl3
  ( ssl3ParamsFor
  , isSsl3Mech
  , ssl3MacSpecFor
  , isSsl3MacMech
  , runSsl3
  , ssl3MacFor
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Monad (guard)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (Tagger, deriveUpTo, tagWithKeyBytes)
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Recipe.Hmac (decodeMacGeneral)
import Haskoki.Recipe.Ssl3
  ( Ssl3Kind (..)
  , Ssl3Recipe (ssl3Kind)
  , decodeSsl3KeyMatParams
  , decodeSsl3MasterParams
  , maxSsl3KeyBlock
  , ssl3IsMac
  , ssl3ParamsValid
  , ssl3RecipeFor
  )
import Haskoki.Registry (MechanismId (..))


-- | One decoded SSL3-derive execution: master rows carry the
-- two randoms; the keymat row carries the MAC\/key\/IV byte
-- sizes plus the two randoms.
data Ssl3Exec
  = Ssl3MasterExec !ByteString !ByteString
  | Ssl3KeyMatExec !Int !Int !Int !ByteString !ByteString
  deriving (Eq, Show)

-- | SSL3-derive dispatch: the covered (mechanism, params)
-- pair to its execution tuple (pinned by RecipeSsl3Spec).
-- MAC rows never resolve here (they execute on the sign
-- path).
ssl3ParamsFor :: MechanismId -> ByteString -> Maybe Ssl3Exec
ssl3ParamsFor mech params = do
  r <- ssl3RecipeFor mech
  guard (ssl3ParamsValid r params)
  case ssl3Kind r of
    Ssl3Master -> uncurry Ssl3MasterExec <$> decodeSsl3MasterParams params
    Ssl3MasterDh -> uncurry Ssl3MasterExec <$> decodeSsl3MasterParams params
    Ssl3KeyMat -> do
      (mac, key, iv, cr, sr) <- decodeSsl3KeyMatParams params
      pure (Ssl3KeyMatExec mac key iv cr sr)
    _ -> Nothing

-- | An SSL3-derive mechanism regardless of parameter
-- validity (drives the parameter-refusal branch).
isSsl3Mech :: MechanismId -> Bool
isSsl3Mech = maybe False (not . ssl3IsMac) . ssl3RecipeFor

-- | SSL3-MAC dispatch: covered (mechanism, params) pairs to the
-- digest plus the tag length in bytes (pinned against
-- 'Haskoki.Recipe.Ssl3' by RecipeSsl3Spec). 'Nothing' means
-- uncovered (non-SSL3-MAC mechanism) or malformed parameters.
ssl3MacSpecFor :: MechanismId -> ByteString -> Maybe (DigestAlg, Int)
ssl3MacSpecFor mech params = do
  r <- ssl3RecipeFor mech
  alg <- case ssl3Kind r of
    Ssl3Md5Mac -> Just D_MD5
    Ssl3Sha1Mac -> Just D_SHA1
    _ -> Nothing
  guard (ssl3ParamsValid r params)
  n <- decodeMacGeneral params
  pure (alg, n)

-- | An SSL3-MAC mechanism regardless of parameter validity
-- (drives the parameter-refusal branch).
isSsl3MacMech :: MechanismId -> Bool
isSsl3MacMech = maybe False ssl3IsMac . ssl3RecipeFor

-- | SSL3 derive effects: the RFC 6101 constructions over
-- provider MD5\/SHA-1. Master rows emit the fixed 48-byte
-- section 6.1 secret; the keymat row emits the section 6.2.2 block
-- (pad bytes @A@..@0xFF@: past round 191 the
-- construction is undefined, so over-bound blocks fail
-- typed even when called past the planner).
runSsl3 :: CryptoBackend b => BackendEnv b -> Ssl3Exec -> KeyMaterial -> Int -> IO CryptoResult
runSsl3 env ex key outLen = deriveUpTo maxSsl3KeyBlock key outLen $ \kb -> case ex of
  Ssl3MasterExec cr sr -> ssl3Rounds env kb (cr <> sr) 48
  Ssl3KeyMatExec mac k iv cr sr
    | total < 1 || total > maxSsl3KeyBlock -> pure (EngineFail (CryptoFailed
        "driver: SSL3 key block past the 191-round construction bound"))
    | otherwise -> ssl3Rounds env kb (sr <> cr) total
    where total = 2 * mac + 2 * k + 2 * iv

-- | The rounds of RFC 6101 over the two randoms as one string:
-- @MD5(secret + SHA1(pad + secret + randoms))@, where pad @i@ is the
-- letter @(0x41 + i - 1)@, @i@ times. The master secret (section 6.1) is
-- the first three rounds with the client random first; the key block
-- (section 6.2.2) has the server random first.
ssl3Rounds :: CryptoBackend b => BackendEnv b -> ByteString -> ByteString -> Int -> IO (EngineResult ByteString)
ssl3Rounds env secret randoms total = go 1 []
  where
    go i acc
      | length acc * 16 >= total = pure (EngineOk (BS.take total (BS.concat (reverse acc))))
      | i > 191 = pure (EngineFail (CryptoBadParam "ssl3Rounds"
          "SSL3 key block past the 191-round construction bound"))
      | otherwise = do
          rSha <- digestOneShot env D_SHA1
            (BS.replicate i (65 + fromIntegral i - 1) <> secret <> randoms)
          case rSha of
            EngineFail err -> pure (EngineFail err)
            EngineOk sha -> do
              rMd5 <- digestOneShot env D_MD5 (secret <> sha)
              case rMd5 of
                EngineFail err -> pure (EngineFail err)
                EngineOk d -> go (i + 1) (d : acc)

-- | The SSL3 MAC, cut to the length that the parameters give; 'Nothing'
-- for other mechanisms and parameters.
ssl3MacFor :: CryptoBackend b => BackendEnv b -> MechanismId -> ByteString -> Maybe Tagger
ssl3MacFor env mech params = do
  (alg, n) <- ssl3MacSpecFor mech params
  pure $ tagWithKeyBytes "SSL3 MAC" Just $ \secret _ input ->
    fmap (BS.take n) <$> ssl3Mac env alg secret input

-- | The RFC 6101 MAC core over the resolved digest.
ssl3Mac :: CryptoBackend b => BackendEnv b -> DigestAlg -> ByteString -> ByteString -> IO (EngineResult ByteString)
ssl3Mac env alg secret input = case alg of
  D_MD5 -> macWith 48
  D_SHA1 -> macWith 40
  _ -> pure (EngineFail (CryptoBadParam "ssl3Mac"
    "SSL3 MAC needs MD5 or SHA-1"))
  where
    macWith padLen = do
      let pad1 = BS.replicate padLen 0x36
          pad2 = BS.replicate padLen 0x5c
      rInner <- digestOneShot env alg (secret <> pad1 <> input)
      case rInner of
        EngineFail err -> pure (EngineFail err)
        EngineOk inner -> digestOneShot env alg (secret <> pad2 <> inner)
