{- | Driver HMAC dispatch.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Hmac
  ( hmacSpecFor
  , isHmacMech
  , runHmacStart
  ) where
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Common (digestOfStem)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoResult (..))
import Haskoki.Recipe.Hmac
  ( HmacRecipe (..)
  , decodeMacGeneral
  , hmacParamsValid
  , hmacRecipeFor
  )
import Haskoki.Registry (MechanismId (..), MechanismName)


-- | HMAC dispatch: covered (mechanism, params) pairs to backend
-- specs (pinned against 'Haskoki.Recipe.Hmac' by
-- RecipeHmacSpec, so the table and the recipe can never drift
-- silently). Plain mechanisms give the full tag;
-- GENERAL mechanisms thread the decoded tag length. 'Nothing'
-- means uncovered (non-HMAC mechanism) or malformed parameters.
hmacSpecFor :: MechanismId -> ByteString -> Maybe MacSpec
hmacSpecFor mech params = do
  r <- hmacRecipeFor mech
  alg <- hmacDigest (hrName r)
  guard (hmacParamsValid r params)
  pure (MacHMAC alg (if hrGeneral r then decodeMacGeneral params else Nothing))

-- | An HMAC mechanism regardless of parameter validity (drives the
-- parameter-refusal branch: malformed HMAC params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isHmacMech :: MechanismId -> Bool
isHmacMech mech = isJust (hmacRecipeFor mech)

-- | Run an HMAC stream start: allocate the backend context and feed
-- the first part through it, answering the resource id. A feed
-- failure releases the allocated context before answering, so a
-- failed start leaks nothing.
runHmacStart
  :: CryptoBackend b
  => BackendEnv b -> MacSpec -> KeyMaterial -> ByteString -> IO CryptoResult
runHmacStart env spec key part = do
  r <- hmacInit env spec key
  case r of
    EngineFail err -> pure (GotCryptoError (toCryptoError err))
    EngineOk rid -> do
      u <- hmacUpdate env rid part
      case u of
        EngineOk () -> pure (GotResource rid)
        EngineFail err -> do
          releaseResource env rid
          pure (GotCryptoError (toCryptoError err))

-- | The digest in the name of an HMAC mechanism.
hmacDigest :: MechanismName -> Maybe DigestAlg
hmacDigest name = do
  stem <- T.stripSuffix "_HMAC" (fromMaybe name (T.stripSuffix "_GENERAL" name))
  digestOfStem =<< T.stripPrefix "CKM_" stem
