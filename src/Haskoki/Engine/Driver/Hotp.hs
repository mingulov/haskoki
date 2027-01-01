{- | Driver HOTP dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Hotp
  ( hotpParamsFor
  , isHotpMech
  , hotpFor
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Maybe (isJust)
import Data.Word (Word64)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Common (Tagger)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.Otp
  ( decodeHotpParams
  , encodeHotpCounter
  , hotpRecipeFor
  , hotpTruncate
  )
import Haskoki.Registry (MechanismId (..))


-- | HOTP dispatch: a covered mechanism with valid @hotp-params\/1@
-- parameters to (counter, digits) (pinned against
-- 'Haskoki.Recipe.Otp' by RecipeOtpSpec). 'Nothing' means uncovered
-- (non-HOTP mechanism) or malformed parameters.
hotpParamsFor :: MechanismId -> ByteString -> Maybe (Word64, Int)
hotpParamsFor mech params = do
  _ <- hotpRecipeFor mech
  decodeHotpParams params

-- | An HOTP mechanism regardless of parameter validity (drives the
-- parameter-refusal branch: malformed HOTP params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isHotpMech :: MechanismId -> Bool
isHotpMech mech = isJust (hotpRecipeFor mech)

-- | HOTP (RFC 4226): HMAC-SHA1 over the counter, cut to ASCII digits. It
-- signs the counter only, so input refuses.
hotpFor :: CryptoBackend b => BackendEnv b -> MechanismId -> ByteString -> Maybe Tagger
hotpFor env mech params
  | isHotpMech mech = Just $ \key input -> case (key, hotpParamsFor mech params) of
      (KeyBytes _, Just (counter, digits))
        | not (BS.null input) -> refuse "HOTP signs the counter only: input must be empty"
        | otherwise -> do
            r <- macSign env (MacHMAC D_SHA1 Nothing) key (encodeHotpCounter counter)
            case r of
              EngineFail err -> pure (Left (toCryptoError err))
              EngineOk mac -> maybe (refuse "HOTP backend MAC too short to truncate")
                (pure . Right) (hotpTruncate mac digits)
      (KeyBytes _, Nothing) -> refuse "HOTP takes hotp-params/1 (counter, 6-8 digits)"
      _ -> pure (Left (CryptoBadKey "driver" "HOTP needs raw symmetric key bytes"))
  | otherwise = Nothing
  where refuse = pure . Left . CryptoFailed . ("driver: " ++)
