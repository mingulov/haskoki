{- | External-mu driver mapping: the producer row to 'MuExec'.

'muParamsFor' agrees with the recipe ('muRecipeFor',
'muParamsValid'), threading the optional caller TR and the
context through; the handle-leg key resolves separately
through the effect key. 'runMuGen' computes @mu =
SHAKE256(TR | 0x00 | len(ctx) | ctx | M)@ (FIPS 204
algorithms 7\/8; the value the native ML-DSA-MU digest
computes) over one-shot XOF calls, deriving @TR =
SHAKE256(raw-pk, 64)@ from the SPKI on the handle leg.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.MuGen
  ( MuExec (..)
  , muParamsFor
  , isMuGenMech
  , runMuGen
  ) where

import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isJust)

import Haskoki.Der (mldsaPrivateExpanded, mldsaSpkiFields)
import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.MuGen
  ( decodeMuParams
  , muParamsValid
  , muRecipeFor
  , muTrLen
  )
import Haskoki.Registry (MechanismId)

-- | One producer execution: the caller TR ('Nothing' on the
-- handle leg, where the runner derives it from the SPKI) and
-- the context.
data MuExec = MuExec
  { muTR :: !(Maybe ByteString)
  , muCtx :: !ByteString
  } deriving (Eq, Show)

-- | Producer dispatch: the covered (mechanism, params) pair
-- to its execution tuple (pinned by RecipeMuGenSpec).
-- 'Nothing' refuses honestly: foreign id or malformed frame.
muParamsFor :: MechanismId -> ByteString -> Maybe MuExec
muParamsFor mech params = do
  r <- muRecipeFor mech
  guard (muParamsValid r params)
  (_, mTr, ctx) <- decodeMuParams params
  pure (MuExec mTr ctx)

-- | Whether the mechanism id is the producer row (drives the
-- parameter-refusal branch).
isMuGenMech :: MechanismId -> Bool
isMuGenMech = isJust . muRecipeFor

-- | Producer effects over one-shot SHAKE256 XOF calls: the
-- handle leg hashes the SPKI's raw public key to @TR@ first,
-- or reads @TR@ at bytes 64..127 of a private handle's
-- expanded key. An off-width TR or squeeze is 'CryptoFailed';
-- a missing, unresolvable, or malformed key is 'CryptoBadKey'.
runMuGen :: CryptoBackend b => BackendEnv b -> MuExec -> Maybe KeyMaterial -> ByteString -> IO CryptoResult
runMuGen env ex mkey input = case muTR ex of
  Just tr
    | BS.length tr == muTrLen -> finalize tr
    | otherwise -> bad "driver: mu TR is not 64 bytes"
  Nothing -> case mkey of
    Just mat -> case keyDer mat >>= mldsaSpkiFields of
      Just (_, pk) -> do
        r <- digestXof env D_SHAKE256 pk muTrLen
        case r of
          EngineFail err -> pure (GotCryptoError (toCryptoError err))
          EngineOk tr
            | BS.length tr == muTrLen -> finalize tr
            | otherwise -> bad "driver: mu TR squeeze is not 64 bytes"
      Nothing -> case keyDer mat >>= mldsaPrivateExpanded of
        Nothing -> pure (GotCryptoError (CryptoBadKey "driver"
          "mu key is not a well-formed ML-DSA key"))
        Just expanded -> finalize (BS.take muTrLen (BS.drop 64 expanded))
    Nothing -> pure (GotCryptoError (CryptoBadKey "driver"
      "mu binds no key for the handle leg"))
  where
    keyDer (KeyBytes b) = Just b
    keyDer (KeyDer b) = Just b
    keyDer _ = Nothing
    finalize tr = do
      let prefix = tr <> BS.singleton 0
            <> BS.singleton (fromIntegral (BS.length (muCtx ex)))
            <> muCtx ex
      r <- digestXof env D_SHAKE256 (prefix <> input) muTrLen
      pure $ case r of
        EngineFail err -> GotCryptoError (toCryptoError err)
        EngineOk mu
          | BS.length mu == muTrLen -> GotBytes mu
          | otherwise -> badPure "driver: mu squeeze is not 64 bytes"
    bad msg = pure (GotCryptoError (CryptoFailed msg))
    badPure msg = GotCryptoError (CryptoFailed msg)
