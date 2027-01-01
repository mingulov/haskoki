{- | Driver DH dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Dh
  ( dhKdfFor
  , dhParamsFor
  , isDhMech
  , runDh
  ) where
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Maybe (isJust)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DhSpec (..)
  , DigestAlg
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (agreedBytes, digestOfStem)
import Haskoki.Operation.Effect (CryptoResult)
import Haskoki.Recipe.Dh
  ( decodeDhParams
  , dhKdf
  , dhParamsValid
  , dhRecipeFor
  )
import Haskoki.Recipe.Ecdh (KdfLayout)
import Haskoki.Registry (MechanismId (..))


-- | DH agreement parameters for one covered (mechanism, params)
-- pair: the backend spec plus the peer public value. 'Nothing'
-- means uncovered (non-DH mechanism) or malformed parameters.
dhParamsFor :: MechanismId -> ByteString -> Maybe (DhSpec, ByteString)
dhParamsFor mech params = do
  r <- dhRecipeFor mech
  guard (dhParamsValid r params)
  (_, peer, _) <- decodeDhParams params
  pure (DhPlain, peer)

-- | The X9.42 function and its other info; 'Nothing' under the null KDF.
dhKdfFor :: ByteString -> Maybe ((KdfLayout, DigestAlg), ByteString)
dhKdfFor params = do
  (kdf, _, other) <- decodeDhParams params
  fn <- dhKdf kdf other >>= traverse digestOfStem
  pure (fn, other)

-- | A DH mechanism regardless of parameter validity (drives the
-- parameter-refusal branch: malformed DH params are
-- 'CryptoFailed', never 'CryptoUnsupported').
isDhMech :: MechanismId -> Bool
isDhMech mech = isJust (dhRecipeFor mech)

-- | Classic DH agreement: the backend proves the full secret, and
-- 'agreedBytes' makes the output of it.
runDh
  :: CryptoBackend b
  => BackendEnv b -> DhSpec -> Maybe ((KdfLayout, DigestAlg), ByteString) -> KeyMaterial
  -> ByteString -> Int -> IO CryptoResult
runDh env spec mKdf key peer = agreedBytes env mKdf (dhDerive env spec key (KeyDer peer))
