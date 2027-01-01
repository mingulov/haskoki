-- | Whether an engine still holds a digest or HMAC context. An empty part
-- changes no context, so these checks can run at any point.
module NativeContexts (assertDigestLive, assertDigestGone) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit (Assertion, assertEqual)

import Haskoki.Engine.Backend (BackendEnv, BackendError (..), CryptoBackend (..), EngineResult (..))
import Haskoki.Types (EngineResourceId)

assertDigestLive, assertDigestGone
  :: CryptoBackend b => String -> BackendEnv b -> EngineResourceId -> Assertion
assertDigestLive label be rid =
  digestUpdate be rid BS.empty >>= assertEqual label (EngineOk ())
assertDigestGone label be rid = do
  answer <- digestUpdate be rid BS.empty
  assertEqual label True $ case answer of
    EngineFail (BackendResourceGone _ gone) -> gone == rid
    _ -> False
