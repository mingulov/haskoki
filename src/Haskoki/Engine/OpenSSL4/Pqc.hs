{- | The message of a HashML-DSA or HashSLH-DSA signature: the digest of
the message in its FIPS 204/205 frame, for a native call with the
provider's own encoding off.
-}
module Haskoki.Engine.OpenSSL4.Pqc
  ( prehashSignMessage
  , prehashVerifyMessage
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Foreign.Ptr (Ptr)

import Haskoki.Engine.Backend (BackendError (..), EngineResult (..), prehashDigestAlg, xofFetchName)
import Haskoki.Engine.OpenSSL4.Capabilities (digestFetchName)
import qualified Haskoki.FFI.OpenSSL4.Raw as Raw
import Haskoki.FFI.OpenSSL4.Raw (OsslLibCtx)
import Haskoki.Operation.Prehash (PrehashDigest, encodePrehashOuter, prehashOutLen)

-- | The pre-hash M' for one sign call: hash-specific
-- variants hash the message through the provider; generic rows
-- take caller-hashed input, length-checked against the digest
-- width (the planner refuses first - this is defense in depth
-- for unplanned callers). Runs under the caller's libctx pin.
prehashSignMessage :: Ptr OsslLibCtx -> String -> PrehashDigest -> Bool -> ByteString -> ByteString -> IO (EngineResult ByteString)
prehashSignMessage ctx propq digest prehashed ctxStr msg
  | prehashed && BS.length msg /= prehashOutLen digest =
      pure (EngineFail (BackendBadParam "sign"
        ("pre-hashed input has " ++ show (BS.length msg) ++ " bytes, want "
          ++ show (prehashOutLen digest) ++ " for " ++ show digest)))
  | otherwise = prehashRun ctx propq "sign" digest prehashed ctxStr msg

-- | The pre-hash M' for one verify call: same
-- construction as sign, and the same generic width check: an
-- off-width caller digest is a malformed M' and mismatches
-- ('BackendAuthFailed', never a provider call - the provider
-- accepts any digest width at encoding 0, so an unchecked
-- off-width input could verify). Hash-specific variants hash
-- arbitrary messages, like sign.
prehashVerifyMessage :: Ptr OsslLibCtx -> String -> PrehashDigest -> Bool -> ByteString -> ByteString -> IO (EngineResult ByteString)
prehashVerifyMessage ctx propq digest prehashed ctxStr msg
  | prehashed && BS.length msg /= prehashOutLen digest =
      pure (EngineFail (BackendAuthFailed "verify"))
  | otherwise = prehashRun ctx propq "verify" digest prehashed ctxStr msg

-- | Hash the message, or take the caller's digest, and frame it.
prehashRun :: Ptr OsslLibCtx -> String -> String -> PrehashDigest -> Bool -> ByteString -> ByteString -> IO (EngineResult ByteString)
prehashRun ctx propq op digest prehashed ctxStr msg = either failed framed <$> hashIt
  where
    alg = prehashDigestAlg digest
    hashIt
      | prehashed = pure (Right msg)
      | Just name <- xofFetchName alg = Raw.digestXof ctx name propq msg (prehashOutLen digest)
      | Just name <- digestFetchName alg = Raw.digest ctx name propq Nothing msg
      | otherwise = pure (Left Raw.errBadParam)
    failed code = EngineFail (BackendNative op code "pre-hash digest failed")
    framed = EngineOk . encodePrehashOuter ctxStr digest
