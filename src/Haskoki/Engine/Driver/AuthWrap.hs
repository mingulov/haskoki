{- | Driver authenticated wrap/unwrap (cipher + HMAC composition).
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.AuthWrap
  ( runAuthWrap
  , authWrapLengthsOk
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)

import Haskoki.Bytes (u32be)
import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Cipher (cipherSpecFor)
import Haskoki.Engine.Driver.Result (toBytes, toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Registry (MechanismId (..))


runAuthWrap :: CryptoBackend b => BackendEnv b -> Bool -> MechanismId -> KeyMaterial -> ByteString -> ByteString -> ByteString -> IO CryptoResult
runAuthWrap env isWrap mech key iv aad input = case key of
  KeyBytes kb -> case cipherSpecFor mech (BS.length kb) iv of
    Nothing -> pure (GotCryptoError (CryptoFailed
      "driver: auth-wrap (mechanism, key length, params) rejected by the recipe"))
    Just spec -> do
      macKeyR <- macSign env hmacSpec key authWrapDomain
      case macKeyR of
        EngineFail err -> pure (GotCryptoError (toCryptoError err))
        EngineOk macKey -> run (KeyBytes macKey) spec
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "auth-wrap needs raw symmetric key bytes"))
  where
    run macKey spec
      | isWrap = wrapWith macKey spec
      | badUnwrapLen = pure (GotCryptoError
          (CryptoFailed "driver: authenticated blob length"))
      | otherwise = unwrapWith macKey spec
    badUnwrapLen = BS.length input < 32
      || (BS.length input - 32) `mod` 16 /= 0
    wrapWith macKey spec
      | not (authWrapLengthsOk (BS.length iv) (BS.length aad) (BS.length input)) =
          pure (GotCryptoError (CryptoBadParam "driver"
            "auth-wrap field past the u32 length frame"))
      | otherwise = do
          ctR <- cipherEncrypt env spec key iv input
          case ctR of
            EngineFail err -> pure (GotCryptoError (toCryptoError err))
            EngineOk ct -> do
              tagR <- macSign env hmacSpec macKey (authWrapMacInput iv aad ct)
              pure $ case tagR of
                EngineFail err -> GotCryptoError (toCryptoError err)
                EngineOk tag -> GotBytes (ct <> tag)
    unwrapWith macKey spec
      | not (authWrapLengthsOk (BS.length iv) (BS.length aad) (BS.length input - 32)) =
          pure (GotCryptoError (CryptoBadParam "driver"
            "auth-wrap field past the u32 length frame"))
      | otherwise = do
          let (ct, tag) = BS.splitAt (BS.length input - 32) input
          verR <- macVerify env hmacSpec macKey (authWrapMacInput iv aad ct) tag
          case verR of
            EngineFail (BackendAuthFailed _) ->
              pure (GotCryptoError (CryptoAuthFailed "auth-unwrap"))
            EngineFail err -> pure (GotCryptoError (toCryptoError err))
            EngineOk False ->
              pure (GotCryptoError (CryptoAuthFailed "auth-unwrap"))
            EngineOk True -> toBytes <$> cipherDecrypt env spec key iv ct

-- | The fixed HMAC-SHA-256 spec behind derivation and
-- authenticated wrapping.
hmacSpec :: MacSpec
hmacSpec = MacHMAC D_SHA256 Nothing

-- | Domain separation between the wrapping key's cipher use and its
-- tag use: the tag key is @HMAC(wrapKey, domain)@, never the raw
-- wrapping key.
authWrapDomain :: ByteString
authWrapDomain = "HASKOKI-AUTHWRAP-MAC-V1"

-- | The tag input: @ivLen:u32be iv aadLen:u32be aad ct@. Both
-- lengths ride explicit so the encoding is unambiguous (no split
-- ambiguity between the fields); the ciphertext runs to the end.
-- Wrap and unwrap build this one input, so the tag binds the IV,
-- the associated data, and the ciphertext together: a different
-- valid-length IV fails verification instead of minting garbled
-- key material.
authWrapMacInput :: ByteString -> ByteString -> ByteString -> ByteString
authWrapMacInput iv aad ct =
  u32be (BS.length iv) <> iv <> u32be (BS.length aad) <> aad <> ct

-- | The tag-input length guard: every field length stays below
-- 2^32, the first length the u32 frame cannot represent.
-- 'u32be' reduces mod 2^32, so a length at or past the bound
-- would encode the same boundary as a shorter one (two AADs
-- 2^32 apart framing identically); the C entries cap inputs at
-- 16 MiB, but this internal driver boundary takes decoded
-- lengths with no cap, so both legs check here instead. The
-- wrap leg passes the plaintext length (the ciphertext is not
-- produced yet; the tail carries no length frame, so block
-- padding cannot collide a boundary), the unwrap leg the
-- ciphertext length. Both legs refuse with the bad-param cell
-- ('CryptoBadParam', served through the existing per-function
-- mapping, no new codes) before any cipher or tag-MAC work;
-- the domain-key derivation ahead of dispatch consumes only
-- the fixed domain string. Lengths only, so the bound is
-- testable without allocating the buffer.
authWrapLengthsOk :: Int -> Int -> Int -> Bool
authWrapLengthsOk ivLen aadLen bodyLen =
  ivLen < 4294967296 && aadLen < 4294967296 && bodyLen < 4294967296
