{- | OpenSSL4 PQC support: native names, capability builders,
and pre-hash message assembly.

Pure helpers shared by the ML-DSA/SLH-DSA execution arms and
the capability assembly (moved out of 'Haskoki.Engine.OpenSSL4'
under its exact line pin; behavior-identical relocation), plus
the pre-hash M' assembly the encoding-0 arms run under the
caller's libctx pin.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.OpenSSL4.Pqc
  ( t16MldsaLevels
  , osslMldsaSpecNames
  , osslMldsaNotes
  , mldsaNativeAlg
  , mldsaContext
  , prehashFetch
  , prehashSignMessage
  , prehashVerifyMessage
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Foreign.Ptr (Ptr)

import qualified Haskoki.FFI.OpenSSL4.Raw as Raw
import Haskoki.FFI.OpenSSL4.Raw (OsslLibCtx)
import Haskoki.Engine.Backend
  ( BackendError (..)
  , EngineResult (..)
  , PqcSigAlg (..)
  , SigSpec (..)
  , mldsaSigCap
  )
import Haskoki.Operation.Prehash
  ( PrehashDigest (..)
  , encodePrehashOuter
  , prehashOutLen
  )

-- | The ML-DSA level set: all three FIPS 204 levels.
t16MldsaLevels :: [PqcSigAlg]
t16MldsaLevels = [ML_DSA_44, ML_DSA_65, ML_DSA_87]

-- | ML-DSA capability names: one pure-sign name per level. The
-- pre-probe caps cover 't16MldsaLevels'; 'probeCaps' keeps each
-- level under its own pkey gate. Pre-hash specs ride the same
-- level names (message-encoding 0 needs no per-digest cap).
osslMldsaSpecNames :: [PqcSigAlg] -> [String]
osslMldsaSpecNames levels =
  [ name
  | alg <- levels
  , Just name <- [mldsaSigCap (SigMLDSA alg False BS.empty True)]
  ]

-- | Per-name ML-DSA parameter notes for the capability report.
osslMldsaNotes :: [PqcSigAlg] -> [(String, String)]
osslMldsaNotes levels =
  [ (name, "pure ML-DSA plus 0..255-byte contexts, hedged or deterministic, one-shot; HashML-DSA pre-hash (generic row plus 10 hash variants) under message-encoding 0; raw fixed-width signatures (2420/3309/4627 bytes)")
  | alg <- levels
  , Just name <- [mldsaSigCap (SigMLDSA alg False BS.empty True)]
  ]

-- | Native level selection for one ML-DSA spec: the provider fetch
-- name, pure/context mode only. 'Nothing' means unservable
-- (external-mu mode or a non-ML-DSA level - SLH-DSA rows are
-- never ML-DSA specs).
mldsaNativeAlg :: PqcSigAlg -> Bool -> Maybe String
mldsaNativeAlg alg mu
  | mu = Nothing
  | otherwise = case alg of
      ML_DSA_44 -> Just "ML-DSA-44"
      ML_DSA_65 -> Just "ML-DSA-65"
      ML_DSA_87 -> Just "ML-DSA-87"
      _ -> Nothing

-- | Spec context bytes onto the optional native context: empty is
-- pure mode ('Nothing'), anything else rides the
-- @context-string@ param.
mldsaContext :: ByteString -> Maybe ByteString
mldsaContext ctx
  | BS.null ctx = Nothing
  | otherwise = Just ctx

-- | Provider fetch name and XOF flag for one pre-hash digest.
-- (The fetch spellings twin 'digestFetchName'/'xofFetchName';
-- the pre-hash KATs pin them behaviorally - a wrong name
-- fails native, never silently.)
prehashFetch :: PrehashDigest -> (String, Bool)
prehashFetch d = case d of
  PH_SHA224 -> ("SHA2-224", False)
  PH_SHA256 -> ("SHA2-256", False)
  PH_SHA384 -> ("SHA2-384", False)
  PH_SHA512 -> ("SHA2-512", False)
  PH_SHA3_224 -> ("SHA3-224", False)
  PH_SHA3_256 -> ("SHA3-256", False)
  PH_SHA3_384 -> ("SHA3-384", False)
  PH_SHA3_512 -> ("SHA3-512", False)
  PH_SHAKE128 -> ("SHAKE-128", True)
  PH_SHAKE256 -> ("SHAKE-256", True)

-- | The pre-hash M' for one ML-DSA sign call: hash-specific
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

-- | The pre-hash M' for one ML-DSA verify call: same
-- construction as sign, but generic input takes any length
-- (spec Table 283 constrains sign input only) and mismatches
-- naturally at the provider.
prehashVerifyMessage :: Ptr OsslLibCtx -> String -> PrehashDigest -> Bool -> ByteString -> ByteString -> IO (EngineResult ByteString)
prehashVerifyMessage ctx propq digest prehashed ctxStr msg =
  prehashRun ctx propq "verify" digest prehashed ctxStr msg

-- | Hash (variants) or pass through (generic rows) plus the
-- external M' encoding. Fixed digests hash via 'Raw.digest',
-- SHAKE via 'Raw.digestXof' at the calibrated width.
prehashRun :: Ptr OsslLibCtx -> String -> String -> PrehashDigest -> Bool -> ByteString -> ByteString -> IO (EngineResult ByteString)
prehashRun ctx propq op digest prehashed ctxStr msg = do
  ph <- if prehashed
    then pure (Right msg)
    else let (name, isXof) = prehashFetch digest
         in if isXof
            then Raw.digestXof ctx name propq msg (prehashOutLen digest)
            else Raw.digest ctx name propq msg
  case ph of
    Left code -> pure (EngineFail (BackendNative op code "pre-hash digest failed"))
    Right bytes -> pure (EngineOk (encodePrehashOuter ctxStr digest bytes))
