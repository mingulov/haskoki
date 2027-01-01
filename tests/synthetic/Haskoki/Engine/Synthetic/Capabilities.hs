{- | Haskoki.Engine.Synthetic.Capabilities: served-algorithm tables behind the capability builder.

Every name comes from 'macCap' or 'sigCap', so the advertised sets and
the guards cannot disagree.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Synthetic.Capabilities
  ( synthDigestAlgs
  , synthMacSpecs
  , synthSigSpecs
  , isCcmAlg
  , aeadTagSet
  , aeadKeyLen
  ) where

import Data.Maybe (mapMaybe)
import qualified Data.Set as Set

import Haskoki.Engine.Backend
  ( DigestAlg (..)
  , EcSpec (..)
  , MacSpec (..)
  , PqcSigAlg (..)
  , PssParams (..)
  , SigSpec (..)
  , isXofAlg
  , macCap
  , sigCap
  , slhdsaSets
  )
import Haskoki.Der (coveredCurveNames, edwardsCurveNames)

-- | Every fixed-width digest.
synthDigestAlgs :: [DigestAlg]
synthDigestAlgs = filter (not . isXofAlg) [minBound .. maxBound]

-- | Plain and GENERAL HMAC for every fixed-width digest, Poly1305 and
-- KMAC.
synthMacSpecs :: Set.Set String
synthMacSpecs = Set.fromList $ mapMaybe macCap $
  [ MacHMAC alg trunc | alg <- synthDigestAlgs, trunc <- [Nothing, Just 1] ]
    ++ [MacPoly1305, MacKMAC128 1 "", MacKMAC256 1 ""]

-- | The signature names (the set that OpenSSL4 advertises before it
-- probes).
synthSigSpecs :: Set.Set String
synthSigSpecs = Set.fromList $ mapMaybe sigCap $
  [SigRSA_PSS (PssParams D_SHA256 D_SHA256 32), SigRSA_Raw, SigRSA_X509, SigRSA_X931 Nothing]
    ++ map SigRSA_PKCS1v15 (D_MD5 : D_RIPEMD160 : shaAlgs)
    ++ [ SigECDSA (EcSpec curve "DER") hash
       | curve <- coveredCurveNames, hash <- Nothing : map Just synthDigestAlgs ]
    ++ [ SigDSA "DER" hash | hash <- Nothing : map Just shaAlgs ]
    ++ [ SigEdDSA (EcSpec curve "RAW") False "" | curve <- edwardsCurveNames ]
    ++ [ SigMLDSA alg False "" True | alg <- [ML_DSA_44, ML_DSA_65, ML_DSA_87] ]
    ++ [ SigSLHDSA alg "" True | alg <- slhdsaSets ]
  where
    shaAlgs =
      [ D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
      , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
      ]

-- | CCM algorithm names take the CCM bounds.
isCcmAlg :: String -> Bool
isCcmAlg alg = alg `elem` ["AES-128-CCM", "AES-192-CCM", "AES-256-CCM"]

-- | Approved tag widths per AEAD family (GCM: SP 800-38D; CCM:
-- SP 800-38C even widths; Poly1305: the fixed 16).
aeadTagSet :: String -> [Int]
aeadTagSet alg
  | isCcmAlg alg = [4, 6, 8, 10, 12, 14, 16]
  | alg == "ChaCha20-Poly1305" = [16]
  | otherwise = [4, 8, 12, 13, 14, 15, 16]

-- | Key length in bytes for a supported AEAD algorithm name.
aeadKeyLen :: String -> Int
aeadKeyLen alg
  | alg == "AES-128-GCM" || alg == "AES-128-CCM" = 16
  | alg == "AES-192-GCM" || alg == "AES-192-CCM" = 24
  | otherwise = 32
