{- | What the OpenSSL 4 engine can serve: the provider's names, the
capability table, and the guards that read it.

The table is built once over every candidate ('ossl4StaticCaps') and
once per open over what the provider really fetches ('probeCaps'),
both through the same builder. A guard answers 'Nothing' when the
operation is served and otherwise says why it is not.
-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- No full laziness: it floats constant subexpressions (capability
-- name lists) out of the builder into shared top-level thunks that
-- concurrent opens then dup-evaluate, which GHC's RTS can turn into a
-- whole-process deadlock (see 'forceCaps', GHC #27272). The one shared
-- table here is an explicit, normalized CAF.
{-# OPTIONS_GHC -fno-full-laziness #-}
module Haskoki.Engine.OpenSSL4.Capabilities
  ( -- * The capability table
    ossl4StaticCaps
  , ossl4StaticCapsBuild
  , probeCaps
    -- * Guards
  , digestSupported
  , macSupported
  , sigSupported
  , cipherSupported
  , rsaCipherSupported
  , ecdhSupported
  , dhSupported
  , kemSupported
  , genSupported
    -- * Provider names
  , digestFetchName
  , ecGroupName
  , edwardsFetchName
  ) where

import Control.Monad (filterM)
import qualified Data.ByteString.Char8 as BC8
import Data.Functor.Identity (runIdentity)
import Data.Maybe (isJust, mapMaybe)
import qualified Data.Set as Set
import Data.Set (Set)

import Haskoki.Der (coveredCurveNames, edwardsCurveNames, montgomeryCurveNames)
import Haskoki.Engine.Backend
import Haskoki.Registry.KeySizes (fips186Sizes)
import Haskoki.Registry.SymKeygen (symKeygenLens)

-- | The table over every candidate. A CAF, so exactly one thread
-- evaluates it while any other waits on its black hole; 'forceCaps'
-- makes that evaluation complete, so no thunk of the shared names ever
-- reaches a second thread.
ossl4StaticCaps :: BackendCaps
ossl4StaticCaps = ossl4StaticCapsBuild ()
{-# NOINLINE ossl4StaticCaps #-}

-- | The builder behind 'ossl4StaticCaps'. Exported only so a test
-- can build a fresh copy and walk it, independent of whichever
-- open already forced the shared table.
ossl4StaticCapsBuild :: () -> BackendCaps
ossl4StaticCapsBuild () = runIdentity (probeCaps "" (\_ _ _ -> pure True))
{-# NOINLINE ossl4StaticCapsBuild #-}

-- | The table over the algorithms the given probe finds: each name is
-- asked for by itself, so an algorithm the provider lacks is left out
-- and nothing takes its place. The probe gets whether the algorithm is
-- the legacy provider's, the kind (@md@, @mac@, @cipher@, @pkey@) and
-- the provider name.
probeCaps :: forall m. Monad m => String -> (Bool -> String -> String -> m Bool) -> m BackendCaps
probeCaps version probe = do
  digests <- filterM (maybe (pure False) (have "md") . digestFetchName) [minBound .. maxBound]
  xofs <- mapM (maybe (pure True) (have "md") . xofFetchName) [minBound .. maxBound]
  ciphers <- filterM probeCipher cipherSpecs
  macs <- served "mac" macCap (macRows digests)
  sigs <- served "pkey" sigCap (sigRows digests)
  curves <- have "pkey" "EC"
  kems <- filterM (have "pkey" . parameterSetName) [minBound .. maxBound]
  pure $! forceCaps BackendCaps
    { bcName = "openssl4"
    , bcVersion = version
    , bcDigests = DigestCaps { dcAlgs = Set.fromList digests, dcXof = and xofs }
    , bcCiphers = CipherCaps (Set.fromList ciphers)
    , bcMacs = MacCaps macs
    , bcSigs = SigCaps
        { scSpecs = sigs
        , scCurves = if curves then Set.fromList coveredCurveNames else Set.empty
        }
    , bcKems = KemCaps (Set.fromList kems)
    , bcKdfs = KdfCaps (Set.fromList (dhCap DhPlain : map ecdhCap [minBound .. maxBound]))
    }
  where
    have = probe False
    probeCipher spec =
      let facts = cipherFacts spec
      in probe (cfWay facts == CipherLegacy) "cipher" (cfName facts)
    served :: String -> (spec -> Maybe String) -> [(String, [spec])] -> m (Set String)
    served kind name rows = Set.fromList . concat <$> mapM one rows
      where
        one (native, specs) = do
          ok <- have kind native
          pure (if ok then mapMaybe name specs else [])

-- | Each MAC the provider has, with one spec per capability name.
macRows :: [DigestAlg] -> [(String, [MacSpec])]
macRows digests =
  [ ("HMAC", [ MacHMAC alg len | alg <- digests, len <- [Nothing, Just 1] ])
  , ("POLY1305", [MacPoly1305])
  , ("KMAC128", [MacKMAC128 1 ""])
  , ("KMAC256", [MacKMAC256 1 ""])
  ]

-- | Each signature key type the provider has, with one spec per
-- capability name.
sigRows :: [DigestAlg] -> [(String, [SigSpec])]
sigRows digests =
  [ ("EC", [ SigECDSA (EcSpec curve "DER") hash | curve <- coveredCurveNames, hash <- rawOr digests ])
  , ("RSA", SigRSA_Raw : SigRSA_X509 : SigRSA_X931 Nothing : SigRSA_PSS (PssParams D_SHA1 D_SHA1 0)
      : [ SigRSA_PKCS1v15 alg | alg <- digests, alg `elem` rsaDigests ])
  , ("DSA", [ SigDSA "DER" hash | hash <- rawOr (filter (`elem` dsaDigests) digests) ])
  ]
  ++ [ (edwardsFetchName curve, [SigEdDSA (EcSpec curve "RAW") False ""]) | curve <- edwardsCurveNames ]
  ++ [ (parameterSetName alg, [SigMLDSA alg False "" True, SigSLHDSA alg "" True])
     | alg <- [minBound .. maxBound] ]
  where
    rawOr algs = Nothing : map Just algs

-- | The digests of the RSA PKCS #1 v1.5 mechanisms.
rsaDigests :: [DigestAlg]
rsaDigests =
  [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
  , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
  , D_RIPEMD160
  ]

-- | The digests of the DSA mechanisms.
dsaDigests :: [DigestAlg]
dsaDigests =
  [ D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
  , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
  ]

-- ---------------------------------------------------------------------------
-- Guards
-- ---------------------------------------------------------------------------

-- | 'Nothing' when the name is in the set.
member :: (Ord a, Show s) => String -> s -> Maybe a -> Set a -> Maybe String
member what spec name names
  | maybe False (`Set.member` names) name = Nothing
  | otherwise = Just (what ++ " not in probed set: " ++ show spec)

digestSupported :: DigestAlg -> BackendCaps -> Maybe String
digestSupported alg = member "digest" alg (Just alg) . dcAlgs . bcDigests

macSupported :: MacSpec -> BackendCaps -> Maybe String
macSupported spec = member "mac" spec (macCap spec) . mcSpecs . bcMacs

sigSupported :: SigSpec -> BackendCaps -> Maybe String
sigSupported spec = member "signature" spec (sigCap spec) . scSpecs . bcSigs

cipherSupported :: CipherSpec -> BackendCaps -> Maybe String
cipherSupported spec = member "cipher" spec (Just (cipherSpecCanon spec)) . ccCiphers . bcCiphers

-- | RSA encryption goes with the RSA signatures, and OAEP also needs
-- its two digests.
rsaCipherSupported :: RsaCipherParams -> BackendCaps -> Maybe String
rsaCipherSupported padding caps = case padding of
  RsaOaep params | not (all (`Set.member` dcAlgs (bcDigests caps)) [oaepHash params, oaepMgf params]) ->
    Just ("oaep not in probed set: " ++ show params)
  RsaX509 -> sigSupported SigRSA_X509 caps
  _ -> sigSupported SigRSA_Raw caps

ecdhSupported :: EcdhSpec -> BackendCaps -> Maybe String
ecdhSupported spec = member "ecdh" spec (Just (ecdhCap spec)) . kcKdfs . bcKdfs

dhSupported :: DhSpec -> BackendCaps -> Maybe String
dhSupported spec = member "dh" spec (Just (dhCap spec)) . kcKdfs . bcKdfs

kemSupported :: KemSpec -> BackendCaps -> Maybe String
kemSupported spec = member "kem" spec (Just (kemAlg spec)) . kcAlgs . bcKems

-- | A key is generated where an operation with it is served.
genSupported :: KeyGenSpec -> BackendCaps -> Maybe String
genSupported spec caps
  | served = Nothing
  | otherwise = Just ("keygen not in set: " ++ show spec)
  where
    sig s = null (sigSupported s caps)
    dh = null (dhSupported DhPlain caps)
    served = case spec of
      GenRSA {} -> sig SigRSA_Raw
      GenEC ec -> ecCurve ec `Set.member` scCurves (bcSigs caps)
      GenDSAParams p q -> sig (SigDSA "DER" Nothing) && (p, q) `elem` fips186Sizes
      GenDSAKeypair {} -> sig (SigDSA "DER" Nothing)
      GenDHKeypair {} -> dh
      GenDHKeypairSized {} -> dh
      GenEdDSAKeypair name -> sig (SigEdDSA (EcSpec (BC8.unpack name) "RAW") False "")
      GenXDHKeypair name -> BC8.unpack name `elem` montgomeryCurveNames
        && null (ecdhSupported EcdhPlain caps)
      GenSym alg _ -> isJust (symKeygenLens alg)
      GenMLKEM alg -> null (kemSupported (KemSpec alg) caps)
      GenMLDSA alg -> sig (SigMLDSA alg False "" True)
      GenSLHDSA alg -> sig (SigSLHDSA alg "" True)

-- ---------------------------------------------------------------------------
-- Provider names
-- ---------------------------------------------------------------------------

-- | Provider fetch names of the fixed-length digests, verified by
-- executing the OpenSSLSpec KATs against the pinned libcrypto.
-- 'Nothing' for the XOFs ('xofFetchName'). The shorter BLAKE2b digests
-- are the full one with an output size ('digestSizedOut').
digestFetchName :: DigestAlg -> Maybe String
digestFetchName alg = case alg of
  D_MD5 -> Just "MD5"
  D_SHA1 -> Just "SHA1"
  D_SHA224 -> Just "SHA2-224"
  D_SHA256 -> Just "SHA2-256"
  D_SHA384 -> Just "SHA2-384"
  D_SHA512 -> Just "SHA2-512"
  D_SHA512_224 -> Just "SHA2-512/224"
  D_SHA512_256 -> Just "SHA2-512/256"
  D_SHA3_224 -> Just "SHA3-224"
  D_SHA3_256 -> Just "SHA3-256"
  D_SHA3_384 -> Just "SHA3-384"
  D_SHA3_512 -> Just "SHA3-512"
  D_RIPEMD160 -> Just "RIPEMD160"
  D_SHAKE128 -> Nothing
  D_SHAKE256 -> Nothing
  D_BLAKE2B512 -> Just "BLAKE2B-512"
  D_BLAKE2B160 -> Just "BLAKE2B-512"
  D_BLAKE2B256 -> Just "BLAKE2B-512"
  D_BLAKE2B384 -> Just "BLAKE2B-512"

-- | OpenSSL group name for an engine curve name: identical except
-- @secp192r1@, whose provider group name is @prime192v1@ (the SECG
-- alias is rejected at keygen with "invalid curve"; probed per
-- curve against the pinned CLI).
ecGroupName :: String -> String
ecGroupName "secp192r1" = "prime192v1"
ecGroupName c = c

-- | Provider names of the Edwards curves. An unknown name passes
-- through for the shim to refuse; the guards admit served curves only.
edwardsFetchName :: String -> String
edwardsFetchName "Ed25519" = "ED25519"
edwardsFetchName "Ed448" = "ED448"
edwardsFetchName other = other
