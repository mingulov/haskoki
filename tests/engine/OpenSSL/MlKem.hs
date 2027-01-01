{- | OpenSSL ML-KEM cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module OpenSSL.MlKem
  ( caseMlkem
  , caseRealMlkemKeygen
  ) where

import qualified Data.ByteString as BS
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , KeyGenSpec (..)
  , KeyMaterial (..)
  , KemAlg (..)
  )
import Haskoki.Der (pqcOidOfCkp, mlkemTable, mlkemPkcs8Fields, bareSpkiDer, mlkemSpkiFields)
import OpenSSL.Fixtures
import OpenSSL.MlKemVectors

caseMlkem :: IO ()
caseMlkem = withBackend $ \env -> do
  let tamper bs = BS.init bs <> BS.singleton (BS.last bs + 1)
  -- Wycheproof KATs: tc1 decapsulates to K on every set, from
  -- raw dk bytes (the dk-only import shape).
  assertEqual "wycheproof 512 K" mlkemWyK512 =<<
    expectOk "wycheproof 512 decaps" =<<
      kemDecapsulate env (mkKem ML_KEM_512) (KeyBytes mlkemWyDk512) mlkemWyCt512
  assertEqual "wycheproof 768 K" mlkemWyK768 =<<
    expectOk "wycheproof 768 decaps" =<<
      kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes mlkemWyDk768) mlkemWyCt768
  assertEqual "wycheproof 1024 K" mlkemWyK1024 =<<
    expectOk "wycheproof 1024 decaps" =<<
      kemDecapsulate env (mkKem ML_KEM_1024) (KeyBytes mlkemWyDk1024) mlkemWyCt1024
  -- Tampered ciphertexts decapsulate to a DIFFERENT secret
  -- (FIPS 203 implicit rejection: never an error, never K).
  ssBad <- expectOk "tampered decaps" =<<
    kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes mlkemWyDk768) (tamper mlkemWyCt768)
  assertBool "tampered secret differs" (ssBad /= mlkemWyK768)
  -- Off-width ciphertexts refuse typed (the model layer
  -- enforces this first; the shim repeats the check).
  expectBadParam "truncated ct refused" =<<
    kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes mlkemWyDk768) (BS.init mlkemWyCt768)
  expectBadParam "overlong ct refused" =<<
    kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes mlkemWyDk768) (mlkemWyCt768 <> "\x00")
  -- Garbage keys refuse typed on both entries.
  expectBadKey "garbage encaps refused" =<<
    kemEncapsulate env (mkKem ML_KEM_768) (KeyBytes "bogus")
  expectBadKey "garbage decaps refused" =<<
    kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes "bogus") mlkemWyCt768
  -- Cross-set execution refuses typed on both key shapes
  -- (the shim checks the key's actual keymgmt type name for
  -- DER, the width gate for raw).
  pub512 <- KeyDer <$> loadFixtureFile "mlkem512-pub.der"
  expectBadKey "512 SPKI under 768 refused" =<<
    kemEncapsulate env (mkKem ML_KEM_768) pub512
  expectBadKey "512 raw dk under 768 refused" =<<
    kemDecapsulate env (mkKem ML_KEM_768) (KeyBytes mlkemWyDk512) mlkemWyCt768
  -- Roundtrips per set against the KAT keys: encapsulate to
  -- the file's ek (both SPKI and raw shapes), decapsulate
  -- with the file's dk; encapsulation randomizes.
  mapM_ (roundtrip env)
    [ (ML_KEM_512, 1, mlkemWyEk512, mlkemWyDk512, 768)
    , (ML_KEM_768, 2, mlkemWyEk768, mlkemWyDk768, 1088)
    , (ML_KEM_1024, 3, mlkemWyEk1024, mlkemWyDk1024, 1568)
    ]
  where
    roundtrip env (alg, ckp, ek, dk, ctW) = do
      let label = show alg
          kemSpec = mkKem alg
      oid <- case pqcOidOfCkp mlkemTable ckp of
        Just o -> pure o
        Nothing -> assertFailure ("no OID for CKP: " ++ show ckp)
      let pubDer = KeyDer (bareSpkiDer oid ek)
          pubRaw = KeyBytes ek
          priv = KeyBytes dk
      (ct1, ss1) <- expectOk ("encaps SPKI " ++ label) =<< kemEncapsulate env kemSpec pubDer
      assertEqual ("ct width " ++ label) ctW (BS.length ct1)
      assertEqual ("ss width " ++ label) 32 (BS.length ss1)
      assertEqual ("roundtrip SPKI " ++ label) ss1 =<<
        expectOk ("decaps SPKI " ++ label) =<< kemDecapsulate env kemSpec priv ct1
      (ct2, ss2) <- expectOk ("encaps raw " ++ label) =<< kemEncapsulate env kemSpec pubRaw
      assertEqual ("roundtrip raw " ++ label) ss2 =<<
        expectOk ("decaps raw " ++ label) =<< kemDecapsulate env kemSpec priv ct2
      assertBool ("encaps randomizes " ++ label) (ct1 /= ct2)
      -- A non-canonical raw ek refuses at the backend
      -- (fromdata re-validates the modulus even though import
      -- already refused it).
      let badEk = BS.pack [0xFF, 0xFF, 0xFF] <> BS.drop 3 ek
      expectBadKey ("non-canonical ek refused " ++ label) =<<
        kemEncapsulate env kemSpec (KeyBytes badEk)
-- | ML-KEM generation: keygen mints usable pairs on all three
-- sets (provider PKCS#8 halves with a 64-byte seed, SPKI
-- halves, agreeing OIDs), and fresh pairs roundtrip.
caseRealMlkemKeygen :: IO ()
caseRealMlkemKeygen = withBackend $ \env -> do
  mapM_ (genPair env)
    [ (ML_KEM_512, 768), (ML_KEM_768, 1088), (ML_KEM_1024, 1568) ]
  where
    genPair env (alg, ctW) = do
      let label = show alg
          kemSpec = mkKem alg
      (privM, mPubM) <- expectOk ("keygen " ++ label) =<< generateKey env (GenMLKEM alg)
      (privDer, pubDer) <- case (privM, mPubM) of
        (KeyDer priv, Just (KeyDer pub)) -> pure (priv, pub)
        other -> assertFailure ("keygen halves are not DER: " ++ show other)
      case (mlkemSpkiFields pubDer, mlkemPkcs8Fields privDer) of
        (Just (pubOid, _), Just (privOid, seed, _))
          | pubOid == privOid -> assertEqual ("seed width " ++ label) 64 (BS.length seed)
        _ -> assertFailure ("keygen halves disagree or do not parse: " ++ label)
      pubM <- case mPubM of
        Just pub -> pure pub
        Nothing -> assertFailure ("keygen missing public half: " ++ label)
      (ct, ss1) <- expectOk ("genkey encaps " ++ label) =<< kemEncapsulate env kemSpec pubM
      assertEqual ("genkey ct width " ++ label) ctW (BS.length ct)
      assertEqual ("genkey roundtrip " ++ label) ss1 =<<
        expectOk ("genkey decaps " ++ label) =<< kemDecapsulate env kemSpec privM ct
