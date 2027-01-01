{- | OpenSSL 4 crypto backend: the first REAL engine.

Owns one private @OSSL_LIB_CTX@ per 'BackendEnv' (explicit
@"default"@ + @"legacy"@ providers + property query, never a
PKCS#11-backed provider, never process-global cleanup) behind a
single 'ForeignPtr'
whose finalizer tears providers down before the context. Multipart
digest handles live in an explicit registry keyed by
'EngineResourceId'. 'ForeignPtr's live ONLY here (and the private
'Haskoki.FFI.OpenSSL4.Raw' imports), never in 'Haskoki.Engine.Backend'
types or the pure core.

Every execute path checks its capability predicate BEFORE touching
native state; misses answer 'CryptoUnsupported' with no fallback.

Ownership Contract, registry half (stated in 'Haskoki.Runtime.Async',
implemented here):

* R2 alloc\/register: the native handle is allocator-owned until
  registered. Alloc-to-register runs masked; an interruption after
  alloc frees the handle - never registered-or-leaked.
* R3 take\/consume: the masked take hands the handle to the
  consuming helper, which transfers destruction to C exactly at
  call entry; pre-entry failure frees, post-entry cleanup owns
  only the output buffer (never the handle again). No leak, no
  double free on any path.
* R4 borrow: native-handle use borrows UNDER the registry lock
  ('borrow'), so close\/release waits for permitted in-flight use;
  raw pointers never escape the lock.
* Environment lifetime gate: every supported method holds the
  exclusive @osslGate@ across its work, and 'closeBackend' takes the
  same gate - so close waits for in-flight native borrowers and
  post-close stateful work answers 'CryptoInvalidState' instead of
  touching freed state. Lock order is environment-then-registry;
  no call nests the gate and no caller-supplied callback runs under
  it. Cached capability reads hold the gate but stay total, even
  post-close.
* Reachability is lifetime, never coordination: 'ForeignPtr's keep
  the native env alive across each use ('withForeignPtr'); every
  ownership transfer is an explicit masked step, never GC timing.
-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE TypeFamilies #-}
module Haskoki.Engine.OpenSSL4
  ( OpenSSL4 (..)
  , withBorrowedRegistry
  , takeRegistry
    -- * Running-hash state of a live digest context
  , digestExport
  , digestImport
#ifdef HSK_OSSL4_TEST_HOOKS
    -- * TEST-ONLY ownership gates
  , TestGate
  , openBackendGated
  , digestOneShotGated
  , digestXofGated
  , digestInitGated
  , digestFinalGated
  , generateKeyECGated
#endif
  ) where

import Control.Concurrent.MVar (MVar, modifyMVar, modifyMVar_, newMVar, putMVar, readMVar, swapMVar, takeMVar, withMVar)
import Control.Exception (bracket_, evaluate, mask, mask_, onException, uninterruptibleMask_)
import Control.Monad (unless)
import Data.Bits (xor, (.|.))
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.ByteString (ByteString)
import Data.List (isSuffixOf)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (fromMaybe, isJust, isNothing)
import Data.Word (Word32)
import Foreign.ForeignPtr (ForeignPtr, finalizeForeignPtr, newForeignPtr, withForeignPtr)
import Foreign.Ptr (Ptr, nullPtr)

import qualified Haskoki.FFI.OpenSSL4.Raw as Raw
import Haskoki.Der (integerToBE)
import Haskoki.Engine.Backend
import Haskoki.Engine.OpenSSL4.Capabilities
import Haskoki.Engine.OpenSSL4.Pqc (prehashSignMessage, prehashVerifyMessage)
import Haskoki.Operation.Kem (kemCtLen, kemSsLen)
import Haskoki.Registry.KeySizes (aesKeyLens)
import Haskoki.Recipe.Dh (dhPrimeWidthOfDer)
import Haskoki.Recipe.Ecdh (curveWidthOfName, ecdhBarePoint, ecdhPeerWidth, xdhSecretWidth)
import Haskoki.Recipe.Ecdsa (ecdsaCurveOfDer)
import Haskoki.Recipe.RsaX931 (rsaX931BareDigest)
import Haskoki.Registry.KeySizes (rsaModulusOk)
import Haskoki.Registry.SymKeygen (lenDesc, lenOk, symKeygenLens)
import Haskoki.Types (EngineResourceId (..))

-- | Backend tag for the OpenSSL 4 engine.
data OpenSSL4 = OpenSSL4 deriving (Eq, Show)

#ifdef HSK_OSSL4_TEST_HOOKS
-- | TEST-ONLY ownership gate: a per-test C object routing
-- fault injection + accounting through the gated operations below.
-- Defined only in the test configuration (HSK_OSSL4_TEST_HOOKS).
type TestGate = Raw.TestGate
#endif

-- | A live HMAC context: the native handle plus the GENERAL
-- truncation the final applies (kept with the resource, since the
-- consuming effects are resource-keyed).
data HmacEntry = HmacEntry
  { heHandle :: !(Ptr Raw.HmacHandle)
  , heTrunc :: !(Maybe Int)
  }

-- | Live native contexts by id.
type Registry v = MVar (Map Word32 v)

-- | Backend handle: private native env + registries. The cached
-- 'osslCtx' pointer is valid only while 'osslEnv' is alive; every use
-- runs inside 'withForeignPtr'.
data OSSL4Env = OSSL4Env
  { osslEnv :: !(ForeignPtr Raw.OsslEnv)
  , osslCtx :: !(Ptr Raw.OsslLibCtx)
  , osslPropQ :: !String
  , osslCaps :: !BackendCaps
  , osslDigests :: !(Registry (Ptr Raw.DigestHandle))
  , osslHmacs :: !(Registry HmacEntry)
  , osslNextId :: !(MVar Word32)
  , osslClosed :: !(MVar Bool)
  -- | Exclusive lifetime gate (full = acquirable): every supported
  -- method holds it across its native\/registry work; 'closeBackend'
  -- takes it for the drain. Always acquired before any registry
  -- 'MVar' (environment-then-registry lock order).
  , osslGate :: !(MVar ())
  }

#ifdef HSK_OSSL4_TEST_HOOKS
-- | TEST-ONLY gated open (fault-or-delegate env construction,
-- checkpoint-or-delegate provider loads).
openBackendGated :: Ptr TestGate -> String -> IO (EngineResult (BackendEnv OpenSSL4))
openBackendGated gate propq =
  openBackendWith (Raw.envNewGated gate) (Raw.envLoadGated gate) propq
#endif

-- | Open with a pluggable env allocator + provider loader.
-- Ownership: the raw env is bracketed until adoption - provider
-- loads + version run interruptibly (slow work stays killable)
-- with any throw freeing the unadopted env; the ForeignPtr
-- adoption itself is atomic under mask; post-adoption
-- construction failure (a throw from the capability probes)
-- finalizes the adopted env promptly instead of relying on GC.
-- Shape note (both 'onException's): like base 'bracket', the
-- handler is installed outside 'restore', so the restored work
-- runs interruptibly while the cleanup runs masked.
openBackendWith :: IO (Ptr Raw.OsslEnv) -> (Ptr Raw.OsslEnv -> String -> IO Int)
  -> String -> IO (EngineResult (BackendEnv OpenSSL4))
openBackendWith newEnv loadProv propq = mask $ \restore -> do
  -- The shared capability table is normalized by whichever open
  -- reaches it first, exclusively (CAF black hole); every other
  -- open waits, then only reads evaluated data.
  _ <- restore (evaluate ossl4StaticCaps)
  envp <- newEnv
  if envp == nullPtr
    then pure (EngineFail (CryptoNative "open" (-1) "OSSL_LIB_CTX_new failed"))
    else do
      ePre <- restore (loadAndCheck envp) `onException` Raw.envFree envp
      case ePre of
        Left err -> Raw.envFree envp >> pure (EngineFail err)
        Right (ctx, version) -> do
          fenv <- newForeignPtr Raw.envFreeFinalizer envp
          digests <- newMVar Map.empty
          hmacs <- newMVar Map.empty
          nextId <- newMVar 1
          closed <- newMVar False
          gate <- newMVar ()
          let probe legacy kind name = (== 1)
                <$> Raw.probe ctx kind name (if legacy then legacyPropQ else propq)
          caps <- restore (withForeignPtr fenv (const (probeCaps version probe)))
            `onException` finalizeForeignPtr fenv
          pure (EngineOk (OSSL4Backend (OSSL4Env fenv ctx propq caps digests hmacs nextId closed gate)))
  where
    loadAndCheck :: Ptr Raw.OsslEnv -> IO (Either CryptoError (Ptr Raw.OsslLibCtx, String))
    loadAndCheck envp = do
      loadRc <- loadProv envp "default"
      if loadRc /= 0
        then do
          detail <- Raw.lastError
          pure (Left (CryptoNative "open" loadRc ("the default provider cannot be loaded (" ++ detail ++ ")")))
        else do
          -- The legacy provider carries single DES, RC2/RC4,
          -- CAST-128, IDEA, SEED and Blowfish (fetch probes prove
          -- them legacy-only in the pinned build). Missing legacy
          -- fails the open: silently serving 25 fewer rows would
          -- be worse than refusing to start.
          legacyRc <- loadProv envp "legacy"
          if legacyRc /= 0
            then do
              detail <- Raw.lastError
              pure (Left (CryptoNative "open" legacyRc ("the legacy provider cannot be loaded ("
                ++ detail ++ "); the module needs the directory ossl-modules next to it")))
            else do
              version <- Raw.libVersion
              ctx <- Raw.envCtx envp
              pure (Right (ctx, version))

-- | The running state of a live digest context, for
-- C_GetOperationState. 'Nothing' when the context is gone or the
-- digest cannot serialize it (only SHA-2 and SHA-3 can).
digestExport :: BackendEnv OpenSSL4 -> EngineResourceId -> IO (Maybe ByteString)
digestExport (OSSL4Backend env) rid = withEnvGate env $
  withBorrowedRegistry (osslDigests env) rid $
    maybe (pure Nothing) (fmap (either (const Nothing) Just) . Raw.digestExport)

-- | Load exported state into a fresh context of the same digest;
-- 'False' when the context is gone or the state does not fit it.
digestImport :: BackendEnv OpenSSL4 -> EngineResourceId -> ByteString -> IO Bool
digestImport (OSSL4Backend env) rid state = withEnvGate env $
  withBorrowedRegistry (osslDigests env) rid $
    maybe (pure False) (\h -> (== 0) <$> Raw.digestImport h state)

instance CryptoBackend OpenSSL4 where
  data BackendEnv OpenSSL4 = OSSL4Backend !OSSL4Env

  backendName _ = "openssl4"

  openBackend = openBackendWith Raw.envNew Raw.envLoad

  -- Lifetime gate, closer half: the exclusive take waits out
  -- in-flight borrowers; the drain then runs uninterruptibly (the
  -- frees are safe foreign calls, still killable under a plain
  -- mask) so a kill can only land in the gate wait - where it
  -- aborts the wait with the gate untouched - never mid-drain.
  -- Concurrent and repeat closes serialize into the single drain.
  closeBackend (OSSL4Backend env) = withEnvGate env $ uninterruptibleMask_ $
    modifyMVar_ (osslClosed env) $ \wasClosed -> do
      unless wasClosed $ do
        mapM_ Raw.digestFree =<< swapMVar (osslDigests env) Map.empty
        mapM_ (Raw.hmacFree . heHandle) =<< swapMVar (osslHmacs env) Map.empty
        finalizeForeignPtr (osslEnv env)
      pure True

  -- Gated (serialized against the close drain) but total: the
  -- cached caps answer even post-close.
  queryCapabilities (OSSL4Backend env) = withEnvGate env $ pure (osslCaps env)

  digestOneShot = digestVia Raw.digest
  digestInit = digestInitVia Raw.digestInit

  digestUpdate be rid msg = borrow be "digestUpdate" osslDigests rid $ \h ->
    done "digestUpdate" =<< Raw.digestUpdate h msg

  digestFinal = digestFinalVia Raw.digestFinal
  digestXof = xofVia Raw.digestXof

  macSign be spec key msg = runNative be "mac" (macSupported spec) $ \ctx propq ->
    macTag ctx propq "mac" spec (keyMaterialBytes key) msg

  macVerify be spec key msg tag = runNative be "macVerify" (macSupported spec) $ \ctx propq -> do
    good <- macTag ctx propq "macVerify" spec (keyMaterialBytes key) msg
    pure (checkTag "macVerify" tag good)

  pbkdf2 be alg iters salt pwd outLen =
    runNative be "pbkdf2" (macSupported (MacHMAC alg Nothing)) $ \ctx propq ->
      -- A digest of a given size has no name that the KDF can fetch.
      named "pbkdf2" alg (if isJust (digestSizedOut alg) then Nothing else digestFetchName alg) $ \mdname ->
        answer "pbkdf2" [] =<< Raw.pbkdf2 ctx mdname propq (keyMaterialBytes pwd) salt iters outLen

  hmacInit be spec key = runGuarded be "hmacInit" (macSupported spec) $ \env ->
    let op = "hmacInit"
        kb = keyMaterialBytes key
        live trunc = register env op osslHmacs (`HmacEntry` trunc) Raw.hmacFree
        kmac name len custom = live Nothing (Raw.kmacInit (osslCtx env) name (osslPropQ env) kb custom len)
    in case spec of
      MacHMAC alg trunc -> named op alg (digestFetchName alg) $ \mdname ->
        live trunc (Raw.hmacInit (osslCtx env) mdname (osslPropQ env) (digestSizedOut alg) kb)
      -- The native final already gives exactly the asked length.
      MacKMAC128 len custom -> kmac "KMAC128" len custom
      MacKMAC256 len custom -> kmac "KMAC256" len custom
      _ -> unsupported op spec

  hmacUpdate be rid msg = borrow be "hmacUpdate" osslHmacs rid $ \e ->
    done "hmacUpdate" =<< Raw.hmacUpdate (heHandle e) msg

  hmacFinal be rid = consume be "hmacFinal" osslHmacs rid (finalTag "hmacFinal")

  hmacVerify be rid tag = consume be "hmacVerify" osslHmacs rid $
    fmap (checkTag "hmacVerify" tag) . finalTag "hmacVerify"

  sign be spec key msg = runNative be "sign" (sigSupported spec) $ \ctx propq ->
    let op = "sign"
        kb = keyMaterialBytes key
        signed io = answer op [(Raw.errBadKey, CryptoBadKey op "private key DER rejected")] =<< io
        prehashed digest ready context f =
          onOk (prehashSignMessage ctx propq digest ready context msg) (signed . f)
    in case spec of
      -- The driver only hints the curve, so a key on another curve (or
      -- no key at all) is refused before any native call.
      SigECDSA _ hash
        | isNothing (ecdsaCurveOfDer kb) -> offCurve op
        | otherwise -> hashed op spec hash $ \mdname raw ->
            signed (Raw.ecdsaSign ctx mdname propq kb msg (sigWantRaw spec) raw)
      -- For the other families the shim compares the key's own type
      -- with the spec and refuses a stranger before any math.
      SigDSA _ hash -> hashed op spec hash $ \mdname raw ->
        signed (Raw.dsaSign ctx mdname propq kb msg (sigWantRaw spec) raw)
      SigEdDSA ec prehash context ->
        signed (Raw.eddsaSign ctx (edwardsFetchName (ecCurve ec)) propq kb msg prehash context)
      SigMLDSA alg mu context hedged ->
        signed (Raw.mldsaSign ctx (parameterSetName alg) propq kb msg (contextParam context) (not hedged) mu)
      SigSLHDSA alg context hedged ->
        signed (Raw.slhdsaSign ctx (parameterSetName alg) propq kb msg (contextParam context) (not hedged))
      -- The message is brought into its final form here, with the
      -- context in it, and signed with the provider's encoding off.
      SigMLDSA_PH alg digest ready context hedged -> prehashed digest ready context $ \m ->
        Raw.mldsaSignPh ctx (parameterSetName alg) propq kb m (not hedged)
      SigSLHDSA_PH alg digest ready context hedged -> prehashed digest ready context $ \m ->
        Raw.slhdsaSignPh ctx (parameterSetName alg) propq kb m (not hedged)
      SigRSA_PKCS1v15 alg -> named op alg (digestFetchName alg) $ \mdname ->
        signed (Raw.rsaSign ctx mdname propq kb msg False)
      SigRSA_Raw -> signed (Raw.rsaSign ctx "" propq kb msg True)
      SigRSA_X509 -> signed (Raw.rsaX509Sign ctx propq kb msg)
      SigRSA_PSS params -> pssNames op params $ \mdname mgfname ->
        signed (Raw.rsaPssSign ctx mdname mgfname (pssSaltLen params) propq kb msg)
      SigRSA_PSS_Raw params -> pssNames op params $ \mdname mgfname ->
        signed (Raw.rsaPssSignDigest ctx mdname mgfname (pssSaltLen params) propq kb msg)
      SigRSA_X931 hash -> x931Input op hash msg $ \mdname input ready ->
        signed (Raw.rsaX931Sign ctx mdname propq kb input ready)

  verify be spec key msg sig = runNative be "verify" (sigSupported spec) $ \ctx propq ->
    let op = "verify"
        kb = keyMaterialBytes key
        verified malformed io = verdict op malformed =<< io
        prehashed digest ready context malformed f =
          onOk (prehashVerifyMessage ctx propq digest ready context msg) (verified malformed . f)
    in case spec of
      SigECDSA _ hash
        | isNothing (ecdsaCurveOfDer kb) -> offCurve op
        | otherwise -> hashed op spec hash $ \mdname raw ->
            verified "malformed signature encoding"
              (Raw.ecdsaVerify ctx mdname propq kb msg sig (sigWantRaw spec) raw)
      SigDSA _ hash -> hashed op spec hash $ \mdname raw ->
        verified "raw digest shorter than 20 bytes"
          (Raw.dsaVerify ctx mdname propq kb msg sig (sigWantRaw spec) raw)
      SigEdDSA ec prehash context -> verified "signature is not a raw EdDSA signature"
        (Raw.eddsaVerify ctx (edwardsFetchName (ecCurve ec)) propq kb msg prehash context sig)
      SigMLDSA alg mu context _ -> verified "signature is not a raw ML-DSA signature"
        (Raw.mldsaVerify ctx (parameterSetName alg) propq kb msg (contextParam context) sig mu)
      SigSLHDSA alg context _ -> verified "signature is not a raw SLH-DSA signature"
        (Raw.slhdsaVerify ctx (parameterSetName alg) propq kb msg (contextParam context) sig)
      SigMLDSA_PH alg digest ready context _ ->
        prehashed digest ready context "signature is not a raw ML-DSA signature" $ \m ->
          Raw.mldsaVerifyPh ctx (parameterSetName alg) propq kb m sig
      SigSLHDSA_PH alg digest ready context _ ->
        prehashed digest ready context "signature is not a raw SLH-DSA signature" $ \m ->
          Raw.slhdsaVerifyPh ctx (parameterSetName alg) propq kb m sig
      SigRSA_PKCS1v15 alg -> named op alg (digestFetchName alg) $ \mdname ->
        verified "malformed RSA signature" (Raw.rsaVerify ctx mdname propq kb msg sig False)
      SigRSA_Raw -> verified "malformed RSA signature" (Raw.rsaVerify ctx "" propq kb msg sig True)
      SigRSA_X509 -> verified "malformed X.509 block" (Raw.rsaX509Verify ctx propq kb msg sig)
      SigRSA_PSS params -> pssNames op params $ \mdname mgfname ->
        verified "malformed RSA signature"
          (Raw.rsaPssVerify ctx mdname mgfname (pssSaltLen params) propq kb msg sig)
      SigRSA_PSS_Raw params -> pssNames op params $ \mdname mgfname ->
        verified "malformed RSA signature"
          (Raw.rsaPssVerifyDigest ctx mdname mgfname (pssSaltLen params) propq kb msg sig)
      SigRSA_X931 hash -> x931Input op hash msg $ \mdname input ready ->
        verified "malformed RSA signature" (Raw.rsaX931Verify ctx mdname propq kb input sig ready)

  cipherEncrypt be = cipherRun be "cipherEncrypt" True
  cipherDecrypt be = cipherRun be "cipherDecrypt" False

  aeadEncrypt be spec key iv aad input = do
    r <- aeadRun be "aeadEncrypt" spec key iv $ \ctx propq kb ->
      (if isCcm spec then Raw.aeadCcmEncrypt else Raw.aeadEncrypt)
        ctx (aeadAlg spec) propq kb iv aad input (aeadTagLen spec)
    pure $ case r of
      EngineOk blob
        | BS.length blob < aeadTagLen spec -> EngineFail
            (CryptoNative "aeadEncrypt" (-1) "native AEAD answer shorter than tag")
      _ -> (\blob -> BS.splitAt (BS.length blob - aeadTagLen spec) blob) <$> r

  aeadDecrypt be spec key iv aad input tag =
    aeadRun be "aeadDecrypt" spec key iv $ \ctx propq kb ->
      if BS.length tag /= aeadTagLen spec
        then pure (Left Raw.errAuthFail)
        else (if isCcm spec then Raw.aeadCcmDecrypt else Raw.aeadDecrypt)
          ctx (aeadAlg spec) propq kb iv aad input tag

  pkeyEncrypt be padding key input =
    runNative be "pkeyEncrypt" (rsaCipherSupported padding) $ \ctx propq ->
      let kb = keyMaterialBytes key
          asked io = answer "pkeyEncrypt" [(Raw.errBadKey, CryptoBadKey "pkeyEncrypt" "public key DER rejected")] =<< io
      in case padding of
        RsaOaep params -> oaepNames "pkeyEncrypt" params $ \mdname mgfname ->
          asked (Raw.rsaOaepEncrypt ctx mdname mgfname (oaepLabel params) propq kb input)
        RsaPkcs1 -> asked (Raw.rsaPkcs1Encrypt ctx propq kb input)
        RsaX509 -> asked (Raw.rsaX509Encrypt ctx propq kb input)

  pkeyDecrypt be padding key input =
    runNative be "pkeyDecrypt" (rsaCipherSupported padding) $ \ctx propq ->
      let kb = keyMaterialBytes key
          asked io = answer "pkeyDecrypt" [(Raw.errBadKey, CryptoBadKey "pkeyDecrypt" "private key DER rejected")] =<< io
      in case padding of
        RsaOaep params -> oaepNames "pkeyDecrypt" params $ \mdname mgfname ->
          asked (Raw.rsaOaepDecrypt ctx mdname mgfname (oaepLabel params) propq kb input)
        RsaPkcs1 -> asked (Raw.rsaPkcs1Decrypt ctx propq kb input)
        RsaX509 -> asked (Raw.rsaX509Decrypt ctx propq kb input)

  generateKey be spec = runNative be "generateKey" (genSupported spec) $ \ctx propq ->
    let op = "generateKey"
        pairOr own io = fmap (fmap derPair) . answer op own =<< io
        pair = pairOr []
        fromDomain = pairOr [(Raw.errBadKey, CryptoBadKey op "domain parameters DER rejected")]
        onCurve = pairOr [(Raw.errBadParam, CryptoBadParam op "unknown curve")]
        bounded refusal io = maybe io (pure . EngineFail . CryptoBadParam op) refusal
    in case spec of
      GenEC ec -> ecPairVia Raw.ecGen ctx propq ec
      -- Parameters alone, as DER.
      GenDSAParams p q -> fmap (\der -> (KeyDer der, Nothing)) <$> (answer op [] =<< Raw.dsaGenParams ctx propq p q)
      GenDSAKeypair params -> fromDomain (Raw.dsaGenKeypair ctx propq params)
      GenDHKeypair params -> fromDomain (Raw.dhGenKeypair ctx propq params 0)
      GenDHKeypairSized bits params -> fromDomain (Raw.dhGenKeypair ctx propq params bits)
      GenEdDSAKeypair name -> onCurve (Raw.edwardsGen ctx propq (edwardsFetchName (BC8.unpack name)))
      GenXDHKeypair name -> onCurve (Raw.montgomeryGen ctx propq (BC8.unpack name))
      GenMLDSA alg -> pair (Raw.mldsaGen ctx propq (parameterSetName alg))
      GenSLHDSA alg -> pair (Raw.slhdsaGen ctx propq (parameterSetName alg))
      GenMLKEM alg -> pair (Raw.mlkemGen ctx propq (parameterSetName alg))
      GenRSA bits e -> bounded (rsaRefusal bits e) $
        pair (Raw.rsaGen ctx bits (integerToBE e) propq)
      -- Bytes of the library context's DRBG.
      GenSym alg n -> bounded (symRefusal alg n) $
        fmap (\bs -> (KeyBytes bs, Nothing)) <$> (answer op [] =<< Raw.randBytes ctx n)

  -- Mix the seed via RAND_add (additional input only, never
  -- a DRBG state replacement) with entropy estimate 0.0 (the
  -- shim's single named home, pinned by caseSeedEntropyHonesty).
  -- Empty seeds are a vacuous OK; oversize seeds are refused.
  seedRandom be seedBytes = runNative be "seedRandom" (const Nothing) $ \ctx _ ->
    if BS.length seedBytes > seedRandomMaxBytes
      then badParam "seedRandom" ("seed longer than " ++ show seedRandomMaxBytes ++ " bytes")
      else answer "seedRandom" [] =<< Raw.randSeed ctx seedBytes

  -- DRBG bytes in 1 MiB native windows.
  randomBytes be n = runNative be "randomBytes" (const Nothing) $ \ctx _ ->
    let go 0 acc = pure (EngineOk (BS.concat (reverse acc)))
        go remaining acc =
          onOk (answer "randomBytes" [] =<< Raw.randBytes ctx (min remaining generateRandomMaxBytes)) $ \bs ->
            go (remaining - BS.length bs) (bs : acc)
    in if n < 1
      then badParam "randomBytes" ("length must be positive: " ++ show n)
      else if n > generateRandomMaxBytes
        then badParam "randomBytes"
          ("length longer than " ++ show generateRandomMaxBytes ++ " bytes: " ++ show n)
        else go n []

  -- The shim answers the ciphertext and then the secret.
  kemEncapsulate be spec key = runNative be op (kemSupported spec) $ \ctx propq ->
    onOk (answer op [(Raw.errBadKey, CryptoBadKey op "public key rejected")]
        =<< Raw.mlkemEncaps ctx (parameterSetName (kemAlg spec)) propq (keyMaterialBytes key)) $ \packed ->
      pure $ if BS.length packed == kemCtLen (kemAlg spec) + kemSsLen (kemAlg spec)
        then EngineOk (BS.splitAt (kemCtLen (kemAlg spec)) packed)
        else EngineFail (CryptoNative op Raw.errNative
          ("encaps answer length " ++ show (BS.length packed) ++ " mismatches the set framing"))
    where op = "kemEncapsulate"

  -- FIPS 203 implicit rejection is the provider's: a malformed
  -- ciphertext of the right width gives a pseudorandom secret, never
  -- an error.
  kemDecapsulate be spec key ct = runNative be op (kemSupported spec) $ \ctx propq ->
    onOk (answer op [(Raw.errBadKey, CryptoBadKey op "private key rejected")]
        =<< Raw.mlkemDecaps ctx (parameterSetName (kemAlg spec)) propq (keyMaterialBytes key) ct) $ \ss ->
      pure $ if BS.length ss == kemSsLen (kemAlg spec)
        then EngineOk ss
        else EngineFail (CryptoNative op Raw.errNative
          ("decaps answer length " ++ show (BS.length ss) ++ " is not the secret's"))
    where op = "kemDecapsulate"

  -- The base is the caller's key, so a fault of it is a bad key; the
  -- peer comes in the mechanism parameters, so a fault of it is a bad
  -- parameter.
  ecdhDerive be spec priv peer = runNative be op (ecdhSupported spec) $ \ctx propq ->
    let base = keyMaterialBytes priv
        peerB = keyMaterialBytes peer
        refuse = pure . EngineFail . CryptoMechParamInvalid op
        agreed what io = answer op
          [ (Raw.errBadKey, CryptoBadKey op (what ++ " base key rejected"))
          , (Raw.errBadPeer, CryptoMechParamInvalid op (what ++ " peer rejected")) ] =<< io
        baseWidth = ecdsaCurveOfDer base >>= curveWidthOfName
        peerPoint = maybe peerB (`ecdhBarePoint` peerB) baseWidth
    in case xdhSecretWidth base of
      -- Montgomery: the peer is the bare u-coordinate, and clamping
      -- already clears the cofactor.
      Just w
        | spec == EcdhCofactor -> refuse "cofactor derive is not served over Montgomery curves"
        | BS.length peerB /= w -> refuse "XDH peer length does not match the curve"
        | otherwise -> agreed "XDH" (Raw.xdhDerive ctx propq base peerB)
      -- The base names its curve, a bare peer point only has a width.
      -- The shim decides whether the point is on the curve.
      Nothing -> case (baseWidth, ecdhPeerWidth peerPoint) of
        (Nothing, _) -> pure (EngineFail (CryptoBadKey op "ECDH base key is not on a covered curve"))
        (_, Nothing) -> refuse "ECDH peer is not on a covered curve"
        (Just w, Just pw)
          | w /= pw -> refuse "base/peer curve mismatch"
          | otherwise -> agreed "ECDH" (Raw.ecdhDerive ctx propq base peerPoint (spec == EcdhCofactor))
    where op = "ecdhDerive"

  -- Faults are told apart as for ECDH; the shim checks the peer's range.
  dhDerive be spec priv peer = runNative be op (dhSupported spec) $ \ctx propq ->
    let base = keyMaterialBytes priv
        peerB = keyMaterialBytes peer
    in if isNothing (dhPrimeWidthOfDer base)
      then pure (EngineFail (CryptoBadKey op "DH base key is not DH key DER"))
      else if BS.null peerB
        then pure (EngineFail (CryptoMechParamInvalid op "DH peer value is empty"))
        else answer op
          [ (Raw.errBadKey, CryptoBadKey op "DH base key rejected")
          , (Raw.errBadPeer, CryptoMechParamInvalid op "DH peer rejected") ]
          =<< Raw.dhDerive ctx propq base peerB
    where op = "dhDerive"

  pubFromPriv be priv = runNative be "pubFromPriv" (const Nothing) $ \ctx propq ->
    answer "pubFromPriv" [] =<< Raw.pubFromPriv ctx propq (keyMaterialBytes priv)

  -- A refused key comes back as 'CryptoBadKey'.
  checkKey be half der = runNative be "checkKey" (const Nothing) $ \ctx propq ->
    answer "checkKey" [] =<< Raw.checkKey ctx propq (half == KeyHalfPrivate) der

  -- Ownership rule R3: take-to-free is one masked transfer - no kill
  -- can strand a taken-but-unfreed handle. A no-op once closed.
  releaseResource (OSSL4Backend env) rid = withEnvGate env $ mask_ $ do
    mapM_ Raw.digestFree =<< takeRegistry (osslDigests env) rid
    mapM_ (Raw.hmacFree . heHandle) =<< takeRegistry (osslHmacs env) rid

-- ---------------------------------------------------------------------------
-- Operations the test gates share with the instance
-- ---------------------------------------------------------------------------

type RawDigest = Ptr Raw.OsslLibCtx -> String -> String -> Maybe Int -> ByteString -> IO (Either Int ByteString)
type RawXof = Ptr Raw.OsslLibCtx -> String -> String -> ByteString -> Int -> IO (Either Int ByteString)
type RawDigestInit = Ptr Raw.OsslLibCtx -> String -> String -> Maybe Int -> IO (Ptr Raw.DigestHandle)
type RawEcGen = Ptr Raw.OsslLibCtx -> String -> String -> IO (Either Int (ByteString, ByteString))

digestVia :: RawDigest -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> IO (EngineResult ByteString)
digestVia native be alg msg = runNative be "digest" (digestSupported alg) $ \ctx propq ->
  named "digest" alg (digestFetchName alg) $ \mdname ->
    answer "digest" [] =<< native ctx mdname propq (digestSizedOut alg) msg

xofVia :: RawXof -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> Int -> IO (EngineResult ByteString)
xofVia native be alg msg outLen = runNative be "digestXof" (`xofServable` alg) $ \ctx propq ->
  named "digestXof" alg (xofFetchName alg) $ \mdname ->
    answer "digestXof" [] =<< native ctx mdname propq msg outLen

digestInitVia :: RawDigestInit -> BackendEnv OpenSSL4 -> DigestAlg -> IO (EngineResult EngineResourceId)
digestInitVia native be alg = runGuarded be "digestInit" (digestSupported alg) $ \env ->
  named "digestInit" alg (digestFetchName alg) $ \mdname ->
    register env "digestInit" osslDigests id Raw.digestFree $
      native (osslCtx env) mdname (osslPropQ env) (digestSizedOut alg)

digestFinalVia :: (Ptr Raw.DigestHandle -> IO (Either Int ByteString))
  -> BackendEnv OpenSSL4 -> EngineResourceId -> IO (EngineResult ByteString)
digestFinalVia native be rid = consume be "digestFinal" osslDigests rid $ \h ->
  answer "digestFinal" [] =<< native h

ecPairVia :: RawEcGen -> Ptr Raw.OsslLibCtx -> String -> EcSpec -> IO (EngineResult (KeyMaterial, Maybe KeyMaterial))
ecPairVia native ctx propq ec =
  fmap derPair <$> (answer "generateKey" [] =<< native ctx (ecGroupName (ecCurve ec)) propq)

#ifdef HSK_OSSL4_TEST_HOOKS
-- TEST-ONLY gated operations: the same code over the gated native
-- entries. Tests create one gate per case via their own FFI.

digestOneShotGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> IO (EngineResult ByteString)
digestOneShotGated = digestVia . Raw.digestGated

digestXofGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> Int -> IO (EngineResult ByteString)
digestXofGated = xofVia . Raw.digestXofGated

digestInitGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> IO (EngineResult EngineResourceId)
digestInitGated = digestInitVia . Raw.digestInitGated

digestFinalGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> EngineResourceId -> IO (EngineResult ByteString)
digestFinalGated = digestFinalVia . Raw.digestFinalGated

generateKeyECGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> EcSpec -> IO (EngineResult (KeyMaterial, Maybe KeyMaterial))
generateKeyECGated gate be ec = runNative be "generateKey" (genSupported (GenEC ec)) $ \ctx propq ->
  ecPairVia (Raw.ecGenGated gate) ctx propq ec
#endif

-- ---------------------------------------------------------------------------
-- The gate and the registries
-- ---------------------------------------------------------------------------

-- | The exclusive environment lifetime gate: runs the action holding
-- @osslGate@, released on every exit (a kill while blocked in the
-- take aborts the wait with the gate untouched - 'takeMVar' stays
-- interruptible under 'bracket_'s mask), and keeps the native
-- environment alive across it. Callers must never nest takes and must
-- acquire the gate before any registry 'MVar'
-- (environment-then-registry lock order). No caller-supplied callback
-- ever runs under the gate - only native calls and registry transfers.
withEnvGate :: OSSL4Env -> IO a -> IO a
withEnvGate env action =
  bracket_ (takeMVar (osslGate env)) (putMVar (osslGate env) ()) $
    withForeignPtr (osslEnv env) (const action)

-- | Gate-then-run for execute paths: answers 'CryptoInvalidState' on
-- a closed backend. The gate makes the closed check and the action
-- atomic with respect to 'closeBackend'.
withOpenBackend :: OSSL4Env -> String -> IO (EngineResult a) -> IO (EngineResult a)
withOpenBackend env op action = withEnvGate env $ do
  closed <- readMVar (osslClosed env)
  if closed
    then pure (EngineFail (CryptoInvalidState op "backend is closed"))
    else action

-- | Guard-then-gate: the capability check answers FIRST (even on a
-- closed backend, so the guard-before-native law is observable),
-- then the lifetime gate and the closed check, then the action.
runGuarded :: BackendEnv OpenSSL4 -> String -> (BackendCaps -> Maybe String)
  -> (OSSL4Env -> IO (EngineResult a)) -> IO (EngineResult a)
runGuarded (OSSL4Backend env) op refusal action = case refusal (osslCaps env) of
  Just why -> pure (EngineFail (CryptoUnsupported op why))
  Nothing -> withOpenBackend env op (action env)

-- | 'runGuarded' for the calls that need only the native context and
-- the property query.
runNative :: BackendEnv OpenSSL4 -> String -> (BackendCaps -> Maybe String)
  -> (Ptr Raw.OsslLibCtx -> String -> IO (EngineResult a)) -> IO (EngineResult a)
runNative be op refusal action =
  runGuarded be op refusal $ \env -> action (osslCtx env) (osslPropQ env)

-- | Ownership rule R2: start a native context and register it under a
-- new id, in one masked transfer - an interruption after the start
-- frees the handle instead of leaking it. Both registries draw their
-- ids from one counter, so an id names one context.
register :: OSSL4Env -> String -> (OSSL4Env -> Registry v) -> (Ptr h -> v) -> (Ptr h -> IO ())
  -> IO (Ptr h) -> IO (EngineResult EngineResourceId)
register env op registry entry free start = mask_ $ do
  h <- start
  if h == nullPtr
    then answer op [] (Left Raw.errNative)
    else EngineOk <$> (insert (entry h) `onException` free h)
  where
    insert v = do
      n <- modifyMVar (osslNextId env) $ \n -> pure (n + 1, n)
      modifyMVar_ (registry env) $ pure . Map.insert n v
      pure (EngineResourceId n)

-- | Use a live context. Ownership rule R4: the use runs UNDER the
-- registry lock, so a concurrent take (final\/release\/close) waits
-- for it and the handle never escapes unguarded.
borrow :: BackendEnv OpenSSL4 -> String -> (OSSL4Env -> Registry v) -> EngineResourceId
  -> (v -> IO (EngineResult a)) -> IO (EngineResult a)
borrow (OSSL4Backend env) op registry rid use = withOpenBackend env op $
  withBorrowedRegistry (registry env) rid (maybe (pure (EngineFail (CryptoResourceGone op rid))) use)

-- | Finish a live context. Ownership rule R3: the masked take hands
-- the handle to the consuming helper, which transfers destruction to C
-- exactly at call entry; post-entry cleanup owns only the output
-- buffer. There is deliberately no 'onException' free here: after C
-- consumes the handle any Haskell free would double-free.
consume :: BackendEnv OpenSSL4 -> String -> (OSSL4Env -> Registry v) -> EngineResourceId
  -> (v -> IO (EngineResult a)) -> IO (EngineResult a)
consume (OSSL4Backend env) op registry rid final = withOpenBackend env op $ mask_ $
  takeRegistry (registry env) rid
    >>= maybe (pure (EngineFail (CryptoResourceGone op rid))) final

-- | Borrow a registry entry under the lock. Exception-safe: a throw
-- or kill inside the use restores the lock with the entry intact.
withBorrowedRegistry :: Registry v -> EngineResourceId -> (Maybe v -> IO a) -> IO a
withBorrowedRegistry mv (EngineResourceId n) k = withMVar mv (k . Map.lookup n)

takeRegistry :: Registry v -> EngineResourceId -> IO (Maybe v)
takeRegistry mv (EngineResourceId n) = modifyMVar mv $ \m ->
  pure (Map.delete n m, Map.lookup n m)

-- ---------------------------------------------------------------------------
-- Answers
-- ---------------------------------------------------------------------------

-- | The engine's answer to a native one. Without memory OpenSSL can call
-- a good key or a good signature bad, so that is asked before the code.
-- The listed codes say what they mean in this operation; 'nativeFail'
-- knows the others.
answer :: String -> [(Int, CryptoError)] -> Either Int a -> IO (EngineResult a)
answer _ _ (Right a) = pure (EngineOk a)
answer op own (Left code) = do
  outOfMemory <- Raw.outOfMemory
  if outOfMemory
    then EngineFail (CryptoNoMemory op) <$ Raw.lastError
    else maybe (nativeFail op code) (pure . EngineFail) (lookup code own)

nativeFail :: String -> Int -> IO (EngineResult a)
nativeFail op code
  | code == Raw.errBadParam = badParam op "native parameter rejected"
  | code == Raw.errBadKey = pure (EngineFail (CryptoBadKey op "native key rejected"))
  | code == Raw.errAuthFail = pure (EngineFail (CryptoAuthFailed op))
  | code == Raw.errSigLen = pure (EngineFail (CryptoSigLenRange op))
  | code == Raw.errNoMem = pure (EngineFail (CryptoNoMemory op))
  | otherwise = EngineFail . CryptoNative op code <$> Raw.lastError

badParam :: String -> String -> IO (EngineResult a)
badParam op = pure . EngineFail . CryptoBadParam op

-- | The answer of a native call that gives only a return code.
done :: String -> Int -> IO (EngineResult ())
done op rc = answer op [] (if rc == 0 then Right () else Left rc)

-- | Go on with a good answer.
onOk :: IO (EngineResult a) -> (a -> IO (EngineResult b)) -> IO (EngineResult b)
onOk io k = io >>= \r -> case r of
  EngineFail err -> pure (EngineFail err)
  EngineOk a -> k a

-- | Go on with the provider's name of an algorithm. The guards admit
-- only what has one, so the refusal is typed but not reached.
named :: Show s => String -> s -> Maybe n -> (n -> IO (EngineResult a)) -> IO (EngineResult a)
named op spec name k = maybe (unsupported op spec) k name

unsupported :: Show s => String -> s -> IO (EngineResult a)
unsupported op spec = pure (EngineFail (CryptoUnsupported op ("no provider name: " ++ show spec)))

-- | The answer of a native check: 1 is valid, 0 is a mismatch.
verdict :: String -> String -> Int -> IO (EngineResult ())
verdict op malformed rc = case rc of
  1 -> pure (EngineOk ())
  code -> answer op
    [ (0, CryptoAuthFailed op)
    , (Raw.errBadKey, CryptoBadKey op "public key DER rejected")
    , (Raw.errBadParam, CryptoBadParam op malformed) ] (Left code)

derPair :: (ByteString, ByteString) -> (KeyMaterial, Maybe KeyMaterial)
derPair (priv, pub) = (KeyDer priv, Just (KeyDer pub))

-- ---------------------------------------------------------------------------
-- MACs
-- ---------------------------------------------------------------------------

macTag :: Ptr Raw.OsslLibCtx -> String -> String -> MacSpec -> ByteString -> ByteString -> IO (EngineResult ByteString)
macTag ctx propq op spec kb msg = case spec of
  MacHMAC alg trunc -> named op alg (digestFetchName alg) $ \mdname ->
    fmap (truncated trunc) <$> tag (Raw.hmac ctx mdname propq (digestSizedOut alg) kb msg)
  MacPoly1305 -> tag (Raw.poly1305 ctx propq kb msg)
  MacKMAC128 len custom -> tag (Raw.kmac ctx "KMAC128" propq kb custom msg len)
  MacKMAC256 len custom -> tag (Raw.kmac ctx "KMAC256" propq kb custom msg len)
  where
    tag io = answer op [] =<< io

finalTag :: String -> HmacEntry -> IO (EngineResult ByteString)
finalTag op e = fmap (truncated (heTrunc e)) <$> (answer op [] =<< Raw.hmacFinal (heHandle e))

-- | The tag of a GENERAL mechanism is the start of the full one.
truncated :: Maybe Int -> ByteString -> ByteString
truncated = maybe id BS.take

-- | Compare a computed tag with the candidate: a length mismatch
-- alone disproves it, anything else compares in constant time.
checkTag :: String -> ByteString -> EngineResult ByteString -> EngineResult Bool
checkTag _ _ (EngineFail err) = EngineFail err
checkTag op tag (EngineOk good)
  | BS.length good /= BS.length tag = EngineFail (CryptoSigLenRange op)
  | foldl' (\acc (x, y) -> acc .|. (x `xor` y)) 0 (BS.zip good tag) == 0 = EngineOk True
  | otherwise = EngineFail (CryptoAuthFailed op)

-- ---------------------------------------------------------------------------
-- Signatures
-- ---------------------------------------------------------------------------

offCurve :: String -> IO (EngineResult a)
offCurve op = pure (EngineFail (CryptoBadKey op "EC key is not DER on a covered curve"))

-- | The digest name and the raw flag of a spec that signs either a
-- message or a digest the caller made.
hashed :: Show s => String -> s -> Maybe DigestAlg -> (String -> Bool -> IO (EngineResult a)) -> IO (EngineResult a)
hashed _ _ Nothing k = k "" True
hashed op spec (Just alg) k = named op spec (digestFetchName alg) (`k` False)

sigWantRaw :: SigSpec -> Bool
sigWantRaw (SigECDSA ec _) = ecEncoding ec == "RAW"
sigWantRaw (SigDSA enc _) = enc == "RAW"
sigWantRaw _ = False

-- | Empty is pure mode without a context.
contextParam :: ByteString -> Maybe ByteString
contextParam context = if BS.null context then Nothing else Just context

pssNames :: String -> PssParams -> (String -> String -> IO (EngineResult a)) -> IO (EngineResult a)
pssNames op p = digestPair op p (pssHash p) (pssMgf p)

oaepNames :: String -> OaepParams -> (String -> String -> IO (EngineResult a)) -> IO (EngineResult a)
oaepNames op p = digestPair op p (oaepHash p) (oaepMgf p)

digestPair :: Show s => String -> s -> DigestAlg -> DigestAlg -> (String -> String -> IO (EngineResult a)) -> IO (EngineResult a)
digestPair op spec hash mgf k =
  named op spec ((,) <$> digestFetchName hash <*> digestFetchName mgf) (uncurry k)

-- | The digest name, the input and the prehash flag of one X9.31 call.
-- The length of a caller's digest selects the provider's hash id
-- (20\/32\/48\/64 bytes); the provider has no X9.31 id for any digest
-- but these four, so the others are refused.
x931Input :: String -> Maybe DigestAlg -> ByteString
  -> (String -> ByteString -> Bool -> IO (EngineResult a)) -> IO (EngineResult a)
x931Input op hash msg k = case hash of
  Just alg -> named op hash (lookup alg [ (d, name) | (_, d, name) <- ids ]) $ \name -> k name msg False
  Nothing -> named op hash (lookup (BS.length bare) [ (n, name) | (n, _, name) <- ids ]) $ \name -> k name bare True
  where
    bare = rsaX931BareDigest msg
    ids = [ (n, d, name) | d <- [D_SHA1, D_SHA256, D_SHA384, D_SHA512]
          , Just n <- [digestOutLen d], Just name <- [digestFetchName d] ]

-- ---------------------------------------------------------------------------
-- Key generation bounds
-- ---------------------------------------------------------------------------

rsaRefusal :: Int -> Integer -> Maybe String
rsaRefusal bits e
  | not (rsaModulusOk bits) = Just ("RSA modulus size is not generated: " ++ show bits)
  | e < 3 || even e = Just ("RSA keygen exponent must be odd and >= 3: " ++ show e)
  | otherwise = Nothing

symRefusal :: String -> Int -> Maybe String
symRefusal alg n = case symKeygenLens alg of
  Nothing -> Just ("symmetric keygen not in set: " ++ alg)
  Just lens
    | lenOk lens n -> Nothing
    | otherwise -> Just (alg ++ " keygen length must be " ++ lenDesc lens ++ ": " ++ show n)

-- ---------------------------------------------------------------------------
-- Ciphers
-- ---------------------------------------------------------------------------

cipherRun :: BackendEnv OpenSSL4 -> String -> Bool -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ByteString)
cipherRun be op enc spec key iv input = runNative be op (cipherSupported spec) $ \ctx propq ->
  let kb = keyMaterialBytes key
  in case cipherRefusal enc spec (BS.length kb) (BS.length iv) (BS.length input) of
    Just why -> badParam op why
    Nothing -> answer op [] =<< cipherNative ctx propq enc spec kb iv input

-- | Why these lengths do not fit the cipher, if they do not.
cipherRefusal :: Bool -> CipherSpec -> Int -> Int -> Int -> Maybe String
cipherRefusal enc spec keyLen ivLen len
  | keyLen `notElem` cfKeyLens facts =
      Just ("key length " ++ show keyLen ++ " not accepted by " ++ show spec)
  | not (cipherIvLenOk spec ivLen) =
      Just ("iv length " ++ show ivLen ++ " not accepted by " ++ show spec)
  | len `mod` cfUnit facts /= 0 =
      Just ("input length must be a multiple of " ++ show (cfUnit facts) ++ " (no padding)")
  | Just bits <- rc2BitsOf spec, bits < 1 || bits > 1024 =
      Just ("RC2 effective bits " ++ show bits ++ " outside 1..1024 (R2 fail-closed)")
  | otherwise = case cfWay facts of
      CipherKw
        | len < 16 -> Just "KW input must be at least 16 bytes (RFC 3394)"
        | not enc && len < 24 ->
            Just "KW ciphertext must be at least 24 bytes (16-byte minimum plaintext plus IV)"
      CipherKwp
        | len == 0 -> Just
            "KWP input must be non-empty (the provider answers empty input with a vacuous 0-byte success)"
        | not enc && (len < 16 || len `mod` 8 /= 0) ->
            Just "KWP ciphertext must be a multiple of 8, at least 16 bytes"
      CipherXts
        | len < 16 -> Just "XTS input must be at least 16 bytes (IEEE 1619 data unit)"
      _ -> Nothing
  where
    facts = cipherFacts spec

-- | The native entry of a cipher. ChaCha20 takes its counter and nonce
-- as the 16-byte IV, XTS its tweak, and a wrap its alternate initial
-- value (empty selects the fixed one).
cipherNative :: Ptr Raw.OsslLibCtx -> String -> Bool -> CipherSpec -> ByteString -> ByteString -> ByteString -> IO (Either Int ByteString)
cipherNative ctx propq enc spec key = case cfWay facts of
  CipherPlain -> Raw.cipherCbc ctx name propq enc threeKeys
  CipherCts -> Raw.cipherCts ctx name propq enc key
  CipherKw -> Raw.cipherWrap ctx name propq enc False key
  CipherKwp -> Raw.cipherWrap ctx name propq enc True key
  CipherXts -> Raw.cipherXts ctx name propq enc key
  -- Variable key lengths need the two-step init, and RC2 the
  -- effective bits (0 for every other cipher).
  CipherLegacy -> Raw.cipherLegacy ctx name legacyPropQ enc key (fromMaybe 0 (rc2BitsOf spec))
  where
    facts = cipherFacts spec
    name = cfName facts
    -- The provider takes two-key Triple-DES as K1||K2||K1.
    threeKeys
      | spec `elem` [C_DES3_CBC, C_DES3_ECB] && BS.length key == 16 = key <> BS.take 8 key
      | otherwise = key

-- | The ciphers of the legacy provider are fetched by name of it: the
-- environment's own query may keep them out.
legacyPropQ :: String
legacyPropQ = "provider=legacy"

-- ---------------------------------------------------------------------------
-- AEAD
-- ---------------------------------------------------------------------------

aeadRun :: BackendEnv OpenSSL4 -> String -> AeadSpec -> KeyMaterial -> ByteString
  -> (Ptr Raw.OsslLibCtx -> String -> ByteString -> IO (Either Int ByteString)) -> IO (EngineResult ByteString)
aeadRun be op spec key iv native = runNative be op (const Nothing) $ \ctx propq ->
  let kb = keyMaterialBytes key
  in case aeadRefusal spec (BS.length kb) (BS.length iv) of
    Just why -> badParam op why
    Nothing -> answer op [] =<< native ctx propq kb

-- | Why these lengths do not fit the AEAD, if they do not.
aeadRefusal :: AeadSpec -> Int -> Int -> Maybe String
aeadRefusal spec keyLen nonceLen = case lookup (aeadAlg spec) aeadFacts of
  Nothing -> Just ("AEAD algorithm " ++ show (aeadAlg spec) ++ " is not served")
  Just (wantKey, (lo, hi), tags)
    | keyLen /= wantKey ->
        Just ("key length " ++ show keyLen ++ " not accepted by " ++ aeadAlg spec)
    | nonceLen /= aeadNonceLen spec || nonceLen < lo || nonceLen > hi ->
        Just ("nonce length " ++ show nonceLen ++ " does not match spec " ++ show (aeadNonceLen spec))
    | aeadTagLen spec `notElem` tags ->
        Just ("tag length " ++ show (aeadTagLen spec) ++ " is not approved")
    | otherwise -> Nothing

-- | Each served AEAD: the key length, the nonce bounds and the
-- approved tag lengths (GCM: SP 800-38D, CCM: SP 800-38C).
aeadFacts :: [(String, (Int, (Int, Int), [Int]))]
aeadFacts =
  [ ("AES-" ++ show (8 * n) ++ "-" ++ mode, (n, nonce, tags))
  | n <- aesKeyLens
  , (mode, nonce, tags) <-
      [ ("GCM", (1, maxBound), [4, 8, 12, 13, 14, 15, 16])
      , ("CCM", (7, 13), [4, 6, 8, 10, 12, 14, 16]) ] ]
  ++ [("ChaCha20-Poly1305", (32, (12, 12), [16]))]

-- | CCM has its own native entries.
isCcm :: AeadSpec -> Bool
isCcm spec = "-CCM" `isSuffixOf` aeadAlg spec
