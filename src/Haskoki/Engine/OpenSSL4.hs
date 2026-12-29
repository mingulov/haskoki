{- | OpenSSL 4 crypto backend: the first REAL engine.

Owns one private @OSSL_LIB_CTX@ per 'BackendEnv' (explicit
@"default"@ + @"legacy"@ providers + property query, never a
PKCS#11-backed provider, never process-global cleanup) behind a
single 'ForeignPtr'
whose finalizer tears providers down before the context. Multipart
digest handles live in an explicit registry keyed by
'EngineResourceId'; key references resolve through a small material
registry. 'ForeignPtr's live ONLY here (and the private
'Haskoki.FFI.OpenSSL4.Raw' imports), never in 'Haskoki.Engine.Backend'
types or the pure core.

Original capability set (narrow by design; recipes extend it):

* digest: SHA-256 one-shot + multipart;
* MAC: HMAC-SHA-256, full tag only;
* cipher: AES-256-CBC without padding (block-aligned input only);
* signatures: ECDSA P-256 / SHA-256 with explicit DER or RAW encodings.

Every execute path checks its capability predicate BEFORE touching
native state; misses answer 'BackendUnsupported' with no fallback.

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
  ('withBorrowedRegistry'), so close\/release waits for permitted
  in-flight use; raw pointers never escape the lock. Snapshot
  lookup ('lookupRegistry') is restricted to immutable values (key
  material), which cannot dangle.
* Environment lifetime gate: every supported method holds the
  exclusive @osslGate@ across its work, and 'closeBackend' takes the
  same gate - so close waits for in-flight native borrowers and
  post-close stateful work answers 'BackendInvalidState' instead of
  touching freed state. Lock order is environment-then-registry;
  composite entries split into unleased private workers (one lease
  per call, never nested); no caller-supplied callback runs under
  the gate. Pure\/total operations (key-reference passthrough,
  cached capability reads) hold the gate but stay total, even
  post-close.
* Reachability is lifetime, never coordination: 'ForeignPtr's keep
  the native env alive across each use ('withForeignPtr'); every
  ownership transfer is an explicit masked step, never GC timing.
-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE TypeFamilies #-}
-- No full laziness: it floats constant subexpressions (capability
-- name lists, note tables) out of 'ossl4Caps' and 'probeCaps' into
-- shared top-level thunks that concurrent opens then dup-evaluate,
-- which GHC's RTS can turn into a whole-process deadlock (see
-- 'forceCaps', GHC #27272). Shared tables here are explicit, normalized
-- CAFs.
{-# OPTIONS_GHC -fno-full-laziness #-}
module Haskoki.Engine.OpenSSL4
  ( OpenSSL4 (..)
  , withBorrowedRegistry
  , lookupRegistry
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
    -- * TEST-ONLY capability tables
  , ossl4StaticCaps
  , ossl4StaticCapsBuild
  ) where

import Control.Concurrent.MVar (MVar, modifyMVar, newMVar, putMVar, readMVar, takeMVar, withMVar)
import Control.Exception (bracket_, evaluate, mask, mask_, onException, uninterruptibleMask_)
import Control.Monad (filterM)
import Data.Bits (xor, (.|.))
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.ByteString (ByteString)
import Data.List (intercalate)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (isNothing)
import qualified Data.Set as Set
import Data.Word (Word32)
import Foreign.ForeignPtr (ForeignPtr, finalizeForeignPtr, newForeignPtr, withForeignPtr)
import Foreign.Ptr (Ptr, nullPtr)

import qualified Haskoki.FFI.OpenSSL4.Raw as Raw
import Haskoki.Der (coveredCurveNames, edwardsCurveNames, integerToBE, montgomeryCurveNames)
import Haskoki.Engine.Backend
import Haskoki.Engine.OpenSSL4.Pqc (mldsaContext, mldsaNativeAlg, osslMldsaNotes, osslMldsaSpecNames, prehashSignMessage, prehashVerifyMessage, slhdsaContext, slhdsaNativeAlg, osslSlhdsaNotes, osslSlhdsaSpecNames, t16MldsaLevels, t16SlhdsaSets)
import Haskoki.Recipe.Dh (dhPrimeWidthOfDer)
import Haskoki.Recipe.Ecdh (curveWidthOfName, ecdhBarePoint, ecdhPeerWidth, xdhSecretWidth)
import Haskoki.Recipe.Ecdsa (ecdsaCurveOfDer)
import Haskoki.Recipe.RsaX931 (rsaX931BareDigest)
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

-- | Backend handle: private native env + registries. The cached
-- 'osslCtx' pointer is valid only while 'osslEnv' is alive; every use
-- runs inside 'withForeignPtr'.
data OSSL4Env = OSSL4Env
  { osslEnv :: !(ForeignPtr Raw.OsslEnv)
  , osslCtx :: !(Ptr Raw.OsslLibCtx)
  , osslPropQ :: !String
  , osslCaps :: !BackendCaps
  , osslDigests :: !(MVar (Map Word32 (Ptr Raw.DigestHandle)))
  , osslHmacs :: !(MVar (Map Word32 HmacEntry))
  , osslKeys :: !(MVar (Map Word32 KeyMaterial))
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
    then pure (EngineFail (BackendNative "open" (-1) "OSSL_LIB_CTX_new failed"))
    else do
      ePre <- restore (loadAndCheck envp) `onException` Raw.envFree envp
      case ePre of
        Left err -> Raw.envFree envp >> pure (EngineFail err)
        Right (ctx, version) -> do
          fenv <- newForeignPtr Raw.envFreeFinalizer envp
          digests <- newMVar Map.empty
          hmacs <- newMVar Map.empty
          keys <- newMVar Map.empty
          nextId <- newMVar 1
          closed <- newMVar False
          gate <- newMVar ()
          let env = OSSL4Env fenv ctx propq (ossl4Caps version propq) digests hmacs keys nextId closed gate
          caps <- restore (probeCaps env) `onException` finalizeForeignPtr fenv
          pure (EngineOk (OSSL4Backend env { osslCaps = caps }))
  where
    loadAndCheck :: Ptr Raw.OsslEnv -> IO (Either BackendError (Ptr Raw.OsslLibCtx, String))
    loadAndCheck envp = do
      loadRc <- loadProv envp "default"
      if loadRc /= 0
        then do
          detail <- Raw.lastError
          pure (Left (BackendNative "open" loadRc ("the default provider cannot be loaded (" ++ detail ++ ")")))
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
              pure (Left (BackendNative "open" legacyRc ("the legacy provider cannot be loaded ("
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
  withBorrowedRegistry (osslDigests env) (unEngineResourceId rid) $ \mh ->
    case mh of
      Nothing -> pure Nothing
      Just h -> either (const Nothing) Just
        <$> withForeignPtr (osslEnv env) (\_ -> Raw.digestExport h)

-- | Load exported state into a fresh context of the same digest;
-- 'False' when the context is gone or the state does not fit it.
digestImport :: BackendEnv OpenSSL4 -> EngineResourceId -> ByteString -> IO Bool
digestImport (OSSL4Backend env) rid state = withEnvGate env $
  withBorrowedRegistry (osslDigests env) (unEngineResourceId rid) $ \mh ->
    case mh of
      Nothing -> pure False
      Just h -> (== 0)
        <$> withForeignPtr (osslEnv env) (\_ -> Raw.digestImport h state)

instance CryptoBackend OpenSSL4 where
  data BackendEnv OpenSSL4 = OSSL4Backend !OSSL4Env

  backendName _ = "openssl4"

  openBackend propq = openBackendWith Raw.envNew Raw.envLoad propq

  -- Lifetime gate, closer half: the exclusive take waits out
  -- in-flight borrowers; the drain then runs uninterruptibly (the
  -- frees are safe foreign calls, still killable under a plain
  -- mask) so a kill can only land in the gate wait - where it
  -- aborts the wait with the gate untouched - never mid-drain.
  -- Concurrent and repeat closes serialize into the single drain.
  closeBackend (OSSL4Backend env) = withEnvGate env $ uninterruptibleMask_ $
    modifyMVar (osslClosed env) $ \wasClosed ->
      if wasClosed
        then pure (True, ())
        else do
          hs <- modifyMVar (osslDigests env) $ \m -> pure (Map.empty, Map.elems m)
          mapM_ Raw.digestFree hs
          es <- modifyMVar (osslHmacs env) $ \m -> pure (Map.empty, Map.elems m)
          mapM_ (Raw.hmacFree . heHandle) es
          modifyMVar (osslKeys env) $ \_ -> pure (Map.empty, ())
          finalizeForeignPtr (osslEnv env)
          pure (True, ())

  -- Gated (serialized against the close drain) but total: the
  -- cached caps answer even post-close.
  queryCapabilities (OSSL4Backend env) = withEnvGate env $ pure (osslCaps env)

  digestOneShot be alg msg = runGuarded be "digest" (digestSupported be alg) $ \env ->
    case digestFetchName alg of
      Nothing -> pure (EngineFail (BackendUnsupported "digest"
        ("XOF needs an explicit output length: " ++ show alg)))
      Just mdname -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          case digestSizedOut alg of
            Just nn -> Raw.digestSized (osslCtx env) mdname (osslPropQ env) msg nn
            Nothing -> Raw.digest (osslCtx env) mdname (osslPropQ env) msg
        nativeOut "digest" r

  digestInit be alg = runGuarded be "digestInit" (digestSupported be alg) $ \env ->
    case digestFetchName alg of
      Nothing -> pure (EngineFail (BackendUnsupported "digestInit"
        ("XOF needs an explicit output length: " ++ show alg)))
      -- Ownership rule R2: alloc-to-register is one masked transfer - an
      -- interruption after alloc frees the handle instead of
      -- leaking it, and no kill can land between the two steps.
      Just mdname -> mask_ $ do
        h <- withForeignPtr (osslEnv env) $ \_ ->
          case digestSizedOut alg of
            Just nn -> Raw.digestInitSized (osslCtx env) mdname (osslPropQ env) nn
            Nothing -> Raw.digestInit (osslCtx env) mdname (osslPropQ env)
        if h == nullPtr
          then do
            detail <- Raw.lastError
            pure (EngineFail (BackendNative "digestInit" (-1) detail))
          else EngineOk <$> (allocResource env h `onException`
            (withForeignPtr (osslEnv env) $ \_ -> Raw.digestFree h))

  digestUpdate (OSSL4Backend env) rid msg =
    -- Lifetime gate first (environment-then-registry lock order),
    -- then ownership rule R4: the handle is borrowed UNDER the
    -- registry lock - a concurrent take (final\/release\/close)
    -- waits for this use, and the raw pointer never escapes
    -- unguarded. The borrow continuation is backend-internal (the
    -- FFI use itself), never a caller-supplied callback.
    withOpenBackend env "digestUpdate" $
      withBorrowedRegistry (osslDigests env) (unEngineResourceId rid) $ \mh ->
        case mh of
          Nothing -> pure (EngineFail (BackendResourceGone "digestUpdate" rid))
          Just h -> do
            rc <- withForeignPtr (osslEnv env) $ \_ -> Raw.digestUpdate h msg
            if rc == 0
              then pure (EngineOk ())
              else do
                detail <- Raw.lastError
                pure (EngineFail (BackendNative "digestUpdate" rc detail))

  digestFinal (OSSL4Backend env) rid = withOpenBackend env "digestFinal" $ mask_ $ do
    mh <- takeRegistry (osslDigests env) rid
    case mh of
      Nothing -> pure (EngineFail (BackendResourceGone "digestFinal" rid))
      Just h -> do
        -- Ownership rule R3: the masked take hands the handle
        -- to the consuming helper, which transfers destruction to C
        -- exactly at call entry; post-entry cleanup owns only the
        -- output buffer. There is deliberately no 'onException'
        -- free here: after C consumes the handle any Haskell free
        -- would double-free.
        r <- withForeignPtr (osslEnv env) $ \_ -> Raw.digestFinal h
        nativeOut "digestFinal" r

  digestXof be alg msg outLen = runGuarded be "digestXof" (xofSupported be alg) $ \env ->
    case xofFetchName alg of
      -- Unreachable post-guard (the guard admits XOF algs only,
      -- all of which fetch); typed, never a crash.
      Nothing -> pure (EngineFail (BackendUnsupported "digestXof"
        ("no fetch name: " ++ show alg)))
      Just mdname -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.digestXof (osslCtx env) mdname (osslPropQ env) msg outLen
        nativeOut "digestXof" r

  macSign be spec key msg = runGuarded be "mac" (macSupported be spec) $ \env ->
    case spec of
      MacHMAC alg trunc -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> case digestFetchName alg of
            -- Unreachable post-guard (the guard only admits
            -- fixed-width digests, all of which fetch); typed, never
            -- a crash.
            Nothing -> pure (EngineFail (BackendUnsupported "mac"
              ("no fetch name: " ++ show alg)))
            Just mdname -> do
              r <- withForeignPtr (osslEnv env) $ \_ ->
                case digestSizedOut alg of
                  Just nn -> Raw.hmacSized (osslCtx env) mdname (osslPropQ env) kb msg nn
                  Nothing -> Raw.hmac (osslCtx env) mdname (osslPropQ env) kb msg
              takeTag trunc <$> nativeOut "mac" r
      MacPoly1305 -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.poly1305 (osslCtx env) (osslPropQ env) kb msg
            nativeOut "mac" r
      MacKMAC128 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmac (osslCtx env) "KMAC128" (osslPropQ env) kb custom msg outLen
            nativeOut "mac" r
      MacKMAC256 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmac (osslCtx env) "KMAC256" (osslPropQ env) kb custom msg outLen
            nativeOut "mac" r
      _ -> pure (EngineFail (BackendUnsupported "mac"
        ("non-HMAC/Poly1305/KMAC spec: " ++ show spec)))

  macVerify be spec key msg tag = runGuarded be "macVerify" (macSupported be spec) $ \env ->
    case spec of
      MacHMAC alg trunc -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> case digestFetchName alg of
            Nothing -> pure (EngineFail (BackendUnsupported "macVerify"
              ("no fetch name: " ++ show alg)))
            Just mdname -> do
              r <- withForeignPtr (osslEnv env) $ \_ ->
                case digestSizedOut alg of
                  Just nn -> Raw.hmacSized (osslCtx env) mdname (osslPropQ env) kb msg nn
                  Nothing -> Raw.hmac (osslCtx env) mdname (osslPropQ env) kb msg
              case r of
                Left code -> nativeFail "macVerify" code
                Right good -> pure (checkTag "macVerify" trunc good tag)
      MacPoly1305 -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.poly1305 (osslCtx env) (osslPropQ env) kb msg
            case r of
              Left code -> nativeFail "macVerify" code
              Right good -> pure (checkTag "macVerify" Nothing good tag)
      MacKMAC128 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmac (osslCtx env) "KMAC128" (osslPropQ env) kb custom msg outLen
            case r of
              Left code -> nativeFail "macVerify" code
              Right good -> pure (checkTag "macVerify" Nothing good tag)
      MacKMAC256 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmac (osslCtx env) "KMAC256" (osslPropQ env) kb custom msg outLen
            case r of
              Left code -> nativeFail "macVerify" code
              Right good -> pure (checkTag "macVerify" Nothing good tag)
      _ -> pure (EngineFail (BackendUnsupported "macVerify"
        ("non-HMAC/Poly1305/KMAC spec: " ++ show spec)))

  hmacInit be spec key = runGuarded be "hmacInit" (macSupported be spec) $ \env ->
    case spec of
      MacHMAC alg trunc -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> case digestFetchName alg of
            -- Unreachable post-guard (the guard only admits
            -- fixed-width digests, all of which fetch); typed, never
            -- a crash.
            Nothing -> pure (EngineFail (BackendUnsupported "hmacInit"
              ("no fetch name: " ++ show alg)))
            -- Ownership rule R2: alloc-to-register is one masked
            -- transfer, exactly as for digest contexts.
            Just mdname -> mask_ $ do
              h <- withForeignPtr (osslEnv env) $ \_ ->
                case digestSizedOut alg of
                  Just nn -> Raw.hmacInitSized (osslCtx env) mdname (osslPropQ env) kb nn
                  Nothing -> Raw.hmacInit (osslCtx env) mdname (osslPropQ env) kb
              if h == nullPtr
                then do
                  detail <- Raw.lastError
                  pure (EngineFail (BackendNative "hmacInit" (-1) detail))
                else EngineOk <$> (allocHmac env (HmacEntry h trunc) `onException`
                  (withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFree h))
      -- KMAC streams share the HMAC registry entry with no
      -- truncation: the C final already emits exactly the init's
      -- length.
      MacKMAC128 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> mask_ $ do
            h <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmacInit (osslCtx env) "KMAC128" (osslPropQ env) kb custom outLen
            if h == nullPtr
              then do
                detail <- Raw.lastError
                pure (EngineFail (BackendNative "hmacInit" (-1) detail))
              else EngineOk <$> (allocHmac env (HmacEntry h Nothing) `onException`
                (withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFree h))
      MacKMAC256 outLen custom -> do
        mkey <- resolveKeyBytes env key
        case mkey of
          EngineFail err -> pure (EngineFail err)
          EngineOk kb -> mask_ $ do
            h <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.kmacInit (osslCtx env) "KMAC256" (osslPropQ env) kb custom outLen
            if h == nullPtr
              then do
                detail <- Raw.lastError
                pure (EngineFail (BackendNative "hmacInit" (-1) detail))
              else EngineOk <$> (allocHmac env (HmacEntry h Nothing) `onException`
                (withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFree h))
      _ -> pure (EngineFail (BackendUnsupported "hmacInit"
        ("non-HMAC/KMAC spec: " ++ show spec)))

  hmacUpdate (OSSL4Backend env) rid msg =
    -- Lifetime gate first (environment-then-registry lock order),
    -- then ownership rule R4: the entry is borrowed UNDER the
    -- registry lock, exactly as for digest contexts.
    withOpenBackend env "hmacUpdate" $
      withBorrowedRegistry (osslHmacs env) (unEngineResourceId rid) $ \me ->
        case me of
          Nothing -> pure (EngineFail (BackendResourceGone "hmacUpdate" rid))
          Just e -> do
            rc <- withForeignPtr (osslEnv env) $ \_ -> Raw.hmacUpdate (heHandle e) msg
            if rc == 0
              then pure (EngineOk ())
              else do
                detail <- Raw.lastError
                pure (EngineFail (BackendNative "hmacUpdate" rc detail))

  hmacFinal (OSSL4Backend env) rid = withOpenBackend env "hmacFinal" $ mask_ $ do
    me <- takeRegistry (osslHmacs env) rid
    case me of
      Nothing -> pure (EngineFail (BackendResourceGone "hmacFinal" rid))
      -- Ownership rule R3: the masked take hands the handle to the
      -- consuming helper, exactly as for digest contexts. The
      -- GENERAL truncation applies here, like 'macSign' truncates.
      Just e -> do
        r <- withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFinal (heHandle e)
        takeTag (heTrunc e) <$> nativeOut "hmacFinal" r

  hmacVerify (OSSL4Backend env) rid tag = withOpenBackend env "hmacVerify" $ mask_ $ do
    me <- takeRegistry (osslHmacs env) rid
    case me of
      Nothing -> pure (EngineFail (BackendResourceGone "hmacVerify" rid))
      Just e -> do
        r <- withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFinal (heHandle e)
        case r of
          Left code -> nativeFail "hmacVerify" code
          Right good -> pure (checkTag "hmacVerify" (heTrunc e) good tag)

  sign be spec key msg = runGuarded be "sign" (sigSupported be spec) $ \env -> do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb -> case spec of
        SigECDSA _ digest -> case ecdsaNativeDigest digest of
          -- Unreachable post-guard (the guard only admits probed
          -- fixed-width digests and the raw row); typed, never a crash.
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no fetch name: " ++ show spec)))
          -- The curve allowlist runs before any native call: the
          -- driver only hints the curve label, so a DER key on an
          -- off-set curve (or garbage) must refuse here rather than
          -- execute past the advertised cap set.
          Just (mdname, noHash) -> case ecdsaCurveOfDer kb of
            Nothing -> pure (EngineFail (BackendBadKey "sign"
              "EC key is not DER on a covered curve"))
            Just _ -> do
              r <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.ecdsaSign (osslCtx env) mdname (osslPropQ env) kb msg (sigWantRaw spec) noHash
              case r of
                Left code
                  | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                  | otherwise -> nativeFail "sign" code
                Right sig -> pure (EngineOk sig)
        SigDSA _ digest -> case dsaNativeDigest digest of
          -- Unreachable post-guard (the guard only admits the 9
          -- recipe digests and the raw row); typed, never a crash.
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no fetch name: " ++ show spec)))
          -- No curve allowlist: DSA keys carry p/q/g, and the shim
          -- refuses well-formed non-DSA keys as BADKEY before any
          -- provider math.
          Just (mdname, noHash) -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.dsaSign (osslCtx env) mdname (osslPropQ env) kb msg (sigWantRaw spec) noHash
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                | otherwise -> nativeFail "sign" code
              Right sig -> pure (EngineOk sig)
        -- No key allowlist (the DSA precedent): the shim checks the
        -- key's actual algorithm against the curve and refuses
        -- garbage/cross-curve keys as BADKEY before any provider
        -- math.
        SigEdDSA ec prehash ctx -> case eddsaNativeCurve ec of
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no provider name: " ++ show spec)))
          Just curvename -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.eddsaSign (osslCtx env) curvename (osslPropQ env) kb msg prehash ctx
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                | otherwise -> nativeFail "sign" code
              Right sig -> pure (EngineOk sig)
        -- No key allowlist (the DSA precedent): the shim checks the
        -- key's actual keymgmt type name against the level and
        -- refuses garbage/cross-level keys as BADKEY before any
        -- provider math. Empty context is pure mode (Nothing);
        -- deterministic hedge sets the provider deterministic
        -- param, hedged rides the default.
        SigMLDSA alg mu ctx hedged -> case mldsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.mldsaSign (osslCtx env) algname (osslPropQ env) kb msg
                (mldsaContext ctx) (not hedged) mu
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                | otherwise -> nativeFail "sign" code
              Right sig -> pure (EngineOk sig)
        -- Pre-hash ML-DSA (HashML-DSA): 'prehashSignMessage'
        -- hashes the message for hash-specific variants
        -- (generic rows take caller-hashed input,
        -- length-checked) and forms the external M', which
        -- signs with provider encoding disabled (never the
        -- pure-encoding shortcut). Same level/key rules as
        -- pure.
        SigMLDSA_PH alg digest prehashed ctx hedged -> case mldsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            mPh <- withForeignPtr (osslEnv env) $ \_ ->
              prehashSignMessage (osslCtx env) (osslPropQ env) digest prehashed ctx msg
            case mPh of
              EngineFail err -> pure (EngineFail err)
              EngineOk mPrime -> do
                r <- withForeignPtr (osslEnv env) $ \_ ->
                  Raw.mldsaSignPh (osslCtx env) algname (osslPropQ env) kb mPrime
                    (not hedged)
                case r of
                  Left code
                    | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                    | otherwise -> nativeFail "sign" code
                  Right sig -> pure (EngineOk sig)
        -- Same contract as ML-DSA (the shim checks the key's actual
        -- keymgmt type name against the set; empty context is pure
        -- mode; deterministic hedge sets the provider deterministic
        -- param, hedged rides the default).
        SigSLHDSA alg ctx hedged -> case slhdsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.slhdsaSign (osslCtx env) algname (osslPropQ env) kb msg
                (slhdsaContext ctx) (not hedged)
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                | otherwise -> nativeFail "sign" code
              Right sig -> pure (EngineOk sig)
        -- Pre-hash SLH-DSA (HashSLH-DSA): 'prehashSignMessage'
        -- hashes the message for hash-specific variants
        -- (generic rows take caller-hashed input,
        -- length-checked) and forms the external M', which
        -- signs with provider encoding disabled (never the
        -- pure-encoding shortcut). Same set/key rules as
        -- pure: the shim checks the key's actual keymgmt
        -- type name against the set (provider SLH-DSA keys
        -- report base_id 0, so NIDs cannot work), garbage
        -- and cross-set keys refuse typed, deterministic
        -- hedge selects FIPS 205 deterministic signing,
        -- and the context rides inside M' only.
        SigSLHDSA_PH alg digest prehashed ctx hedged -> case slhdsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            mPh <- withForeignPtr (osslEnv env) $ \_ ->
              prehashSignMessage (osslCtx env) (osslPropQ env) digest prehashed ctx msg
            case mPh of
              EngineFail err -> pure (EngineFail err)
              EngineOk mPrime -> do
                r <- withForeignPtr (osslEnv env) $ \_ ->
                  Raw.slhdsaSignPh (osslCtx env) algname (osslPropQ env) kb mPrime
                    (not hedged)
                case r of
                  Left code
                    | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                    | otherwise -> nativeFail "sign" code
                  Right sig -> pure (EngineOk sig)
        SigRSA_PKCS1v15 alg -> case digestFetchName alg of
          -- Unreachable post-guard (the guard only admits probed
          -- fixed-width digests); typed, never a crash.
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no fetch name: " ++ show alg)))
          Just mdname -> rsaSignRun env "sign" mdname False kb msg
        SigRSA_Raw -> rsaSignRun env "sign" "" True kb msg
        SigRSA_X509 -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaX509Sign (osslCtx env) (osslPropQ env) kb msg
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
              | otherwise -> nativeFail "sign" code
            Right sig -> pure (EngineOk sig)
        SigRSA_PSS (PssParams h m s) ->
          case (digestFetchName h, digestFetchName m) of
            (Just mdname, Just mgfname) -> do
              r <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.rsaPssSign (osslCtx env) mdname mgfname s (osslPropQ env) kb msg
              case r of
                Left code
                  | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                  | otherwise -> nativeFail "sign" code
                Right sig -> pure (EngineOk sig)
            _ -> pure (EngineFail (BackendUnsupported "sign"
              ("no fetch name: " ++ show spec)))
        SigRSA_PSS_Raw (PssParams h m s) ->
          case (digestFetchName h, digestFetchName m) of
            (Just mdname, Just mgfname) -> do
              r <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.rsaPssSignDigest (osslCtx env) mdname mgfname s (osslPropQ env) kb msg
              case r of
                Left code
                  | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                  | otherwise -> nativeFail "sign" code
                Right sig -> pure (EngineOk sig)
            _ -> pure (EngineFail (BackendUnsupported "sign"
              ("no fetch name: " ++ show spec)))
        SigRSA_X931 mdigest -> let bare = maybe (rsaX931BareDigest msg) (const msg) mdigest
          in case x931NativeDigest mdigest bare of
          -- Unreachable post-guard for covered rows (the driver
          -- admits the raw row and SHA-1 only); typed, never a crash.
          Nothing -> pure (EngineFail (BackendUnsupported "sign"
            ("no X9.31 hash id: " ++ show spec)))
          Just (mdname, prehash) -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.rsaX931Sign (osslCtx env) mdname (osslPropQ env) kb bare prehash
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "sign" "private key DER rejected"))
                | otherwise -> nativeFail "sign" code
              Right sig -> pure (EngineOk sig)

  verify be spec key msg sig = runGuarded be "verify" (sigSupported be spec) $ \env -> do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb -> case spec of
        SigECDSA _ digest -> case ecdsaNativeDigest digest of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no fetch name: " ++ show spec)))
          -- Same curve allowlist as sign: before any native call.
          Just (mdname, noHash) -> case ecdsaCurveOfDer kb of
            Nothing -> pure (EngineFail (BackendBadKey "verify"
              "EC key is not DER on a covered curve"))
            Just _ -> do
              rc <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.ecdsaVerify (osslCtx env) mdname (osslPropQ env) kb msg sig (sigWantRaw spec) noHash
              verifyRc "verify" "malformed signature encoding" rc
        SigDSA _ digest -> case dsaNativeDigest digest of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no fetch name: " ++ show spec)))
          Just (mdname, noHash) -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.dsaVerify (osslCtx env) mdname (osslPropQ env) kb msg sig (sigWantRaw spec) noHash
            verifyRc "verify" "raw digest shorter than 20 bytes" rc
        SigEdDSA ec prehash ctx -> case eddsaNativeCurve ec of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no provider name: " ++ show spec)))
          Just curvename -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.eddsaVerify (osslCtx env) curvename (osslPropQ env) kb msg prehash ctx sig
            verifyRc "verify" "signature is not a raw EdDSA signature" rc
        SigMLDSA alg mu ctx _ -> case mldsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.mldsaVerify (osslCtx env) algname (osslPropQ env) kb msg
                (mldsaContext ctx) sig mu
            verifyRc "verify" "signature is not a raw ML-DSA signature" rc
        -- Pre-hash verify over the caller-formed M' (same
        -- encoding-0 path as pre-hash sign, including the
        -- generic width check: an off-width caller digest is a
        -- malformed M' and mismatches without a provider call).
        SigMLDSA_PH alg digest prehashed ctx _ -> case mldsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            mPh <- withForeignPtr (osslEnv env) $ \_ ->
              prehashVerifyMessage (osslCtx env) (osslPropQ env) digest prehashed ctx msg
            case mPh of
              EngineFail err -> pure (EngineFail err)
              EngineOk mPrime -> do
                rc <- withForeignPtr (osslEnv env) $ \_ ->
                  Raw.mldsaVerifyPh (osslCtx env) algname (osslPropQ env) kb mPrime sig
                verifyRc "verify" "signature is not a raw ML-DSA signature" rc
        SigSLHDSA alg ctx _ -> case slhdsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.slhdsaVerify (osslCtx env) algname (osslPropQ env) kb msg
                (slhdsaContext ctx) sig
            verifyRc "verify" "signature is not a raw SLH-DSA signature" rc
        -- Pre-hash verify over the caller-formed M' (same
        -- encoding-0 path as pre-hash sign, including the
        -- generic width check: an off-width caller digest is a
        -- malformed M' and mismatches without a provider call).
        -- Off-width witnesses keep the fixed-width SIGLEN
        -- short-circuit, without calling the provider.
        SigSLHDSA_PH alg digest prehashed ctx _ -> case slhdsaNativeAlg alg of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no provider name: " ++ show spec)))
          Just algname -> do
            mPh <- withForeignPtr (osslEnv env) $ \_ ->
              prehashVerifyMessage (osslCtx env) (osslPropQ env) digest prehashed ctx msg
            case mPh of
              EngineFail err -> pure (EngineFail err)
              EngineOk mPrime -> do
                rc <- withForeignPtr (osslEnv env) $ \_ ->
                  Raw.slhdsaVerifyPh (osslCtx env) algname (osslPropQ env) kb mPrime sig
                verifyRc "verify" "signature is not a raw SLH-DSA signature" rc
        SigRSA_PKCS1v15 alg -> case digestFetchName alg of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no fetch name: " ++ show alg)))
          Just mdname -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.rsaVerify (osslCtx env) mdname (osslPropQ env) kb msg sig False
            verifyRc "verify" "malformed RSA signature" rc
        SigRSA_Raw -> do
          rc <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaVerify (osslCtx env) "" (osslPropQ env) kb msg sig True
          verifyRc "verify" "malformed RSA signature" rc
        SigRSA_X509 -> do
          rc <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaX509Verify (osslCtx env) (osslPropQ env) kb msg sig
          verifyRc "verify" "malformed X.509 block" rc
        SigRSA_PSS (PssParams h m s) ->
          case (digestFetchName h, digestFetchName m) of
            (Just mdname, Just mgfname) -> do
              rc <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.rsaPssVerify (osslCtx env) mdname mgfname s (osslPropQ env) kb msg sig
              verifyRc "verify" "malformed RSA signature" rc
            _ -> pure (EngineFail (BackendUnsupported "verify"
              ("no fetch name: " ++ show spec)))
        SigRSA_PSS_Raw (PssParams h m s) ->
          case (digestFetchName h, digestFetchName m) of
            (Just mdname, Just mgfname) -> do
              rc <- withForeignPtr (osslEnv env) $ \_ ->
                Raw.rsaPssVerifyDigest (osslCtx env) mdname mgfname s (osslPropQ env) kb msg sig
              verifyRc "verify" "malformed RSA signature" rc
            _ -> pure (EngineFail (BackendUnsupported "verify"
              ("no fetch name: " ++ show spec)))
        SigRSA_X931 mdigest -> let bare = maybe (rsaX931BareDigest msg) (const msg) mdigest
          in case x931NativeDigest mdigest bare of
          Nothing -> pure (EngineFail (BackendUnsupported "verify"
            ("no X9.31 hash id: " ++ show spec)))
          Just (mdname, prehash) -> do
            rc <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.rsaX931Verify (osslCtx env) mdname (osslPropQ env) kb bare sig prehash
            verifyRc "verify" "malformed RSA signature" rc

  cipherEncrypt be spec key iv input =
    cipherRun be "cipherEncrypt" True spec key iv input

  cipherDecrypt be spec key iv input =
    cipherRun be "cipherDecrypt" False spec key iv input

  aeadEncrypt be spec key iv aad input = do
    r <- aeadRun be "aeadEncrypt" True spec key iv aad input BS.empty
    pure $ case r of
      EngineFail err -> EngineFail err
      EngineOk blob
        | BS.length blob < aeadTagLen spec -> EngineFail
            (BackendNative "aeadEncrypt" (-1) "native AEAD answer shorter than tag")
        | otherwise -> EngineOk (BS.splitAt (BS.length blob - aeadTagLen spec) blob)
  aeadDecrypt be spec key iv aad input tag =
    aeadRun be "aeadDecrypt" False spec key iv aad input tag

  pkeyEncrypt be (RsaOaep params) key input =
    runGuarded be "pkeyEncrypt" (oaepSupported be params) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> case oaepFetchNames params of
          -- Unreachable post-guard (the guard only admits probed
          -- fixed-width digests); typed, never a crash.
          Nothing -> pure (EngineFail (BackendUnsupported "pkeyEncrypt"
            ("no fetch name: " ++ show params)))
          Just (mdname, mgfname) -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.rsaOaepEncrypt (osslCtx env) mdname mgfname (oaepLabel params)
                (osslPropQ env) kb input
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyEncrypt" "public key DER rejected"))
                | otherwise -> nativeOut "pkeyEncrypt" (Left code)
              Right ct -> pure (EngineOk ct)
  pkeyEncrypt be RsaPkcs1 key input =
    runGuarded be "pkeyEncrypt" (pkcs1Supported be) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaPkcs1Encrypt (osslCtx env) (osslPropQ env) kb input
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyEncrypt" "public key DER rejected"))
              | otherwise -> nativeOut "pkeyEncrypt" (Left code)
            Right ct -> pure (EngineOk ct)
  pkeyEncrypt be RsaX509 key input =
    runGuarded be "pkeyEncrypt" (x509Supported be) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaX509Encrypt (osslCtx env) (osslPropQ env) kb input
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyEncrypt" "public key DER rejected"))
              | otherwise -> nativeOut "pkeyEncrypt" (Left code)
            Right ct -> pure (EngineOk ct)

  pkeyDecrypt be (RsaOaep params) key input =
    runGuarded be "pkeyDecrypt" (oaepSupported be params) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> case oaepFetchNames params of
          Nothing -> pure (EngineFail (BackendUnsupported "pkeyDecrypt"
            ("no fetch name: " ++ show params)))
          Just (mdname, mgfname) -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              Raw.rsaOaepDecrypt (osslCtx env) mdname mgfname (oaepLabel params)
                (osslPropQ env) kb input
            case r of
              Left code
                | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyDecrypt" "private key DER rejected"))
                | otherwise -> nativeOut "pkeyDecrypt" (Left code)
              Right pt -> pure (EngineOk pt)
  pkeyDecrypt be RsaPkcs1 key input =
    runGuarded be "pkeyDecrypt" (pkcs1Supported be) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaPkcs1Decrypt (osslCtx env) (osslPropQ env) kb input
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyDecrypt" "private key DER rejected"))
              | otherwise -> nativeOut "pkeyDecrypt" (Left code)
            Right pt -> pure (EngineOk pt)
  pkeyDecrypt be RsaX509 key input =
    runGuarded be "pkeyDecrypt" (x509Supported be) $ \env -> do
      mkey <- resolveKeyBytes env key
      case mkey of
        EngineFail err -> pure (EngineFail err)
        EngineOk kb -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.rsaX509Decrypt (osslCtx env) (osslPropQ env) kb input
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "pkeyDecrypt" "private key DER rejected"))
              | otherwise -> nativeOut "pkeyDecrypt" (Left code)
            Right pt -> pure (EngineOk pt)

  generateKey be spec@(GenEC ec) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.ecGen (osslCtx env) (ecGroupName (ecCurve ec)) (osslPropQ env)
    case r of
      Left code -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  -- DSA paramgen answers lone DER params (the planner stamps p/q/g
  -- for reads); DSA keygen answers the PKCS#8/SPKI DER halves.
  generateKey be spec@(GenDSAParams p q) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.dsaGenParams (osslCtx env) (osslPropQ env) p q
    case r of
      Left code -> nativeFail "generateKey" code
      Right der -> pure (EngineOk (KeyDer der, Nothing))
  generateKey be spec@(GenDSAKeypair params) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.dsaGenKeypair (osslCtx env) (osslPropQ env) params
    case r of
      Left code
        | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "generateKey" "domain parameters DER rejected"))
        | otherwise -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenDHKeypair params) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.dhGenKeypair (osslCtx env) (osslPropQ env) params 0
    case r of
      Left code
        | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "generateKey" "domain parameters DER rejected"))
        | otherwise -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenDHKeypairSized bits params) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.dhGenKeypair (osslCtx env) (osslPropQ env) params bits
    case r of
      Left code
        | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "generateKey" "domain parameters DER rejected"))
        | otherwise -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenEdDSAKeypair name) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.edwardsGen (osslCtx env) (osslPropQ env) (eddsaFetchName name)
    case r of
      Left code
        | code == Raw.errBadParam -> pure (EngineFail (BackendBadParam "generateKey" "unknown Edwards curve"))
        | otherwise -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenXDHKeypair name) = runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.montgomeryGen (osslCtx env) (osslPropQ env) (BC8.unpack name)
    case r of
      Left code
        | code == Raw.errBadParam -> pure (EngineFail (BackendBadParam "generateKey" "unknown Montgomery curve"))
        | otherwise -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenMLDSA alg) = runGuarded be "generateKey" (genSupported be spec) $ \env ->
    case mldsaNativeAlg alg of
      Nothing -> pure (EngineFail (BackendBadParam "generateKey"
        ("unknown ML-DSA level: " ++ show alg)))
      Just algname -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.mldsaGen (osslCtx env) (osslPropQ env) algname
        case r of
          Left code -> nativeFail "generateKey" code
          Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenSLHDSA alg) = runGuarded be "generateKey" (genSupported be spec) $ \env ->
    case slhdsaNativeAlg alg of
      Nothing -> pure (EngineFail (BackendBadParam "generateKey"
        ("unknown SLH-DSA set: " ++ show alg)))
      Just algname -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.slhdsaGen (osslCtx env) (osslPropQ env) algname
        case r of
          Left code -> nativeFail "generateKey" code
          Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  generateKey be spec@(GenMLKEM alg) = runGuarded be "generateKey" (genSupported be spec) $ \env ->
    case mlkemNativeAlg alg of
      Nothing -> pure (EngineFail (BackendBadParam "generateKey"
        ("unknown ML-KEM set: " ++ show alg)))
      Just algname -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.mlkemGen (osslCtx env) (osslPropQ env) algname
        case r of
          Left code -> nativeFail "generateKey" code
          Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  -- RSA keygen bounds mirror the key planner (1024 to 4096
  -- bits, odd exponent >= 3); the native call enforces the same
  -- window again.
  generateKey be spec@(GenRSA bits e) = runGuarded be "generateKey" (genSupported be spec) $ \env ->
    case rsaLenOk bits e of
      Just why -> pure (EngineFail (BackendBadParam "generateKey" why))
      Nothing -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.rsaGen (osslCtx env) bits (integerToBE e) (osslPropQ env)
        case r of
          Left code -> nativeFail "generateKey" code
          Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  -- Symmetric keygen is libctx DRBG bytes (bounds mirror
  -- the key planner: AES 16/24/32, DES3 16/24, HOTP 16..64,
  -- GENERIC 1..1024, BLAKE2B-512-HMAC 1..1024, ChaCha20 32,
  -- sweep labels per symKeygenBounds).
  generateKey be spec@(GenSym alg n) = runGuarded be "generateKey" (genSupported be spec) $ \env ->
    case symLenOk alg n of
      Just why -> pure (EngineFail (BackendBadParam "generateKey" why))
      Nothing -> do
        r <- withForeignPtr (osslEnv env) $ \_ ->
          Raw.randBytes (osslCtx env) n
        case r of
          Left code -> nativeFail "generateKey" code
          Right bs -> pure (EngineOk (KeyBytes bs, Nothing))

  -- Mix the seed via RAND_add (additional input only, never
  -- a DRBG state replacement) with entropy estimate 0.0 (the
  -- shim's single named home, pinned by caseSeedEntropyHonesty).
  -- Empty seeds are a vacuous OK; oversize seeds are refused.
  seedRandom be seedBytes = runGuarded be "seedRandom" Nothing $ \env ->
    if BS.length seedBytes > seedRandomMaxBytes
      then pure (EngineFail (BackendBadParam "seedRandom"
        ("seed longer than " ++ show seedRandomMaxBytes ++ " bytes")))
      else withForeignPtr (osslEnv env) $ \_ -> do
        r <- Raw.randSeed (osslCtx env) seedBytes
        case r of
          Left code -> nativeFail "seedRandom" code
          Right () -> pure (EngineOk ())

  -- DRBG bytes in 1 MiB native windows (always
  -- available; the only refusal is a non-positive length).
  randomBytes be n = runGuarded be "randomBytes" Nothing $ \env ->
    if n < 1
      then pure (EngineFail (BackendBadParam "randomBytes"
        ("length must be positive: " ++ show n)))
      else if n > generateRandomMaxBytes
        then pure (EngineFail (BackendBadParam "randomBytes"
          ("length longer than " ++ show generateRandomMaxBytes ++ " bytes: " ++ show n)))
        else withForeignPtr (osslEnv env) $ \_ -> go (osslCtx env) n []
    where
      go _ 0 acc = pure (EngineOk (BS.concat (reverse acc)))
      go ctx remaining acc = do
        r <- Raw.randBytes ctx (min remaining 1048576)
        case r of
          Left code -> nativeFail "randomBytes" code
          Right bs -> go ctx (remaining - BS.length bs) (bs : acc)

  importKey (OSSL4Backend env) mat = case mat of
    -- Pure passthrough (no state, no lease): a reference is already
    -- imported, even post-close.
    KeyRefMaterial r -> pure (EngineOk r)
    _ -> withOpenBackend env "importKey" $ do
      rid <- allocId env
      modifyMVar (osslKeys env) $ \m -> pure (Map.insert rid mat m, ())
      pure (EngineOk (KeyRef (EngineResourceId rid) (keyFamily mat)))

  exportKey (OSSL4Backend env) (KeyRef rid _) =
    withOpenBackend env "exportKey" $ do
      mmat <- lookupRegistry (osslKeys env) (unEngineResourceId rid)
      case mmat of
        Nothing -> pure (EngineFail (BackendResourceGone "exportKey" rid))
        Just mat -> pure (EngineOk mat)

  destroyKey (OSSL4Backend env) (KeyRef rid _) =
    withClosedOk env $
      modifyMVar (osslKeys env) $ \m -> pure (Map.delete (unEngineResourceId rid) m, ())

  -- No key allowlist (the DSA precedent): the shim checks the
  -- key's actual keymgmt type name against the set and refuses
  -- garbage/cross-set keys as BADKEY before any provider math.
  -- The shim answers ct||ss; framing splits by the set width.
  kemEncapsulate be spec key = runGuarded be "kemEncapsulate" (kemSupported be spec) $ \env -> do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb -> case mlkemNativeAlg (kemAlg spec) of
        -- Unreachable post-guard (the guard admits exactly the
        -- three served sets); typed, never a crash.
        Nothing -> pure (EngineFail (BackendUnsupported "kemEncapsulate"
          ("no provider name: " ++ show spec)))
        Just algname -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.mlkemEncaps (osslCtx env) algname (osslPropQ env) kb
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "kemEncapsulate" "public key rejected"))
              | otherwise -> nativeFail "kemEncapsulate" code
            Right packed ->
              let (ct, ss) = BS.splitAt (mlkemCtLen (kemAlg spec)) packed
              in if BS.length ss == 32
                then pure (EngineOk (ct, ss))
                else pure (EngineFail (BackendNative "kemEncapsulate" Raw.errNative
                  ("encaps answer length " ++ show (BS.length packed) ++ " mismatches the set framing")))
  -- Off-width ciphertexts refuse at the shim (BADPARAM); the
  -- model layer enforces the width first. FIPS 203 implicit
  -- rejection is provider-owned: malformed ciphertexts yield a
  -- pseudorandom secret, never an error.
  kemDecapsulate be spec key ct = runGuarded be "kemDecapsulate" (kemSupported be spec) $ \env -> do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb -> case mlkemNativeAlg (kemAlg spec) of
        Nothing -> pure (EngineFail (BackendUnsupported "kemDecapsulate"
          ("no provider name: " ++ show spec)))
        Just algname -> do
          r <- withForeignPtr (osslEnv env) $ \_ ->
            Raw.mlkemDecaps (osslCtx env) algname (osslPropQ env) kb ct
          case r of
            Left code
              | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "kemDecapsulate" "private key rejected"))
              | otherwise -> nativeFail "kemDecapsulate" code
            Right ss
              | BS.length ss == 32 -> pure (EngineOk ss)
              | otherwise -> pure (EngineFail (BackendNative "kemDecapsulate" Raw.errNative
                  ("decaps answer length " ++ show (BS.length ss) ++ " is not 32 bytes")))

  ecdhDerive be spec priv peer = runGuarded be "ecdhDerive" (ecdhSupported be spec) $ \env -> do
    mpriv <- resolveKeyBytes env priv
    case mpriv of
      EngineFail err -> pure (EngineFail err)
      EngineOk privB -> do
        mpeer <- resolveKeyBytes env peer
        case mpeer of
          EngineFail err -> pure (EngineFail err)
          -- Montgomery bases (X25519/X448) take the XDH arm: the
          -- peer is the raw u-coordinate at exactly the curve
          -- width (checked before any native call), the cofactor
          -- spec refuses (named gap: clamping already clears the
          -- cofactor), and the shim attributes low-order peers as
          -- parameter faults. Fault attribution mirrors ECDH.
          EngineOk peerB -> case xdhSecretWidth privB of
            Just w
              | spec == EcdhCofactor -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive"
                  "cofactor derive is not served over Montgomery curves"))
              | BS.length peerB /= w -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive"
                  "XDH peer length does not match the curve"))
              | otherwise -> do
                  r <- withForeignPtr (osslEnv env) $ \_ ->
                    Raw.xdhDerive (osslCtx env) (osslPropQ env) privB peerB
                  case r of
                    Left code
                      | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "ecdhDerive" "XDH base key rejected"))
                      | code == Raw.errBadPeer -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive" "XDH peer rejected"))
                      | otherwise -> nativeFail "ecdhDerive" code
                    Right secret -> pure (EngineOk secret)
            -- Width-based agreement gate: the base scans exactly (DER
            -- always carries the OID) while a bare peer point resolves
            -- a width, never a curve (lengths collide). Equal widths
            -- proceed; the shim arbitrates on-curve membership
            -- natively, so a same-width cross-curve peer still
            -- refuses (as a parameter fault, never a wrong secret).
            -- Fault attribution: the base is the caller's key (bad
            -- base stays a bad key) while the peer rides in the
            -- mechanism parameters (any peer fault answers
            -- mechanism-param-invalid at the edge).
            Nothing -> do
              let baseWidth = ecdsaCurveOfDer privB >>= curveWidthOfName
                  peerPoint = maybe peerB (`ecdhBarePoint` peerB) baseWidth
              case (baseWidth, ecdhPeerWidth peerPoint) of
                (Just w, Just pw)
                  | w == pw -> do
                      r <- withForeignPtr (osslEnv env) $ \_ ->
                        Raw.ecdhDerive (osslCtx env) (osslPropQ env) privB peerPoint (spec == EcdhCofactor)
                      case r of
                        Left code
                          | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "ecdhDerive" "ECDH base key rejected"))
                          | code == Raw.errBadPeer -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive" "ECDH peer rejected"))
                          | otherwise -> nativeFail "ecdhDerive" code
                        Right secret -> pure (EngineOk secret)
                  | otherwise -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive"
                      "base/peer curve mismatch"))
                (Nothing, _) -> pure (EngineFail (BackendBadKey "ecdhDerive"
                  "ECDH base key is not on a covered curve"))
                _ -> pure (EngineFail (BackendMechParamInvalid "ecdhDerive"
                  "ECDH peer is not on a covered curve"))

  dhDerive be _ priv peer = runGuarded be "dhDerive" (dhSupported be DhPlain) $ \env -> do
    mpriv <- resolveKeyBytes env priv
    case mpriv of
      EngineFail err -> pure (EngineFail err)
      EngineOk privB -> do
        mpeer <- resolveKeyBytes env peer
        case mpeer of
          EngineFail err -> pure (EngineFail err)
          -- The base must scan as DH key DER (the OID gate keeps
          -- EC/RSA/DSA halves out); the peer rides bare and is
          -- range-checked natively by the shim. Fault attribution
          -- mirrors ECDH: bad base stays a bad key, peer faults
          -- answer mechanism-param-invalid at the edge.
          EngineOk peerB
            | isNothing (dhPrimeWidthOfDer privB) ->
                pure (EngineFail (BackendBadKey "dhDerive"
                  "DH base key is not DH key DER"))
            | BS.null peerB ->
                pure (EngineFail (BackendMechParamInvalid "dhDerive"
                  "DH peer value is empty"))
            | otherwise -> do
                r <- withForeignPtr (osslEnv env) $ \_ ->
                  Raw.dhDerive (osslCtx env) (osslPropQ env) privB peerB
                case r of
                  Left code
                    | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey "dhDerive" "DH base key rejected"))
                    | code == Raw.errBadPeer -> pure (EngineFail (BackendMechParamInvalid "dhDerive" "DH peer rejected"))
                    | otherwise -> nativeFail "dhDerive" code
                  Right secret -> pure (EngineOk secret)

  pubFromPriv be priv = runGuarded be "pubFromPriv" Nothing $ \env -> do
    mpriv <- resolveKeyBytes env priv
    case mpriv of
      EngineFail err -> pure (EngineFail err)
      EngineOk privB -> nativeOut "pubFromPriv" =<< withForeignPtr (osslEnv env) (\_ ->
        Raw.pubFromPriv (osslCtx env) (osslPropQ env) privB)

  checkKey be half der = runGuarded be "checkKey" Nothing $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.checkKey (osslCtx env) (osslPropQ env) (half == KeyHalfPrivate) der
    -- A refused key comes back as 'BackendBadKey'.
    nativeOut "checkKey" r

  snapshotResource (OSSL4Backend env) _ =
    withEnvGate env $ pure (Left "unsaveable: OpenSSL4 multipart contexts cannot be serialized")
  restoreResource (OSSL4Backend env) _ =
    withEnvGate env $ pure (EngineFail (BackendUnsupported "restoreResource" "no saveable resources in engine set"))
  -- Gated (serialized against the close drain) but answering from
  -- the registries either way: post-close every id reports gone.
  resourceSaveability (OSSL4Backend env) rid = withEnvGate env $ do
    digests <- readMVar (osslDigests env)
    hmacs <- readMVar (osslHmacs env)
    keys <- readMVar (osslKeys env)
    let n = unEngineResourceId rid
    pure $ case (Map.lookup n digests, Map.lookup n hmacs, Map.lookup n keys) of
      (Just _, _, _) -> ResourceUnsaveable (UnsaveableNative
        "OpenSSL4 multipart contexts cannot be serialized")
      (_, Just _, _) -> ResourceUnsaveable (UnsaveableNative
        "OpenSSL4 HMAC contexts hold key bytes and cannot be serialized")
      (_, _, Just _) -> ResourceUnsaveable (UnsaveableNative
        "OpenSSL4 key resources have no restore path in the engine set")
      (Nothing, Nothing, Nothing) -> ResourceUnsaveable (UnsaveableGone rid)
  releaseResource (OSSL4Backend env) rid = withClosedOk env $ mask_ $ do
    -- Ownership rule R3: take-to-free is one masked transfer - no kill can
    -- strand a taken-but-unfreed handle.
    mh <- takeRegistry (osslDigests env) rid
    mapM_ (\h -> withForeignPtr (osslEnv env) $ \_ -> Raw.digestFree h) mh
    me <- takeRegistry (osslHmacs env) rid
    mapM_ (\e -> withForeignPtr (osslEnv env) $ \_ -> Raw.hmacFree (heHandle e)) me

#ifdef HSK_OSSL4_TEST_HOOKS
-- ---------------------------------------------------------------------------
-- TEST-ONLY gated operations
-- ---------------------------------------------------------------------------
-- Each mirrors its production twin (same guard ordering, same gate,
-- same transfer shape) with a test gate threaded through. Tests
-- create one gate per case via their own FFI; production callers
-- never use these.

-- | TEST-ONLY gated one-shot digest.
digestOneShotGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> IO (EngineResult ByteString)
digestOneShotGated gate be alg msg = runGuarded be "digest" (digestSupported be alg) $ \env ->
  case digestFetchName alg of
    Nothing -> pure (EngineFail (BackendUnsupported "digest"
      ("XOF needs an explicit output length: " ++ show alg)))
    Just mdname -> do
      r <- withForeignPtr (osslEnv env) $ \_ ->
        case digestSizedOut alg of
          Just nn -> Raw.digestSizedGated gate (osslCtx env) mdname (osslPropQ env) msg nn
          Nothing -> Raw.digestGated gate (osslCtx env) mdname (osslPropQ env) msg
      nativeOut "digest" r

-- | TEST-ONLY gated XOF digest.
digestXofGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> ByteString -> Int -> IO (EngineResult ByteString)
digestXofGated gate be alg msg outLen = runGuarded be "digestXof" (xofSupported be alg) $ \env ->
  case xofFetchName alg of
    -- Unreachable post-guard (mirrors 'digestXof').
    Nothing -> pure (EngineFail (BackendUnsupported "digestXof"
      ("no fetch name: " ++ show alg)))
    Just mdname -> do
      r <- withForeignPtr (osslEnv env) $ \_ ->
        Raw.digestXofGated gate (osslCtx env) mdname (osslPropQ env) msg outLen
      nativeOut "digestXof" r

-- | TEST-ONLY gated digest init (same masked alloc-to-register).
digestInitGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> DigestAlg -> IO (EngineResult EngineResourceId)
digestInitGated gate be alg = runGuarded be "digestInit" (digestSupported be alg) $ \env ->
  case digestFetchName alg of
    Nothing -> pure (EngineFail (BackendUnsupported "digestInit"
      ("XOF needs an explicit output length: " ++ show alg)))
    Just mdname -> mask_ $ do
      h <- withForeignPtr (osslEnv env) $ \_ ->
        case digestSizedOut alg of
          Just nn -> Raw.digestInitSizedGated gate (osslCtx env) mdname (osslPropQ env) nn
          Nothing -> Raw.digestInitGated gate (osslCtx env) mdname (osslPropQ env)
      if h == nullPtr
        then do
          detail <- Raw.lastError
          pure (EngineFail (BackendNative "digestInit" (-1) detail))
        else EngineOk <$> (allocResource env h `onException`
          (withForeignPtr (osslEnv env) $ \_ -> Raw.digestFree h))

-- | TEST-ONLY gated digest final (same consuming transfer: no
-- post-entry free, exactly like 'digestFinal').
digestFinalGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> EngineResourceId -> IO (EngineResult ByteString)
digestFinalGated gate (OSSL4Backend env) rid = withOpenBackend env "digestFinal" $ mask_ $ do
  mh <- takeRegistry (osslDigests env) rid
  case mh of
    Nothing -> pure (EngineFail (BackendResourceGone "digestFinal" rid))
    Just h -> do
      r <- withForeignPtr (osslEnv env) $ \_ -> Raw.digestFinalGated gate h
      nativeOut "digestFinal" r

-- | TEST-ONLY gated EC keygen: mirrors the 'GenEC' 'generateKey'
-- branch (same guard) through the gated pair transfer.
generateKeyECGated :: Ptr TestGate -> BackendEnv OpenSSL4 -> EcSpec -> IO (EngineResult (KeyMaterial, Maybe KeyMaterial))
generateKeyECGated gate be ec =
  runGuarded be "generateKey" (genSupported be spec) $ \env -> do
    r <- withForeignPtr (osslEnv env) $ \_ ->
      Raw.ecGenGated gate (osslCtx env) (ecGroupName (ecCurve ec)) (osslPropQ env)
    case r of
      Left code -> nativeFail "generateKey" code
      Right (priv, pub) -> pure (EngineOk (KeyDer priv, Just (KeyDer pub)))
  where
    spec = GenEC ec
#endif

-- ---------------------------------------------------------------------------
-- Capabilities
-- ---------------------------------------------------------------------------

-- | The capability set, advertised only for probes that succeed.
-- The recipe table extends the original digest singleton to the full
-- fixed-length set ('t16DigestAlgs'); every other family keeps its
-- original shape.
ossl4Caps :: String -> String -> BackendCaps
ossl4Caps version propq = forceCaps ossl4StaticCaps
  { bcVersion = version
  , bcParamNotes = Map.insert "provider" ("default+legacy; propquery " ++ propq)
      (bcParamNotes ossl4StaticCaps)
  }

-- | The open-independent part of 'ossl4Caps': every set and note
-- that does not depend on the provider version or property query.
-- A CAF, so exactly one thread evaluates it while any other waits
-- on its black hole; 'forceCaps' makes that evaluation complete, so
-- no thunk of the shared table ever reaches a second thread.
ossl4StaticCaps :: BackendCaps
ossl4StaticCaps = ossl4StaticCapsBuild ()
{-# NOINLINE ossl4StaticCaps #-}

-- | The builder behind 'ossl4StaticCaps'. Exported only so a test
-- can build a fresh copy and walk it, independent of whichever
-- open already forced the shared table.
ossl4StaticCapsBuild :: () -> BackendCaps
ossl4StaticCapsBuild () = forceCaps BackendCaps
  { bcName = "openssl4"
  , bcVersion = ""
  , bcDigests = DigestCaps { dcAlgs = Set.fromList t16DigestAlgs, dcMultipart = True, dcXof = True }
  , bcCiphers = CipherCaps { ccCiphers = Set.fromList t16CipherSpecs, ccAead = Set.fromList ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-128-CCM", "AES-192-CCM", "AES-256-CCM", "ChaCha20-Poly1305"] }
  , bcMacs = MacCaps { mcSpecs = osslMacSpecs t16DigestAlgs
      `Set.union` Set.fromList ["POLY1305", "KMAC128", "KMAC256"] }
  , bcSigs = SigCaps { scSpecs = Set.fromList ("RSA-PSS" : osslRsaSpecNames t16RsaAlgs ++ osslEcdsaSpecNames t16EcdsaCurves t16DigestAlgs ++ osslDsaSpecNames t16DsaAlgs ++ osslEddsaSpecNames t16EdwardsCurves ++ osslMldsaSpecNames t16MldsaLevels ++ osslSlhdsaSpecNames t16SlhdsaSets), scCurves = Set.fromList t16EcdsaCurves, scPqcSign = Set.fromList (t16MldsaLevels ++ t16SlhdsaSets) }
  , bcKems = KemCaps { kcAlgs = Set.fromList t16MlkemSets }
  , bcKdfs = KdfCaps { kcKdfs = Set.fromList ["ECDH", "ECDH-COFACTOR", "DH"] }
  , bcParamNotes = Map.fromList
      (osslCipherNotes t16CipherSpecs
         ++ osslMacNotes t16DigestAlgs ++
       [ ("RSA-PSS", "salt up to the key limit; hash/MGF any probed fixed-width digest")
       , ("RSA-OAEP", "label free; hash/MGF any probed fixed-width digest; input bound k-2*hLen-2")
       , ("ECDH", "raw x-coordinate secret; base/peer DER on one NIST prime curve")
       , ("ECDH-COFACTOR", "cofactor-multiplied; no-op on h=1 curves, threaded honestly")
       ] ++ osslRsaNotes t16RsaAlgs ++ osslEcdsaNotes t16EcdsaCurves t16DigestAlgs
         ++ osslDsaNotes t16DsaAlgs ++ osslEddsaNotes t16EdwardsCurves
         ++ osslMldsaNotes t16MldsaLevels ++ osslSlhdsaNotes t16SlhdsaSets ++ osslMlkemNotes t16MlkemSets
      )
  }
{-# NOINLINE ossl4StaticCapsBuild #-}

-- | The ECDSA curve set: the NIST prime curves.
-- | The ECDSA curve set: every covered curve (deliberately
-- maximal - weak sub-224-bit and binary rows ride for oracle
-- coverage, never as a deployment recommendation).
t16EcdsaCurves :: [String]
t16EcdsaCurves = coveredCurveNames

-- | ECDSA capability names over curves and digests: one
-- hash-and-sign name per (curve, fixed-width digest) plus the raw
-- row per curve. The pre-probe caps cover 't16EcdsaCurves' over
-- 't16DigestAlgs'; 'probeCaps' re-derives over the probed digest
-- subset under the EC keymgmt gate.
osslEcdsaSpecNames :: [String] -> [DigestAlg] -> [String]
osslEcdsaSpecNames curves algs =
  [ name
  | curve <- curves
  , spec <- SigECDSA (EcSpec curve "DER") Nothing :
      [ SigECDSA (EcSpec curve "DER") (Just alg) | alg <- algs ]
  , Just name <- [ecdsaSigCap spec]
  ]

-- | Per-name ECDSA parameter notes for the capability report.
osslEcdsaNotes :: [String] -> [DigestAlg] -> [(String, String)]
osslEcdsaNotes curves algs =
  [ (name, note spec)
  | curve <- curves
  , spec <- SigECDSA (EcSpec curve "DER") Nothing :
      [ SigECDSA (EcSpec curve "DER") (Just alg) | alg <- algs ]
  , Just name <- [ecdsaSigCap spec]
  ]
  where
    note (SigECDSA _ Nothing) = "raw operation, no hashing; encodings DER and RAW"
    note _ = "hash-and-sign; encodings DER and RAW"

-- | The DSA digest set: exactly the recipe's nine (SHA-1, the
-- SHA-2 family, the SHA-3 family). No MD5/RIPEMD160/XOF breadth:
-- no PKCS#11 DSA mechanism binds them.
t16DsaAlgs :: [DigestAlg]
t16DsaAlgs =
  [ D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
  , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
  ]

-- | DSA capability names over a digest set: one hash-and-sign name
-- per digest plus the raw row. The pre-probe caps cover
-- 't16DsaAlgs'; 'probeCaps' re-derives over the probed subset
-- under the DSA keymgmt gate.
osslDsaSpecNames :: [DigestAlg] -> [String]
osslDsaSpecNames algs =
  [ name
  | spec <- SigDSA "DER" Nothing :
      [ SigDSA "DER" (Just alg) | alg <- algs ]
  , Just name <- [dsaSigCap spec]
  ]

-- | Per-name DSA parameter notes for the capability report.
osslDsaNotes :: [DigestAlg] -> [(String, String)]
osslDsaNotes algs =
  [ (name, note spec)
  | spec <- SigDSA "DER" Nothing :
      [ SigDSA "DER" (Just alg) | alg <- algs ]
  , Just name <- [dsaSigCap spec]
  ]
  where
    note (SigDSA _ Nothing) = "raw operation, no hashing (>= 20-byte digest); encodings DER and RAW"
    note _ = "hash-and-sign; encodings DER and RAW"

-- | The EdDSA curve set: exactly the recipe's two (Ed25519/Ed448).
t16EdwardsCurves :: [String]
t16EdwardsCurves = edwardsCurveNames

-- | EdDSA capability names: one per curve. The
-- pre-probe caps cover 't16EdwardsCurves'; 'probeCaps' keeps each
-- curve under its own pkey gate.
osslEddsaSpecNames :: [String] -> [String]
osslEddsaSpecNames curves =
  [ name
  | curve <- curves
  , Just name <- [eddsaSigCap (SigEdDSA (EcSpec curve "RAW") False BS.empty)]
  ]

-- | Per-name EdDSA parameter notes for the capability report.
osslEddsaNotes :: [String] -> [(String, String)]
osslEddsaNotes curves =
  [ (name, "EdDSA with context and prehash, one-shot; raw fixed-width signatures (64/114 bytes)")
  | curve <- curves
  , Just name <- [eddsaSigCap (SigEdDSA (EcSpec curve "RAW") False BS.empty)]
  ]

-- | The ML-KEM set list: all three FIPS 203 sets.
t16MlkemSets :: [PqcKemAlg]
t16MlkemSets = [ML_KEM_512, ML_KEM_768, ML_KEM_1024]

-- | Per-set ML-KEM parameter notes for the capability report,
-- keyed by provider fetch name.
osslMlkemNotes :: [PqcKemAlg] -> [(String, String)]
osslMlkemNotes sets =
  [ (name, "encapsulate/decapsulate one-shot; ct " ++ show (mlkemCtLen alg) ++ " bytes, ss 32 bytes; SPKI/DER or raw key bytes")
  | alg <- sets
  , Just name <- [mlkemNativeAlg alg]
  ]

-- | The RSA digest set: every fixed-length digest the RSA
-- v1.5 recipe binds. Candidates that fail the fetch probe are
-- narrowed out of the advertised caps (never silently kept).
t16RsaAlgs :: [DigestAlg]
t16RsaAlgs =
  [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
  , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
  , D_RIPEMD160
  ]

-- | RSA capability names over a digest set: one PKCS#1 v1.5 name per
-- digest plus the raw and X.509 rows. The pre-probe caps cover
-- 't16RsaAlgs'; 'probeCaps' re-derives over the probed subset.
osslRsaSpecNames :: [DigestAlg] -> [String]
osslRsaSpecNames algs = "RSA-RAW" : "RSA-X509" : "RSA-X931" :
  [ name
  | alg <- algs
  , Just name <- [rsaSigCap (SigRSA_PKCS1v15 alg)]
  ]

-- | Per-name RSA parameter notes for the capability report.
osslRsaNotes :: [DigestAlg] -> [(String, String)]
osslRsaNotes algs =
  ("RSA-RAW", "raw block-type-1 operation, no hashing") :
  ("RSA-X509", "raw modular exponentiation, no padding") :
  ("RSA-X931", "X9.31 padding, prehash (20/32/48/64-byte digests) or hash-and-sign") :
  [ (name, "PKCS#1 v1.5 hash-and-sign")
  | alg <- algs
  , Just name <- [rsaSigCap (SigRSA_PKCS1v15 alg)]
  ]

-- | The cipher set: every backend spec the block-cipher
-- recipe reaches (AES/ARIA/CAMELLIA CBC+ECB at three widths plus
-- Triple-DES CBC+ECB, plus AES CTR, AES CTS, AES CFB128/CFB8/
-- CFB1/OFB and AES KW/KWP at three widths, plus the ChaCha20
-- stream). Candidates that fail
-- the fetch probe are narrowed out of the advertised caps (never
-- silently kept).
t16CipherSpecs :: [CipherSpec]
t16CipherSpecs =
  [ C_AES128_CBC, C_AES192_CBC, C_AES256_CBC
  , C_AES128_CTR, C_AES192_CTR, C_AES256_CTR
  , C_AES128_ECB, C_AES192_ECB, C_AES256_ECB
  , C_AES128_CTS, C_AES192_CTS, C_AES256_CTS
  , C_AES128_CFB128, C_AES192_CFB128, C_AES256_CFB128
  , C_AES128_CFB8, C_AES192_CFB8, C_AES256_CFB8
  , C_AES128_CFB1, C_AES192_CFB1, C_AES256_CFB1
  , C_AES128_OFB, C_AES192_OFB, C_AES256_OFB
  , C_AES128_KW, C_AES192_KW, C_AES256_KW
  , C_AES128_KWP, C_AES192_KWP, C_AES256_KWP
  , C_AES128_XTS, C_AES256_XTS
  , C_DES3_CBC, C_DES3_ECB
  , C_ARIA128_CBC, C_ARIA192_CBC, C_ARIA256_CBC
  , C_ARIA128_ECB, C_ARIA192_ECB, C_ARIA256_ECB
  , C_CAMELLIA128_CBC, C_CAMELLIA192_CBC, C_CAMELLIA256_CBC
  , C_CAMELLIA128_ECB, C_CAMELLIA192_ECB, C_CAMELLIA256_ECB
  , C_CAMELLIA128_CTR, C_CAMELLIA192_CTR, C_CAMELLIA256_CTR
  , C_CHACHA20
  , C_DES_ECB, C_DES_CBC, C_DES_OFB64, C_DES_CFB64, C_DES_CFB8
  , C_CAST128_ECB, C_CAST128_CBC
  , C_CAST_ECB, C_CAST_CBC
  , C_CAST3_ECB, C_CAST3_CBC
  , C_IDEA_ECB, C_IDEA_CBC
  , C_SEED_ECB, C_SEED_CBC
  , C_BLOWFISH_CBC
  , C_RC2_ECB 0, C_RC2_CBC 0
  , C_RC4
  ]

-- | Per-name cipher parameter notes for the capability report,
-- keyed by provider fetch name.
osslCipherNotes :: [CipherSpec] -> [(String, String)]
osslCipherNotes specs =
  [ (cipherFetchName spec, cipherNote spec) | spec <- specs ]
  where
    cipherNote spec =
      "no padding; key " ++ keyNote spec
        ++ ", iv " ++ ivNote spec ++ ", input "
        ++ cipherLenNote spec
    ivNote spec
      | isKwSpec spec = "0 or 8 bytes (alternate initial value)"
      | isKwpSpec spec = "0 or 4 bytes (alternate initial value)"
      | otherwise = show (cipherIvLen spec) ++ " bytes"
    cipherLenNote spec
      | isCtsSpec spec = "any length >= 1 block, length preserved (manual CBC-CS1 over provider ECB)"
      | isKwSpec spec = "multiple of 8, >= 16 bytes, expands by 8 (RFC 3394)"
      | isKwpSpec spec = "any length >= 1, expands to ceil8 + 8 (RFC 5649)"
      | isXtsSpec spec = "any length >= 16, length preserved (IEEE 1619 stealing)"
      | cipherBlockLen spec == 1 = "any length"
      | otherwise = "block-aligned"
    keyNote spec =
      intercalate "/" (map show (cipherKeyLens spec)) ++ " bytes"

-- | MAC capability names over an algorithm set: plain and
-- GENERAL names per fixed-width digest. The pre-probe caps cover
-- 't16DigestAlgs'; 'probeCaps' re-derives over the probed subset.
osslMacSpecs :: [DigestAlg] -> Set.Set String
osslMacSpecs algs = Set.fromList
  [ name
  | alg <- algs
  , spec <- [MacHMAC alg Nothing, MacHMAC alg (Just 1)]
  , Just name <- [hmacSpecCap spec]
  ]

-- | Per-name MAC parameter notes for the capability report.
osslMacNotes :: [DigestAlg] -> [(String, String)]
osslMacNotes algs =
  ("POLY1305", "standalone 16-byte tag, 32-byte one-time key") :
  ("KMAC128", "exact 1..256-byte tag, customization string") :
  ("KMAC256", "exact 1..256-byte tag, customization string") :
  [ note
  | alg <- algs
  , Just stem <- [digestMacStem alg]
  , Just w <- [digestOutLen alg]
  , note <-
      [ ("HMAC-" ++ stem, "full " ++ show w ++ "-byte tag")
      , ("HMAC-" ++ stem ++ "-GENERAL"
        , "tag truncated to the requested 1.." ++ show w ++ " bytes")
      ]
  ]

-- | Fetch-probe each algorithm at open; failures narrow the caps
-- instead of falling back to anything else. Every digest fetch
-- name is probed individually, so a missing provider algorithm
-- narrows to the probed subset (never a silent singleton).
probeCaps :: OSSL4Env -> IO BackendCaps
probeCaps env = do
  mdAlgs <- probeDigests
  shake128Ok <- probe1 "md" "SHAKE-128"
  shake256Ok <- probe1 "md" "SHAKE-256"
  macOk <- probe1 "mac" "HMAC"
  polyOk <- probe1 "mac" "POLY1305"
  kmac128Ok <- probe1 "mac" "KMAC128"
  kmac256Ok <- probe1 "mac" "KMAC256"
  ciphers <- probeCiphers
  pkeyOk <- probe1 "pkey" "EC"
  rsaOk <- probe1 "pkey" "RSA"
  dsaOk <- probe1 "pkey" "DSA"
  ed19Ok <- probe1 "pkey" "ED25519"
  ed448Ok <- probe1 "pkey" "ED448"
  mldsa44Ok <- probe1 "pkey" "ML-DSA-44"
  mldsa65Ok <- probe1 "pkey" "ML-DSA-65"
  mldsa87Ok <- probe1 "pkey" "ML-DSA-87"
  slhSha2_128sOk <- probe1 "pkey" "SLH-DSA-SHA2-128s"
  slhSha2_128fOk <- probe1 "pkey" "SLH-DSA-SHA2-128f"
  slhSha2_192sOk <- probe1 "pkey" "SLH-DSA-SHA2-192s"
  slhSha2_192fOk <- probe1 "pkey" "SLH-DSA-SHA2-192f"
  slhSha2_256sOk <- probe1 "pkey" "SLH-DSA-SHA2-256s"
  slhSha2_256fOk <- probe1 "pkey" "SLH-DSA-SHA2-256f"
  slhShake128sOk <- probe1 "pkey" "SLH-DSA-SHAKE-128s"
  slhShake128fOk <- probe1 "pkey" "SLH-DSA-SHAKE-128f"
  slhShake192sOk <- probe1 "pkey" "SLH-DSA-SHAKE-192s"
  slhShake192fOk <- probe1 "pkey" "SLH-DSA-SHAKE-192f"
  slhShake256sOk <- probe1 "pkey" "SLH-DSA-SHAKE-256s"
  slhShake256fOk <- probe1 "pkey" "SLH-DSA-SHAKE-256f"
  mlkem512Ok <- probe1 "pkey" "ML-KEM-512"
  mlkem768Ok <- probe1 "pkey" "ML-KEM-768"
  mlkem1024Ok <- probe1 "pkey" "ML-KEM-1024"
  let base = osslCaps env
      rsaAlgs = filter (`elem` mdAlgs) t16RsaAlgs
      dsaAlgs = filter (`elem` mdAlgs) t16DsaAlgs
  pure $! forceCaps base
    { bcDigests = (bcDigests base)
        { dcAlgs = Set.fromList mdAlgs
        , dcXof = shake128Ok && shake256Ok
        }
    , bcCiphers = (bcCiphers base) { ccCiphers = Set.fromList ciphers }
    -- Per-algorithm HMAC caps over the probed digests (the
    -- HMAC path fetches the same digest the "md" probe tests, plus
    -- the EVP_MAC "HMAC" gate above): a missing provider algorithm
    -- narrows both the digest and the HMAC sets, never silently kept.
    , bcMacs = (bcMacs base)
        { mcSpecs = (if macOk then osslMacSpecs mdAlgs else Set.empty)
            `Set.union` (if polyOk then Set.singleton "POLY1305" else Set.empty)
            `Set.union` (if kmac128Ok then Set.singleton "KMAC128" else Set.empty)
            `Set.union` (if kmac256Ok then Set.singleton "KMAC256" else Set.empty) }
    , bcSigs = (bcSigs base)
        { scSpecs = Set.unions
            [ keep pkeyOk (Set.fromList (osslEcdsaSpecNames t16EcdsaCurves mdAlgs))
            , keep rsaOk (Set.fromList ("RSA-PSS" : osslRsaSpecNames rsaAlgs))
            , keep dsaOk (Set.fromList (osslDsaSpecNames dsaAlgs))
            , keep ed19Ok (Set.fromList (osslEddsaSpecNames ["Ed25519"]))
            , keep ed448Ok (Set.fromList (osslEddsaSpecNames ["Ed448"]))
            , keep mldsa44Ok (Set.fromList (osslMldsaSpecNames [ML_DSA_44]))
            , keep mldsa65Ok (Set.fromList (osslMldsaSpecNames [ML_DSA_65]))
            , keep mldsa87Ok (Set.fromList (osslMldsaSpecNames [ML_DSA_87]))
            , keep slhSha2_128sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_128s]))
            , keep slhSha2_128fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_128f]))
            , keep slhSha2_192sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_192s]))
            , keep slhSha2_192fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_192f]))
            , keep slhSha2_256sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_256s]))
            , keep slhSha2_256fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHA2_256f]))
            , keep slhShake128sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_128s]))
            , keep slhShake128fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_128f]))
            , keep slhShake192sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_192s]))
            , keep slhShake192fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_192f]))
            , keep slhShake256sOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_256s]))
            , keep slhShake256fOk (Set.fromList (osslSlhdsaSpecNames [SLH_DSA_SHAKE_256f]))
            ]
        , scCurves = keep pkeyOk (Set.fromList t16EcdsaCurves)
        , scPqcSign = Set.fromList
            ([ ML_DSA_44 | mldsa44Ok ]
              ++ [ ML_DSA_65 | mldsa65Ok ]
              ++ [ ML_DSA_87 | mldsa87Ok ]
              ++ [ SLH_DSA_SHA2_128s | slhSha2_128sOk ]
              ++ [ SLH_DSA_SHA2_128f | slhSha2_128fOk ]
              ++ [ SLH_DSA_SHA2_192s | slhSha2_192sOk ]
              ++ [ SLH_DSA_SHA2_192f | slhSha2_192fOk ]
              ++ [ SLH_DSA_SHA2_256s | slhSha2_256sOk ]
              ++ [ SLH_DSA_SHA2_256f | slhSha2_256fOk ]
              ++ [ SLH_DSA_SHAKE_128s | slhShake128sOk ]
              ++ [ SLH_DSA_SHAKE_128f | slhShake128fOk ]
              ++ [ SLH_DSA_SHAKE_192s | slhShake192sOk ]
              ++ [ SLH_DSA_SHAKE_192f | slhShake192fOk ]
              ++ [ SLH_DSA_SHAKE_256s | slhShake256sOk ]
              ++ [ SLH_DSA_SHAKE_256f | slhShake256fOk ])
        }
    , bcKems = (bcKems base)
        { kcAlgs = Set.fromList
            ([ ML_KEM_512 | mlkem512Ok ]
              ++ [ ML_KEM_768 | mlkem768Ok ]
              ++ [ ML_KEM_1024 | mlkem1024Ok ])
        }
    }
  where
    probe1 kind name = withForeignPtr (osslEnv env) $ \_ ->
      (== 1) <$> Raw.probe (osslCtx env) kind name (osslPropQ env)
    probeDigests = filterM probeAlg t16DigestAlgs
    probeAlg alg = case digestFetchName alg of
      Nothing -> pure False
      Just mdname -> probe1 "md" mdname
    probeCiphers = filterM probeCipher t16CipherSpecs
    probeCipher spec = withForeignPtr (osslEnv env) $ \_ ->
      (== 1) <$> Raw.probe (osslCtx env) "cipher" (cipherProbeName spec) (cipherPropQ env spec)
    keep True s = s
    keep False _ = Set.empty

digestSupported :: BackendEnv OpenSSL4 -> DigestAlg -> Maybe String
digestSupported (OSSL4Backend env) alg
  | Set.member alg (dcAlgs (bcDigests (osslCaps env))) = Nothing
  | otherwise = Just ("digest not in probed set: " ++ show alg)

xofSupported :: BackendEnv OpenSSL4 -> DigestAlg -> Maybe String
xofSupported (OSSL4Backend env) alg = xofServable (osslCaps env) alg

-- | Provider fetch names per digest algorithm, verified by
-- executing the OpenSSLSpec KATs against the pinned libcrypto. XOFs
-- have no fixed output length, so they map to 'Nothing' and the
-- digest entry points refuse them typed (the C shim only finalizes
-- fixed-length digests).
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

-- | The digest set: every fixed-length 'DigestAlg' with a fetch
-- name. Candidates that fail the fetch probe are narrowed out of the
-- advertised caps (never silently kept).
t16DigestAlgs :: [DigestAlg]
t16DigestAlgs =
  [ D_MD5, D_SHA1, D_SHA224, D_SHA256, D_SHA384, D_SHA512
  , D_SHA512_224, D_SHA512_256
  , D_SHA3_224, D_SHA3_256, D_SHA3_384, D_SHA3_512
  , D_RIPEMD160
  , D_BLAKE2B512
  , D_BLAKE2B160
  , D_BLAKE2B256
  , D_BLAKE2B384
  ]

-- | Slice a truncated tag off a sign answer (full tag on 'Nothing').
takeTag :: Maybe Int -> EngineResult ByteString -> EngineResult ByteString
takeTag Nothing r = r
takeTag (Just n) (EngineOk t) = EngineOk (BS.take n t)
takeTag _ r = r

-- | Compare a computed tag against the candidate: a length mismatch
-- alone disproves the signature, anything else compares in constant
-- time. Shared by 'macVerify' and 'hmacVerify'.
checkTag :: String -> Maybe Int -> ByteString -> ByteString -> EngineResult Bool
checkTag op trunc good tag =
  let want = case trunc of
        Nothing -> good
        Just n -> BS.take n good
  in if BS.length want /= BS.length tag
    then EngineFail (BackendSigLenRange op)
    else if ctEq want tag
    then EngineOk True
    else EngineFail (BackendAuthFailed op)

macSupported :: BackendEnv OpenSSL4 -> MacSpec -> Maybe String
macSupported (OSSL4Backend env) spec
  | Just name <- hmacSpecCap spec
  , Set.member name (mcSpecs (bcMacs (osslCaps env))) = Nothing
  | Just name <- poly1305SpecCap spec
  , Set.member name (mcSpecs (bcMacs (osslCaps env))) = Nothing
  | Just name <- kmacSpecCap spec
  , Set.member name (mcSpecs (bcMacs (osslCaps env))) = Nothing
  | otherwise = Just ("mac not in probed set: " ++ show spec)

sigSupported :: BackendEnv OpenSSL4 -> SigSpec -> Maybe String
sigSupported (OSSL4Backend env) spec
  | Just name <- ecdsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- dsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- eddsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- mldsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- slhdsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- rsaSigCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- rsaPssCap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | Just name <- rsaX931Cap spec
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | otherwise = Just ("signature not in supported set: " ++ show spec)

-- | ECDH availability: plain and cofactor agreements are served.
ecdhSupported :: BackendEnv OpenSSL4 -> EcdhSpec -> Maybe String
ecdhSupported (OSSL4Backend env) spec
  | Set.member (ecdhCap spec) (kcKdfs (bcKdfs (osslCaps env))) = Nothing
  | otherwise = Just ("ecdh not in supported set: " ++ show spec)

dhSupported :: BackendEnv OpenSSL4 -> DhSpec -> Maybe String
dhSupported (OSSL4Backend env) spec
  | Set.member (dhCap spec) (kcKdfs (bcKdfs (osslCaps env))) = Nothing
  | otherwise = Just ("dh not in supported set: " ++ show spec)

-- | KEM availability: the probed ML-KEM set gates both
-- encapsulation and decapsulation.
kemSupported :: BackendEnv OpenSSL4 -> KemSpec -> Maybe String
kemSupported (OSSL4Backend env) spec
  | Set.member (kemAlg spec) (kcAlgs (bcKems (osslCaps env))) = Nothing
  | otherwise = Just ("kem not in probed set: " ++ show spec)

-- | Provider fetch names per ML-KEM set. Total over the
-- served sets ('Nothing' is uninhabited - the type admits
-- exactly the three FIPS 203 sets).
mlkemNativeAlg :: PqcKemAlg -> Maybe String
mlkemNativeAlg alg = case alg of
  ML_KEM_512 -> Just "ML-KEM-512"
  ML_KEM_768 -> Just "ML-KEM-768"
  ML_KEM_1024 -> Just "ML-KEM-1024"

-- | Ciphertext widths in bytes per ML-KEM set (FIPS 203
-- Table 2): the ct||ss framing rule for encaps answers.
mlkemCtLen :: PqcKemAlg -> Int
mlkemCtLen ML_KEM_512 = 768
mlkemCtLen ML_KEM_768 = 1088
mlkemCtLen ML_KEM_1024 = 1568

-- | Native digest selection for one ECDSA spec: the fetch name, or
-- the raw row (empty name, no hashing). 'Nothing' means an XOF
-- digest, which never makes a servable ECDSA spec.
ecdsaNativeDigest :: Maybe DigestAlg -> Maybe (String, Bool)
ecdsaNativeDigest Nothing = Just ("", True)
ecdsaNativeDigest (Just alg) = (, False) <$> digestFetchName alg

-- | Native digest selection for one DSA spec: same rule as ECDSA
-- (fetch name, or the raw row with no hashing; XOF never
-- servable).
dsaNativeDigest :: Maybe DigestAlg -> Maybe (String, Bool)
dsaNativeDigest Nothing = Just ("", True)
dsaNativeDigest (Just alg) = (, False) <$> digestFetchName alg

-- | Native digest selection for one X9.31 spec: the fetch name plus
-- the prehash flag. Raw inputs map by length onto the provider's
-- X9.31 hash-id set (20\/32\/48\/64 bytes); digested inputs admit
-- the same four digests only (the provider has no X9.31 id for
-- SHA-224, the SHA-512\/t rows, SHA-3, or the XOFs - proven by
-- probe). 'Nothing' means unservable.
x931NativeDigest :: Maybe DigestAlg -> ByteString -> Maybe (String, Bool)
x931NativeDigest (Just alg) _
  | alg == D_SHA1 = Just ("SHA1", False)
  | alg == D_SHA256 = Just ("SHA2-256", False)
  | alg == D_SHA384 = Just ("SHA2-384", False)
  | alg == D_SHA512 = Just ("SHA2-512", False)
  | otherwise = Nothing
x931NativeDigest Nothing msg = case BS.length msg of
  20 -> Just ("SHA1", True)
  32 -> Just ("SHA2-256", True)
  48 -> Just ("SHA2-384", True)
  64 -> Just ("SHA2-512", True)
  _ -> Nothing

-- | Native curve selection for one EdDSA spec: the provider fetch
-- name. 'Nothing' means unservable (off-set curve or a non-RAW
-- encoding).
eddsaNativeCurve :: EcSpec -> Maybe String
eddsaNativeCurve (EcSpec curve enc)
  | enc == "RAW" = case curve of
      "Ed25519" -> Just "ED25519"
      "Ed448" -> Just "ED448"
      _ -> Nothing
  | otherwise = Nothing

-- | Engine Edwards names to provider fetch names. Unknown names
-- pass through for the shim to refuse (the support gate normally
-- admits served curves only).
eddsaFetchName :: ByteString -> String
eddsaFetchName name = case BC8.unpack name of
  "Ed25519" -> "ED25519"
  "Ed448" -> "ED448"
  other -> other

-- | OAEP availability: the RSA pkey gate (witnessed by the
-- probe-narrowed RSA signature set) plus per-digest fetch probes
-- for the hash and the MGF. Same probe inputs as the RSA signature
-- set, so OAEP narrows with it; the label is always servable.
oaepSupported :: BackendEnv OpenSSL4 -> OaepParams -> Maybe String
oaepSupported (OSSL4Backend env) params
  | Set.member "RSA-RAW" (scSpecs (bcSigs (osslCaps env)))
  , Set.member (oaepHash params) (dcAlgs (bcDigests (osslCaps env)))
  , Set.member (oaepMgf params) (dcAlgs (bcDigests (osslCaps env))) = Nothing
  | otherwise = Just ("oaep not in probed set: " ++ show params)

-- | PKCS#1 v1.5 availability: the RSA pkey gate (same
-- probe-narrowed RSA signature set as OAEP); no digest
-- dimension, so no per-digest fetch probes.
pkcs1Supported :: BackendEnv OpenSSL4 -> Maybe String
pkcs1Supported (OSSL4Backend env)
  | Set.member "RSA-RAW" (scSpecs (bcSigs (osslCaps env))) = Nothing
  | otherwise = Just "pkcs1 not in probed set"

-- | X.509 availability: the RSA-X509 cap in the probe-narrowed
-- RSA signature set; no digest dimension, so no per-digest
-- fetch probes.
x509Supported :: BackendEnv OpenSSL4 -> Maybe String
x509Supported (OSSL4Backend env)
  | Set.member "RSA-X509" (scSpecs (bcSigs (osslCaps env))) = Nothing
  | otherwise = Just "x509 not in probed set"

-- | Fetch names for one OAEP parameter set ('Nothing' when either
-- digest has no fixed-width fetch, e.g. an XOF).
oaepFetchNames :: OaepParams -> Maybe (String, String)
oaepFetchNames params = (,)
  <$> digestFetchName (oaepHash params)
  <*> digestFetchName (oaepMgf params)

sigWantRaw :: SigSpec -> Bool
sigWantRaw (SigECDSA ec _) = ecEncoding ec == "RAW"
sigWantRaw (SigDSA enc _) = enc == "RAW"
sigWantRaw _ = False

-- | RSA sign execution: one native call under the env ForeignPtr,
-- bad DER keys typed.
rsaSignRun :: OSSL4Env -> String -> String -> Bool -> ByteString -> ByteString
           -> IO (EngineResult ByteString)
rsaSignRun env op mdname isRaw kb msg = do
  r <- withForeignPtr (osslEnv env) $ \_ ->
    Raw.rsaSign (osslCtx env) mdname (osslPropQ env) kb msg isRaw
  case r of
    Left code
      | code == Raw.errBadKey -> pure (EngineFail (BackendBadKey op "private key DER rejected"))
      | otherwise -> nativeFail op code
    Right sig -> pure (EngineOk sig)

-- | Verify return-code mapping shared by ECDSA and RSA: 1 is valid,
-- 0 is a verdict-shaped mismatch, a length-disproved signature
-- keeps its own verdict, and bad keys and malformed encodings
-- keep their taxonomy.
verifyRc :: String -> String -> Int -> IO (EngineResult ())
verifyRc op badParamMsg rc = case rc of
  1 -> pure (EngineOk ())
  0 -> pure (EngineFail (BackendAuthFailed "verify"))
  code
    | code == Raw.errBadKey ->
        pure (EngineFail (BackendBadKey op "public key DER rejected"))
    | code == Raw.errBadParam ->
        pure (EngineFail (BackendBadParam op badParamMsg))
    | code == Raw.errSigLen ->
        pure (EngineFail (BackendSigLenRange "verify"))
    | otherwise -> nativeFail op code

cipherSupported :: BackendEnv OpenSSL4 -> CipherSpec -> Maybe String
cipherSupported (OSSL4Backend env) spec
  | Set.member (cipherSpecCanon spec) (ccCiphers (bcCiphers (osslCaps env))) = Nothing
  | otherwise = Just ("cipher not in engine set: " ++ show spec)

-- | OpenSSL group name for an engine curve name: identical except
-- @secp192r1@, whose provider group name is @prime192v1@ (the SECG
-- alias is rejected at keygen with "invalid curve"; probed per
-- curve against the pinned CLI).
ecGroupName :: String -> String
ecGroupName "secp192r1" = "prime192v1"
ecGroupName c = c

genSupported :: BackendEnv OpenSSL4 -> KeyGenSpec -> Maybe String
genSupported (OSSL4Backend env) spec
  | GenEC ec <- spec
  , Set.member (ecCurve ec) (scCurves (bcSigs (osslCaps env))) = Nothing
  -- DSA generation gates on the DSA pkey probe ('DSA-RAW' in the
  -- signature set); paramgen additionally enforces the approved
  -- (L, N) pairs (186-2 at 1024/160, 186-4 above; the shim
  -- checks again).
  | GenDSAParams p q <- spec
  , Set.member "DSA-RAW" (scSpecs (bcSigs (osslCaps env)))
  , (p, q) `elem` [(1024, 160), (2048, 224), (2048, 256), (3072, 256)] = Nothing
  | GenDSAKeypair {} <- spec
  , Set.member "DSA-RAW" (scSpecs (bcSigs (osslCaps env))) = Nothing
  -- DH generation gates on the DH agreement probe ('DH' in the
  -- KDF set): keygen is served exactly where agreement is.
  | GenDHKeypair {} <- spec
  , Set.member "DH" (kcKdfs (bcKdfs (osslCaps env))) = Nothing
  | GenDHKeypairSized {} <- spec
  , Set.member "DH" (kcKdfs (bcKdfs (osslCaps env))) = Nothing
  | GenEdDSAKeypair name <- spec
  , Set.member ("EDDSA-" ++ BC8.unpack name) (scSpecs (bcSigs (osslCaps env))) = Nothing
  -- Montgomery generation gates on the ECDH agreement probe
  -- ('ECDH' in the KDF set): keygen is served exactly where
  -- agreement is (the DH precedent).
  | GenXDHKeypair name <- spec
  , BC8.unpack name `elem` montgomeryCurveNames
  , Set.member "ECDH" (kcKdfs (bcKdfs (osslCaps env))) = Nothing
  | GenMLDSA alg <- spec
  , [Just name] <- [mldsaSigCap (SigMLDSA alg False BS.empty True)]
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | GenSLHDSA alg <- spec
  , [Just name] <- [slhdsaSigCap (SigSLHDSA alg BS.empty True)]
  , Set.member name (scSpecs (bcSigs (osslCaps env))) = Nothing
  | GenMLKEM alg <- spec
  , Set.member alg (kcAlgs (bcKems (osslCaps env))) = Nothing
  | GenSym alg _ <- spec
  , alg `elem` ["AES", "DES3", "HOTP", "GENERIC", "BLAKE2B-512-HMAC", "ChaCha20"] = Nothing
  | GenSym alg _ <- spec
  , alg `elem` map fst symKeygenBounds = Nothing
  | GenRSA {} <- spec
  , Set.member "RSA-PSS" (scSpecs (bcSigs (osslCaps env))) = Nothing
  | otherwise = Just ("keygen not in set: " ++ show spec)

-- | RSA keygen bounds: the key planner's window (1024 to 4096
-- bits, odd exponent >= 3). 'Nothing' when the pair may execute.
rsaLenOk :: Int -> Integer -> Maybe String
rsaLenOk bits e
  | bits < 1024 || bits > 4096 || odd bits =
      Just ("RSA keygen bits must be even, 1024 to 4096: " ++ show bits)
  | e < 3 || even e =
      Just ("RSA keygen exponent must be odd and >= 3: " ++ show e)
  | otherwise = Nothing



-- | Symmetric keygen bounds: the key planner's windows.
-- 'Nothing' when the (algorithm, length) may execute.
symLenOk :: String -> Int -> Maybe String
symLenOk "AES" n
  | n `elem` [16, 24, 32] = Nothing
  | otherwise = Just ("AES keygen length must be 16, 24 or 32 bytes: " ++ show n)
symLenOk "DES3" n
  | n `elem` [16, 24] = Nothing
  | otherwise = Just ("DES3 keygen length must be 16 or 24 bytes: " ++ show n)
symLenOk "HOTP" n
  | n >= 16 && n <= 64 = Nothing
  | otherwise = Just ("HOTP keygen length must be 16 to 64 bytes: " ++ show n)
symLenOk "GENERIC" n
  | n >= 1 && n <= 1024 = Nothing
  | otherwise = Just ("generic-secret keygen length must be 1 to 1024 bytes: " ++ show n)
symLenOk "BLAKE2B-512-HMAC" n
  | n >= 1 && n <= 1024 = Nothing
  | otherwise = Just ("BLAKE2B-512-HMAC keygen length must be 1 to 1024 bytes: " ++ show n)
symLenOk "ChaCha20" n
  | n == 32 = Nothing
  | otherwise = Just ("ChaCha20 keygen length must be 32 bytes: " ++ show n)
symLenOk alg n
  | Just bound <- lookup alg symKeygenBounds
  , symLenBoundOk bound n = Nothing
  | Just bound <- lookup alg symKeygenBounds =
      Just (alg ++ " keygen length out of range " ++ show bound ++ ": " ++ show n)
  | otherwise = Just ("symmetric keygen not in set: " ++ alg)

-- ---------------------------------------------------------------------------
-- Execution helpers
-- ---------------------------------------------------------------------------

-- | The exclusive environment lifetime gate, raw half: runs the
-- action holding @osslGate@, released on every exit (a kill while
-- blocked in the take aborts the wait with the gate untouched -
-- 'takeMVar' stays interruptible under 'bracket_'s mask). Callers
-- must never nest takes (composites split into unleased workers
-- below) and must acquire the gate before any registry 'MVar'
-- (environment-then-registry lock order). No caller-supplied
-- callback ever runs under the gate - only backend-internal
-- native calls and registry transfers.
withEnvGate :: OSSL4Env -> IO a -> IO a
withEnvGate env = bracket_ (takeMVar (osslGate env)) (putMVar (osslGate env) ())

-- | Gate-then-run for execute paths: holds the lifetime gate,
-- answers 'BackendInvalidState' on a closed backend, and keeps the
-- env 'ForeignPtr' alive across the action. The gate makes the
-- closed check and the action atomic with respect to
-- 'closeBackend'.
withOpenBackend :: OSSL4Env -> String -> IO (EngineResult a) -> IO (EngineResult a)
withOpenBackend env op action = withEnvGate env $ do
  closed <- readMVar (osslClosed env)
  if closed
    then pure (EngineFail (BackendInvalidState op "backend is closed"))
    else withForeignPtr (osslEnv env) $ const action

-- | Gate-then-run for total lifecycle methods ('releaseResource',
-- 'destroyKey'): the gate serializes against 'closeBackend'; on a
-- closed backend the work is a no-op.
withClosedOk :: OSSL4Env -> IO () -> IO ()
withClosedOk env action = withEnvGate env $ do
  closed <- readMVar (osslClosed env)
  if closed then pure () else action

-- | Guard-then-gate: the capability check answers FIRST (even on a
-- closed backend, so the guard-before-native law is observable),
-- then the lifetime gate serializes against 'closeBackend', then
-- the closed check, then the native call.
runGuarded :: BackendEnv OpenSSL4 -> String -> Maybe String -> (OSSL4Env -> IO (EngineResult a)) -> IO (EngineResult a)
runGuarded (OSSL4Backend env) op miss action = case miss of
  Just why -> pure (EngineFail (BackendUnsupported op why))
  Nothing -> withOpenBackend env op (action env)

-- | Provider fetch names per cipher spec, verified by
-- executing the OpenSSLSpec KATs against the pinned libcrypto.
-- Triple-DES ECB fetches @DES-EDE3@ (the provider's ECB alias).
-- CTS labels are capability-report names only:
-- 'cipherProbeName' / 'ctsEcbName' resolve the underlying ECB
-- primitive the shim builds the stealing construction over
-- (instead of the provider AES-CBC-CTS fetch). CFB128 fetches
-- @AES-*-CFB@ (the provider has
-- no @-CFB128@ alias; bare CFB is the 128-bit feedback). XTS has
-- no 192 width (the provider has no @AES-192-XTS@).
cipherFetchName :: CipherSpec -> String
cipherFetchName spec = case spec of
  C_AES128_CBC -> "AES-128-CBC"
  C_AES192_CBC -> "AES-192-CBC"
  C_AES256_CBC -> "AES-256-CBC"
  C_AES128_CTR -> "AES-128-CTR"
  C_AES192_CTR -> "AES-192-CTR"
  C_AES256_CTR -> "AES-256-CTR"
  C_AES128_ECB -> "AES-128-ECB"
  C_AES192_ECB -> "AES-192-ECB"
  C_AES256_ECB -> "AES-256-ECB"
  C_AES128_CTS -> "AES-128-CTS"
  C_AES192_CTS -> "AES-192-CTS"
  C_AES256_CTS -> "AES-256-CTS"
  C_AES128_CFB128 -> "AES-128-CFB"
  C_AES192_CFB128 -> "AES-192-CFB"
  C_AES256_CFB128 -> "AES-256-CFB"
  C_AES128_CFB8 -> "AES-128-CFB8"
  C_AES192_CFB8 -> "AES-192-CFB8"
  C_AES256_CFB8 -> "AES-256-CFB8"
  C_AES128_CFB1 -> "AES-128-CFB1"
  C_AES192_CFB1 -> "AES-192-CFB1"
  C_AES256_CFB1 -> "AES-256-CFB1"
  C_AES128_OFB -> "AES-128-OFB"
  C_AES192_OFB -> "AES-192-OFB"
  C_AES256_OFB -> "AES-256-OFB"
  C_AES128_KW -> "AES-128-WRAP"
  C_AES192_KW -> "AES-192-WRAP"
  C_AES256_KW -> "AES-256-WRAP"
  C_AES128_KWP -> "AES-128-WRAP-PAD"
  C_AES192_KWP -> "AES-192-WRAP-PAD"
  C_AES256_KWP -> "AES-256-WRAP-PAD"
  C_AES128_XTS -> "AES-128-XTS"
  C_AES256_XTS -> "AES-256-XTS"
  C_DES3_CBC -> "DES-EDE3-CBC"
  C_DES3_ECB -> "DES-EDE3"
  C_DES_ECB -> "DES-ECB"
  C_DES_CBC -> "DES-CBC"
  C_DES_OFB64 -> "DES-OFB"
  C_DES_CFB64 -> "DES-CFB"
  C_DES_CFB8 -> "DES-CFB8"
  C_CAST128_ECB -> "CAST5-ECB"
  C_CAST128_CBC -> "CAST5-CBC"
  C_CAST_ECB -> "CAST5-ECB"
  C_CAST_CBC -> "CAST5-CBC"
  C_CAST3_ECB -> "CAST5-ECB"
  C_CAST3_CBC -> "CAST5-CBC"
  C_IDEA_ECB -> "IDEA-ECB"
  C_IDEA_CBC -> "IDEA-CBC"
  C_SEED_ECB -> "SEED-ECB"
  C_SEED_CBC -> "SEED-CBC"
  C_BLOWFISH_CBC -> "BF-CBC"
  C_RC2_ECB _ -> "RC2-ECB"
  C_RC2_CBC _ -> "RC2-CBC"
  C_RC4 -> "RC4"
  C_ARIA128_CBC -> "ARIA-128-CBC"
  C_ARIA192_CBC -> "ARIA-192-CBC"
  C_ARIA256_CBC -> "ARIA-256-CBC"
  C_ARIA128_ECB -> "ARIA-128-ECB"
  C_ARIA192_ECB -> "ARIA-192-ECB"
  C_ARIA256_ECB -> "ARIA-256-ECB"
  C_CAMELLIA128_CBC -> "CAMELLIA-128-CBC"
  C_CAMELLIA192_CBC -> "CAMELLIA-192-CBC"
  C_CAMELLIA256_CBC -> "CAMELLIA-256-CBC"
  C_CAMELLIA128_ECB -> "CAMELLIA-128-ECB"
  C_CAMELLIA192_ECB -> "CAMELLIA-192-ECB"
  C_CAMELLIA256_ECB -> "CAMELLIA-256-ECB"
  C_CAMELLIA128_CTR -> "CAMELLIA-128-CTR"
  C_CAMELLIA192_CTR -> "CAMELLIA-192-CTR"
  C_CAMELLIA256_CTR -> "CAMELLIA-256-CTR"
  C_CHACHA20 -> "ChaCha20"

-- | Block width in bytes per cipher spec: 8 for Triple-DES, 16 for
-- the AES family (CBC alignment; ECB shares the width), 1 for the
-- CTR stream specs (any input length; the provider reports the
-- stream block size 1 too, so the shim gate agrees), for the
-- CTS specs (any length >= 1 block; the unit width lets ragged
-- input past the Haskell gate and the shim refuses sub-block
-- input with BADPARAM, which 'nativeFail' reports typed), for the
-- CFB128/CFB8/CFB1/OFB stream specs (any length, even empty;
-- length-preserving), and for the KWP specs (any length >= 1;
-- the Haskell gate refuses empty and the shim agrees). The KW
-- specs take width 8 (multiple-of-8 input) with a Haskell-side
-- 16-byte minimum matching the provider.
cipherBlockLen :: CipherSpec -> Int
cipherBlockLen spec = case spec of
  C_DES3_CBC -> 8
  C_DES3_ECB -> 8
  C_AES128_KW -> 8
  C_AES192_KW -> 8
  C_AES256_KW -> 8
  C_AES128_KWP -> 1
  C_AES192_KWP -> 1
  C_AES256_KWP -> 1
  C_AES128_CTR -> 1
  C_AES192_CTR -> 1
  C_AES256_CTR -> 1
  C_AES128_CTS -> 1
  C_AES192_CTS -> 1
  C_AES256_CTS -> 1
  C_AES128_CFB128 -> 1
  C_AES192_CFB128 -> 1
  C_AES256_CFB128 -> 1
  C_AES128_CFB8 -> 1
  C_AES192_CFB8 -> 1
  C_AES256_CFB8 -> 1
  C_AES128_CFB1 -> 1
  C_AES192_CFB1 -> 1
  C_AES256_CFB1 -> 1
  C_AES128_OFB -> 1
  C_AES192_OFB -> 1
  C_AES256_OFB -> 1
  C_AES128_XTS -> 1
  C_AES256_XTS -> 1
  C_CAMELLIA128_CTR -> 1
  C_CAMELLIA192_CTR -> 1
  C_CAMELLIA256_CTR -> 1
  C_CHACHA20 -> 1
  -- Legacy rows: 8-byte blocks, except SEED (16) and the DES
  -- stream modes plus RC4 (the provider reports block size 1
  -- for CFB/OFB/RC4, so the shim takes any input length).
  C_DES_ECB -> 8
  C_DES_CBC -> 8
  C_DES_OFB64 -> 1
  C_DES_CFB64 -> 1
  C_DES_CFB8 -> 1
  C_CAST128_ECB -> 8
  C_CAST128_CBC -> 8
  C_CAST_ECB -> 8
  C_CAST_CBC -> 8
  C_CAST3_ECB -> 8
  C_CAST3_CBC -> 8
  C_IDEA_ECB -> 8
  C_IDEA_CBC -> 8
  C_SEED_ECB -> 16
  C_SEED_CBC -> 16
  C_BLOWFISH_CBC -> 8
  C_RC2_ECB _ -> 8
  C_RC2_CBC _ -> 8
  C_RC4 -> 1
  _ -> 16

-- | The CTS specs run the manual CBC-CS1 construction instead of
-- the provider CBC path.
isCtsSpec :: CipherSpec -> Bool
isCtsSpec C_AES128_CTS = True
isCtsSpec C_AES192_CTS = True
isCtsSpec C_AES256_CTS = True
isCtsSpec _ = False

-- | The ECB primitive a CTS spec steals over (width-matched).
ctsEcbName :: CipherSpec -> String
ctsEcbName C_AES128_CTS = "AES-128-ECB"
ctsEcbName C_AES192_CTS = "AES-192-ECB"
ctsEcbName C_AES256_CTS = "AES-256-ECB"
ctsEcbName spec = cipherFetchName spec

-- | The provider fetch the capability probe executes per spec: the
-- fetch name, except CTS probes its underlying ECB primitive (the
-- CTS labels name no provider algorithm).
cipherProbeName :: CipherSpec -> String
cipherProbeName spec
  | isCtsSpec spec = ctsEcbName spec
  | otherwise = cipherFetchName spec

-- | Expand two-key Triple-DES material (@K1||K2@) to the three-key
-- form the provider takes (@K1||K2||K1@). Any other spec passes
-- key bytes through untouched.
cipherProviderKey :: CipherSpec -> ByteString -> ByteString
cipherProviderKey spec kb
  | (spec == C_DES3_CBC || spec == C_DES3_ECB) && BS.length kb == 16 =
      kb <> BS.take 8 kb
  | otherwise = kb

-- | The native entry per spec: CTS runs the shim's manual CBC-CS1
-- over its width-matched ECB primitive; KW/KWP run the shim's
-- wrap entry over the fetched wrap cipher (the alternate IV
-- rides through, empty selects the fixed AIV); XTS runs the
-- shim's XTS entry over the fetched XTS cipher (16-byte tweak as
-- the IV); ChaCha20 passes its 16-byte (counter, nonce) IV
-- straight through (the counter rides the IV natively); every
-- other spec runs the provider mode named by 'cipherFetchName'.
cipherNative :: Ptr Raw.OsslLibCtx -> String -> Bool -> CipherSpec -> ByteString -> ByteString -> ByteString -> IO (Either Int ByteString)
cipherNative ctx propq enc spec
  | isCtsSpec spec = Raw.cipherCts ctx (ctsEcbName spec) propq enc
  | isWrapSpec spec = \key iv input ->
      Raw.cipherWrap ctx (cipherFetchName spec) propq enc (isKwpSpec spec) key iv input
  | isXtsSpec spec = \key tweak input ->
      Raw.cipherXts ctx (cipherFetchName spec) propq enc key tweak input
  | isLegacySpec spec = \key iv input ->
      Raw.cipherLegacy ctx (cipherFetchName spec) propq enc key (cipherKeyBits spec) iv input
  | otherwise = Raw.cipherCbc ctx (cipherFetchName spec) propq enc

-- | Legacy-provider specs (single DES, CAST-128, IDEA, SEED,
-- Blowfish, RC2, RC4): variable key lengths need the two-step
-- init, and RC2 needs the effective-bits control. Everything else
-- keeps the fixed-length single-step entry untouched.
isLegacySpec :: CipherSpec -> Bool
isLegacySpec C_DES_ECB = True
isLegacySpec C_DES_CBC = True
isLegacySpec C_DES_OFB64 = True
isLegacySpec C_DES_CFB64 = True
isLegacySpec C_DES_CFB8 = True
isLegacySpec C_CAST128_ECB = True
isLegacySpec C_CAST128_CBC = True
isLegacySpec C_CAST_ECB = True
isLegacySpec C_CAST_CBC = True
isLegacySpec C_CAST3_ECB = True
isLegacySpec C_CAST3_CBC = True
isLegacySpec C_IDEA_ECB = True
isLegacySpec C_IDEA_CBC = True
isLegacySpec C_SEED_ECB = True
isLegacySpec C_SEED_CBC = True
isLegacySpec C_BLOWFISH_CBC = True
isLegacySpec (C_RC2_ECB _) = True
isLegacySpec (C_RC2_CBC _) = True
isLegacySpec C_RC4 = True
isLegacySpec _ = False

-- | The fetch property query per spec: legacy-provider rows pin
-- @provider=legacy@ (fetch probes prove them legacy-only in the
-- pinned build, so the environment query would drop them from
-- the probed set and fail every runtime fetch); everything else
-- keeps the environment query. Both the capability probe and the
-- execution path route through here.
cipherPropQ :: OSSL4Env -> CipherSpec -> String
cipherPropQ env spec
  | isLegacySpec spec = "provider=legacy"
  | otherwise = osslPropQ env

-- | The RC2 effective-bits word for the FFI key-bits control;
-- 0 (no control) for every other spec.
cipherKeyBits :: CipherSpec -> Int
cipherKeyBits (C_RC2_ECB bits) = bits
cipherKeyBits (C_RC2_CBC bits) = bits
cipherKeyBits _ = 0

cipherRun :: BackendEnv OpenSSL4 -> String -> Bool -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ByteString)
cipherRun be op enc spec key iv input =
  runGuarded be op (cipherSupported be spec) $ \env ->
    cipherRunWorker env op enc spec key iv input

-- | Unleased cipher worker: runs under the caller's single gate
-- lease (never takes the gate itself), so the composite entries
-- ('cipherEncrypt', 'cipherDecrypt') lease exactly once.
cipherRunWorker :: OSSL4Env -> String -> Bool -> CipherSpec -> KeyMaterial -> ByteString -> ByteString -> IO (EngineResult ByteString)
cipherRunWorker env op enc spec key iv input = do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb
        | BS.length kb `notElem` cipherKeyLens spec ->
            pure (EngineFail (BackendBadParam op
              ("key length " ++ show (BS.length kb)
                ++ " not accepted by " ++ show spec)))
        | not (cipherIvLenOk spec (BS.length iv)) ->
            pure (EngineFail (BackendBadParam op
              ("iv length " ++ show (BS.length iv)
                ++ " not accepted by " ++ show spec)))
        | BS.length input `mod` cipherBlockLen spec /= 0 ->
            pure (EngineFail (BackendBadParam op
              ("input length must be a multiple of "
                ++ show (cipherBlockLen spec) ++ " (no padding)")))
        | Just bits <- rc2BitsOf spec, bits < 1 || bits > 1024 ->
            pure (EngineFail (BackendBadParam op
              ("RC2 effective bits " ++ show bits
                ++ " outside 1..1024 (R2 fail-closed)")))
        | isKwSpec spec && BS.length input < 16 ->
            pure (EngineFail (BackendBadParam op
              "KW input must be at least 16 bytes (RFC 3394)"))
        | isKwpSpec spec && BS.null input ->
            pure (EngineFail (BackendBadParam op
              "KWP input must be non-empty (the provider answers empty input with a vacuous 0-byte success)"))
        | not enc && isKwSpec spec && BS.length input < 24 ->
            pure (EngineFail (BackendBadParam op
              "KW ciphertext must be at least 24 bytes (16-byte minimum plaintext plus IV)"))
        | not enc && isKwpSpec spec
          && (BS.length input < 16 || BS.length input `mod` 8 /= 0) ->
            pure (EngineFail (BackendBadParam op
              "KWP ciphertext must be a multiple of 8, at least 16 bytes"))
        | isXtsSpec spec && BS.length input < 16 ->
            pure (EngineFail (BackendBadParam op
              "XTS input must be at least 16 bytes (IEEE 1619 data unit)"))
        | otherwise -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              cipherNative (osslCtx env) (cipherPropQ env spec) enc spec
                (cipherProviderKey spec kb) iv input
            nativeOut op r

-- | Resolve key material to owned bytes; registry references are
-- looked up, missing ones answer ResourceGone.
aeadRun :: BackendEnv OpenSSL4 -> String -> Bool -> AeadSpec -> KeyMaterial -> ByteString -> ByteString -> ByteString -> ByteString -> IO (EngineResult ByteString)
aeadRun be op enc spec key iv aad input tag =
  runGuarded be op Nothing $ \env ->
    aeadRunWorker env op enc spec key iv aad input tag

-- | Unleased AEAD worker: runs under the caller's single gate lease
-- (never takes the gate itself), so the composite entries
-- ('aeadEncrypt', 'aeadDecrypt') lease exactly once.
aeadRunWorker :: OSSL4Env -> String -> Bool -> AeadSpec -> KeyMaterial -> ByteString -> ByteString -> ByteString -> ByteString -> IO (EngineResult ByteString)
aeadRunWorker env op enc spec key iv aad input tag = do
    mkey <- resolveKeyBytes env key
    case mkey of
      EngineFail err -> pure (EngineFail err)
      EngineOk kb
        | aeadAlg spec `notElem` aeadServedAlgs ->
            pure (EngineFail (BackendBadParam op
              ("AEAD algorithm " ++ show (aeadAlg spec) ++ " is not served")))
        | BS.length kb /= aeadKeyLen (aeadAlg spec) ->
            pure (EngineFail (BackendBadParam op
              ("key length " ++ show (BS.length kb)
                ++ " not accepted by " ++ aeadAlg spec)))
        | aeadNonceLen spec < fst nonceBounds || aeadNonceLen spec > snd nonceBounds
          || BS.length iv /= aeadNonceLen spec ->
            pure (EngineFail (BackendBadParam op
              ("nonce length " ++ show (BS.length iv)
                ++ " does not match spec " ++ show (aeadNonceLen spec))))
        | aeadTagLen spec `notElem` aeadTagSet (aeadAlg spec) ->
            pure (EngineFail (BackendBadParam op
              ("tag length " ++ show (aeadTagLen spec) ++ " is not approved")))
        | not enc && BS.length tag /= aeadTagLen spec ->
            pure (EngineFail (BackendAuthFailed op))
        | otherwise -> do
            r <- withForeignPtr (osslEnv env) $ \_ ->
              if isCcmAlg (aeadAlg spec)
                then if enc
                  then Raw.aeadCcmEncrypt (osslCtx env) (aeadAlg spec) (osslPropQ env)
                    kb iv aad input (aeadTagLen spec)
                  else Raw.aeadCcmDecrypt (osslCtx env) (aeadAlg spec) (osslPropQ env)
                    kb iv aad input tag
                else if enc
                  then Raw.aeadEncrypt (osslCtx env) (aeadAlg spec) (osslPropQ env)
                    kb iv aad input (aeadTagLen spec)
                  else Raw.aeadDecrypt (osslCtx env) (aeadAlg spec) (osslPropQ env)
                    kb iv aad input tag
            nativeOut op r
  where
    nonceBounds
      | isCcmAlg (aeadAlg spec) = (7, 13)
      | otherwise = (1, 128)

-- | Served AEAD algorithm names.
aeadServedAlgs :: [String]
aeadServedAlgs =
  [ "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"
  , "AES-128-CCM", "AES-192-CCM", "AES-256-CCM"
  , "ChaCha20-Poly1305"
  ]

-- | CCM algorithm names take the CCM shims and bounds.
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

resolveKeyBytes :: OSSL4Env -> KeyMaterial -> IO (EngineResult ByteString)
resolveKeyBytes _ (KeyBytes bs) = pure (EngineOk bs)
resolveKeyBytes _ (KeyDer bs) = pure (EngineOk bs)
resolveKeyBytes env (KeyRefMaterial (KeyRef rid _)) = do
  mmat <- lookupRegistry (osslKeys env) (unEngineResourceId rid)
  case mmat of
    Nothing -> pure (EngineFail (BackendResourceGone "key" rid))
    Just (KeyBytes bs) -> pure (EngineOk bs)
    Just (KeyDer bs) -> pure (EngineOk bs)
    Just (KeyRefMaterial _) -> pure (EngineFail (BackendInvalidState "key" "nested key reference"))

keyFamily :: KeyMaterial -> String
keyFamily (KeyBytes _) = "SYM"
keyFamily (KeyDer _) = "DER"
keyFamily (KeyRefMaterial (KeyRef _ fam)) = fam

-- | Constant-time equality (lengths plus a full xor fold).
ctEq :: ByteString -> ByteString -> Bool
ctEq a b =
  BS.length a == BS.length b
    && foldl' (\acc (x, y) -> acc .|. (x `xor` y)) 0 (BS.zip a b) == 0

nativeOut :: String -> Either Int ByteString -> IO (EngineResult ByteString)
nativeOut _ (Right bs) = pure (EngineOk bs)
nativeOut op (Left code) = nativeFail op code

nativeFail :: String -> Int -> IO (EngineResult a)
nativeFail op code
  | code == Raw.errBadParam = pure (EngineFail (BackendBadParam op "native parameter rejected"))
  | code == Raw.errBadKey = pure (EngineFail (BackendBadKey op "native key rejected"))
  | code == Raw.errAuthFail = pure (EngineFail (BackendAuthFailed op))
  | code == Raw.errSigLen = pure (EngineFail (BackendSigLenRange op))
  | code == Raw.errNoMem = pure (EngineFail (BackendNative op code "native out of memory"))
  | otherwise = do
      detail <- Raw.lastError
      pure (EngineFail (BackendNative op code detail))

allocId :: OSSL4Env -> IO Word32
allocId env = modifyMVar (osslNextId env) $ \n -> pure (n + 1, n)

allocResource :: OSSL4Env -> Ptr Raw.DigestHandle -> IO EngineResourceId
allocResource env h = do
  n <- allocId env
  modifyMVar (osslDigests env) $ \m -> pure (Map.insert n h m, ())
  pure (EngineResourceId n)

-- | Register a live HMAC context. Ids come from the same counter as
-- digest contexts, so the two registries never collide.
allocHmac :: OSSL4Env -> HmacEntry -> IO EngineResourceId
allocHmac env e = do
  n <- allocId env
  modifyMVar (osslHmacs env) $ \m -> pure (Map.insert n e m, ())
  pure (EngineResourceId n)

-- | Borrow a registry entry UNDER the lock: the use runs inside
-- 'withMVar', so a concurrent take (final\/release\/close) waits
-- for permitted in-flight use and the value never escapes
-- unguarded (rule R4 - the borrowing half of the either\/or, chosen
-- over explicit external serialization). Exception-safe: a throw
-- or kill inside the use restores the lock with the entry intact
-- (borrows never consume; takes own their transfer).
withBorrowedRegistry :: MVar (Map Word32 v) -> Word32 -> (Maybe v -> IO a) -> IO a
withBorrowedRegistry mv n k = withMVar mv (k . Map.lookup n)

-- | Snapshot lookup, restricted to IMMUTABLE registry values (key
-- material): the copy cannot dangle, so no lock is held across the
-- use (rule R4). Never use for native handles - those borrow via
-- 'withBorrowedRegistry'.
lookupRegistry :: MVar (Map Word32 v) -> Word32 -> IO (Maybe v)
lookupRegistry mv n = Map.lookup n <$> readMVar mv

takeRegistry :: MVar (Map Word32 v) -> EngineResourceId -> IO (Maybe v)
takeRegistry mv (EngineResourceId n) = modifyMVar mv $ \m ->
  pure (Map.delete n m, Map.lookup n m)
