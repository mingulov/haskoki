{- | Driver IKE dispatch and execution.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.Ike
  ( IkeExec (..)
  , ikeParamsFor
  , isIkeMech
  , ikeNeedsAux
  , ikeTakesPrev
  , runIke
  , Ike2Exec (..)
  , ike2ParamsFor
  , isIke2Mech
  , isIke2ResumeMech
  , runIke2Multi
  , runIke2Resume
  ) where
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Control.Monad (guard)
import Data.Word (Word8)

import Haskoki.Engine.Backend
  ( BackendEnv
  , BackendError (..)
  , CryptoBackend (..)
  , DigestAlg (..)
  , digestOutLen
  , EngineResult (..)
  , KeyMaterial (..)
  , MacSpec (..)
  )
import Haskoki.Engine.Driver.Common (digestOfStem)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.Ike
  ( IkeKind (..)
  , IkeRecipe (..)
  , decodeIkeParams
  , ikeParamsValid
  , ikeRecipeFor
  , maxIkeOutput
  )
import Haskoki.Recipe.Ike2
  ( Ike2Kind (..)
  , Ike2Recipe (..)
  , decodeIke2MultiParams
  , decodeIke2ResumeParams
  , ike2MultiParamsValid
  , ike2RecipeFor
  , ike2ResumeParamsValid
  , maxIke2SeedBytes
  )
import Haskoki.Recipe.Kdf (kdfCodeDigest)
import Haskoki.Registry (MechanismId (..))


-- | One IKE execution: the kind, the PRF digest, and the
-- frame inputs (the aux keygxy material resolves separately
-- through 'fxKey2'; the runner interprets flags, key number,
-- and blobs per kind).
data IkeExec = IkeExec
  { ieKind :: !IkeKind
  , ieAlg :: !DigestAlg
  , ieFlags :: !Word8
  , ieKeyNum :: !Word8
  , ieBlob1 :: !ByteString
  , ieBlob2 :: !ByteString
  } deriving (Eq, Show)

-- | IKE dispatch: the covered (mechanism, params) pair to
-- its execution tuple (pinned by RecipeIkeSpec).
-- 'Nothing' means uncovered (non-IKE mechanism), malformed
-- parameters, or the reserved unmapped-PRF code (the planner
-- denies that one; the driver never sees it).
ikeParamsFor :: MechanismId -> ByteString -> Maybe IkeExec
ikeParamsFor mech params = do
  r <- ikeRecipeFor mech
  guard (ikeParamsValid r params)
  (prf, flags, keynum, _aux, b1, b2, _prev) <- decodeIkeParams params
  guard (prf /= 0)
  stem <- kdfCodeDigest (fromIntegral prf)
  alg <- digestOfStem stem
  pure (IkeExec (ikKind r) alg flags keynum b1 b2)

-- | An IKE mechanism (drives the parameter-refusal
-- branches).
isIkeMech :: MechanismId -> Bool
isIkeMech mech = case ikeRecipeFor mech of
  Just _ -> True
  Nothing -> False

-- | The IKE rows needing an aux key: IKEv1-PRF takes the
-- keygxy input (the planner resolves it onto 'fxKey2'); the
-- extended row takes it optionally, the others never.
ikeNeedsAux :: IkeExec -> Bool
ikeNeedsAux ex = ieKind ex == Ike1Prf

-- | The IKE rows taking previous-key material through the
-- info segment: IKEv1-PRF only (chained derivation).
ikeTakesPrev :: IkeExec -> Bool
ikeTakesPrev ex = ieKind ex == Ike1Prf

-- | IKE effects over the HMAC route: prf+ iteration,
-- the single-shot PRF in either role order, the IKEv1
-- single shot over the aux keygxy input, and the
-- counter-less extended iteration (truncating the base
-- when neither aux nor extra is present - the oracle
-- reference rule). The previous-key material prefixes the
-- IKEv1-PRF input (empty for every other row - the planner
-- resolves it, the dispatch hands it over). Off-range
-- lengths are 'CryptoFailed'; non-bytes keys are
-- 'CryptoBadKey'.
runIke :: CryptoBackend b => BackendEnv b -> IkeExec -> KeyMaterial -> Maybe KeyMaterial -> ByteString -> Int -> IO CryptoResult
runIke env ex key mAux prev outLen = case key of
  KeyBytes kb -> case auxOf mAux of
    Left err -> pure (GotCryptoError err)
    Right auxB -> case ieKind ex of
      Ike2PrfPlus
        | outLen >= 1
        , Just h <- digestOutLen (ieAlg ex)
        , (outLen + h - 1) `div` h <= 255 -> do
            r <- ikePrfPlusExpand env (ieAlg ex) kb (ieBlob1 ex) outLen
            pure $ case r of
              EngineFail err -> GotCryptoError (toCryptoError err)
              EngineOk d -> GotBytes (BS.take outLen d)
        | otherwise -> pure (GotCryptoError (CryptoFailed
            "driver: IKE prf+ length out of range"))
      IkePrf
        | outLen >= 1, Just h <- digestOutLen (ieAlg ex), outLen <= h -> do
            let (kk, msg) = if ieFlags ex == 1
                  then (ieBlob1 ex <> ieBlob2 ex, kb)
                  else (kb, ieBlob1 ex <> ieBlob2 ex)
            r <- macSign env (MacHMAC (ieAlg ex) Nothing) (KeyBytes kk) msg
            pure $ case r of
              EngineFail err -> GotCryptoError (toCryptoError err)
              EngineOk d -> GotBytes (BS.take outLen d)
        | otherwise -> pure (GotCryptoError (CryptoFailed
            "driver: IKE PRF length out of range"))
      Ike1Prf -> case auxB of
        -- Unreachable post-dispatch (IKEv1-PRF needs aux);
        -- typed, never a crash.
        Nothing -> pure (GotCryptoError (CryptoBadKey "driver"
          "IKEv1-PRF derive binds no keygxy key"))
        Just gx
          | outLen >= 1, Just h <- digestOutLen (ieAlg ex), outLen <= h -> do
              let msg = prev <> gx <> ieBlob1 ex <> ieBlob2 ex <> BS.singleton (ieKeyNum ex)
              r <- macSign env (MacHMAC (ieAlg ex) Nothing) (KeyBytes kb) msg
              pure $ case r of
                EngineFail err -> GotCryptoError (toCryptoError err)
                EngineOk d -> GotBytes (BS.take outLen d)
          | otherwise -> pure (GotCryptoError (CryptoFailed
              "driver: IKEv1-PRF length out of range"))
      Ike1Extended
        | outLen >= 1 && outLen <= maxIkeOutput
        , extTruncOk auxB (ieBlob1 ex) (BS.length kb) outLen -> do
            r <- ikeExtExpand env (ieAlg ex) kb auxB (ieBlob1 ex) outLen
            pure $ case r of
              EngineFail err -> GotCryptoError (toCryptoError err)
              EngineOk d -> GotBytes (BS.take outLen d)
        | otherwise -> pure (GotCryptoError (CryptoFailed
            "driver: IKE extended length out of range"))
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "key derivation needs raw secret bytes"))
  where
    auxOf Nothing
      | ikeNeedsAux ex = Left (CryptoBadKey "driver" "IKE derive binds no aux key")
      | otherwise = Right Nothing
    auxOf (Just (KeyBytes ab)) = Right (Just ab)
    auxOf (Just _) = Left (CryptoBadKey "driver" "IKE aux key is not byte material")
    -- | The truncation rule admits the request: without any input,
    -- an output of up to one PRF block must fit the base.
    extTruncOk Nothing extra kbLen wantLen =
      not (BS.null extra) || wantLen <= kbLen
        || maybe False (wantLen >) (digestOutLen (ieAlg ex))
    extTruncOk (Just _) _ _ _ = True

-- | One experimental IKEv2 execution: the row kind, the PRF
-- digest, the prf+ flag (multi-key only; always 'False' on
-- the resumption row), and the two nonces. Multi-key SK
-- materials resolve separately through 'fxKeys'; the runner
-- assembles @SK(0) | Ni | Nr | SK(1) | ...@ per RFC 9370.
-- The resumption runner prefixes the @Resumption@ label per
-- RFC 5723 section 5.1.
data Ike2Exec = Ike2Exec
  { eKind :: !Ike2Kind
  , eAlg :: !DigestAlg
  , ePlus :: !Bool
  , eNi :: !ByteString
  , eNr :: !ByteString
  } deriving (Eq, Show)

-- | IKEv2 dispatch: the covered (mechanism, params) pair to
-- its execution tuple (pinned by RecipeIke2Spec).
-- 'Nothing' means uncovered (non-IKEv2 mechanism),
-- malformed parameters, or the reserved unmapped-PRF code (the
-- planner denies that one; the driver never sees it).
ike2ParamsFor :: MechanismId -> ByteString -> Maybe Ike2Exec
ike2ParamsFor mech params = do
  r <- ike2RecipeFor mech
  case ik2Kind r of
    Ike2MultiKey -> do
      guard (ike2MultiParamsValid r params)
      (prf, flags, _, b1, b2) <- decodeIke2MultiParams params
      guard (prf /= 0)
      alg <- prfDigest prf
      pure (Ike2Exec Ike2MultiKey alg (flags == 1) b1 b2)
    Ike2Resume -> do
      guard (ike2ResumeParamsValid r params)
      (prf, b1, b2) <- decodeIke2ResumeParams params
      guard (prf /= 0)
      alg <- prfDigest prf
      pure (Ike2Exec Ike2Resume alg False b1 b2)

-- | The PRF frame code onto its HMAC digest rider.
prfDigest :: Word8 -> Maybe DigestAlg
prfDigest prf = do
  stem <- kdfCodeDigest (fromIntegral prf)
  digestOfStem stem

-- | A multi-key mechanism (drives the parameter-refusal
-- branches).
isIke2Mech :: MechanismId -> Bool
isIke2Mech mech = case ike2RecipeFor mech of
  Just r -> ik2Kind r == Ike2MultiKey
  Nothing -> False

-- | A resumption mechanism (drives the parameter-refusal
-- branches).
isIke2ResumeMech :: MechanismId -> Bool
isIke2ResumeMech mech = case ike2RecipeFor mech of
  Just r -> ik2Kind r == Ike2Resume
  Nothing -> False

-- | Multi-key effects over the HMAC route: the single shot
-- @prf(base, SK(0) | Ni | Nr | SK(1) | ...)@ with left
-- truncation, or the prf+ iteration over the same seed. An
-- empty SK list, an over-capacity seed, and off-range lengths
-- are 'CryptoFailed'; non-bytes keys are 'CryptoBadKey'.
runIke2Multi :: CryptoBackend b => BackendEnv b -> Ike2Exec -> ByteString -> [ByteString] -> Int -> IO CryptoResult
runIke2Multi env ex kb sks outLen
  | null sks = pure (GotCryptoError (CryptoFailed
      "driver: IKEv2 multi-key derive binds no SK keys"))
  | outLen < 1 = pure (GotCryptoError (CryptoFailed
      "driver: IKEv2 multi-key length out of range"))
  | BS.length seed > maxIke2SeedBytes = pure (GotCryptoError (CryptoFailed
      "driver: IKEv2 multi-key seed exceeds the capacity"))
  | ePlus ex = case digestOutLen (eAlg ex) of
      Just h
        | (outLen + h - 1) `div` h <= 255 -> do
            r <- ikePrfPlusExpand env (eAlg ex) kb seed outLen
            pure $ case r of
              EngineFail err -> GotCryptoError (toCryptoError err)
              EngineOk d -> GotBytes (BS.take outLen d)
      _ -> pure (GotCryptoError (CryptoFailed
        "driver: IKEv2 multi-key prf+ length out of range"))
  | otherwise = case digestOutLen (eAlg ex) of
      Just h
        | outLen <= h -> do
            r <- macSign env (MacHMAC (eAlg ex) Nothing) (KeyBytes kb) seed
            pure $ case r of
              EngineFail err -> GotCryptoError (toCryptoError err)
              EngineOk d -> GotBytes (BS.take outLen d)
      _ -> pure (GotCryptoError (CryptoFailed
        "driver: IKEv2 multi-key PRF length out of range"))
  where
    seed = case sks of
      (s0 : rest) -> s0 <> eNi ex <> eNr ex <> BS.concat rest
      [] -> BS.empty

-- | Resumption effects over the HMAC route: @prf(base,
-- "Resumption" | Ni | Nr)@ (RFC 5723 section 5.1: the 10
-- ASCII bytes, no NUL), exactly one PRF width out. Off-range
-- lengths are 'CryptoFailed'; non-bytes keys are
-- 'CryptoBadKey'.
runIke2Resume :: CryptoBackend b => BackendEnv b -> Ike2Exec -> KeyMaterial -> Int -> IO CryptoResult
runIke2Resume env ex key outLen = case key of
  KeyBytes kb
    | eKind ex == Ike2Resume -> case digestOutLen (eAlg ex) of
        Just h
          | outLen >= 1 && outLen <= h -> do
              r <- macSign env (MacHMAC (eAlg ex) Nothing) (KeyBytes kb) seed
              pure $ case r of
                EngineFail err -> GotCryptoError (toCryptoError err)
                EngineOk d -> GotBytes (BS.take outLen d)
        _ -> pure (GotCryptoError (CryptoFailed
          "driver: IKEv2 resumption length out of range"))
    | otherwise -> pure (GotCryptoError (CryptoFailed
        "driver: IKEv2 resumption takes a resumption exec"))
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "IKEv2 resumption base key is not byte material"))
  where
    seed = "Resumption" <> eNi ex <> eNr ex

-- | IKEv2 prf+ (RFC 4306 section 2.8): @T(i) = PRF(K, T(i-1) |
-- seed | i)@ with @T(0)@ empty, the counter a single byte
-- (never wraps: past 255 blocks refuses).
ikePrfPlusExpand :: CryptoBackend b => BackendEnv b -> DigestAlg -> ByteString -> ByteString -> Int -> IO (EngineResult ByteString)
ikePrfPlusExpand env alg kb seed outLen = case digestOutLen alg of
  Nothing -> pure (EngineFail (BackendBadParam "ikePrfPlusExpand"
    "IKE prf+ needs a fixed-width HMAC"))
  Just h
    | outLen < 1 -> pure (EngineFail (BackendBadParam "ikePrfPlusExpand"
        "IKE prf+ length out of range"))
    | n > 255 -> pure (EngineFail (BackendBadParam "ikePrfPlusExpand"
        "IKE prf+ length exceeds the counter capacity"))
    | otherwise -> go 1 BS.empty []
    where
      n = (outLen + h - 1) `div` h
      spec = MacHMAC alg Nothing
      key = KeyBytes kb
      go i prev acc
        | i > n = pure (EngineOk (BS.take outLen (BS.concat (reverse acc))))
        | otherwise = do
            t <- macSign env spec key (prev <> seed <> BS.singleton (fromIntegral i))
            case t of
              EngineFail err -> pure (EngineFail err)
              EngineOk blk -> go (i + 1) blk (blk : acc)

-- | IKEv1 extended expansion: @T(i) = PRF(K, T(i-1) |
-- keygxy | extra)@ with the first message the bare seed
-- (@\\x00@ when both inputs are empty); with neither
-- input and an output of at most one PRF block, the base
-- truncates (RFC 2409 appendix B).
ikeExtExpand :: CryptoBackend b => BackendEnv b -> DigestAlg -> ByteString -> Maybe ByteString -> ByteString -> Int -> IO (EngineResult ByteString)
ikeExtExpand env alg kb mGx extra outLen
  | outLen < 1 = pure (EngineFail (BackendBadParam "ikeExtExpand"
      "IKE extended length out of range"))
  | otherwise = case (mGx, BS.null extra) of
      (Nothing, True)
        | maybe False (outLen >) (digestOutLen alg) -> expand
        | outLen <= BS.length kb -> pure (EngineOk (BS.take outLen kb))
        | otherwise -> pure (EngineFail (BackendBadParam "ikeExtExpand"
            "IKE extended truncation exceeds the base length"))
      _ -> expand
  where
    expand = case digestOutLen alg of
        Nothing -> pure (EngineFail (BackendBadParam "ikeExtExpand"
          "IKE extended needs a fixed-width HMAC"))
        Just h ->
          let seed = maybe BS.empty id mGx <> extra
              first = if BS.null seed then BS.singleton 0 else seed
              n = (outLen + h - 1) `div` h
              spec = MacHMAC alg Nothing
              key = KeyBytes kb
              go 0 _ acc = pure (EngineOk (BS.take outLen (BS.concat (reverse acc))))
              go k prev acc = do
                let msg = if k == n then first else prev <> seed
                t <- macSign env spec key msg
                case t of
                  EngineFail err -> pure (EngineFail err)
                  EngineOk blk -> go (k - 1) blk (blk : acc)
          in go n first []
