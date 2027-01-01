{- | SSH-KDF driver mapping: the row to 'SshExec'.

'sshParamsFor' agrees with the recipe ('sshRecipeFor',
'sshKdfParamsValid'), resolving the hash code through the
stems, the selector to its character, and threading the
exchange hash and session id through. 'runSshKdf' computes
the RFC 4253 section 7.2 stream (@K1 = HASH(mpint(K) || H ||
X || session)@; @Kn = HASH(mpint(K) || H || K1 .. Kn-1)@)
over one-shot digest calls and truncates to the requested
length.
-}
{-# LANGUAGE OverloadedStrings #-}
module Haskoki.Engine.Driver.SshKdf
  ( SshExec (..)
  , sshParamsFor
  , isSshKdfMech
  , runSshKdf
  ) where

import Control.Monad (guard)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isJust)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  )
import Haskoki.Engine.Driver.Common (digestOfStem)
import Haskoki.Engine.Driver.Result (toCryptoError)
import Haskoki.Operation.Effect (CryptoError (..), CryptoResult (..))
import Haskoki.Recipe.SshKdf
  ( decodeSshKdfParams
  , encodeMpint
  , sshCodeDigest
  , sshKdfParamsValid
  , sshRecipeFor
  , sshSelectorChar
  )
import Haskoki.Registry (MechanismId)

-- | One derivation: the hash algorithm, the selector
-- character, the exchange hash, and the session id.
data SshExec = SshExec
  { sshAlg :: !DigestAlg
  , sshSelector :: !Char
  , sshH :: !ByteString
  , sshSession :: !ByteString
  } deriving (Eq, Show)

-- | Row dispatch: the covered (mechanism, params) pair to its
-- execution tuple (pinned by RecipeSshKdfSpec). 'Nothing'
-- refuses honestly: foreign id, malformed frame, or an
-- unmapped hash the recipe admits structurally.
sshParamsFor :: MechanismId -> ByteString -> Maybe SshExec
sshParamsFor mech params = do
  r <- sshRecipeFor mech
  guard (sshKdfParamsValid r params)
  (hashCode, sel, h, session) <- decodeSshKdfParams params
  stem <- sshCodeDigest hashCode
  alg <- digestOfStem stem
  x <- sshSelectorChar sel
  pure (SshExec alg x h session)

-- | Whether the mechanism id is the SSH-KDF row (drives the
-- parameter-refusal branch).
isSshKdfMech :: MechanismId -> Bool
isSshKdfMech = isJust . sshRecipeFor

-- | Derivation effects over one-shot digest calls: the first
-- block mixes the selector and session, later blocks extend
-- cumulatively without the session. A non-bytes base is
-- 'CryptoBadKey' (the generic-secret planner row resolves
-- byte material).
runSshKdf :: CryptoBackend b => BackendEnv b -> SshExec -> KeyMaterial -> Int -> IO CryptoResult
runSshKdf env ex mat outLen = case mat of
  KeyBytes kb -> blocks (encodeMpint kb) BS.empty []
  _ -> pure (GotCryptoError (CryptoBadKey "driver"
    "ssh-kdf base key is not byte material"))
  where
    blocks mpk acc done = do
      let input
            | null done = mpk <> sshH ex <> BS.singleton (charByte (sshSelector ex)) <> sshSession ex
            | otherwise = mpk <> sshH ex <> acc
      r <- digestOneShot env (sshAlg ex) input
      case r of
        EngineFail err -> pure (GotCryptoError (toCryptoError err))
        EngineOk blk
          | BS.null blk -> pure (GotCryptoError (CryptoFailed
              "driver: ssh-kdf hash block is empty"))
          | otherwise ->
              let acc' = acc <> blk
                  done' = blk : done
              in if BS.length acc' >= outLen
                then pure (GotBytes (BS.take outLen acc'))
                else blocks mpk acc' done'
    charByte c = fromIntegral (fromEnum c)
