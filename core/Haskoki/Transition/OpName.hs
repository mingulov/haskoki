{- | Transition reservation labels: the label for a routed step.

Split child of 'Haskoki.Transition' (a pure leaf: the label map
the routed-step planners stamp on reservations); imported by the
shell only.
-}
module Haskoki.Transition.OpName
  ( opName
  ) where

import Haskoki.Request (FunctionId (..))

-- | The reservation label for a routed step.
opName :: FunctionId -> String
opName fid = case fid of
  F_Digest -> "digest"
  F_DigestInit -> "digest"
  F_DigestUpdate -> "digest"
  F_DigestFinal -> "digest"
  F_Sign -> "sign"
  F_SignFinal -> "sign"
  F_SignRecoverInit -> "sign"
  F_SignRecover -> "sign"
  F_Verify -> "verify"
  F_VerifyFinal -> "verify"
  F_VerifySignature -> "verify"
  F_VerifySignatureFinal -> "verify"
  F_VerifyRecoverInit -> "verify"
  F_VerifyRecover -> "verify"
  F_Encrypt -> "encrypt"
  F_EncryptFinal -> "encrypt"
  F_Decrypt -> "decrypt"
  F_DecryptFinal -> "decrypt"
  F_EncryptMessage -> "message"
  F_DecryptMessage -> "message"
  F_SignMessage -> "message"
  F_VerifyMessage -> "message"
  F_EncryptMessageNext -> "message"
  F_DecryptMessageNext -> "message"
  F_SignMessageNext -> "message"
  F_VerifyMessageNext -> "message"
  _ -> "call"
