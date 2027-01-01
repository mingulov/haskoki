-- | The codes and structs that C and Haskell both use, read from the C
-- headers when this module is built.
module Haskoki.FFI.CShared
  ( slotOfCode
  , operationOfCode
  , maxTemplateAttrs
    -- * Live control
  , LiveEffect
  , liveSlot
  , liveSession
  , pokeEffect
    -- * @CK_ASYNC_DATA@
  , AsyncData
  , asyncDataSize
  , offVersion
  , offValue
  , offValueLen
  , offObject
  , offObject2
  ) where

#include <stddef.h>
#include "pkcs11.h"
#include "haskoki_shared.h"

import Data.Char (ord)
import Data.Foldable (for_)
import Data.Int (Int64)
import Data.Word (Word64, Word8)
import Foreign.C.Types (CInt)
import Foreign.Marshal.Array (pokeArray)
import Foreign.Ptr (Ptr, plusPtr)
import Foreign.Storable (pokeByteOff)

import Haskoki.Operation (SlotKind (..))
import Haskoki.Registry.Types (Operation (..))
import Haskoki.Runtime.Live (Effect (..), FiredRule (..), Output (..))

-- | The most attributes that one template may have.
maxTemplateAttrs :: Word64
maxTemplateAttrs = #{const HSK_TEMPLATE_MAX_ATTRS}

slotOfCode :: Word64 -> Maybe SlotKind
slotOfCode code = lookup code
  [ (#{const HSK_SLOT_DIGEST}, SlotDigest)
  , (#{const HSK_SLOT_SIGN}, SlotSign)
  , (#{const HSK_SLOT_VERIFY}, SlotVerify)
  , (#{const HSK_SLOT_ENCRYPT}, SlotEncrypt)
  , (#{const HSK_SLOT_DECRYPT}, SlotDecrypt)
  ]

operationOfCode :: Word64 -> Maybe Operation
operationOfCode code = lookup code
  [ (#{const HSK_OP_DIGEST}, OpDigest)
  , (#{const HSK_OP_SIGN}, OpSign)
  , (#{const HSK_OP_VERIFY}, OpVerify)
  , (#{const HSK_OP_ENCRYPT}, OpEncrypt)
  , (#{const HSK_OP_DECRYPT}, OpDecrypt)
  , (#{const HSK_OP_SIGN_RECOVER}, OpSignRecover)
  , (#{const HSK_OP_VERIFY_RECOVER}, OpVerifyRecover)
  , (#{const HSK_OP_MESSAGE_ENCRYPT}, OpMessageEncrypt)
  , (#{const HSK_OP_MESSAGE_DECRYPT}, OpMessageDecrypt)
  , (#{const HSK_OP_MESSAGE_SIGN}, OpMessageSign)
  , (#{const HSK_OP_MESSAGE_VERIFY}, OpMessageVerify)
  ]

-- | The C struct @live_effect@.
data LiveEffect

-- | What a call names, if not the module.
liveSlot, liveSession :: CInt
liveSlot = #{const LIVE_SLOT}
liveSession = #{const LIVE_SESSION}

-- | Write the effect on a call that names this slot. The rule fields are
-- written only for an output rule.
pokeEffect :: Ptr LiveEffect -> Maybe Int -> Effect -> IO ()
pokeEffect p slot e = do
  #{poke live_effect, delay_ms} p (fromIntegral (efDelay e) :: Word64)
  #{poke live_effect, crash} p (flag (efCrash e))
  #{poke live_effect, reports} p (maybe 0 (const 1) (efReport e) :: Word64)
  #{poke live_effect, report} p (maybe 0 fromIntegral (efReport e) :: Word64)
  #{poke live_effect, output} p output
  #{poke live_effect, amount} p amount
  #{poke live_effect, refused} p (flag (efRefused e))
  for_ (efOutput e) $ \(_, rule) -> do
    text #{offset live_effect, fired} #{size ((live_effect *)0)->fired} (frText rule)
    #{poke live_effect, rule_slot} p (maybe (-1) fromIntegral slot :: Int64)
    #{poke live_effect, rule_origin} p (if frOrigin rule == "slot" then 1 else 0 :: Int64)
    text #{offset live_effect, rule_selector} #{size ((live_effect *)0)->rule_selector}
      (frSelector rule)
    #{poke live_effect, rule_ordinal} p (fromIntegral (frOrdinal rule) :: Int64)
    #{poke live_effect, rule_index} p (maybe (-1) fromIntegral (frIndex rule) :: Int64)
    #{poke live_effect, rule_rev} p (fromIntegral (frRevision rule) :: Int64)
  #{poke live_effect, entry_hide} p (fromIntegral (efEntryHide e) :: Int64)
  #{poke live_effect, entry_attr} p (fromIntegral (efEntryAttr e) :: Int64)
  #{poke live_effect, entry_mech} p (fromIntegral (efEntryMech e) :: Int64)
  #{poke live_effect, entry_rev} p (fromIntegral (efEntryRevision e) :: Int64)
  where
    flag b = if b then 1 else 0 :: Word64
    (output, amount) = case fst <$> efOutput e of
      Nothing -> (#{const LIVE_AS_IS}, 0)
      Just (Longer n) -> (#{const LIVE_LONGER}, fromIntegral n)
      Just (Length n) -> (#{const LIVE_LENGTH}, fromIntegral n)
      Just Flip -> (#{const LIVE_FLIP}, 0) :: (Word64, Word64)
    -- Cut to the field, with zeros up to its end.
    text :: Int -> Int -> String -> IO ()
    text at size s = pokeArray (p `plusPtr` at)
      (take size (map (fromIntegral . ord) (take (size - 1) s) ++ repeat 0) :: [Word8])

-- | The C struct @CK_ASYNC_DATA@.
data AsyncData

asyncDataSize, offVersion, offValue, offValueLen, offObject, offObject2 :: Int
asyncDataSize = #{size CK_ASYNC_DATA}
offVersion = #{offset CK_ASYNC_DATA, ulVersion}
offValue = #{offset CK_ASYNC_DATA, pValue}
offValueLen = #{offset CK_ASYNC_DATA, ulValue}
offObject = #{offset CK_ASYNC_DATA, hObject}
offObject2 = #{offset CK_ASYNC_DATA, hAdditionalObject}
