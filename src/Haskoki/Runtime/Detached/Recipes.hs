{- | Detached detach recipes.
-}
module Haskoki.Runtime.Detached.Recipes
  ( Recipe (..)
  , recipeNameCall
  , jobFunctionName
  , nameJobFunction
  , functionCode
  , codeFunction
  , encodeRecipe
  , decodeRecipe
  , guardEmpty
  , recipeFromWork
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Word (Word64, Word8)
import Haskoki.Bytes (prefixed, takePrefixed, takeU32be, takeW64be, u32be, u64be)
import Haskoki.CallWork (CallWork, callWorkEffect)
import Haskoki.Operation.Effect (CryptoEffect (..))
import Haskoki.Outcome
  ( EffectRequest (..)
  )
import Haskoki.Registry (MechanismId (..))
import Haskoki.Runtime.Async
  ( JobFunction (..)
  )
import Haskoki.Types
  ( ObjectId (..)
  )

-- ---------------------------------------------------------------------------
-- Recipes
-- ---------------------------------------------------------------------------

-- | A pointer-free pending-job recipe: everything a rejoin needs to
-- replay the submission against the current model. Logical identities
-- only (mechanism ids, byte blobs, logical object ids, attribute
-- documents): no handle, no pointer, no native context.
data Recipe
  = RecipeCall
      { rcFunc :: !JobFunction
      , rcTicks :: !Int
      , rcCapacity :: !Word64
      , rcEffect :: !CryptoEffect
      }
  deriving (Eq, Show)

-- | Pending-recipe names (versioned; unknown names reject on join).
recipeNameCall :: String
recipeNameCall = "haskoki-call/v1"

-- | Durable function names for @jrFunction@.
jobFunctionName :: JobFunction -> String
jobFunctionName JobSign = "sign"
jobFunctionName JobDigest = "digest"

-- | Parse a durable function name.
nameJobFunction :: String -> Maybe JobFunction
nameJobFunction "sign" = Just JobSign
nameJobFunction "digest" = Just JobDigest
nameJobFunction _ = Nothing

-- | Function codes in recipe params (explicit, stable: append-only).
-- They match the FFI poller codes by convention, not by import.
-- 3 and 4 were key generation; never use them again.
functionCode :: JobFunction -> Word64
functionCode JobSign = 1
functionCode JobDigest = 2

-- | Parse a recipe function code.
codeFunction :: Word64 -> Maybe JobFunction
codeFunction 1 = Just JobSign
codeFunction 2 = Just JobDigest
codeFunction _ = Nothing

-- | Encode a recipe to its (name, params) record body. Encoding is
-- strict big-endian frames: exact-length decode only.
encodeRecipe :: Recipe -> (String, ByteString)
encodeRecipe r = case r of
  RecipeCall func ticks cap fx ->
    ( recipeNameCall
    , BS.pack [codeByte func]
      <> u32be ticks
      <> u64be (fromIntegral cap)
      <> encodeEffect fx
    )
  where
    codeByte :: JobFunction -> Word8
    codeByte f = fromIntegral (functionCode f)

-- | Strict recipe decode: the name selects the shape, and every
-- frame must consume its bytes exactly. 'Nothing' rejects unknown
-- names, short/trailing bytes, and unknown effect shapes.
decodeRecipe :: String -> ByteString -> Maybe Recipe
decodeRecipe name bs
  | name == recipeNameCall = case BS.uncons bs of
      Just (fb, rest0) -> do
        func <- codeFunction (fromIntegral fb)
        (ticks, rest1) <- takeU32be rest0
        (cap, rest2) <- takeW64be rest1
        (fx, rest3) <- takeEffect rest2
        guardEmpty rest3
        pure RecipeCall
          { rcFunc = func
          , rcTicks = fromIntegral ticks
          , rcCapacity = cap
          , rcEffect = fx
          }
      Nothing -> Nothing
  | otherwise = Nothing

-- | Effect shapes with a detach recipe: one-shot digest and one-shot
-- sign. Every other shape (cipher, verify, message, wrap, derive,
-- key generation, KEM, and the digest stream steps, which name live
-- backend contexts) has no async submission path in this facility
-- and no recipe.
encodeEffect :: CryptoEffect -> ByteString
encodeEffect fx = case fx of
  FxDigest (MechanismId m) input ->
    BS.pack [0xD1] <> u64be (fromIntegral m) <> prefixed input
  FxSign (MechanismId m) key params input ->
    BS.pack [0x51] <> u64be (fromIntegral m) <> encodeKey key
      <> prefixed params <> prefixed input
  _ -> BS.pack [0x00]

-- | Strict effect decode; tag @0x00@ and unknown tags reject.
takeEffect :: ByteString -> Maybe (CryptoEffect, ByteString)
takeEffect bs = case BS.uncons bs of
  Just (0xD1, rest0) -> do
    (m, rest1) <- takeW64be rest0
    (input, rest2) <- takePrefixed rest1
    pure (FxDigest (MechanismId m) input, rest2)
  Just (0x51, rest0) -> do
    (m, rest1) <- takeW64be rest0
    (key, rest2) <- takeKey rest1
    (params, rest3) <- takePrefixed rest2
    (input, rest4) <- takePrefixed rest3
    pure (FxSign (MechanismId m) key params input, rest4)
  _ -> Nothing

-- | Optional logical key reference: @0x00@ = none, @0x01@ + u64be id.
encodeKey :: Maybe ObjectId -> ByteString
encodeKey Nothing = BS.pack [0x00]
encodeKey (Just (ObjectId n)) = BS.pack [0x01] <> u64be n

-- | Strict key-reference decode.
takeKey :: ByteString -> Maybe (Maybe ObjectId, ByteString)
takeKey bs = case BS.uncons bs of
  Just (0x00, rest) -> Just (Nothing, rest)
  Just (0x01, rest) -> do
    (n, rest') <- takeW64be rest
    if n > fromIntegral (maxBound :: Int)
      then Nothing
      else Just (Just (ObjectId (fromIntegral n)), rest')
  _ -> Nothing

-- | Reject trailing bytes.
guardEmpty :: ByteString -> Maybe ()
guardEmpty rest
  | BS.null rest = Just ()
  | otherwise = Nothing

-- Integer framing lives in Haskoki.Bytes (u32be/u64be/foldBE);
-- Word-typed call sites convert at the boundary with fromIntegral.

-- | Build a recipe from live planned work, or 'Nothing' when the
-- work shape has no async recipe (not every 'CryptoEffect' is an
-- async function of this facility).
recipeFromWork :: JobFunction -> CallWork -> Int -> Word64 -> Maybe Recipe
recipeFromWork func w ticks cap = case callWorkEffect w of
  EffectCrypto fx -> case fx of
    FxDigest {} -> Just RecipeCall
      { rcFunc = func, rcTicks = ticks, rcCapacity = cap, rcEffect = fx }
    FxSign {} -> Just RecipeCall
      { rcFunc = func, rcTicks = ticks, rcCapacity = cap, rcEffect = fx }
    _ -> Nothing
