{- | The IV counter of each key, for messages whose IV the module makes. -}
module Haskoki.FFI.Standard.IvCounter
  ( KeyCounter
  , reserveKeyCounter
  ) where

import Control.Exception
  ( SomeException
  , bracket
  , try
  )
import Data.ByteString (ByteString)
import Data.IORef (IORef, atomicModifyIORef')
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe ( fromMaybe)
import Data.Word (Word64)
import Text.Read (readMaybe)

import Haskoki.FFI.MessageParams
  ( CounterUse (..)
  , NoIv (..)
  )
import Haskoki.Runtime.Storage
  ( CommitResult (..)
  , Store (..)
  , StoreDelta (..)
  , emptyDelta
  )
import Haskoki.Runtime.Storage.FixedHex (hexBytes)

-- | Which numbering map a key counter uses. Plain counting and a
-- zero-basis XOR share the identity map; a nonzero XOR basis owns
-- its own map, and maps never mix: plain 0, 1, 2 followed by a
-- basis-2 XOR takes 2 ^ 3 = 1, the second IV again.
data CounterGen = GenFresh | GenPlain | GenXor !Integer
  deriving (Eq, Show, Read)

-- | A key counter: the next value, its numbering map, and the
-- fixed-bits layout it subscribed to on first use. A layout change
-- across operations refuses: widening the counter field reuses a
-- buffer suffix as a fresh IV.
type KeyCounter = (Word64, CounterGen, Maybe Word)

-- | One step of a key counter: the state to keep, and the value plus
-- the basis to mint it with (0 for plain counters). A refusal is
-- @Word64@ exhaustion, a generator switch or a layout change. A missing layout ('Nothing') means the operation
-- already holds IV state: the core owns within-operation
-- consistency then (it refuses generator and layout switches with
-- precise codes), so the key check only subscribes and counts — a
-- zeroed XOR buffer evolves across calls and must not refuse.
stepCounter :: KeyCounter -> CounterUse -> Maybe Word -> Either NoIv (KeyCounter, (Word64, Integer))
stepCounter (next, gen, layout) use mFixed
  | next == maxBound = Left (IvUnavailable "the IV counter of the key is used up")
  | otherwise = case mFixed of
      Nothing -> live (next, gen, layout) use
      Just f -> case pin layout f of
        Nothing -> Left IvOtherUse
        Just l -> keyed (next, gen, l) use
  where
    pin Nothing f = Just (Just f)
    pin (Just l) f | l == f = Just (Just l)
    pin _ _ = Nothing
    -- The generator pins on first use, but the XOR basis is the
    -- first buffer, not every buffer: callers reuse the buffer, so
    -- later candidates are ignored, never matched.
    sub l u = case u of
      CounterPlain -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor 0 -> ((next + 1, GenPlain, l), (next, 0))
      CounterXor s -> ((next + 1, GenXor s, l), (next, s))
    live (n, g, l) u = case g of
      GenFresh -> Right (sub l u)
      GenPlain -> Right ((n + 1, g, l), (n, 0))
      GenXor s -> Right ((n + 1, g, l), (n, s))
    keyed (n, g, l) u = case (g, u) of
      (GenFresh, _) -> Right (sub l u)
      (GenPlain, CounterPlain) -> Right ((n + 1, g, l), (n, 0))
      (GenPlain, CounterXor 0) -> Right ((n + 1, g, l), (n, 0))
      (GenXor s, CounterXor _) -> Right ((n + 1, g, l), (n, s))
      _ -> Left IvOtherUse

-- | One durable per-key IV counter value (NIST SP 800-38D): each AEAD
-- counter message consumes the next value of its key, so IVs never
-- repeat across operations or restarts. The counter is keyed by the
-- SHA-256 of the key material, so copies and duplicate imports of
-- one key share it, whichever object counts first. With a store,
-- every key reserves durably (one value per write: a restart never
-- skips); the memory backend counts in memory only. After a
-- store error, an unreadable counter, or @Word64@ exhaustion the
-- call fails instead of minting a guess. On a write-protected store
-- every counter reservation refuses: two clients sharing the store
-- would mint from separate memory maps, and a shared durable
-- reservation is impossible without writes — so fail closed.
reserveKeyCounter
  :: Maybe Store -> IORef (Map ByteString KeyCounter)
  -> ByteString -> Bool -> CounterUse -> Maybe Word -> IO (Either NoIv (Word64, Integer))
reserveKeyCounter mStore counters fp protected use mFixed
  | protected = unavailable "the token is write-protected"
  | otherwise = case mStore of
      Nothing -> atomicModifyIORef' counters memoryOne
      Just store -> do
        r <- try (reserveTxn store)
        either (\e -> unavailable (show (e :: SomeException))) pure r
  where
    unavailable = pure . Left . IvUnavailable . ("the IV counter cannot be kept: " ++)
    memoryOne m0 = case stepCounter (Map.findWithDefault fresh fp m0) use mFixed of
      Left why -> (m0, Left why)
      Right (cur', out) -> (Map.insert fp cur' m0, Right out)
    fresh = (0, GenFresh, Nothing)
    -- The row is the durable truth; the memory map only serves the
    -- memory backend, so the store path never touches it.
    reserveTxn store =
      bracket (storeBeginWrite store) (const (storeEndWrite store)) $ \begun ->
        case begun of
          Left e -> unavailable (show e)
          Right () -> do
            eMeta <- storeLoadMeta store
            case eMeta of
              Left e -> unavailable (show e)
              Right meta -> case traverse readMaybe (lookup mkey meta) of
                Nothing -> unavailable "its record is not readable"
                Just mRow -> case stepCounter (fromMaybe fresh mRow) use mFixed of
                  Left why -> pure (Left why)
                  Right (cur', out) -> do
                    res <- storeCommit store emptyDelta { sdPutMeta = [(mkey, show cur')] }
                    case res of
                      Committed -> pure (Right out)
                      other -> unavailable (show other)
    mkey = "ivctr." ++ hexBytes fp
