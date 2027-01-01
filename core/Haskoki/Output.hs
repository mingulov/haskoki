{- | Pure exact-output planner: typed native write sets and per-result
operation dispositions.

The planner takes the output intent of the caller and the bytes of the
result, and produces explicit write sets: what to write, where, which
lengths to report, and what happens to the operation afterwards. It
never touches caller memory; the FFI encode side
("Haskoki.FFI.Encode") applies these plans to bounded buffers.

One-shot consumption ('planOneShot'): size queries and short-buffer
retries never consume the input and never write; only the exact call
consumes (once) and terminates the operation.
-}
module Haskoki.Output
  ( OutputPlan (..)
  , TypedWrite (..)
  , OpDisposition (..)
  , ResultDisposition (..)
  , planOneShot
  , Fit (..)
  , fitOf
  , verdictPlan
  , maxOutputBytes
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64)

import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Types
  ( Consumption (..)
  , OpState (..)
  , ReturnCode (..)
  )

-- | The explicit plan for one call's outputs: the overall code, the
-- typed writes to apply, the required lengths to report per leaf
-- path (size answers survive short buffers), one disposition per
-- result, and diagnostic reasons.
data OutputPlan = OutputPlan
  { opCode :: !ReturnCode
  , opWrites :: ![TypedWrite]
  , opLengths :: ![([String], Word64)]
  , opDispositions :: ![ResultDisposition]
  , opReasons :: ![String]
  } deriving (Eq, Show)

-- | One permitted typed write: the nested path it targets, the
-- region it was planned from, and the bytes. Length
-- conversions and capacity checks happen before this value exists.
data TypedWrite = TypedWrite
  { twPath :: ![String]
  , twRegion :: !OutputRegion
  , twBytes :: !ByteString
  } deriving (Eq, Show)

-- | What happens to an operation after one result: keep it for
-- retries or terminate it.
data OpDisposition
  = OpKeep
  | OpTerminate
  deriving (Eq, Show)

-- | One result's disposition: the leaf path, that result's own code,
-- and the operation disposition.
data ResultDisposition = ResultDisposition
  { rdPath :: ![String]
  , rdCode :: !ReturnCode
  , rdDisposition :: !OpDisposition
  } deriving (Eq, Show)

-- | A terminating plan with no output bytes, for verification
-- verdicts: the code plus a single terminating disposition.
verdictPlan :: String -> ReturnCode -> String -> OutputPlan
verdictPlan name code why = OutputPlan
  { opCode = code
  , opWrites = []
  , opLengths = []
  , opDispositions = [ResultDisposition [name] code OpTerminate]
  , opReasons = [why]
  }

-- | How a caller's buffer answers an output of a known length.
data Fit
  = FitQuery -- ^ no buffer: the caller asks for the length
  | FitShort -- ^ @CKR_BUFFER_TOO_SMALL@, with the length
  | FitWhole
  deriving (Eq, Show)

fitOf :: Int -> OutputIntent -> Fit
fitOf required intent = case intent of
  IntentNull -> FitQuery
  IntentBuffer cap
    | cap < fromIntegral required -> FitShort
    | otherwise -> FitWhole

-- | Plan one call of a one-shot byte operation (the sign-final
-- slice): @name@ is the region, @out@ the full required output.
--
-- * 'IntentNull' (size query): report the required length, write
--   nothing, keep the op, consume nothing.
-- * Short buffer: @CKR_BUFFER_TOO_SMALL@, still report the required
--   length, write nothing, keep the op for retry, consume nothing.
-- * Sufficient buffer: write the payload, consume exactly once,
--   terminate the op.
-- * 'OpDead': @CKR_GENERAL_ERROR@, nothing written, nothing consumed.
planOneShot
  :: OpState -> String -> ByteString -> OutputIntent -> (OpState, OutputPlan)
planOneShot OpDead name _ _ =
  ( OpDead
  , OutputPlan
      { opCode = CKR_GENERAL_ERROR
      , opWrites = []
      , opLengths = []
      , opDispositions = [ResultDisposition [name] CKR_GENERAL_ERROR OpTerminate]
      , opReasons = ["operation already terminated"]
      }
  )
planOneShot (OpLive (Consumption n)) name out intent =
  let required :: Word64
      required = fromIntegral (BS.length out)
      region = RegionBytes name intent
      disp code d = [ResultDisposition [name] code d]
  in case fitOf (BS.length out) intent of
    FitQuery ->
      ( OpLive (Consumption n)
      , OutputPlan
          { opCode = CKR_OK
          , opWrites = []
          , opLengths = [([name], required)]
          , opDispositions = disp CKR_OK OpKeep
          , opReasons = ["size query"]
          }
      )
    FitShort ->
      ( OpLive (Consumption n)
      , OutputPlan
          { opCode = CKR_BUFFER_TOO_SMALL
          , opWrites = []
          , opLengths = [([name], required)]
          , opDispositions = disp CKR_BUFFER_TOO_SMALL OpKeep
          , opReasons = ["short buffer: retry with the reported length"]
          }
      )
    FitWhole ->
      ( OpLive (Consumption (n + 1))
      , OutputPlan
          { opCode = CKR_OK
          , opWrites = [TypedWrite [name] region out]
          , opLengths = [([name], required)]
          , opDispositions = disp CKR_OK OpTerminate
          , opReasons = ["exact write; input consumed"]
          }
      )

-- | Bound on any single output or input value (16 MiB).
maxOutputBytes :: Word64
maxOutputBytes = 16 * 1024 * 1024
