{- | Exact output planning tests.

Part 1: one-shot sign-final size query followed by short/exact
retries consumes the input exactly once and writes nothing until the
exact call.
-}
{-# LANGUAGE OverloadedStrings #-}
module OutputSpec (spec) where

import Control.Exception (evaluate)
import qualified Data.ByteString as BS
import Data.Word (Word8)
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca, allocaBytes)
import Foreign.Marshal.Utils (fillBytes)
import Foreign.Ptr (Ptr, nullPtr, plusPtr)
import Foreign.Storable (peek, poke)
import System.Mem (getAllocationCounter)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, testCase)

import Haskoki.FFI.Decode
  ( DecodeError (..)
  , decodeInputBytes
  , maxInputBytes
  )
import Haskoki.FFI.Encode
  ( BoundBuffer (..)
  , EncodeReport (..)
  , encodeLength
  , encodeWrites
  , nativeToWrite
  )
import Haskoki.Outcome (NativeOutput (..))
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Lifecycle (envGate, gateBusy, newEnv, withGate)
import Haskoki.Output
  ( OpDisposition (..)
  , OutputPlan (..)
  , ResultDisposition (..)
  , TypedWrite (..)
  
  , planOneShot
  )
import Haskoki.Request (OutputIntent (..), OutputRegion (..))
import Haskoki.Types (Consumption (..), OpState (..), ReturnCode (..))

spec :: TestTree
spec = testGroup "exact output planning"
  [ testCase "sign-final: query/short/exact consumes input once" caseOneShotSequence
  , testCase "null versus zero capacity are distinct" caseNullVsZero
  , testCase "decode: bounded input copy with null guards" caseDecodeInput
  , testCase "encode: exact write keeps canaries" caseEncodeCanaries
  , testCase "encode: short write touches nothing" caseEncodeShort
  , testCase "encode: missing binding fails clean, full width lands" caseEncodeBad
  , testCase "encode: nested writeback lands at its path" caseEncodeNested
  , testCase "encode: length answers poke or reject null" caseEncodeLength
  , testCase "native byte outputs round-trip to writes" caseNativeToWrite
  , testCase "the gate probe detects a held gate" caseGateProbeDetects
  ]

sig32 :: BS.ByteString
sig32 = BS.pack [1 .. 32]

-- | Size query, short retry, exact retry: only the exact call writes
-- and consumes; a retry after termination fails without consuming.
caseOneShotSequence :: IO ()
caseOneShotSequence = do
  let live0 = OpLive (Consumption 0)
  let (st1, q) = planOneShot live0 "sig" sig32 IntentNull
  assertEqual "query keeps op live unconsumed" live0 st1
  assertEqual "query code" CKR_OK (opCode q)
  assertEqual "query writes nothing" [] (opWrites q)
  assertEqual "query reports required" [(["sig"], 32)] (opLengths q)
  assertEqual "query keeps op"
    [ResultDisposition ["sig"] CKR_OK OpKeep] (opDispositions q)
  let (st2, short) = planOneShot st1 "sig" sig32 (IntentBuffer 16)
  assertEqual "short keeps op live unconsumed" live0 st2
  assertEqual "short code" CKR_BUFFER_TOO_SMALL (opCode short)
  assertEqual "short writes nothing" [] (opWrites short)
  assertEqual "short reports required" [(["sig"], 32)] (opLengths short)
  assertEqual "short keeps op for retry"
    [ResultDisposition ["sig"] CKR_BUFFER_TOO_SMALL OpKeep]
    (opDispositions short)
  let (st3, exact) = planOneShot st2 "sig" sig32 (IntentBuffer 32)
  assertEqual "exact consumes once" (OpLive (Consumption 1)) st3
  assertEqual "exact code" CKR_OK (opCode exact)
  assertEqual "exact writes payload" 1 (length (opWrites exact))
  case opWrites exact of
    [w] -> do
      assertEqual "write path" ["sig"] (twPath w)
      assertEqual "write payload" sig32 (twBytes w)
    _ -> error "unreachable: length asserted above"
  assertEqual "exact terminates op"
    [ResultDisposition ["sig"] CKR_OK OpTerminate] (opDispositions exact)
  -- The terminal call ends the operation: model the runtime honoring
  -- OpTerminate by parking OpDead, then prove a further retry fails
  -- cleanly without consuming again.
  let (st4, retry) = planOneShot OpDead "sig" sig32 (IntentBuffer 32)
  assertEqual "retry stays dead" OpDead st4
  assertEqual "retry code" CKR_GENERAL_ERROR (opCode retry)
  assertEqual "retry writes nothing" [] (opWrites retry)

-- ---------------------------------------------------------------------------
-- Part 2: null versus zero capacity
-- ---------------------------------------------------------------------------

-- | Null queries while a zero-capacity buffer is a short buffer: the
-- two calls plan differently. A zero-capacity buffer only succeeds
-- for an empty value.
caseNullVsZero :: IO ()
caseNullVsZero = do
  let planFor value = snd . planOneShot (OpLive (Consumption 0)) "v" value
      query = planFor "abc" IntentNull
  assertEqual "query code" CKR_OK (opCode query)
  assertEqual "query writes nothing" [] (opWrites query)
  assertEqual "query reports required" [(["v"], 3)] (opLengths query)
  let zero = planFor "abc" (IntentBuffer 0)
  assertEqual "zero-cap is a short buffer" CKR_BUFFER_TOO_SMALL (opCode zero)
  assertEqual "zero-cap writes nothing" [] (opWrites zero)
  assertEqual "zero-cap reports required" [(["v"], 3)] (opLengths zero)
  let empty = planFor "" (IntentBuffer 0)
  assertEqual "zero-cap empty succeeds" CKR_OK (opCode empty)
  assertEqual "zero-cap empty writes once" 1 (length (opWrites empty))

-- ---------------------------------------------------------------------------
-- Part 5: native decode/encode side
-- ---------------------------------------------------------------------------

-- | Input decoding copies bounded bytes, accepts null-with-zero as
-- empty, and rejects null-with-length plus over-bound lengths (the
-- bound is checked before any dereference).
caseDecodeInput :: IO ()
caseDecodeInput = do
  allocaBytes 4 $ \ptr -> do
    poke (ptr `plusPtr` 0) (1 :: Word8)
    poke (ptr `plusPtr` 1) (2 :: Word8)
    poke (ptr `plusPtr` 2) (3 :: Word8)
    poke (ptr `plusPtr` 3) (4 :: Word8)
    decoded <- decodeInputBytes ptr 4
    assertEqual "bytes copied" (Right (BS.pack [1, 2, 3, 4])) decoded
  empty <- decodeInputBytes (nullPtr :: Ptr Word8) 0
  assertEqual "null with zero is empty" (Right BS.empty) empty
  nullLen <- decodeInputBytes (nullPtr :: Ptr Word8) 3
  assertEqual "null with length rejected" (Left (DecodeNullInput 3)) nullLen
  huge <- decodeInputBytes (nullPtr :: Ptr Word8) (maxInputBytes + 1)
  assertEqual "over-bound rejected before dereference"
    (Left (DecodeTooLarge (maxInputBytes + 1))) huge
  -- One copy of the input, not a list of boxed bytes: the RTS counter
  -- is exact, so this holds on any machine.
  allocaBytes mib $ \ptr -> do
    fillBytes ptr filler mib
    before <- getAllocationCounter
    decoded <- decodeInputBytes ptr (fromIntegral mib)
    _ <- evaluate (either (const 0) BS.length decoded)
    after <- getAllocationCounter
    assertBool "a large input is copied once"
      (before - after < 2 * fromIntegral mib)

mib :: Int
mib = 1024 * 1024

canary :: Word8
canary = 0xC3

filler :: Word8
filler = 0xAA

-- | Run an action over a canary-guarded buffer of the given capacity:
-- one canary byte on each side, the body pre-filled.
withGuarded :: Int -> (Ptr Word8 -> IO a) -> IO (a, Word8, Word8, [Word8])
withGuarded cap action = allocaBytes (cap + 2) $ \base -> do
  let buf = base `plusPtr` 1
  poke base canary
  poke (base `plusPtr` (cap + 1)) canary
  mapM_ (\i -> poke (buf `plusPtr` i) filler) [0 .. cap - 1]
  r <- action buf
  lo <- peek base
  hi <- peek (base `plusPtr` (cap + 1))
  body <- mapM (peek . (buf `plusPtr`)) [0 .. cap - 1]
  pure (r, lo, hi, body)

-- | The exact one-shot write lands byte-for-byte with both canaries
-- intact; plans with no writes encode to no reports.
caseEncodeCanaries :: IO ()
caseEncodeCanaries = do
  (reports, lo, hi, body) <- withGuarded 32 $ \buf -> do
    let (_, plan) = planOneShot (OpLive (Consumption 0)) "sig" sig32 (IntentBuffer 32)
    encodeWrites [BoundBuffer ["sig"] buf 32] (opWrites plan)
  assertEqual "one ok report"
    [EncodeReport ["sig"] 32 CKR_OK] reports
  assertEqual "payload landed" (BS.unpack sig32) body
  assertEqual "low canary" canary lo
  assertEqual "high canary" canary hi
  none <- encodeWrites [] []
  assertEqual "no writes, no reports" [] none

-- | A write past its buffer's capacity reports short and touches
-- neither the buffer nor its canaries.
caseEncodeShort :: IO ()
caseEncodeShort = do
  (reports, lo, hi, body) <- withGuarded 16 $ \buf -> do
    let (_, plan) = planOneShot (OpLive (Consumption 0)) "sig" sig32 (IntentBuffer 32)
    encodeWrites [BoundBuffer ["sig"] buf 16] (opWrites plan)
  assertEqual "one short report"
    [EncodeReport ["sig"] 0 CKR_BUFFER_TOO_SMALL] reports
  assertEqual "buffer untouched" (replicate 16 filler) body
  assertEqual "low canary" canary lo
  assertEqual "high canary" canary hi

-- | A write with no bound buffer fails clean with no report of
-- success; a write into a bound buffer lands its bytes.
caseEncodeBad :: IO ()
caseEncodeBad = do
  let (_, plan) = planOneShot (OpLive (Consumption 0)) "sig" sig32 (IntentBuffer 32)
  missing <- encodeWrites [] (opWrites plan)
  assertEqual "missing binding fails clean"
    [EncodeReport ["sig"] 0 CKR_GENERAL_ERROR] missing
  allocaBytes 8 $ \buf -> do
    mapM_ (\i -> poke (buf `plusPtr` i) filler) [0 .. 7]
    let full = TypedWrite ["s"] (RegionScalar "s") (BS.replicate 8 0xFF)
    encoded <- encodeWrites [BoundBuffer ["s"] buf 8] [full]
    assertEqual "the write encodes"
      [EncodeReport ["s"] 8 CKR_OK] encoded
    peeked <- mapM (peek . (buf `plusPtr`)) [0 .. 7]
    assertEqual "bytes landed" (replicate 8 (0xFF :: Word8)) peeked

-- | A nested writeback encodes through its full path into the
-- buffer bound at that path.
caseEncodeNested :: IO ()
caseEncodeNested = do
  (reports, lo, hi, body) <- withGuarded 12 $ \buf -> do
    let iv = BS.pack [1 .. 12]
        write = TypedWrite ["mech-gcm", "iv"]
          (RegionBytes "iv" (IntentBuffer 12)) iv
    encodeWrites [BoundBuffer ["mech-gcm", "iv"] buf 12] [write]
  assertEqual "one ok report"
    [EncodeReport ["mech-gcm", "iv"] 12 CKR_OK] reports
  assertEqual "iv landed" [1 .. 12] body
  assertEqual "low canary" canary lo
  assertEqual "high canary" canary hi

-- | Length answers poke the word, and a null length pointer rejects.
caseEncodeLength :: IO ()
caseEncodeLength = do
  code <- alloca $ \ptr -> do
    poke ptr (CULong 0)
    code' <- encodeLength ptr 32
    seen <- peek ptr
    assertEqual "length poked" (CULong 32) seen
    pure code'
  assertEqual "length code" CKR_OK code
  nullCode <- encodeLength (nullPtr :: Ptr CULong) 32
  assertEqual "null length pointer" CKR_ARGUMENTS_BAD nullCode

-- ---------------------------------------------------------------------------
-- Part 7: the gate probe
-- ---------------------------------------------------------------------------

-- | A free gate reads free, and an action inside 'withGate' sees a
-- held one (the MVar gate is non-reentrant, so same-thread holding is
-- visible).
caseGateProbeDetects :: IO ()
caseGateProbeDetects = do
  env <- newEnv defaultRules
  let gate = envGate env
  free <- gateBusy gate
  assertBool "free gate reads free" (not free)
  held <- withGate gate (gateBusy gate)
  assertBool "held gate reads busy" held

caseNativeToWrite :: IO ()
caseNativeToWrite = do
  let region = RegionBytes "d" (IntentBuffer 9)
  assertEqual "bytes round-trip"
    (Just (TypedWrite ["d"] region "bytes"))
    (nativeToWrite (NativeOutput region "bytes"))
  assertEqual "scalar refuses" Nothing
    (nativeToWrite (NativeOutput (RegionScalar "s") "bytes"))
