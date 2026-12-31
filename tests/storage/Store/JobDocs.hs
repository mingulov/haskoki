{- | Store job-document codec cases.
-}
{-# LANGUAGE OverloadedStrings #-}
module Store.JobDocs
  ( testJobDocGolden
  ) where

import qualified Data.ByteString as BS
import Data.List (isInfixOf)
import Test.Tasty.HUnit (assertBool, assertEqual)
import Haskoki.Runtime.Live (FiredRule (..), FlipWait (..))
import Haskoki.Runtime.Storage
  ( JobBody (..)
  , JobExecState (..)
  , JobRecord (..)
  , decodeJobRecord
  , encodeJobRecord
  )
import Haskoki.Types
  ( Generation (..)
  , ReturnCode (..)
  , TokenId (..)
  )

-- | The 0.9 job-document bytes are pinned: a hand-written pending
-- digest record (token 1, generation 0, recipe "haskoki-call/v1"
-- with the documented 29-byte frame: function 2, one tick,
-- capacity 32, SHA-256 over "abc") and a ready result record
-- decode to their records and re-encode byte-identically. Encoder
-- drift would strand 0.9 stores, so it must break this test
-- instead (#124 keeps the format untouched: no migration).
testJobDocGolden :: IO ()
testJobDocGolden = do
  let params = BS.pack
        [ 0x02
        , 0x00, 0x00, 0x00, 0x01
        , 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20
        , 0xD1
        , 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x50
        , 0x00, 0x00, 0x00, 0x03, 0x61, 0x62, 0x63
        ]
      pending = JobRecord
        { jrPersistentId = 7
        , jrToken = TokenId 1
        , jrTokenGeneration = Generation 0
        , jrFunction = "digest"
        , jrState = JobQueued
        , jrBody = JobPending "haskoki-call/v1" params
        , jrReport = Nothing
        , jrFlip = False
        , jrFlipRule = Nothing
        }
      pendingGolden = "{\"body\":{\"kind\":\"recipe\",\"params\":\"AgAAAAEAAAAAAAAAINEAAAAAAAACUAAAAANhYmM=\",\"recipe\":\"haskoki-call/v1\"},\"format_version\":1,\"function\":\"digest\",\"persistent_id\":\"0000000000000007\",\"state\":\"queued\",\"token_generation\":\"0000000000000000\",\"token_id\":\"0000000000000001\"}"
  assertEqual "pending golden bytes" pendingGolden (encodeJobRecord pending)
  assertEqual "pending golden decodes" (Just pending) (decodeJobRecord pendingGolden)
  let result = JobRecord
        { jrPersistentId = 7
        , jrToken = TokenId 1
        , jrTokenGeneration = Generation 0
        , jrFunction = "digest"
        , jrState = JobReady
        , jrBody = JobResult CKR_OK (BS.pack [0 .. 31])
        , jrReport = Nothing
        , jrFlip = False
        , jrFlipRule = Nothing
        }
      resultGolden = "{\"body\":{\"bytes\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\",\"code\":\"CKR_OK\",\"kind\":\"result\"},\"format_version\":1,\"function\":\"digest\",\"persistent_id\":\"0000000000000007\",\"state\":\"ready\",\"token_generation\":\"0000000000000000\",\"token_id\":\"0000000000000001\"}"
  assertEqual "result golden bytes" resultGolden (encodeJobRecord result)
  assertEqual "result golden decodes" (Just result) (decodeJobRecord resultGolden)
  -- A submit-time live effect rides two optional fields and
  -- round-trips; old goldens without them still decode.
  let eff = pending { jrReport = Just 0x30, jrFlip = True }
      effGolden = "{\"body\":{\"kind\":\"recipe\",\"params\":\"AgAAAAEAAAAAAAAAINEAAAAAAAACUAAAAANhYmM=\",\"recipe\":\"haskoki-call/v1\"},\"flip\":1,\"format_version\":1,\"function\":\"digest\",\"persistent_id\":\"0000000000000007\",\"report\":\"0000000000000030\",\"state\":\"queued\",\"token_generation\":\"0000000000000000\",\"token_id\":\"0000000000000001\"}"
  assertEqual "effect golden bytes" effGolden (encodeJobRecord eff)
  assertEqual "effect golden decodes" (Just eff) (decodeJobRecord effGolden)
  -- The flip's rule rides a third optional field and
  -- round-trips; the flip-without-rule golden above still
  -- decodes to no rule (pre-rule records keep their flip,
  -- they just fire no trace row at delivery).
  let rule = FlipWait Nothing
        (FiredRule "output" "C_Digest:flip" "C_Digest" (Just 0) 1 "global" 3 3)
      ruled = pending { jrFlip = True, jrFlipRule = Just rule }
      ruledBytes = encodeJobRecord ruled
  assertBool "rule field present" ("flip_rule" `isInfixOf` ruledBytes)
  assertEqual "rule round-trips" (Just ruled) (decodeJobRecord ruledBytes)
