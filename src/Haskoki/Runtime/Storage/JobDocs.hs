{- | Detached job documents.
-}
module Haskoki.Runtime.Storage.JobDocs
  ( execStateName
  , nameExecState
  , encodeReturnCode
  , decodeReturnCode
  , encodeJobRecord
  , decodeJobRecord
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map

import Haskoki.Runtime.Attach (JobExecState (..))
import Haskoki.Runtime.Live (FiredRule (..), FlipWait (..))
import Haskoki.Types
  ( Generation (..)
  , ReturnCode (..)
  , TokenId (..)
  )
import Haskoki.Runtime.Storage.Base64
import Haskoki.Runtime.Storage.Encoding
import Haskoki.Runtime.Storage.FixedHex
import Haskoki.Runtime.Storage.Records

-- ---------------------------------------------------------------------------
-- Job documents
-- ---------------------------------------------------------------------------

-- | Canonical execution-state names (matching the schema's
-- @CHECK@ constraint).
execStateName :: JobExecState -> String
execStateName s = case s of
  JobQueued -> "queued"
  JobReady -> "ready"
  JobFailed -> "failed"
  JobCanceled -> "canceled"
  JobDelivered -> "delivered"

-- | State name back to state; unknown names fail.
nameExecState :: String -> Maybe JobExecState
nameExecState s = case s of
  "queued" -> Just JobQueued
  "ready" -> Just JobReady
  "failed" -> Just JobFailed
  "canceled" -> Just JobCanceled
  "delivered" -> Just JobDelivered
  _ -> Nothing

-- | The name of a return code in stored documents: that of the standard.
encodeReturnCode :: ReturnCode -> String
encodeReturnCode = show

-- | The code with this name.
decodeReturnCode :: String -> Maybe ReturnCode
decodeReturnCode name = Map.lookup name returnCodes

returnCodes :: Map String ReturnCode
returnCodes = Map.fromList [(encodeReturnCode c, c) | c <- [minBound ..]]

-- | Canonical job document bytes. The live effect rides two
-- optional fields, omitted when absent: old readers ignore
-- unknown fields and old records decode without them, so
-- neither direction needs a format bump.
encodeJobRecord :: JobRecord -> String
encodeJobRecord j = renderJson $ JObject $
  [ ("format_version", JNumber (fromIntegral recordFormatVersion))
  , ("persistent_id", JString (encodeHexWord64 (jrPersistentId j)))
  , ("token_id", JString (encodeHex16 (unTokenId (jrToken j))))
  , ("token_generation", JString (encodeHex16 (unGeneration (jrTokenGeneration j))))
  , ("function", JString (jrFunction j))
  , ("state", JString (execStateName (jrState j)))
  , ("body", encodeJobBody (jrBody j))
  ] ++ [("report", JString (encodeHexWord64 code)) | Just code <- [jrReport j]]
    ++ [("flip", JNumber 1) | jrFlip j]
    ++ [("flip_rule", encodeFlipWait w) | Just w <- [jrFlipRule j]]

-- | Canonical flip-rule sub-document: the slot the rule matched
-- on (null for none) plus the rule as written. Omitted when the
-- flip rides without its rule (records written before the rule
-- rode along, and any flip the submitter could not describe).
encodeFlipWait :: FlipWait -> Json
encodeFlipWait (FlipWait mslot fr) = JObject
  [ ("slot", maybe JNull (JNumber . fromIntegral) mslot)
  , ("kind", JString (frKind fr))
  , ("text", JString (frText fr))
  , ("selector", JString (frSelector fr))
  , ("index", maybe JNull (JNumber . fromIntegral) (frIndex fr))
  , ("ordinal", JNumber (fromIntegral (frOrdinal fr)))
  , ("origin", JString (frOrigin fr))
  , ("revision", JNumber (fromIntegral (frRevision fr)))
  , ("entry_revision", JNumber (fromIntegral (frEntryRevision fr)))
  ]

-- | Canonical job-body sub-document.
encodeJobBody :: JobBody -> Json
encodeJobBody b = case b of
  JobPending recipe params -> JObject
    [ ("kind", JString "recipe")
    , ("recipe", JString recipe)
    , ("params", JString (encodeBase64 params))
    ]
  JobResult code bytes -> JObject
    [ ("kind", JString "result")
    , ("code", JString (encodeReturnCode code))
    , ("bytes", JString (encodeBase64 bytes))
    ]

-- | Decode a job document; unknown format versions, states, body
-- kinds, and codes all fail.
decodeJobRecord :: String -> Maybe JobRecord
decodeJobRecord s = do
  JObject kvs <- parseJson s
  JNumber v <- lookupField "format_version" kvs
  if v /= fromIntegral recordFormatVersion then Nothing else do
    pid <- lookupField "persistent_id" kvs >>= asString >>= decodeHexWord64
    tid <- lookupField "token_id" kvs >>= asString >>= decodeHex16
    gen <- lookupField "token_generation" kvs >>= asString >>= decodeHex16
    fun <- lookupField "function" kvs >>= asString
    stName <- lookupField "state" kvs >>= asString
    st <- nameExecState stName
    bodyJson <- lookupField "body" kvs >>= asObject
    body <- decodeJobBody bodyJson
    mRep <- case lookupField "report" kvs of
      Nothing -> pure Nothing
      Just repJson -> Just <$> (asString repJson >>= decodeHexWord64)
    mFlip <- case lookupField "flip" kvs of
      Nothing -> pure False
      Just (JNumber 1) -> pure True
      Just (JNumber 0) -> pure False
      Just _ -> Nothing
    mFlipRule <- case lookupField "flip_rule" kvs of
      Nothing -> pure Nothing
      Just ruleJson -> Just <$> decodeFlipWait ruleJson
    pure JobRecord
      { jrPersistentId = pid
      , jrToken = TokenId tid
      , jrTokenGeneration = Generation gen
      , jrFunction = fun
      , jrState = st
      , jrBody = body
      , jrReport = mRep
      , jrFlip = mFlip
      , jrFlipRule = mFlipRule
      }

-- | Decode a job-body sub-document.
decodeJobBody :: [(String, Json)] -> Maybe JobBody
decodeJobBody kvs = do
  kind <- lookupField "kind" kvs >>= asString
  case kind of
    "recipe" -> do
      recipe <- lookupField "recipe" kvs >>= asString
      params <- lookupField "params" kvs >>= asString >>= decodeBase64
      pure (JobPending recipe params)
    "result" -> do
      codeName <- lookupField "code" kvs >>= asString
      code <- decodeReturnCode codeName
      bytes <- lookupField "bytes" kvs >>= asString >>= decodeBase64
      pure (JobResult code bytes)
    _ -> Nothing

-- | Decode a flip-rule sub-document; null decodes to no slot
-- and no index, anything malformed fails the record.
decodeFlipWait :: Json -> Maybe FlipWait
decodeFlipWait j = do
  kvs <- asObject j
  slot <- lookupField "slot" kvs >>= asOptInt
  kind <- lookupField "kind" kvs >>= asString
  text <- lookupField "text" kvs >>= asString
  selector <- lookupField "selector" kvs >>= asString
  index <- lookupField "index" kvs >>= asOptInt
  ordinal <- lookupField "ordinal" kvs >>= asInt
  origin <- lookupField "origin" kvs >>= asString
  revision <- lookupField "revision" kvs >>= asInt
  entryRevision <- lookupField "entry_revision" kvs >>= asInt
  pure (FlipWait slot
    (FiredRule kind text selector index ordinal origin revision entryRevision))
  where
    asInt (JNumber n) = Just (fromIntegral n)
    asInt _ = Nothing
    asOptInt JNull = Just Nothing
    asOptInt (JNumber n)
      | n >= 0 = Just (Just (fromIntegral n))
      | otherwise = Nothing
    asOptInt _ = Nothing
