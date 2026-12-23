{- | Live control of a loaded token: the small file named by
@control.file@ that a test can rewrite while a client has the module
loaded.

This module owns the file: its settings, the parser and the renderer
(shared with @haskoki-ctl live@), and a watch that notices a new
version of the file and counts the calls since. What the settings do to
sessions, slots and objects is the serving instance's business
("Haskoki.FFI.Standard").
-}
module Haskoki.Runtime.Live
  ( -- * Settings
    LiveSettings (..)
  , FailRule (..)
  , DelayRule (..)
  , Calls (..)
  , noEffects
  , parseLive
  , renderLive
  , setLiveKey
    -- * What one call gets
  , callEffect
    -- * Watching the file
  , Watch
  , newWatch
  , News (..)
  , checkFile
  , countCall
  ) where

import Control.Exception (IOException, try)
import qualified Data.ByteString as BS
import Data.Char (isDigit, isSpace)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (find, intercalate)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word32)
import System.IO.Error (isDoesNotExistError)
import System.Posix.Files
  ( FileStatus
  , deviceID
  , fileID
  , fileSize
  , getFileStatus
  , isRegularFile
  , modificationTimeHiRes
  , statusChangeTimeHiRes
  )

import Haskoki.ReturnCode.Generated (standardReturnCodes)
import Haskoki.Runtime.Config
  ( ConfigError (..)
  , TomlVal (..)
  , parseToml
  )
import Haskoki.Runtime.Live.Functions (liveFunctions)

-- ---------------------------------------------------------------------------
-- Settings
-- ---------------------------------------------------------------------------

-- | Which calls a failure rule hits, counted per function from the
-- moment this version of the file was read.
data Calls = EveryCall | OnlyCall !Int
  deriving (Eq, Show)

-- | @"C_Sign:3:CKR_DEVICE_ERROR"@.
data FailRule = FailRule !String !Calls !String
  deriving (Eq, Show)

-- | @"C_Sign:500"@: milliseconds before the call starts.
data DelayRule = DelayRule !String !Int
  deriving (Eq, Show)

-- | One version of the file. 'Nothing' = the key is absent, and the
-- value the module was configured with applies.
data LiveSettings = LiveSettings
  { lsWriteProtected :: !(Maybe Bool)
  , lsTokenPresent :: !(Maybe Bool)
  , lsFail :: ![FailRule]
  , lsDelay :: ![DelayRule]
  , lsDropSessions :: !Int
  , lsPinChangeRequired :: !(Maybe Bool)
  , lsProtectedAuth :: !(Maybe Bool)
  , lsMaxSessions :: !(Maybe Int)
  , lsMaxObjects :: !(Maybe Int)
  } deriving (Eq, Show)

-- | An absent file.
noEffects :: LiveSettings
noEffects = LiveSettings Nothing Nothing [] [] 0 Nothing Nothing Nothing Nothing

-- | Parse the file: the TOML subset of the configuration file, without
-- sections. Anything unknown is an error, never skipped: a rule that
-- silently does nothing would make a test pass for the wrong reason.
parseLive :: String -> Either String LiveSettings
parseLive body = do
  kvs <- either (Left . reason) Right (parseToml body)
  foldr (\kv acc -> acc >>= setting kv) (Right noEffects) (Map.toList kvs)
  where
    reason err = case err of
      CfgParseError why -> why
      CfgUnknownKey k -> "unknown section: " ++ k
      other -> show other

setting :: ((String, String), TomlVal) -> LiveSettings -> Either String LiveSettings
setting ((section, key), val) s = case (section, key, val) of
  ("", "write_protected", TBool b) -> Right s { lsWriteProtected = Just b }
  ("", "token_present", TBool b) -> Right s { lsTokenPresent = Just b }
  ("", "fail", TArr entries) -> (\rs -> s { lsFail = rs }) <$> mapM failRule entries
  ("", "delay_ms", TArr entries) -> (\rs -> s { lsDelay = rs }) <$> mapM delayRule entries
  ("", "drop_sessions", TInt n)
    | n >= 0 && n <= 1000000000 -> Right s { lsDropSessions = fromInteger n }
    | otherwise -> Left "drop_sessions must be 0 to 1000000000"
  ("", "pin_change_required", TBool b) -> Right s { lsPinChangeRequired = Just b }
  ("", "protected_auth", TBool b) -> Right s { lsProtectedAuth = Just b }
  ("", "max_sessions", TInt n) -> (\v -> s { lsMaxSessions = Just v }) <$> bound n
  ("", "max_objects", TInt n) -> (\v -> s { lsMaxObjects = Just v }) <$> bound n
  ("", _, _)
    | key `elem` liveKeys -> Left (key ++ ": wrong type of value")
    | otherwise -> Left ("unknown key: " ++ key)
  _ -> Left ("sections are not used here: [" ++ section ++ "]")
  where
    bound n
      | n >= 1 && n <= 1000000000 = Right (fromInteger n)
      | otherwise = Left (key ++ " must be 1 to 1000000000")

liveKeys :: [String]
liveKeys =
  [ "write_protected", "token_present", "fail", "delay_ms", "drop_sessions"
  , "pin_change_required", "protected_auth", "max_sessions", "max_objects"
  ]

failRule :: String -> Either String FailRule
failRule entry = case splitColon entry of
  [name, calls, code] -> do
    knownFunction bad name
    n <- case calls of
      "*" -> Right EveryCall
      -- Each initialization reads the file afresh, so there is never a
      -- second counted C_Initialize.
      _ | name == "C_Initialize" -> bad "C_Initialize only takes \"*\""
      _ -> maybe (bad "the call number must be * or 1 to 999999999")
        (Right . OnlyCall) (number calls >>= positive)
    if code == "CKR_OK" then bad "CKR_OK is not a failure"
      else case lookup code standardReturnCodes of
        Nothing -> bad ("unknown return code " ++ code)
        Just _ -> Right (FailRule name n code)
  _ -> bad "expected FUNCTION:CALL:CKR_NAME"
  where
    bad :: String -> Either String a
    bad why = Left ("fail entry \"" ++ entry ++ "\": " ++ why)
    positive n = if n >= 1 then Just n else Nothing

delayRule :: String -> Either String DelayRule
delayRule entry = case splitColon entry of
  [name, ms] -> do
    knownFunction bad name
    case number ms of
      Just n | n <= 600000 -> Right (DelayRule name n)
      _ -> bad "the delay must be 0 to 600000 milliseconds"
  _ -> bad "expected FUNCTION:MILLISECONDS"
  where
    bad :: String -> Either String a
    bad why = Left ("delay_ms entry \"" ++ entry ++ "\": " ++ why)

knownFunction :: (String -> Either String ()) -> String -> Either String ()
knownFunction bad name
  | name `elem` liveFunctions = Right ()
  | otherwise = bad ("not a function that can be controlled: " ++ name)

splitColon :: String -> [String]
splitColon s = case break (== ':') s of
  (a, ':' : rest) -> a : splitColon rest
  (a, _) -> [a]

number :: String -> Maybe Int
number ds
  | not (null ds), length ds <= 9, all isDigit ds = Just (read ds)
  | otherwise = Nothing

-- | The file for these settings; 'parseLive' reads it back.
renderLive :: LiveSettings -> String
renderLive s = unlines $ concat
  [ [ "write_protected = " ++ bool b | Just b <- [lsWriteProtected s] ]
  , [ "token_present = " ++ bool b | Just b <- [lsTokenPresent s] ]
  , [ "fail = " ++ list [ f ++ ":" ++ calls n ++ ":" ++ c | FailRule f n c <- lsFail s ]
    | not (null (lsFail s)) ]
  , [ "delay_ms = " ++ list [ f ++ ":" ++ show ms | DelayRule f ms <- lsDelay s ]
    | not (null (lsDelay s)) ]
  , [ "drop_sessions = " ++ show (lsDropSessions s) | lsDropSessions s /= 0 ]
  , [ "pin_change_required = " ++ bool b | Just b <- [lsPinChangeRequired s] ]
  , [ "protected_auth = " ++ bool b | Just b <- [lsProtectedAuth s] ]
  , [ "max_sessions = " ++ show n | Just n <- [lsMaxSessions s] ]
  , [ "max_objects = " ++ show n | Just n <- [lsMaxObjects s] ]
  ]
  where
    bool b = if b then "true" else "false"
    calls EveryCall = "*"
    calls (OnlyCall n) = show n
    list xs = "[" ++ intercalate ", " (map show xs) ++ "]"

-- | Replace one setting from command-line text. A list takes its
-- entries separated by commas; an empty text clears the key.
setLiveKey :: String -> String -> LiveSettings -> Either String LiveSettings
setLiveKey key text s
  | key `notElem` liveKeys =
      Left ("unknown key: " ++ key ++ " (one of " ++ intercalate ", " liveKeys ++ ")")
  | null (trimmed text) = Right (without s)
  | otherwise = do
      val <- value
      setting (("", key), val) (without s)
  where
    without st = case key of
      "write_protected" -> st { lsWriteProtected = Nothing }
      "token_present" -> st { lsTokenPresent = Nothing }
      "fail" -> st { lsFail = [] }
      "delay_ms" -> st { lsDelay = [] }
      "pin_change_required" -> st { lsPinChangeRequired = Nothing }
      "protected_auth" -> st { lsProtectedAuth = Nothing }
      "max_sessions" -> st { lsMaxSessions = Nothing }
      "max_objects" -> st { lsMaxObjects = Nothing }
      _ -> st { lsDropSessions = 0 }
    value
      | key `elem` ["fail", "delay_ms"] = Right (TArr (map trimmed (commas text)))
      | key `elem` ["drop_sessions", "max_sessions", "max_objects"] =
          maybe (Left (key ++ " needs a number"))
          (Right . TInt . toInteger) (number (trimmed text))
      | otherwise = case trimmed text of
          "true" -> Right (TBool True)
          "false" -> Right (TBool False)
          _ -> Left (key ++ " needs true or false")
    commas t = case break (== ',') t of
      (a, ',' : rest) -> a : commas rest
      (a, _) -> [a]
    trimmed = f . f where f = reverse . dropWhile isSpace

-- ---------------------------------------------------------------------------
-- What one call gets
-- ---------------------------------------------------------------------------

-- | The failure (0 = none) and the delay in milliseconds for the @n@th
-- call of a function. The first matching rule of each list counts.
callEffect :: LiveSettings -> String -> Int -> (Word32, Int)
callEffect s name n = (code, delay)
  where
    code = fromMaybe 0 $ do
      FailRule _ _ c <- find hits (lsFail s)
      lookup c standardReturnCodes
    hits (FailRule f calls _) = f == name && (calls == EveryCall || calls == OnlyCall n)
    delay = maybe 0 (\(DelayRule _ ms) -> ms)
      (find (\(DelayRule f _) -> f == name) (lsDelay s))

-- ---------------------------------------------------------------------------
-- Watching the file
-- ---------------------------------------------------------------------------

-- | What identifies one version of the file without reading it.
data Version = NotLooked | Absent | Unreadable | Version ![Integer] ![Rational]
  deriving (Eq)

data Seen = Seen
  { seenVersion :: !Version
  , seenSettings :: !LiveSettings
  , seenCalls :: !(Map.Map String Int)
  }

-- | One module instance's view of its control file. The caller
-- serializes access (the C state lock).
data Watch = Watch !FilePath !(IORef Seen)

-- | A watch that has not looked yet: no effects.
newWatch :: FilePath -> IO Watch
newWatch path = Watch path <$> newIORef (Seen NotLooked noEffects Map.empty)

-- | What a look at the file found.
data News
  = SameFile
  | NewSettings !LiveSettings !LiveSettings
    -- ^ The settings before and now.
  | BadFile !String
    -- ^ A new version that cannot be used: the old settings stay.
    -- Reported once per version.
  deriving (Eq, Show)

-- | Look at the file: one @stat@, and a read only when it changed.
checkFile :: Watch -> IO News
checkFile (Watch path ref) = do
  seen <- readIORef ref
  eStatus <- try (getFileStatus path) :: IO (Either IOException FileStatus)
  let version = case eStatus of
        Right st -> versionOf st
        Left e | isDoesNotExistError e -> Absent
               | otherwise -> Unreadable
  if version == seenVersion seen then pure SameFile else do
    result <- case eStatus of
      Left e | isDoesNotExistError e -> pure (Right noEffects)
             | otherwise -> pure (Left "cannot be read")
      Right st -> readSettings st
    case result of
      Left why -> do
        writeIORef ref seen { seenVersion = version }
        pure (BadFile why)
      Right now -> do
        writeIORef ref (Seen version now Map.empty)
        pure (NewSettings (seenSettings seen) now)
  where
    versionOf st = Version
      [toInteger (deviceID st), toInteger (fileID st), toInteger (fileSize st)]
      [toRational (modificationTimeHiRes st), toRational (statusChangeTimeHiRes st)]
    readSettings st
      | not (isRegularFile st) = pure (Left "not a regular file")
      | fileSize st > 65536 = pure (Left "larger than 64 KiB")
      | otherwise = do
          eBytes <- try (BS.readFile path) :: IO (Either IOException BS.ByteString)
          pure $ case eBytes of
            Left _ -> Left "cannot be read"
            Right bytes -> case TE.decodeUtf8' bytes of
              Left _ -> Left "not valid UTF-8"
              Right text -> parseLive (T.unpack text)

-- | Count one call of a function and say what it gets.
countCall :: Watch -> String -> IO (Word32, Int)
countCall (Watch _ ref) name = atomicModifyIORef' ref $ \seen ->
  let n = Map.findWithDefault 0 name (seenCalls seen) + 1
  in ( seen { seenCalls = Map.insert name n (seenCalls seen) }
     , callEffect (seenSettings seen) name n )
