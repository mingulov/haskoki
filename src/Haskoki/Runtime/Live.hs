{- | Live control of a loaded token: the small file named by
@control.file@ that a test can rewrite while a client has the module
loaded.

This module owns the file: its settings, the parser and the renderer
(shared with @haskoki-ctl live@), and a watch that notices a new
version of the file and counts the calls since. What the settings do to
sessions, slots and objects is the serving instance's business
("Haskoki.FFI.Standard").

A table @[slot.N]@ takes the same settings for the token in one slot.
What it names replaces the setting above the tables, for that slot.
-}
module Haskoki.Runtime.Live
  ( -- * Settings
    LiveSettings (..)
  , FailRule (..)
  , DelayRule (..)
  , Calls (..)
  , AttrRule (..)
  , AttrAnswer (..)
  , LongRule (..)
  , noEffects
  , forSlot
  , parseLive
  , renderLive
  , setLiveKey
    -- * What one call gets
  , callEffect
  , extraLength
  , attributeAnswer
  , mechanismHidden
    -- * Watching the file
  , Watch
  , newWatch
  , News (..)
  , checkFile
  , countCall
  , currentSettings
  ) where

import Control.Applicative ((<|>))
import Control.Exception (IOException, try)
import Control.Monad (foldM, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Char (digitToInt, isDigit, isHexDigit, isSpace)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (find, intercalate, stripPrefix)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word32, Word64)
import Numeric (readHex, showHex)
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

import Haskoki.Attribute.Generated (attributeIdByName)
import Haskoki.Registry.Generated (generatedIdByName)
import Haskoki.ReturnCode.Generated (standardReturnCodes)
import Haskoki.Runtime.Config
  ( ConfigError (..)
  , TomlVal (..)
  , parseTomlWith
  )
import Haskoki.Runtime.Live.Functions
  ( liveFunctions
  , longOutputFunctions
  , slotlessFunctions
  )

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

-- | What @C_GetAttributeValue@ reports for one attribute. Only the
-- report changes: the object keeps its real value.
data AttrAnswer
  = AnswerMissing
    -- ^ As an attribute the object does not have.
  | AnswerStop
    -- ^ The same, and the rest of the template is not touched.
  | AnswerLength !Int
    -- ^ A value of this length, made of the real one.
  | AnswerValue !ByteString
  deriving (Eq, Show)

-- | @"CKA_LABEL:missing"@: the attribute as written, and its number.
data AttrRule = AttrRule !String !Word64 !AttrAnswer
  deriving (Eq, Show)

-- | @"C_Sign:8"@: bytes added to the length the call reports.
data LongRule = LongRule !String !Int
  deriving (Eq, Show)

-- | One version of the file, or one slot table in it. 'Nothing' = the
-- key is absent: a slot takes the setting above the tables, and
-- without that the value the module was configured with applies.
data LiveSettings = LiveSettings
  { lsWriteProtected :: !(Maybe Bool)
  , lsTokenPresent :: !(Maybe Bool)
  , lsFail :: !(Maybe [FailRule])
  , lsDelay :: !(Maybe [DelayRule])
  , lsDropSessions :: !(Maybe Int)
  , lsPinChangeRequired :: !(Maybe Bool)
  , lsProtectedAuth :: !(Maybe Bool)
  , lsMaxSessions :: !(Maybe Int)
  , lsMaxObjects :: !(Maybe Int)
  , lsAttributes :: !(Maybe [AttrRule])
  , lsHideMechanisms :: !(Maybe [(String, Word64)])
  , lsLongOutput :: !(Maybe [LongRule])
  , lsSlots :: !(Map.Map Int LiveSettings)
    -- ^ The slot tables; empty in a slot table.
  } deriving (Eq, Show)

-- | An absent file.
noEffects :: LiveSettings
noEffects = LiveSettings Nothing Nothing Nothing Nothing Nothing Nothing
  Nothing Nothing Nothing Nothing Nothing Nothing Map.empty

-- | The settings that hold for the token in one slot ('Nothing' = a
-- call that names no slot).
forSlot :: Maybe Int -> LiveSettings -> LiveSettings
forSlot slot s = case slot >>= (`Map.lookup` lsSlots s) of
  Nothing -> s { lsSlots = Map.empty }
  Just t -> LiveSettings
    { lsWriteProtected = pick lsWriteProtected
    , lsTokenPresent = pick lsTokenPresent
    , lsFail = pick lsFail
    , lsDelay = pick lsDelay
    , lsDropSessions = pick lsDropSessions
    , lsPinChangeRequired = pick lsPinChangeRequired
    , lsProtectedAuth = pick lsProtectedAuth
    , lsMaxSessions = lsMaxSessions s
    , lsMaxObjects = lsMaxObjects s
    , lsAttributes = pick lsAttributes
    , lsHideMechanisms = pick lsHideMechanisms
    , lsLongOutput = pick lsLongOutput
    , lsSlots = Map.empty
    }
    where
      pick :: (LiveSettings -> Maybe a) -> Maybe a
      pick field = field t <|> field s

-- | Parse the file for a module with these slots: the TOML subset of
-- the configuration file, with @[slot.N]@ as the only sections.
-- Anything unknown is an error, never skipped: a rule that silently
-- does nothing would make a test pass for the wrong reason.
parseLive :: [Int] -> String -> Either String LiveSettings
parseLive slots body = do
  kvs <- either (Left . reason) Right (parseTomlWith (isJust . slotOf) body)
  foldM add noEffects (Map.toList kvs)
  where
    reason err = case err of
      CfgParseError why -> why
      CfgUnknownKey k -> "unknown section: [" ++ k ++ "] (only [slot.N] is used here)"
      other -> show other
    slotOf section = do
      n <- number =<< stripPrefix "slot." section
      if section == "slot." ++ show n then Just n else Nothing
    add s ((section, key), val) = case slotOf section of
      Nothing -> setting key val s
      Just slot -> either (Left . (("[" ++ section ++ "]: ") ++)) Right $ do
        when (slot `notElem` slots) $ Left
          ("there is no such slot (one of " ++ intercalate ", " (map show slots) ++ ")")
        t <- setting key val (Map.findWithDefault noEffects slot (lsSlots s))
        checkSlotTable key t
        Right s { lsSlots = Map.insert slot t (lsSlots s) }

-- | What only makes sense above the slot tables.
checkSlotTable :: String -> LiveSettings -> Either String ()
checkSlotTable key t
  | key `elem` ["max_sessions", "max_objects"] =
      Left (key ++ " counts for the whole module: set it above the slot tables")
  | (name : _) <- filter (`elem` slotlessFunctions) functions =
      Left (name ++ " names no slot: set it above the slot tables")
  | otherwise = Right ()
  where
    functions = [f | FailRule f _ _ <- fromMaybe [] (lsFail t)]
      ++ [f | DelayRule f _ <- fromMaybe [] (lsDelay t)]

setting :: String -> TomlVal -> LiveSettings -> Either String LiveSettings
setting key val s = case (key, val) of
  ("write_protected", TBool b) -> Right s { lsWriteProtected = Just b }
  ("token_present", TBool b) -> Right s { lsTokenPresent = Just b }
  ("fail", TArr entries) -> (\rs -> s { lsFail = Just rs }) <$> mapM failRule entries
  ("delay_ms", TArr entries) -> (\rs -> s { lsDelay = Just rs }) <$> mapM delayRule entries
  ("drop_sessions", TInt n)
    | n >= 0 && n <= 1000000000 -> Right s { lsDropSessions = Just (fromInteger n) }
    | otherwise -> Left "drop_sessions must be 0 to 1000000000"
  ("pin_change_required", TBool b) -> Right s { lsPinChangeRequired = Just b }
  ("protected_auth", TBool b) -> Right s { lsProtectedAuth = Just b }
  ("max_sessions", TInt n) -> (\v -> s { lsMaxSessions = Just v }) <$> bound n
  ("max_objects", TInt n) -> (\v -> s { lsMaxObjects = Just v }) <$> bound n
  ("attributes", TArr entries) ->
    (\rs -> s { lsAttributes = Just rs }) <$> mapM attrRule entries
  ("hide_mechanisms", TArr entries) ->
    (\ms -> s { lsHideMechanisms = Just ms }) <$> mapM hidden entries
  ("long_output", TArr entries) ->
    (\rs -> s { lsLongOutput = Just rs }) <$> mapM longRule entries
  _ | key `elem` liveKeys -> Left (key ++ ": wrong type of value")
    | otherwise -> Left ("unknown key: " ++ key)
  where
    bound n
      | n >= 1 && n <= 1000000000 = Right (fromInteger n)
      | otherwise = Left (key ++ " must be 1 to 1000000000")

liveKeys :: [String]
liveKeys =
  [ "write_protected", "token_present", "fail", "delay_ms", "drop_sessions"
  , "pin_change_required", "protected_auth", "max_sessions", "max_objects"
  , "attributes", "hide_mechanisms", "long_output"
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

attrRule :: String -> Either String AttrRule
attrRule entry = case splitColon entry of
  name : rule -> do
    code <- maybe (bad ("unknown attribute " ++ name)) Right (named attributeIdByName name)
    answer <- case rule of
      ["missing"] -> Right AnswerMissing
      ["stop"] -> Right AnswerStop
      ["length", n] -> case number n of
        Just v | v <= 65536 -> bytes code (AnswerLength v)
        _ -> bad "the length must be 0 to 65536"
      ["value", digits] -> maybe (bad "the value must be pairs of hexadecimal digits")
        (bytes code . AnswerValue) (unhex digits)
      _ -> bad "expected ATTRIBUTE:missing, :stop, :length:N or :value:HEX"
    Right (AttrRule name code answer)
  [] -> bad "empty"
  where
    bad :: String -> Either String a
    bad why = Left ("attributes entry \"" ++ entry ++ "\": " ++ why)
    -- Their value is a list of pointers, which no made-up bytes can be.
    bytes code answer
      | code `elem` templates = bad "a template can only be missing or stop"
      | otherwise = Right answer
    templates = [w | Just w <- map (attributeIdByName . T.pack)
      [ "CKA_WRAP_TEMPLATE", "CKA_UNWRAP_TEMPLATE", "CKA_DERIVE_TEMPLATE"
      , "CKA_ENCAPSULATE_TEMPLATE", "CKA_DECAPSULATE_TEMPLATE" ]]

hidden :: String -> Either String (String, Word64)
hidden name = maybe (Left ("hide_mechanisms: unknown mechanism " ++ name))
  (Right . (,) name) (named generatedIdByName name)

longRule :: String -> Either String LongRule
longRule entry = case splitColon entry of
  [name, n]
    | name `notElem` longOutputFunctions ->
        bad ("not a function with one output buffer of bytes: " ++ name)
    | Just v <- number n, v >= 1, v <= 1000000 -> Right (LongRule name v)
    | otherwise -> bad "the number of bytes must be 1 to 1000000"
  _ -> bad "expected FUNCTION:BYTES"
  where
    bad :: String -> Either String a
    bad why = Left ("long_output entry \"" ++ entry ++ "\": " ++ why)

-- | A CKA_ or CKM_ name, or its number as 0x and hexadecimal digits.
named :: (T.Text -> Maybe Word64) -> String -> Maybe Word64
named byName text = case text of
  '0' : 'x' : ds
    | not (null ds), length ds <= 16, all isHexDigit ds, [(w, "")] <- readHex ds -> Just w
  _ -> byName (T.pack text)

unhex :: String -> Maybe ByteString
unhex = fmap BS.pack . go
  where
    go (a : b : rest)
      | isHexDigit a && isHexDigit b = (fromIntegral (16 * digitToInt a + digitToInt b) :) <$> go rest
    go [] = Just []
    go _ = Nothing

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
renderLive s = unlines (table s
  ++ concat [("[slot." ++ show n ++ "]") : table t | (n, t) <- Map.toList (lsSlots s)])
  where
    table t = concat
      [ line "write_protected" bool (lsWriteProtected t)
      , line "token_present" bool (lsTokenPresent t)
      , list "fail" [ f ++ ":" ++ calls n ++ ":" ++ c | FailRule f n c <- entries lsFail t ] (lsFail t)
      , list "delay_ms" [ f ++ ":" ++ show ms | DelayRule f ms <- entries lsDelay t ] (lsDelay t)
      , line "drop_sessions" show (lsDropSessions t)
      , line "pin_change_required" bool (lsPinChangeRequired t)
      , line "protected_auth" bool (lsProtectedAuth t)
      , line "max_sessions" show (lsMaxSessions t)
      , line "max_objects" show (lsMaxObjects t)
      , list "attributes" [ a ++ ":" ++ answer r | AttrRule a _ r <- entries lsAttributes t ] (lsAttributes t)
      , list "hide_mechanisms" (map fst (entries lsHideMechanisms t)) (lsHideMechanisms t)
      , list "long_output" [ f ++ ":" ++ show n | LongRule f n <- entries lsLongOutput t ] (lsLongOutput t)
      ]
    line :: String -> (a -> String) -> Maybe a -> [String]
    line key text = maybe [] (\v -> [key ++ " = " ++ text v])
    list :: String -> [String] -> Maybe [a] -> [String]
    list key texts = line key (const ("[" ++ intercalate ", " (map show texts) ++ "]"))
    entries :: (LiveSettings -> Maybe [a]) -> LiveSettings -> [a]
    entries field = fromMaybe [] . field
    bool b = if b then "true" else "false"
    calls EveryCall = "*"
    calls (OnlyCall n) = show n
    answer a = case a of
      AnswerMissing -> "missing"
      AnswerStop -> "stop"
      AnswerLength n -> "length:" ++ show n
      AnswerValue v -> "value:" ++ concatMap byte (BS.unpack v)
    byte w = (if w < 16 then "0" else "") ++ showHex w ""

-- | Replace one setting from command-line text, above the slot tables
-- or in one of them. A list takes its entries separated by commas; an
-- empty text clears the key.
setLiveKey :: [Int] -> Maybe Int -> String -> String -> LiveSettings -> Either String LiveSettings
setLiveKey slots slot key text s
  | key `notElem` liveKeys =
      Left ("unknown key: " ++ key ++ " (one of " ++ intercalate ", " liveKeys ++ ")")
  | otherwise = do
      new <- case slot of
        Nothing -> change s
        Just n -> do
          t <- change (Map.findWithDefault noEffects n (lsSlots s))
          Right s { lsSlots = (if t == noEffects then Map.delete n else Map.insert n t) (lsSlots s) }
      -- What the module would refuse is refused here, in its words.
      parseLive slots (renderLive new)
  where
    change t
      | null (trimmed text) = Right (without t)
      | otherwise = value >>= \val -> setting key val t
    without t = case key of
      "write_protected" -> t { lsWriteProtected = Nothing }
      "token_present" -> t { lsTokenPresent = Nothing }
      "fail" -> t { lsFail = Nothing }
      "delay_ms" -> t { lsDelay = Nothing }
      "pin_change_required" -> t { lsPinChangeRequired = Nothing }
      "protected_auth" -> t { lsProtectedAuth = Nothing }
      "max_sessions" -> t { lsMaxSessions = Nothing }
      "max_objects" -> t { lsMaxObjects = Nothing }
      "attributes" -> t { lsAttributes = Nothing }
      "hide_mechanisms" -> t { lsHideMechanisms = Nothing }
      "long_output" -> t { lsLongOutput = Nothing }
      _ -> t { lsDropSessions = Nothing }
    value
      | key `elem` ["fail", "delay_ms", "attributes", "hide_mechanisms", "long_output"] =
          Right (TArr (map trimmed (commas text)))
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
-- call of a function. The first matching rule of each list counts,
-- here and below.
callEffect :: LiveSettings -> String -> Int -> (Word32, Int)
callEffect s name n = (code, delay)
  where
    code = fromMaybe 0 $ do
      FailRule _ _ c <- find hits =<< lsFail s
      lookup c standardReturnCodes
    hits (FailRule f calls _) = f == name && (calls == EveryCall || calls == OnlyCall n)
    delay = maybe 0 (\(DelayRule _ ms) -> ms)
      (find (\(DelayRule f _) -> f == name) =<< lsDelay s)

-- | The bytes a function adds to the length it reports.
extraLength :: LiveSettings -> String -> Int
extraLength s name = maybe 0 (\(LongRule _ n) -> n)
  (find (\(LongRule f _) -> f == name) =<< lsLongOutput s)

attributeAnswer :: LiveSettings -> Word64 -> Maybe AttrAnswer
attributeAnswer s code = (\(AttrRule _ _ a) -> a)
  <$> (find (\(AttrRule _ w _) -> w == code) =<< lsAttributes s)

mechanismHidden :: LiveSettings -> Word64 -> Bool
mechanismHidden s code = maybe False (any ((== code) . snd)) (lsHideMechanisms s)

-- ---------------------------------------------------------------------------
-- Watching the file
-- ---------------------------------------------------------------------------

-- | What identifies one version of the file without reading it.
data Version = NotLooked | Absent | Unreadable | Version ![Integer] ![Rational]
  deriving (Eq)

data Seen = Seen
  { seenVersion :: !Version
  , seenSettings :: !LiveSettings
  , seenCalls :: !(Map.Map (Maybe Int, String) Int)
    -- ^ All calls of a function ('Nothing'), and those to each slot.
  }

-- | One module instance's view of its control file. The caller
-- serializes access (the C state lock).
data Watch = Watch !FilePath ![Int] !(IORef Seen)

-- | A watch that has not looked yet: no effects. The module has these
-- slots.
newWatch :: FilePath -> [Int] -> IO Watch
newWatch path slots = Watch path slots <$> newIORef (Seen NotLooked noEffects Map.empty)

-- | The settings in force, for one slot or for a call that names none.
currentSettings :: Watch -> Maybe Int -> IO LiveSettings
currentSettings (Watch _ _ ref) slot = forSlot slot . seenSettings <$> readIORef ref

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
checkFile (Watch path slots ref) = do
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
              Right text -> parseLive slots (T.unpack text)

-- | Count one call of a function and say what it gets: failure, delay,
-- extra length. A failure rule in a slot table counts the calls to that
-- slot, one above the tables counts all calls.
countCall :: Watch -> Maybe Int -> String -> IO (Word32, Int, Int)
countCall (Watch _ _ ref) slot name = atomicModifyIORef' ref $ \seen ->
  let settings = seenSettings seen
      own = slot >>= (`Map.lookup` lsSlots settings) >>= lsFail
      calls = foldr (\who -> Map.insertWith (+) (who, name) 1) (seenCalls seen)
        (Nothing : [slot | isJust slot])
      n = Map.findWithDefault 1 (if isJust own then slot else Nothing, name) calls
      effective = forSlot slot settings
      (code, delay) = callEffect effective name n
  in (seen { seenCalls = calls }, (code, delay, extraLength effective name))
