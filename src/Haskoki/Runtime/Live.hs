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
  , liveKeyNames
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

import Control.Exception (IOException, try)
import Control.Monad (foldM, forM_, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Char (digitToInt, isDigit, isHexDigit, isSpace)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (find, intercalate, stripPrefix)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust, isNothing)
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
import Haskoki.Runtime.Live.Functions
  ( liveFunctions
  , longOutputFunctions
  , slotlessFunctions
  )
import Haskoki.Runtime.Toml (Toml (..), TomlVal (..), parseTomlText)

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
noEffects = LiveSettings
  { lsWriteProtected = Nothing
  , lsTokenPresent = Nothing
  , lsFail = Nothing
  , lsDelay = Nothing
  , lsDropSessions = Nothing
  , lsPinChangeRequired = Nothing
  , lsProtectedAuth = Nothing
  , lsMaxSessions = Nothing
  , lsMaxObjects = Nothing
  , lsAttributes = Nothing
  , lsHideMechanisms = Nothing
  , lsLongOutput = Nothing
  , lsSlots = Map.empty
  }

-- | One key of the file: its name, where it can stand, its values and
-- its field.
data LiveKey = forall a. LiveKey
  !String !Place !(Kind a) !(LiveSettings -> Maybe a) !(Maybe a -> LiveSettings -> LiveSettings)

-- | Whether a slot table can have the key.
data Place = AnyTable | TopOnly
  deriving (Eq)

data Kind a where
  Flag :: Kind Bool
  Number :: !Int -> Kind Int
    -- ^ From this value to 1000000000.
  Entries :: !(String -> Either String a) -> !(a -> String) -> Kind [a]
    -- ^ How to read one entry, and how to write it.

-- | Every key. A new one needs a field, an empty value in 'noEffects'
-- and a line here.
liveKeys :: [LiveKey]
liveKeys =
  [ LiveKey "write_protected" AnyTable Flag lsWriteProtected (\v s -> s { lsWriteProtected = v })
  , LiveKey "token_present" AnyTable Flag lsTokenPresent (\v s -> s { lsTokenPresent = v })
  , LiveKey "fail" AnyTable (Entries failRule showFail) lsFail (\v s -> s { lsFail = v })
  , LiveKey "delay_ms" AnyTable (Entries delayRule (\(DelayRule f ms) -> f ++ ":" ++ show ms))
      lsDelay (\v s -> s { lsDelay = v })
  , LiveKey "drop_sessions" AnyTable (Number 0) lsDropSessions (\v s -> s { lsDropSessions = v })
  , LiveKey "pin_change_required" AnyTable Flag lsPinChangeRequired (\v s -> s { lsPinChangeRequired = v })
  , LiveKey "protected_auth" AnyTable Flag lsProtectedAuth (\v s -> s { lsProtectedAuth = v })
  , LiveKey "max_sessions" TopOnly (Number 1) lsMaxSessions (\v s -> s { lsMaxSessions = v })
  , LiveKey "max_objects" TopOnly (Number 1) lsMaxObjects (\v s -> s { lsMaxObjects = v })
  , LiveKey "attributes" AnyTable (Entries attrRule showAttr) lsAttributes (\v s -> s { lsAttributes = v })
  , LiveKey "hide_mechanisms" AnyTable (Entries hidden fst) lsHideMechanisms (\v s -> s { lsHideMechanisms = v })
  , LiveKey "long_output" AnyTable (Entries longRule (\(LongRule f n) -> f ++ ":" ++ show n))
      lsLongOutput (\v s -> s { lsLongOutput = v })
  ]
  where
    showFail (FailRule f calls c) = f ++ ":" ++ (case calls of
      EveryCall -> "*"
      OnlyCall n -> show n) ++ ":" ++ c
    showAttr (AttrRule a _ r) = a ++ ":" ++ (case r of
      AnswerMissing -> "missing"
      AnswerStop -> "stop"
      AnswerLength n -> "length:" ++ show n
      AnswerValue v -> "value:" ++ concatMap byte (BS.unpack v))
    byte w = (if w < 16 then "0" else "") ++ showHex w ""

keyName :: LiveKey -> String
keyName (LiveKey name _ _ _ _) = name

findKey :: String -> Either String LiveKey
findKey key = maybe (Left ("unknown key: " ++ key ++ " (one of "
  ++ intercalate ", " (map keyName liveKeys) ++ ")")) Right (find ((== key) . keyName) liveKeys)

-- | The settings that hold for the token in one slot ('Nothing' = a
-- call that names no slot).
forSlot :: Maybe Int -> LiveSettings -> LiveSettings
forSlot slot s = case slot >>= (`Map.lookup` lsSlots s) of
  Nothing -> s { lsSlots = Map.empty }
  Just t -> foldr (over t) s { lsSlots = Map.empty } liveKeys
  where
    over :: LiveSettings -> LiveKey -> LiveSettings -> LiveSettings
    over t (LiveKey _ place _ get put) all_
      | place == AnyTable, Just v <- get t = put (Just v) all_
      | otherwise = all_

-- | Parse the file for a module with these slots: the TOML subset of
-- the configuration file, with @[slot.N]@ as the only sections.
-- Anything unknown is an error, never skipped: a rule that silently
-- does nothing would make a test pass for the wrong reason.
parseLive :: [Int] -> String -> Either String LiveSettings
parseLive slots body = do
  toml <- parseTomlText body
  forM_ (tomlSections toml) $ \section -> when (isNothing (slotOf section)) $
    Left ("unknown section: [" ++ section ++ "] (only [slot.N] is used here)")
  foldM add noEffects (Map.toList (tomlValues toml))
  where
    slotOf section = do
      n <- number =<< stripPrefix "slot." section
      if section == "slot." ++ show n then Just n else Nothing
    add s ((section, key), val) = case slotOf section of
      Nothing -> snd <$> setting key val s
      Just slot -> either (Left . (("[" ++ section ++ "]: ") ++)) Right $ do
        when (slot `notElem` slots) $ Left
          ("there is no such slot (one of " ++ intercalate ", " (map show slots) ++ ")")
        (place, t) <- setting key val (Map.findWithDefault noEffects slot (lsSlots s))
        when (place == TopOnly) $
          Left (key ++ " counts for the whole module: set it above the slot tables")
        checkSlotTable t
        Right s { lsSlots = Map.insert slot t (lsSlots s) }

-- | A rule for a function that names no slot only makes sense above the
-- slot tables.
checkSlotTable :: LiveSettings -> Either String ()
checkSlotTable t = case filter (`elem` slotlessFunctions) functions of
  name : _ -> Left (name ++ " names no slot: set it above the slot tables")
  [] -> Right ()
  where
    functions = [f | FailRule f _ _ <- fromMaybe [] (lsFail t)]
      ++ [f | DelayRule f _ <- fromMaybe [] (lsDelay t)]

-- | Set one key, and say where it can stand.
setting :: String -> TomlVal -> LiveSettings -> Either String (Place, LiveSettings)
setting key val s = do
  LiveKey _ place kind _ put <- findKey key
  v <- decode kind
  Right (place, put (Just v) s)
  where
    decode :: Kind a -> Either String a
    decode kind = case (kind, val) of
      (Flag, TBool b) -> Right b
      (Number low, TInt n)
        | n >= toInteger low && n <= 1000000000 -> Right (fromInteger n)
        | otherwise -> Left (key ++ " must be " ++ show low ++ " to 1000000000")
      (Entries entry _, TArr texts) -> mapM entry texts
      _ -> Left (key ++ ": wrong type of value")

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
    table t = concatMap (line t) liveKeys
    line :: LiveSettings -> LiveKey -> [String]
    line t (LiveKey key _ kind get _) = [key ++ " = " ++ text kind v | Just v <- [get t]]
    text :: Kind a -> a -> String
    text kind v = case kind of
      Flag -> if v then "true" else "false"
      Number _ -> show v
      Entries _ write -> "[" ++ intercalate ", " (map (show . write) v) ++ "]"

-- | Replace one setting from command-line text, above the slot tables
-- or in one of them. A list takes its entries separated by commas; an
-- empty text clears the key.
setLiveKey :: [Int] -> Maybe Int -> String -> String -> LiveSettings -> Either String LiveSettings
setLiveKey slots slot key text s = do
  found <- findKey key
  new <- case slot of
    Nothing -> change found s
    Just n -> do
      t <- change found (Map.findWithDefault noEffects n (lsSlots s))
      Right s { lsSlots = (if t == noEffects then Map.delete n else Map.insert n t) (lsSlots s) }
  -- What the module would refuse is refused here, in its words.
  parseLive slots (renderLive new)
  where
    word = trimmed text
    change (LiveKey _ _ kind _ put) t
      | null word = Right (put Nothing t)
      | otherwise = value kind >>= \val -> snd <$> setting key val t
    value :: Kind a -> Either String TomlVal
    value kind = case kind of
      Entries _ _ -> Right (TArr (map trimmed (commas text)))
      Number _ -> maybe (Left (key ++ " needs a number")) (Right . TInt . toInteger) (number word)
      Flag -> case word of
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

-- | The names of all keys, for the help of @haskoki-ctl live@.
liveKeyNames :: [String]
liveKeyNames = [name | LiveKey name _ _ _ _ <- liveKeys]
