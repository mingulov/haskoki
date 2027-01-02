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
  , Rule (..)
  , Calls (..)
  , Output (..)
  , AttrRule (..)
  , AttrAnswer (..)
  , noEffects
  , forSlot
  , parseLive
  , renderLive
  , liveKeyNames
  , setLiveKey
  , dropAgain
  , maxLiveFileBytes
    -- * What one call gets
  , Effect (..)
  , FiredRule (..)
  , FlipWait (..)
  , firedText
  , attributeAnswer
  , mechanismHidden
  , mechanismRefused
  , attributeFired
  , mechanismFired
  , mechanismRefusalRow
    -- * Watching the file
  , Watch
  , newWatch
  , readLiveLimits
  , News (..)
  , checkFile
  , countCall
  , currentSettings
  ) where

import Control.Applicative ((<|>))
import Control.Exception (IOException, try)
import Control.Monad (foldM, forM_, when)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Data.Char (digitToInt, isDigit, isHexDigit, isSpace)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (find, findIndex, intercalate, isPrefixOf, stripPrefix)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust, isNothing, listToMaybe)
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

import Haskoki.Registry.KeySizes (rsaMaxBits, rsaMinBits, rsaModulusOk)
import Haskoki.Attribute.Generated (attributeIdByName)
import Haskoki.Der (primeCurveBits)
import Haskoki.Registry.Names (mechanismIdByName, mechanismNameById)
import Haskoki.ReturnCode.Generated (standardReturnCodes)
import Haskoki.Runtime.Live.Functions
  ( liveFunctions
  , outputFunctions
  , slotlessFunctions
  )
import Haskoki.Runtime.Toml (Toml (..), TomlVal (..), parseTomlText, tomlText)

-- ---------------------------------------------------------------------------
-- Settings
-- ---------------------------------------------------------------------------

-- | One entry of @fail@, @report@, @crash@, @delay_ms@ or @output@: the
-- text as written, the function part of it (a name, or the beginning of
-- one and @*@), and what the rule does.
data Rule a = Rule
  { ruleText :: !String
  , ruleFunctions :: !String
  , ruleDoes :: !a
  } deriving (Eq, Show)

-- | The first call and the last one ('Nothing' = no last one) that a rule
-- hits. A rule counts the calls of all functions that it names, from the
-- moment this version of the file was read.
data Calls = Calls !Int !(Maybe Int)
  deriving (Eq, Show)

-- | What becomes of the bytes that a call gives out.
data Output
  = Longer !Int -- ^ Reports so many bytes more.
  | Length !Int -- ^ Reports this length.
  | Flip        -- ^ Changes the lowest bit of the last byte.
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

-- | @"CKA_LABEL:missing"@: the rule as written, and the number of the
-- attribute.
data AttrRule = AttrRule !String !Word64 !AttrAnswer
  deriving (Eq, Show)

-- | One version of the file, or one slot table in it. 'Nothing' = the
-- key is absent: a slot takes the setting above the tables, and
-- without that the value the module was configured with applies.
data LiveSettings = LiveSettings
  { lsWriteProtected :: !(Maybe Bool)
  , lsTokenPresent :: !(Maybe Bool)
  , lsFail :: !(Maybe [Rule (Calls, Word32)])
  , lsReport :: !(Maybe [Rule (Calls, Word32)])
  , lsCrash :: !(Maybe [Rule Calls])
  , lsDelay :: !(Maybe [Rule Int])
  , lsOutput :: !(Maybe [Rule Output])
  , lsDropSessions :: !(Maybe Int)
  , lsPinChangeRequired :: !(Maybe Bool)
  , lsProtectedAuth :: !(Maybe Bool)
  , lsMaxSessions :: !(Maybe Int)
  , lsMaxObjects :: !(Maybe Int)
  , lsAsyncPendingPolls :: !(Maybe Int)
  , lsAttributes :: !(Maybe [AttrRule])
  , lsMechanisms :: !(Maybe [(String, Word64)])
    -- ^ Only these are there; all others are refused.
  , lsHideMechanisms :: !(Maybe [(String, Word64)])
    -- ^ Not in the list, but they work.
  , lsGenRsaSizes :: !(Maybe [(String, Int)])
    -- ^ Only these RSA sizes generate; all others are refused.
  , lsGenEcCurves :: !(Maybe [(String, ByteString)])
    -- ^ Only these prime curves generate; all others are refused.
  , lsSlots :: !(Map.Map Int LiveSettings)
    -- ^ The slot tables; empty in a slot table.
  } deriving (Eq, Show)

-- | An absent file.
noEffects :: LiveSettings
noEffects = LiveSettings
  { lsWriteProtected = Nothing
  , lsTokenPresent = Nothing
  , lsFail = Nothing
  , lsReport = Nothing
  , lsCrash = Nothing
  , lsDelay = Nothing
  , lsOutput = Nothing
  , lsDropSessions = Nothing
  , lsPinChangeRequired = Nothing
  , lsProtectedAuth = Nothing
  , lsMaxSessions = Nothing
  , lsMaxObjects = Nothing
  , lsAsyncPendingPolls = Nothing
  , lsAttributes = Nothing
  , lsMechanisms = Nothing
  , lsHideMechanisms = Nothing
  , lsGenRsaSizes = Nothing
  , lsGenEcCurves = Nothing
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
  Range :: !Int -> !Int -> Kind Int
    -- ^ From the first value to the second.
  Entries :: !(String -> Either String a) -> !(a -> String) -> Kind [a]
    -- ^ How to read one entry, and how to write it.
  NonEmptyEntries :: !(String -> Either String a) -> !(a -> String) -> Kind [a]
    -- ^ Entries, but an empty list is refused: there is no reading
    -- under which it restricts nothing, and taking a mechanism away
    -- is the @mechanisms@ setting's business.

-- | Every key. A new one needs a field, an empty value in 'noEffects'
-- and a line here.
liveKeys :: [LiveKey]
liveKeys =
  [ LiveKey "write_protected" AnyTable Flag lsWriteProtected (\v s -> s { lsWriteProtected = v })
  , LiveKey "token_present" AnyTable Flag lsTokenPresent (\v s -> s { lsTokenPresent = v })
  , LiveKey "fail" AnyTable (Entries (codeRule "fail") ruleText) lsFail (\v s -> s { lsFail = v })
  , LiveKey "report" AnyTable (Entries (codeRule "report") ruleText) lsReport (\v s -> s { lsReport = v })
  , LiveKey "output" AnyTable (Entries outputRule ruleText) lsOutput (\v s -> s { lsOutput = v })
  , LiveKey "crash" AnyTable (Entries crashRule ruleText) lsCrash (\v s -> s { lsCrash = v })
  , LiveKey "delay_ms" AnyTable (Entries delayRule ruleText) lsDelay (\v s -> s { lsDelay = v })
  , LiveKey "drop_sessions" AnyTable (Number 0) lsDropSessions (\v s -> s { lsDropSessions = v })
  , LiveKey "pin_change_required" AnyTable Flag lsPinChangeRequired (\v s -> s { lsPinChangeRequired = v })
  , LiveKey "protected_auth" AnyTable Flag lsProtectedAuth (\v s -> s { lsProtectedAuth = v })
  , LiveKey "max_sessions" TopOnly (Number 1) lsMaxSessions (\v s -> s { lsMaxSessions = v })
  , LiveKey "max_objects" TopOnly (Number 1) lsMaxObjects (\v s -> s { lsMaxObjects = v })
  , LiveKey "async_pending_polls" AnyTable (Range 0 1000) lsAsyncPendingPolls (\v s -> s { lsAsyncPendingPolls = v })
  , LiveKey "attributes" AnyTable (Entries attrRule (\(AttrRule text _ _) -> text)) lsAttributes (\v s -> s { lsAttributes = v })
  , LiveKey "mechanisms" AnyTable (Entries (mechanism "mechanisms") fst) lsMechanisms (\v s -> s { lsMechanisms = v })
  , LiveKey "hide_mechanisms" AnyTable (Entries (mechanism "hide_mechanisms") fst) lsHideMechanisms (\v s -> s { lsHideMechanisms = v })
  , LiveKey "gen_rsa_sizes" AnyTable (NonEmptyEntries genRsaSize fst) lsGenRsaSizes (\v s -> s { lsGenRsaSizes = v })
  , LiveKey "gen_ec_curves" AnyTable (NonEmptyEntries genEcCurve fst) lsGenEcCurves (\v s -> s { lsGenEcCurves = v })
  ]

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

-- | A rule for functions that name no slot only makes sense above the
-- slot tables. A @*@ that covers others too is fine: those that name no
-- slot do not look at a table.
checkSlotTable :: LiveSettings -> Either String ()
checkSlotTable t = case filter (all (`elem` slotlessFunctions) . covered) functions of
  name : _ -> Left (name ++ " names no slot: set it above the slot tables")
  [] -> Right ()
  where
    functions = parts lsFail ++ parts lsReport ++ parts lsCrash ++ parts lsDelay
    parts :: (LiveSettings -> Maybe [Rule a]) -> [String]
    parts get = map ruleFunctions (fromMaybe [] (get t))

-- | The highest value of a 'Number'.
maxNumber :: Int
maxNumber = 1000000000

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
        | n >= toInteger low && n <= toInteger maxNumber -> Right (fromInteger n)
        | otherwise -> Left (key ++ " must be " ++ show low ++ " to " ++ show maxNumber)
      (Range low high, TInt n)
        | n >= toInteger low && n <= toInteger high -> Right (fromInteger n)
        | otherwise -> Left (key ++ " must be " ++ show low ++ " to " ++ show high)
      (Entries entry _, TArr texts) -> mapM entry texts
      (NonEmptyEntries entry _, TArr texts)
        | null texts -> Left (key ++ " needs at least one entry: take the mechanism away with mechanisms instead")
        | otherwise -> mapM entry texts
      _ -> Left (key ++ ": wrong type of value")

type Refuse = forall a. String -> Either String a

-- | An error about one entry of a list.
entryError :: String -> String -> Refuse
entryError key entry why = Left (key ++ " entry \"" ++ entry ++ "\": " ++ why)

-- | An entry of @fail@ or @report@.
codeRule :: String -> String -> Either String (Rule (Calls, Word32))
codeRule key entry = case splitColon entry of
  [who, calls, text] -> do
    functionPart bad who
    n <- callPart bad who calls
    code <- maybe (bad ("unknown return code " ++ text)) Right (returnCode text)
    if key == "fail" && code == 0 then bad "CKR_OK is not a failure"
      else Right (Rule entry who (n, code))
  _ -> bad "expected FUNCTION:CALL:CKR_NAME"
  where
    bad :: Refuse
    bad = entryError key entry

crashRule :: String -> Either String (Rule Calls)
crashRule entry = case splitColon entry of
  [who, calls] -> functionPart bad who >> Rule entry who <$> callPart bad who calls
  _ -> bad "expected FUNCTION:CALL"
  where
    bad :: Refuse
    bad = entryError "crash" entry

delayRule :: String -> Either String (Rule Int)
delayRule entry = case splitColon entry of
  [who, ms] -> do
    functionPart bad who
    case number ms of
      Just n | n <= 600000 -> Right (Rule entry who n)
      _ -> bad "the delay must be 0 to 600000 milliseconds"
  _ -> bad "expected FUNCTION:MILLISECONDS"
  where
    bad :: Refuse
    bad = entryError "delay_ms" entry

outputRule :: String -> Either String (Rule Output)
outputRule entry = case splitColon entry of
  who : does -> do
    functionPart bad who
    if any (`elem` outputFunctions) (covered who) then Right ()
      else bad (who ++ " has no output buffer of bytes with a length")
    Rule entry who <$> case does of
      ["longer", n] -> Longer <$> bytes 1 n
      ["length", n] -> Length <$> bytes 0 n
      ["flip"] -> Right Flip
      _ -> bad "expected FUNCTION:longer:N, :length:N or :flip"
  [] -> bad "empty"
  where
    bad :: Refuse
    bad = entryError "output" entry
    bytes low n = case number n of
      Just v | v >= low, v <= 1000000 -> Right v
      _ -> bad ("the number of bytes must be " ++ show low ++ " to 1000000")

-- | The function part of a rule: the name of one that can be controlled, or
-- the beginning of a name and a @*@.
functionPart :: Refuse -> String -> Either String ()
functionPart bad who
  | who `elem` liveFunctions = Right ()
  | null who = bad "the function is missing"
  | '*' `elem` init who = bad "a * can only stand at the end of the function"
  | last who /= '*' = bad ("not a function that can be controlled: " ++ who)
  | not (null (covered who)) = Right ()
  | init who `isPrefixOf` "C_Initialize" = bad "a * does not include C_Initialize: write the whole name"
  | otherwise = bad ("no function that can be controlled begins with " ++ init who)

-- | The functions that a function part names. A @*@ leaves C_Initialize
-- out, so that a rule for everything does not keep a client from starting.
covered :: String -> [String]
covered who = filter (names who) liveFunctions

names :: String -> String -> Bool
names who f
  | who == f = True
  | not (null who), last who == '*' = f /= "C_Initialize" && init who `isPrefixOf` f
  | otherwise = False

-- | @3@, @3-@, @3-5@ or @*@.
callPart :: Refuse -> String -> String -> Either String Calls
callPart bad who text
  | text == "*" = Right (Calls 1 Nothing)
  -- Each initialization reads the file afresh, so there is never a
  -- second counted C_Initialize.
  | who == "C_Initialize" = bad "C_Initialize only takes \"*\""
  | otherwise = case break (== '-') text of
      (a, "") | Just n <- call a -> Right (Calls n (Just n))
      (a, "-") | Just n <- call a -> Right (Calls n Nothing)
      (a, '-' : b) | Just n <- call a, Just m <- call b ->
        if n <= m then Right (Calls n (Just m))
          else bad ("call " ++ b ++ " comes before call " ++ a)
      _ -> bad "the call number must be N, N-, N-M or *, from 1 to 999999999"
  where
    call ds = number ds >>= \n -> if n >= 1 then Just n else Nothing

-- | A CKR_ name, or its number as 0x and hexadecimal digits.
returnCode :: String -> Maybe Word32
returnCode text = do
  code <- named (\name -> fromIntegral <$> lookup (T.unpack name) standardReturnCodes) text
  if code <= 0xFFFFFFFF then Just (fromIntegral code) else Nothing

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
    Right (AttrRule entry code answer)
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

mechanism :: String -> String -> Either String (String, Word64)
mechanism key name = maybe (Left (key ++ ": unknown mechanism " ++ name))
  (Right . (,) name) (named mechanismIdByName name)

-- | An entry of @gen_rsa_sizes@: a size the module generates ('rsaModulusOk').
genRsaSize :: String -> Either String (String, Int)
genRsaSize entry = case number entry of
  Just n | rsaModulusOk n -> Right (entry, n)
  Just _ -> bad ("not a supported generation size (even, "
    ++ show (rsaMinBits :: Int) ++ " to " ++ show (rsaMaxBits :: Int) ++ ")")
  Nothing -> bad "not a number"
  where
    bad :: Refuse
    bad = entryError "gen_rsa_sizes" entry

-- | An entry of @gen_ec_curves@: a supported prime curve, by its
-- engine name. Anything else - an unknown name, a binary curve, an
-- Edwards or Montgomery curve, or an alias the module does not serve
-- - is refused.
genEcCurve :: String -> Either String (String, ByteString)
genEcCurve entry
  | name `elem` map fst primeCurveBits = Right (entry, name)
  | otherwise = Left ("gen_ec_curves entry \"" ++ entry ++ "\": not a supported prime curve (one of "
      ++ intercalate ", " (map (BC8.unpack . fst) primeCurveBits) ++ ")")
  where
    name = BC8.pack entry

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
    text kind v = tomlText (case kind of
      Flag -> TBool v
      Number _ -> TInt (toInteger v)
      Range _ _ -> TInt (toInteger v)
      Entries _ write -> TArr (map write v)
      NonEmptyEntries _ write -> TArr (map write v))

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
      NonEmptyEntries _ _ -> Right (TArr (map trimmed (commas text)))
      Number _ -> maybe (Left (key ++ " needs a number")) (Right . TInt . toInteger) (number word)
      Range _ _ -> maybe (Left (key ++ " needs a number")) (Right . TInt . toInteger) (number word)
      Flag -> case word of
        "true" -> Right (TBool True)
        "false" -> Right (TBool False)
        _ -> Left (key ++ " needs true or false")
    commas t = case break (== ',') t of
      (a, ',' : rest) -> a : commas rest
      (a, _) -> [a]
    trimmed = f . f where f = reverse . dropWhile isSpace

-- | Close the sessions once more, of one slot or of all: a value of
-- @drop_sessions@ that no module has seen yet. The number comes from the
-- clock, because a file that was cleared does not tell the last one, and
-- it grows when the clock has not moved: a module may have seen a value
-- that is no longer in the file. For all slots a table must not keep its
-- own value.
dropAgain :: [Int] -> Maybe Int -> Int -> LiveSettings -> Either String LiveSettings
dropAgain slots slot clock s = setLiveKey slots slot "drop_sessions" (show new) (case slot of
  Nothing -> s { lsSlots = Map.filter (/= noEffects) (Map.map without (lsSlots s)) }
  Just _ -> s)
  where
    without t = t { lsDropSessions = Nothing }
    used = [n | Just n <- map lsDropSessions (s : Map.elems (lsSlots s))]
    tick = 1 + clock `mod` (maxNumber - 1000)
    next = maximum (tick : map (+ 1) used)
    new = if next <= maxNumber then next else until (`notElem` used) (+ 1) tick

-- ---------------------------------------------------------------------------
-- What one call gets
-- ---------------------------------------------------------------------------

-- | What the file does to one call. The delay comes first, then the
-- crash or the failure; a call that does its work gets the rest.
data Effect = Effect
  { efDelay :: !Int -- ^ Milliseconds before the call starts.
  , efCrash :: !Bool
  , efFail :: !(Maybe Word32) -- ^ No work, this code.
  , efOutput :: !(Maybe (Output, FiredRule))
    -- ^ For a call that gives out bytes; the rule is for the trace, once
    -- the call has given out bytes.
  , efReport :: !(Maybe Word32) -- ^ This code after the work.
  , efRefused :: !Bool
    -- ^ The mechanism is refused: answer the code, do no work, even
    -- when the report says the call succeeded.
  , efFired :: ![FiredRule] -- ^ For the trace: the rules that this call hit.
  , efEntryHide :: !Int -- ^ This call's number for the hide list, read
    -- at entry: the trace callbacks run after the delay, when the
    -- counter may already count a later call.
  , efEntryAttr :: !Int -- ^ This call's number for the attributes
    -- list, read at entry for the same reason.
  , efEntryMech :: !Int -- ^ This call's number for the mechanisms
    -- list, read at entry for the same reason.
  , efEntryRevision :: !Int -- ^ The control revision the call
    -- entered under: the trace callbacks run after the delay, when
    -- the file may already stand at a later revision.
  } deriving (Eq, Show)

-- | A rule that fired, for the trace: its list, the rule as written, the
-- selector it matched with, its position in the list, the number of the
-- call as the rule counts, where the list stood and the control revision
-- the match was decided under.
data FiredRule = FiredRule
  { frKind :: !String
  , frText :: !String
  , frSelector :: !String
  , frIndex :: !(Maybe Int) -- ^ Position in the list; 'Nothing' for a
    -- whole-list refusal, which matched no entry.
  , frOrdinal :: !Int
  , frOrigin :: !String -- ^ "global" or "slot".
  , frRevision :: !Int
  , frEntryRevision :: !Int -- ^ The control revision the calling
    -- call entered under; entry-time rows carry the same revision
    -- twice, delayed callbacks the entry and the later one.
  } deriving (Eq, Show)

-- | A rule that fired, for the trace: its list, the rule as written, and
-- the number of the call as the rule counts.
fired :: String -> String -> Int -> String
fired key text n = key ++ " " ++ text ++ ", call " ++ show n

-- | The reason text of a fired rule, as it always read.
firedText :: FiredRule -> String
firedText fr = fired (frKind fr) (frText fr) (frOrdinal fr)

-- | A submit-time output-flip rule waiting for terminal delivery:
-- the slot the rule matched on and the rule itself. The trace
-- row fires only when the flip actually lands on delivered bytes,
-- so a cancel (or a zero-length delivery) leaves no row: an
-- output rule has its line only when it changed something.
data FlipWait = FlipWait
  { fwSlot :: !(Maybe Int)
  , fwRule :: !FiredRule
  } deriving (Eq, Show)

-- | The effect on a call of a function, from the settings that hold for it,
-- the number that the call has for a function part in a list, where each
-- list stood, and the control revision. The first rule of a list that fits
-- counts, here and below.
effectOf
  :: LiveSettings
  -> (forall a. (LiveSettings -> Maybe a) -> String -> Int)
  -> (forall a. (LiveSettings -> Maybe a) -> String)
  -> Int
  -> String -> Maybe Word64 -> Effect
effectOf s numberOf stoodAt revision name mech = Effect
  { efDelay = maybe 0 fst delay
  , efCrash = isJust crash
  , efFail = (snd . fst <$> failure) <|> (maybe ckrMechanismInvalid (snd . fst) report <$ refused)
  , efOutput = if works && isNothing refused && name `elem` outputFunctions
      then first "output" lsOutput always else Nothing
  , efReport = snd . fst <$> report
  , efRefused = isJust refused
  , efFired = concat [text delay, text crash, text failure, maybe [] pure refused, text report]
  , efEntryHide = numberOf lsHideMechanisms name
  , efEntryAttr = numberOf lsAttributes "C_GetAttributeValue"
  , efEntryMech = numberOf lsMechanisms name
  , efEntryRevision = revision
  }
  where
    always _ _ = True
    -- No row for a rule that only takes a function out of a wider one.
    delay = first "delay_ms" lsDelay always >>= \d -> if fst d == 0 then Nothing else Just d
    crash = first "crash" lsCrash hits
    failure = if isJust crash then Nothing else first "fail" lsFail (hits . fst)
    works = isNothing crash && isNothing failure
    -- The answer of a token without the mechanism, before any work.
    refused = case mech of
      Just w | works, mechanismRefused s w ->
        Just (refusal w (numberOf lsMechanisms name) (stoodAt lsMechanisms) revision revision)
      _ -> Nothing
    report = if works then first "report" lsReport (hits . fst) else Nothing
    text = maybe [] (pure . snd)
    first :: String -> (LiveSettings -> Maybe [Rule a]) -> (a -> Int -> Bool) -> Maybe (a, FiredRule)
    first key get fits = listToMaybe
      [ (ruleDoes r, FiredRule key (ruleText r) (ruleFunctions r) (Just idx) n (stoodAt get) revision revision)
      | (idx, r) <- zip [0 ..] (fromMaybe [] (get s)), names (ruleFunctions r) name
      , let n = numberOf get (ruleFunctions r), fits (ruleDoes r) n ]
    hits (Calls low high) n = n >= low && maybe True (n <=) high
    ckrMechanismInvalid = 0x70

-- | The rule for a mechanism that is not in @mechanisms@.
refusal :: Word64 -> Int -> String -> Int -> Int -> FiredRule
refusal w n origin revision entryRevision =
  FiredRule "mechanisms" text selector Nothing n origin revision entryRevision
  where
    selector = maybe ("0x" ++ showHex w "") T.unpack (mechanismNameById w)
    text = "without " ++ selector

-- | What to report for an attribute, and the rule as written.
attributeAnswer :: LiveSettings -> Word64 -> Maybe (AttrAnswer, String)
attributeAnswer s code = (\(AttrRule text _ a) -> (a, text))
  <$> (find (\(AttrRule _ w _) -> w == code) =<< lsAttributes s)

-- | Whether a mechanism is missing from the list of the token.
mechanismHidden :: LiveSettings -> Word64 -> Bool
mechanismHidden s code =
  mechanismRefused s code || maybe False (any ((== code) . snd)) (lsHideMechanisms s)

-- | Whether a call with this mechanism is refused.
mechanismRefused :: LiveSettings -> Word64 -> Bool
mechanismRefused s code = maybe False (all ((/= code) . snd)) (lsMechanisms s)

-- | The largest control file the module reads, in bytes. A larger
-- file is ignored, and @haskoki-ctl live@ refuses to write one (#104).
maxLiveFileBytes :: Int
maxLiveFileBytes = 65536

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
  , seenRevision :: !Int
    -- ^ How many usable versions the watch has read; the match revision.
  }

-- | One module instance's view of its control file. The caller
-- serializes access (the C state lock).
data Watch = Watch !FilePath ![Int] !(IORef Seen)

-- | A watch that has not looked yet: no effects. The module has these
-- slots.
newWatch :: FilePath -> [Int] -> IO Watch
newWatch path slots = Watch path slots <$> newIORef (Seen NotLooked noEffects Map.empty 0)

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
        writeIORef ref (Seen version now Map.empty (seenRevision seen + 1))
        pure (NewSettings (seenSettings seen) now)
  where
    versionOf st = Version
      [toInteger (deviceID st), toInteger (fileID st), toInteger (fileSize st)]
      [toRational (modificationTimeHiRes st), toRational (statusChangeTimeHiRes st)]
    readSettings st
      | not (isRegularFile st) = pure (Left "not a regular file")
      | fileSize st > fromIntegral maxLiveFileBytes = pure (Left "larger than 64 KiB")
      | otherwise = do
          eBytes <- try (BS.readFile path) :: IO (Either IOException BS.ByteString)
          pure $ case eBytes of
            Left _ -> Left "cannot be read"
            Right bytes -> case TE.decodeUtf8' bytes of
              Left _ -> Left "not valid UTF-8"
              Right text -> parseLive slots (T.unpack text)

-- | One-shot read of the global limit overrides for open and check
-- paths, which run before any watch exists (#118). A missing,
-- unreadable, or unparseable file means no overrides, exactly as a
-- watch that never saw settings.
readLiveLimits :: FilePath -> [Int] -> IO (Maybe Int, Maybe Int)
readLiveLimits path slots = do
  w <- newWatch path slots
  news <- checkFile w
  case news of
    NewSettings _ now -> pure (lsMaxSessions now, lsMaxObjects now)
    _ -> pure (Nothing, Nothing)

-- | Count one call of a function and say what it gets. A rule in a slot
-- table counts the calls to that slot, one above the tables counts all
-- calls. The mechanism is the one that the call takes, if it takes one.
countCall :: Watch -> Maybe Int -> String -> Maybe Word64 -> IO Effect
countCall (Watch _ _ ref) slot name mech = atomicModifyIORef' ref $ \seen ->
  let settings = seenSettings seen
      now = seen { seenCalls = foldr (\who -> Map.insertWith (+) (who, name) 1) (seenCalls seen)
        (Nothing : [slot | isJust slot]) }
  in (now, effectOf (forSlot slot settings) (callsSoFar now slot) (originOf settings slot)
      (seenRevision now) name mech)

-- | The calls of these functions so far, as a setting counts them: those
-- to the slot if its table has the setting, else all.
callsSoFar :: Seen -> Maybe Int -> (LiveSettings -> Maybe a) -> String -> Int
callsSoFar seen slot get functions = sum
  [n | ((who, f), n) <- Map.toList (seenCalls seen), who == counted, names functions f]
  where counted = if hasSlotTable seen slot get then slot else Nothing

-- | Whether the slot table carries the setting: then it counts and the
-- origin is "slot", else the top level counts.
hasSlotTable :: Seen -> Maybe Int -> (LiveSettings -> Maybe a) -> Bool
hasSlotTable seen slot get =
  isJust (slot >>= (`Map.lookup` lsSlots (seenSettings seen)) >>= get)

-- | Where the list that holds for this call stood.
originOf :: LiveSettings -> Maybe Int -> (LiveSettings -> Maybe a) -> String
originOf settings slot get =
  if isJust (slot >>= (`Map.lookup` lsSlots settings) >>= get) then "slot" else "global"

-- | For the trace: a rule of @attributes@ that changed the answer.
-- The ordinal is the calling call's number, captured at entry: by the
-- time this runs, the counter may count a later call.
attributeFired :: Watch -> Maybe Int -> String -> Int -> Int -> IO FiredRule
attributeFired (Watch _ _ ref) slot text ordinal entryRevision = do
  seen <- readIORef ref
  let s = forSlot slot (seenSettings seen)
      idx = fromMaybe 0 (findIndex (\(AttrRule t _ _) -> t == text) (fromMaybe [] (lsAttributes s)))
      selector = takeWhile (/= ':') text
  pure (FiredRule "attributes" text selector (Just idx) ordinal
    (originOf (seenSettings seen) slot lsAttributes) (seenRevision seen) entryRevision)

-- | For the trace: why the function denies this mechanism. A list that is
-- shorter because of @mechanisms@ gives nothing, one text for each missing
-- mechanism would be hundreds. The ordinal is the calling call's number,
-- captured at entry (see 'attributeFired').
mechanismFired :: Watch -> Maybe Int -> String -> Word64 -> Int -> Int -> Int -> IO (Maybe FiredRule)
mechanismFired (Watch _ _ ref) slot name code hideOrdinal mechOrdinal entryRevision = do
  seen <- readIORef ref
  let s = forSlot slot (seenSettings seen)
      settings = seenSettings seen
  pure $ if mechanismRefused s code
    then if name == "C_GetMechanismList" then Nothing
      else Just (refusal code mechOrdinal
        (originOf settings slot lsMechanisms) (seenRevision seen) entryRevision)
    else case findIndex ((== code) . snd) (fromMaybe [] (lsHideMechanisms s)) of
      Nothing -> Nothing
      Just idx ->
        let (text, _) = fromMaybe [] (lsHideMechanisms s) !! idx
        in Just (FiredRule "hide_mechanisms" text text (Just idx) hideOrdinal
          (originOf settings slot lsHideMechanisms) (seenRevision seen) entryRevision)

-- | For the trace: a whole-list @mechanisms@ refusal decided after the
-- call entered (a delayed generation). The ordinal and entry revision
-- are the calling call's numbers, captured at entry.
mechanismRefusalRow :: Watch -> Maybe Int -> Word64 -> Int -> Int -> IO FiredRule
mechanismRefusalRow (Watch _ _ ref) slot code mechOrdinal entryRevision = do
  seen <- readIORef ref
  let settings = seenSettings seen
  pure (refusal code mechOrdinal (originOf settings slot lsMechanisms)
    (seenRevision seen) entryRevision)

-- | The names of all keys, for the help of @haskoki-ctl live@.
liveKeyNames :: [String]
liveKeyNames = [name | LiveKey name _ _ _ _ <- liveKeys]
