{- | @haskoki-ctl token show@ and @token reset@: what a token holds, and
putting a token made by @token new@ back as it was.

@show@ is an offline reader: it reads the store file itself, so it lists
private objects without a PIN, and it takes no lock beyond the one any
read takes, so it works while a client has the token open. It never
prints key values.
-}
module Haskoki.Ctl.Look
  ( tokenShow
  , tokenReset
  , pristinePath
  ) where

import Control.Exception (IOException, SomeException, bracket, onException, try)
import Control.Monad (when)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.ByteString (ByteString)
import Data.Char (isPrint)
import Data.List (dropWhileEnd, intercalate, isPrefixOf, sortOn)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Text.Encoding.Error (lenientDecode)
import Data.Word (Word64)
import qualified Database.SQLite3 as S
import System.Directory (copyFile, doesFileExist, removeFile, renameFile)
import Text.Printf (printf)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Generated (classNameById, keyTypeNameById)
import Haskoki.Ctl.Args
import Haskoki.Ctl.Json (Json (..), renderJson)
import Haskoki.Der (curveNameOf, mldsaTable, mlkemTable, pqcSetLabel, slhdsaTable)
import Haskoki.Runtime.Storage.FixedHex (hexBytes)
import Haskoki.Runtime.Config (Config (..), StorageCfg (..), StorageKind (..))
import Haskoki.Runtime.Storage.Preflight (renderStoreRefusal)
import Haskoki.Session (TokenAuth (..))
import Haskoki.Runtime.Storage (CredentialRecord (..), ObjectRecord (..), StoreError (..), TokenRecord (..), tokenBlank)
import Haskoki.Runtime.Storage.SQLite (ownedDbMatches, readStoreSnapshotAllowCold, resolveStoreSpelling, withOwnedStoreFile)
import Haskoki.Runtime.Storage.SQLite.Records (firstFailure, loadCredentials, loadMeta, loadTokens)
import Haskoki.Runtime.Storage.SQLite.Statements (beginWrite, closeQuiet, execParams, putMetaStmt, rollbackQuiet, storeError, trySQLite)
import Haskoki.Runtime.Trace (renderSpellingRefusal)
import Haskoki.Types (SlotId (..))

-- | The copy of the store that @token new@ keeps for @token reset@.
pristinePath :: FilePath -> FilePath
pristinePath = (++ ".pristine")

-- ---------------------------------------------------------------------------
-- reset
-- ---------------------------------------------------------------------------

tokenReset :: Command
tokenReset = Command
  { cName = ["token", "reset"]
  , cWords = ""
  , cConfig = True
  , cOptions = []
  , cAbout = "put a token back as token new left it, keeping its IV counters"
  , cMore = ["The same keys, certificates, label and PINs; the per-key IV counters carry across so the keys never mint repeated IVs. Stop every program that uses the token first."]
  , cRun = \args -> withStoreOf tokenReset args reset
  }
  where
    reset _ store = do
      let copy = pristinePath store
      there <- doesFileExist copy
      if not there
        then refused "token-reset-refused"
          ("no " ++ copy ++ ": only a token made by token new can be reset")
        else do
          r <- try (withOwnedStoreFile store (restore store copy))
          case r of
            Left e -> refused "token-reset-failed" (show (e :: IOException))
            Right (Left err) -> let (_, why) = renderStoreRefusal err in refused "token-reset-refused" why
            Right (Right out) -> pure out
    -- Under the exclusive lock. The new file takes the old name in one
    -- step; a process that opens meanwhile notices and opens again.
    restore store copy owned = do
      same <- ownedDbMatches owned
      if not same
        then refused "token-reset-failed" (store ++ " was replaced during the reset")
        else do
          let temp = store ++ ".reset"
          -- A killed earlier attempt leaves a stale staging copy
          -- and a hot staging journal behind; both are ours alone
          -- (resets serialize on the exclusive lock), so clearing
          -- them first keeps one kill from blocking every retry.
          cleanStaging temp
          copyFile copy temp
          -- The staged copy must read as a store before it may take
          -- the live name: a zero-byte, truncated or wrong-schema
          -- copy refuses, leaving the store and its journal alone.
          usable <- readStoreSnapshotAllowCold temp
          case usable of
            Left err -> do
              cleanStaging temp
              let (_, why) = renderStoreRefusal err
              refused "token-reset-refused" ("the saved copy " ++ copy ++ " is not a usable store: " ++ why)
            Right _ -> do
              -- The live per-key IV counters carry into the staged
              -- copy before it takes the live name, so the same keys
              -- never mint repeated IVs across the reset (NIST SP
              -- 800-38D). A carry failure refuses the reset: staging
              -- is cleared and the live store is untouched, never
              -- silently rewound.
              carried <- carryIvCounters store temp
              case carried of
                Left err -> do
                  cleanStaging temp
                  let (_, why) = renderStoreRefusal err
                  refused "token-reset-refused" ("the IV counters cannot carry across: " ++ why)
                Right () -> do
                  -- An interrupted write of the old contents must not be
                  -- rolled back into the new ones.
                  journal <- doesFileExist (store ++ "-journal")
                  if journal then removeFile (store ++ "-journal") else pure ()
                  renameFile temp store `onException` removeFile temp
                  pure (0, "token reset: " ++ store ++ " holds the token as token new left it; IV counters carried across\n", "")

-- | Clear our staging files: the staged copy and its journal.
-- Both belong to this command alone (resets serialize on the
-- exclusive store lock), so leftovers can only come from a
-- killed earlier attempt of our own.
cleanStaging :: FilePath -> IO ()
cleanStaging temp = mapM_ removeIfThere [temp, temp ++ "-journal"]
  where
    removeIfThere p = do
      there <- doesFileExist p
      when there (removeFile p)

-- | Copy the live store's per-key IV-counter rows (@ivctr.*@ in
-- @store_meta@) into the staged restore, verbatim: the rows are
-- the durable IV-allocation history of keys the restore brings
-- back identically, so they must survive the reset. Nothing else
-- moves. Either side failing to read or write refuses the reset.
-- The live store opens read-write: a serving process that died
-- mid-commit leaves a hot journal, which a read-only connection
-- cannot replay, so only a read-write open reads the committed
-- counters. Exclusive ownership guarantees no live writer, so
-- the replay can only roll back a dead one; the store file is
-- replaced by the restore right after, and on a refused reset it
-- stands in committed state, as any opener would leave it.
carryIvCounters :: FilePath -> FilePath -> IO (Either StoreError ())
carryIvCounters live temp = bracket
  (trySQLite (S.open (T.pack live)))
  (either (const (pure ())) closeQuiet)
  $ \eRead -> case eRead of
      Left err -> pure (Left err)
      Right rdb -> do
        S.exec rdb (T.pack "PRAGMA busy_timeout = 5000")
        begun <- beginWrite rdb
        case begun of
          Left err -> pure (Left (storeError err))
          Right () -> do
            eMeta <- loadMeta rdb
            end <- trySQLite (S.exec rdb (T.pack "ROLLBACK"))
            case (eMeta, end) of
              (Left err, _) -> pure (Left err)
              (_, Left err) -> pure (Left err)
              (Right meta, Right ()) -> carry (filter (("ivctr." `isPrefixOf`) . fst) meta)
  where
    carry rows = bracket
      (trySQLite (S.open (T.pack temp)))
      (either (const (pure ())) closeQuiet)
      $ \eWrite -> case eWrite of
          Left err -> pure (Left err)
          Right wdb -> writeRows wdb rows `onException` rollbackQuiet wdb
    writeRows wdb rows = do
      eBegin <- beginWrite wdb
      case eBegin of
        Left err -> pure (Left (storeError err))
        Right () -> do
          ePuts <- firstFailure [execParams wdb sql params | (sql, params) <- map putMetaStmt rows]
          case ePuts of
            Left err -> rollbackQuiet wdb >> pure (Left err)
            Right () -> trySQLite (S.exec wdb (T.pack "COMMIT"))

-- ---------------------------------------------------------------------------
-- show
-- ---------------------------------------------------------------------------

tokenShow :: Command
tokenShow = Command
  { cName = ["token", "show"]
  , cWords = ""
  , cConfig = True
  , cOptions = [Option "--json" "" False False "the same as JSON"]
  , cAbout = "list the keys and certificates of every token, and say if a PIN is locked"
  , cMore = ["Also while a program uses the token, and private objects without a PIN. No key values."]
  , cRun = \args -> withStoreOf tokenShow args (look (not (null (givenAll "--json" args))))
  }
  where
    look json cfg store = do
      r <- try (readTokens store)
      case r of
        Left e -> failed (store ++ ": cannot be read: " ++ show (e :: SomeException))
        Right (Left err@(StoreUnknownAttribute _)) ->
          let (tag, why) = renderStoreRefusal err in refused tag (store ++ ": " ++ why)
        Right (Left _) -> failed (store ++ ": cannot be read. If a program was"
          ++ " killed while it changed the token, the next program that opens it repairs"
          ++ " the store; otherwise see `haskoki-ctl store check`.")
        Right (Right tokens) -> pure
          (0, render json (cfgPinTries cfg) (sortOn (unSlotId . trSlot . tkRecord) tokens) store, "")
    render json tries tokens store
      | json = BC8.unpack (renderJson (storeJson tries store tokens)) ++ "\n"
      | otherwise = unlines (("store: " ++ store) : concatMap (tokenLines tries) tokens)

failed :: String -> IO Result
failed = refused "token-show"

-- | The configured store file, which must be there.
withStoreOf :: Command -> Given -> (Config -> FilePath -> IO Result) -> IO Result
withStoreOf command args act = withConfig command args $ \path cfg ->
  case (scKind (cfgStorage cfg), scPath (cfgStorage cfg)) of
    (StorageSQLite, Just spelled) -> resolveStoreSpelling spelled >>= \ePath -> case ePath of
      Left r -> refused "store-spelling" (renderSpellingRefusal r spelled)
      Right store -> do
        there <- doesFileExist store
        if there then act cfg store
          else refused "store-missing" ("no store file at " ++ store ++ " (no client has used it yet)")
    _ -> refused "no-store" (path ++ " keeps its token in memory: there is no file")

-- | A token, the PINs it has, and its objects.
data Token = Token
  { tkRecord :: TokenRecord
  , tkUserPinSet :: Bool
  , tkObjects :: [ObjectRecord]
  }

-- | One read transaction on a read-only connection.
readTokens :: FilePath -> IO (Either StoreError [Token])
readTokens store = bracket
  (S.open2 (T.pack store) [S.SQLOpenReadOnly] S.SQLVFSDefault)
  S.close
  $ \db -> do
      S.exec db (T.pack "PRAGMA busy_timeout = 5000; BEGIN")
      tokens <- loadTokens db
      credentials <- loadCredentials db
      S.exec db (T.pack "COMMIT")
      pure $ do
        withUserPin <- (\cs -> [crToken c | c <- cs, isJust (crUserPin c)]) <$> credentials
        map (\(t, os) -> Token t (trId t `elem` withUserPin) os) <$> tokens

-- | A PIN: not set, or whether it is locked and how many wrong ones it
-- takes until then (nothing: it never locks).
data Pin = NoPin | Pin Bool (Maybe Int)

userPin, soPin :: Int -> Token -> Pin
userPin tries t
  | tkUserPinSet t = pin tries (taUserLocked auth) (taUserAttempts auth)
  | otherwise = NoPin
  where auth = trAuth (tkRecord t)
soPin tries t
  | tokenBlank (tkRecord t) = NoPin
  | otherwise = pin tries (taSoLocked auth) (taSoAttempts auth)
  where auth = trAuth (tkRecord t)

pin :: Int -> Bool -> Int -> Pin
pin tries locked wrong
  | locked = Pin True (Just 0)
  | tries == 0 = Pin False Nothing
  | otherwise = Pin False (Just (max 1 (tries - wrong)))

-- | What is shown of one object.
data Seen = Seen
  { sClass :: String
  , sIsCert :: Bool
  , sKeyType :: Maybe String -- ^ of a certificate: its type
  , sSize :: Maybe (Either Int String) -- ^ bits, or a curve or parameter set
  , sLabel :: String
  , sId :: String
  , sPrivate :: Bool
  , sUsage :: [String]
  }

seen :: ObjectRecord -> Seen
seen o = Seen
  { sClass = maybe (printf "class 0x%x" (orClass o)) (className . T.unpack) (classNameById (orClass o))
  , sIsCert = isCert
  , sKeyType = if isCert then certType else keyType <$> orKeyType o
  , sSize = if isCert then Nothing else orKeyType o >>= size . keyType
  , sLabel = maybe "" (T.unpack . TE.decodeUtf8With lenientDecode) (bytes AttrLabel)
  , sId = maybe "" hexBytes (bytes AttrId)
  , sPrivate = flag AttrPrivate
  , sUsage = [name | (attr, name) <- usages, flag attr]
  }
  where
    attrs = orAttrs o
    bytes a = case Map.lookup a attrs of
      Just (ValBytes b) -> Just b
      _ -> Nothing
    ulong a = case Map.lookup a attrs of
      Just (ValULong n) -> Just n
      _ -> Nothing
    flag a = Map.lookup a attrs == Just (ValBool True)
    isCert = classNameById (orClass o) == Just (T.pack "CKO_CERTIFICATE")
    certType = case ulong AttrCertificateType of
      Just 0 -> Just "X.509"
      _ -> Nothing
    keyType w = maybe (printf "type 0x%x" w) (strip "CKK_" . T.unpack) (keyTypeNameById w)
    className n = case n of
      "CKO_DATA" -> "data"
      _ -> map (\c -> if c == '_' then ' ' else toLowerAscii c) (strip "CKO_" n)
    toLowerAscii c = if c >= 'A' && c <= 'Z' then toEnum (fromEnum c + 32) else c
    strip p s = if take (length p) s == p then drop (length p) s else s
    size kt
      | Just curve <- bytes AttrEcParams = Just (Right (printable (fromMaybe curve (curveNameOf curve))))
      | Just n <- ulong AttrParameterSet = Just (Right (parameterSet kt n))
      | Just n <- ulong AttrKemAlg = Just (Right (show n))
      | Just m <- bytes AttrModulus = Just (Left (bitLength m))
      | Just n <- ulong AttrModulusBits = Just (Left (fromIntegral n))
      | Just p <- bytes AttrPrime = Just (Left (bitLength p))
      | Just n <- ulong AttrValueLen = Just (Left (fromIntegral n * 8))
      | Just v <- bytes AttrValue, orClass o == 4 = Just (Left (BS.length v * 8))
      | otherwise = Nothing
    parameterSet :: String -> Word64 -> String
    parameterSet kt n = fromMaybe ("parameter set " ++ show n) $ do
      table <- lookup kt [("ML_KEM", mlkemTable), ("ML_DSA", mldsaTable), ("SLH_DSA", slhdsaTable)]
      pqcSetLabel table (fromIntegral n)
    bitLength b = case BS.unpack (BS.dropWhile (== 0) b) of
      [] -> 0
      (top : rest) -> 8 * length rest + length (takeWhile (> 0) (iterate (`div` 2) top))
    usages =
      [ (AttrEncrypt, "encrypt"), (AttrDecrypt, "decrypt"), (AttrSign, "sign")
      , (AttrSignRecover, "sign-recover"), (AttrVerify, "verify")
      , (AttrVerifyRecover, "verify-recover"), (AttrWrap, "wrap"), (AttrUnwrap, "unwrap")
      , (AttrDerive, "derive"), (AttrEncapsulate, "encapsulate"), (AttrDecapsulate, "decapsulate")
      ]

printable :: ByteString -> String
printable b
  | BS.all (\c -> c >= 32 && c < 127) b = map (toEnum . fromIntegral) (BS.unpack b)
  | otherwise = hexBytes b

-- | A client chooses labels: quoted, with control characters escaped.
quoted :: String -> String
quoted s = "\"" ++ concatMap one s ++ "\""
  where
    one c
      | c == '"' || c == '\\' = ['\\', c]
      | isPrint c = [c]
      | otherwise = printf "\\u{%x}" (fromEnum c)

-- | The store keeps the bytes that the client gave.
tokenLabel :: TokenRecord -> String
tokenLabel = T.unpack . TE.decodeUtf8With lenientDecode . BC8.pack . trLabel

tokenLines :: Int -> Token -> [String]
tokenLines tries token =
  if tokenBlank t then ["slot " ++ show (unSlotId (trSlot t)) ++ ": blank token, C_InitToken makes it ready"] else
  ("slot " ++ show (unSlotId (trSlot t)) ++ ": token " ++ quoted (tokenLabel t)
    ++ (if null objects then ", no objects" else ""))
  : ("  user PIN " ++ state (userPin tries token) ++ "; SO PIN " ++ state (soPin tries token)
    ++ (if locked then ". haskoki-ctl store unlock unlocks it" else ""))
  : map (line . seen) objects
  where
    t = tkRecord token
    objects = tkObjects token
    locked = taUserLocked (trAuth t) || taSoLocked (trAuth t)
    state p = case p of
      NoPin -> "not set"
      Pin True _ -> "locked"
      Pin False Nothing -> "ok, never locks"
      Pin False (Just 1) -> "ok, 1 try left"
      Pin False (Just n) -> "ok, " ++ show n ++ " tries left"
    line s = dropWhileEnd (== ' ') $ "  " ++ intercalate "  "
      ([ pad 11 (sClass s)
       , pad 14 (unwords (typeName s ++ maybe [] (pure . either show id) (sSize s)))
       , "label " ++ quoted (sLabel s)
       , "id " ++ (if null (sId s) then "-" else sId s)
       , if sPrivate s then "private" else "public "
       ] ++ [intercalate "," (sUsage s) | not (null (sUsage s))])
    pad n s = s ++ replicate (n - length s) ' '
    -- An Edwards or Montgomery curve name says what the key is.
    typeName s = case sKeyType s of
      Just ('E' : 'C' : '_' : _) | Just (Right _) <- sSize s -> []
      k -> maybe [] pure k

storeJson :: Int -> FilePath -> [Token] -> Json
storeJson tries store tokens = JObj
  [ ("store", JStr store)
  , ("tokens", JArr
      [ JObj
          [ ("slot", JNum (fromIntegral (unSlotId (trSlot t))))
          , ("label", JStr (tokenLabel t))
          , ("initialized", JBool (not (tokenBlank t)))
          , ("user_pin", pinJson (userPin tries token))
          , ("so_pin", pinJson (soPin tries token))
          , ("objects", JArr (map (object . seen) (tkObjects token)))
          ]
      | token <- tokens, let t = tkRecord token ])
  ]
  where
    pinJson NoPin = JNull
    pinJson (Pin isLocked left) = JObj
      [("locked", JBool isLocked), ("tries_left", maybe JNull (JNum . fromIntegral) left)]
    object s = JObj $
      [("class", JStr (sClass s))]
      ++ [("key_type", JStr k) | not (sIsCert s), Just k <- [sKeyType s]]
      ++ [("bits", JNum (fromIntegral n)) | Just (Left n) <- [sSize s]]
      ++ [("parameters", JStr p) | Just (Right p) <- [sSize s]]
      ++ [ ("label", JStr (sLabel s)), ("id", JStr (sId s))
         , ("private", JBool (sPrivate s)), ("usage", JArr (map JStr (sUsage s))) ]
