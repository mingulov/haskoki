{- | @haskoki-ctl token show@ and @token reset@: what a token holds, and
putting a token made by @token new@ back as it was.

@show@ is an offline reader: it reads the store file itself, so it lists
private objects without a PIN, and it takes no lock beyond the one any
read takes, so it works while a client has the token open. It never
prints key values.
-}
module Haskoki.Ctl.Look
  ( tokenShowCommand
  , tokenResetCommand
  , pristinePath
  , storedLabelNotes
  ) where

import Control.Exception (IOException, SomeException, bracket, onException, try)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Data.ByteString (ByteString)
import Data.Char (isPrint)
import Data.List (dropWhileEnd, intercalate, sortOn)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Text.Encoding.Error (lenientDecode)
import Data.Word (Word64)
import qualified Database.SQLite3 as S
import System.Directory (copyFile, doesFileExist, removeFile, renameFile)
import System.Environment (lookupEnv)
import System.FilePath ((</>))
import Text.Printf (printf)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Attribute.Generated (classNameById, keyTypeNameById)
import Haskoki.Ctl.Init (isOption)
import Haskoki.Der (curveNameOf)
import Haskoki.Runtime.Catalog (desiredTokens)
import Haskoki.Runtime.Config (Config (..), StorageCfg (..), StorageKind (..), loadConfigFile)
import Haskoki.Runtime.Control (Json (..), renderJson)
import Haskoki.Runtime.Storage (ObjectRecord (..), StoreError (..), TokenRecord (..), labelNotes)
import Haskoki.Runtime.Storage.SQLite (ownedDbMatches, resolveStoreSpelling, withOwnedStoreFile)
import Haskoki.Runtime.Storage.SQLite.Records (loadTokens)
import Haskoki.Runtime.Trace (renderSpellingRefusal)
import Haskoki.Types (SlotId (..))

-- | The copy of the store that @token new@ keeps for @token reset@.
pristinePath :: FilePath -> FilePath
pristinePath = (++ ".pristine")

type Result = (Int, String, String)

usage :: String -> IO Result
usage what = pure (2, "", what ++ "\n")

refused :: String -> String -> IO Result
refused tag why = pure (1, "", tag ++ ": " ++ why ++ "\n")

-- ---------------------------------------------------------------------------
-- reset
-- ---------------------------------------------------------------------------

tokenResetCommand :: [String] -> IO Result
tokenResetCommand args = case args of
  ["--dir", dir] | not (null dir), not (isOption dir) -> do
    let store = dir </> "token.sqlite"
        copy = pristinePath store
    there <- doesFileExist copy
    if not there
      then refused "token-reset-refused"
        ("no " ++ copy ++ ": only a directory made by token new of this version can be reset")
      else do
        r <- try (withOwnedStoreFile store (restore store copy))
        case r of
          Left e -> refused "token-reset-failed" (show (e :: IOException))
          Right (Left (StoreSecondWriter why)) -> refused "token-reset-refused" why
          Right (Left (StoreIO why)) -> refused "token-reset-refused" why
          Right (Left err) -> refused "token-reset-refused" (show err)
          Right (Right out) -> pure out
  _ -> usage "usage: haskoki-ctl token reset --dir DIR"
  where
    -- Under the exclusive lock. The new file takes the old name in one
    -- step; a process that opens meanwhile notices and opens again.
    restore store copy owned = do
      same <- ownedDbMatches owned
      if not same
        then refused "token-reset-failed" (store ++ " was replaced during the reset")
        else do
          -- An interrupted write of the old contents must not be
          -- rolled back into the new ones.
          journal <- doesFileExist (store ++ "-journal")
          if journal then removeFile (store ++ "-journal") else pure ()
          let temp = store ++ ".reset"
          copyFile copy temp
          renameFile temp store `onException` removeFile temp
          pure (0, "token reset: " ++ store ++ " is as token new left it\n", "")

-- ---------------------------------------------------------------------------
-- show
-- ---------------------------------------------------------------------------

showUsage :: String
showUsage = "usage: haskoki-ctl token show [--dir DIR | --config FILE] [--json]"

tokenShowCommand :: [String] -> IO Result
tokenShowCommand args = case filter (/= "--json") args of
  [] -> lookupEnv "HASKOKI_CONFIG" >>= \env -> case env of
    Just cfg | not (null cfg) -> fromConfig cfg
    _ -> usage (showUsage ++ " (or set HASKOKI_CONFIG)")
  ["--dir", dir] | not (null dir), not (isOption dir) -> fromConfig (dir </> "haskoki.toml")
  ["--config", cfg] | not (null cfg), not (isOption cfg) -> fromConfig cfg
  _ -> usage showUsage
  where
    failed = refused "token-show"
    fromConfig path = loadConfigFile path >>= \eCfg -> case eCfg of
      -- Operator config files hold PINs: the path only, no message body.
      Left _ -> failed ("cannot load the configuration " ++ path ++ " (see config check)")
      Right cfg -> case (scKind (cfgStorage cfg), scPath (cfgStorage cfg)) of
        (StorageSQLite, Just store) -> fromStore store
        _ -> failed (path ++ " keeps its token in memory: there is no file to read")
    fromStore spelled = resolveStoreSpelling spelled >>= \ePath -> case ePath of
      Left r -> failed (renderSpellingRefusal r spelled)
      Right store -> do
        there <- doesFileExist store
        if not there
          then failed ("no store file at " ++ store ++ " (no client has used it yet)")
          else do
            r <- try (readTokens store)
            case r of
              Left e -> failed (store ++ ": cannot be read: " ++ show (e :: SomeException))
              Right (Left _) -> failed (store ++ ": cannot be read. If a program was"
                ++ " killed while it changed the token, the next program that opens it repairs"
                ++ " the store; otherwise see `haskoki-ctl store check`.")
              Right (Right tokens) -> pure
                (0, render (sortOn (unSlotId . trSlot . fst) tokens) store, "")
    render tokens store
      | "--json" `elem` args = BC8.unpack (renderJson (storeJson store tokens)) ++ "\n"
      | otherwise = unlines (("store: " ++ store) : concatMap tokenLines tokens)

-- | For @config check@: where the tokens in the store of this
-- configuration have other labels than it says. Nothing when there is no
-- store yet, or none that can be read now.
storedLabelNotes :: Config -> IO [String]
storedLabelNotes cfg = case (scKind (cfgStorage cfg), scPath (cfgStorage cfg)) of
  (StorageSQLite, Just spelled) -> resolveStoreSpelling spelled >>= \ePath -> case ePath of
    Left _ -> pure []
    Right store -> do
      there <- doesFileExist store
      r <- if there
        then try (readTokens store) :: IO (Either SomeException (Either StoreError [(TokenRecord, [ObjectRecord])]))
        else pure (Right (Right []))
      pure (either (const []) (either (const []) (labelNotes (desiredTokens cfg) . map fst)) r)
  _ -> pure []

-- | One read transaction on a read-only connection.
readTokens :: FilePath -> IO (Either StoreError [(TokenRecord, [ObjectRecord])])
readTokens store = bracket
  (S.open2 (T.pack store) [S.SQLOpenReadOnly] S.SQLVFSDefault)
  S.close
  $ \db -> do
      S.exec db (T.pack "PRAGMA busy_timeout = 5000; BEGIN")
      r <- loadTokens db
      S.exec db (T.pack "COMMIT")
      pure r

-- | What is shown of one object.
data Seen = Seen
  { sClass :: String
  , sKeyType :: Maybe String
  , sSize :: Maybe (Either Int String) -- ^ bits, or a curve or parameter set
  , sLabel :: String
  , sId :: String
  , sPrivate :: Bool
  , sUsage :: [String]
  }

seen :: ObjectRecord -> Seen
seen o = Seen
  { sClass = maybe (printf "class 0x%x" (orClass o)) (className . T.unpack) (classNameById (orClass o))
  , sKeyType = if isCert then certType else keyType <$> orKeyType o
  , sSize = if isCert then Nothing else orKeyType o >>= size . keyType
  , sLabel = maybe "" (T.unpack . TE.decodeUtf8With lenientDecode) (bytes AttrLabel)
  , sId = maybe "" hex (bytes AttrId)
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
    parameterSet kt n = case (kt, n) of
      ("ML_KEM", 1) -> "512"; ("ML_KEM", 2) -> "768"; ("ML_KEM", 3) -> "1024"
      ("ML_DSA", 1) -> "44"; ("ML_DSA", 2) -> "65"; ("ML_DSA", 3) -> "87"
      _ -> "parameter set " ++ show n
    bitLength b = case BS.unpack (BS.dropWhile (== 0) b) of
      [] -> 0
      (top : rest) -> 8 * length rest + length (takeWhile (> 0) (iterate (`div` 2) top))
    usages =
      [ (AttrEncrypt, "encrypt"), (AttrDecrypt, "decrypt"), (AttrSign, "sign")
      , (AttrSignRecover, "sign-recover"), (AttrVerify, "verify")
      , (AttrVerifyRecover, "verify-recover"), (AttrWrap, "wrap"), (AttrUnwrap, "unwrap")
      , (AttrDerive, "derive"), (AttrEncapsulate, "encapsulate"), (AttrDecapsulate, "decapsulate")
      ]

hex :: ByteString -> String
hex = concatMap (printf "%02x") . BS.unpack

printable :: ByteString -> String
printable b
  | BS.all (\c -> c >= 32 && c < 127) b = map (toEnum . fromIntegral) (BS.unpack b)
  | otherwise = hex b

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

tokenLines :: (TokenRecord, [ObjectRecord]) -> [String]
tokenLines (t, objects) =
  ("slot " ++ show (unSlotId (trSlot t)) ++ ": token " ++ quoted (tokenLabel t)
    ++ (if null objects then ", no objects" else ""))
  : map (line . seen) objects
  where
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

storeJson :: FilePath -> [(TokenRecord, [ObjectRecord])] -> Json
storeJson store tokens = JObj
  [ ("store", JStr store)
  , ("tokens", JArr
      [ JObj
          [ ("slot", JNum (fromIntegral (unSlotId (trSlot t))))
          , ("label", JStr (tokenLabel t))
          , ("objects", JArr (map (object . seen) objects))
          ]
      | (t, objects) <- tokens ])
  ]
  where
    object s = JObj $
      [("class", JStr (sClass s))]
      ++ [("keyType", JStr k) | Just k <- [sKeyType s]]
      ++ [("bits", JNum (fromIntegral n)) | Just (Left n) <- [sSize s]]
      ++ [("parameters", JStr p) | Just (Right p) <- [sSize s]]
      ++ [ ("label", JStr (sLabel s)), ("id", JStr (sId s))
         , ("private", JBool (sPrivate s)), ("usage", JArr (map JStr (sUsage s))) ]
