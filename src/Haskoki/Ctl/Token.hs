{- | @haskoki-ctl token new@: one command from an unpacked bundle to a
token a client can use. It writes the config, the client files
(@env.sh@, a p11-kit module file, an OpenSSL provider config) and fills
the token through the built module's own PKCS#11 entry points
(@cbits/ctl_token.c@), so the objects are the ones a client would have
made and the module is known to load.

Everything that can be refused from the arguments and the input files
is refused before the directory is touched; a later failure removes
what this command wrote.
-}
{-# LANGUAGE ForeignFunctionInterface #-}
module Haskoki.Ctl.Token
  ( tokenNew
  , startModule
  ) where

import Control.Exception (IOException, finally, try)
import Control.Monad (unless, when)
import Data.Char (isControl, isSpace)
import Data.List (isPrefixOf, isSuffixOf, nub, stripPrefix)
import Data.Maybe (fromMaybe)
import Foreign (Ptr, allocaBytes, nullPtr)
import Foreign.C (CChar, CInt (..), CSize (..), CString, peekCString, withCString)
import Foreign.Marshal.Array (withArray)
import GHC.IO.Encoding (getFileSystemEncoding)
import System.Directory
  ( copyFile
  , createDirectoryIfMissing
  , doesDirectoryExist
  , doesFileExist
  , doesPathExist
  , listDirectory
  , makeAbsolute
  , removeDirectoryRecursive
  , removePathForcibly
  )
import System.Environment (getExecutablePath, lookupEnv, setEnv, unsetEnv)
import System.FilePath
  ( dropTrailingPathSeparator
  , normalise
  , takeBaseName
  , takeDirectory
  , (</>)
  )
import System.IO (IOMode (WriteMode), hPutStr, hSetEncoding, withFile)
import System.Posix.Files (setFileMode)
import Text.Read (readMaybe)

import Haskoki.Ctl.Args
import Haskoki.Ctl.Look (pristinePath)
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.Catalog (homeCatalogEntry)
import Haskoki.Session (checkPinLength, effectivePolicy)
import Haskoki.Types (padLabel32, paddedCollision)

data Tk

foreign import ccall safe "ctl_token.h hsk_tk_start"
  tkStart :: CString -> Ptr CChar -> CSize -> IO CInt
foreign import ccall unsafe "ctl_token.h hsk_tk_new"
  tkNew :: IO (Ptr Tk)
foreign import ccall unsafe "ctl_token.h hsk_tk_free"
  tkFree :: Ptr Tk -> IO ()
foreign import ccall safe "ctl_token.h hsk_tk_seed_keys"
  tkSeedKeys :: Ptr Tk -> Ptr CChar -> CSize -> IO CInt
foreign import ccall safe "ctl_token.h hsk_tk_add_pem"
  tkAddPem :: Ptr Tk -> CString -> CString -> Ptr CChar -> CSize -> IO CInt
foreign import ccall safe "ctl_token.h hsk_tk_link"
  tkLink :: Ptr Tk -> Ptr CChar -> CSize -> IO CInt
foreign import ccall safe "ctl_token.h hsk_tk_create"
  tkCreate
    :: Ptr Tk -> CString -> CString -> CInt
    -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO CInt
foreign import ccall safe "ctl_token.h hsk_tk_create_selected"
  tkCreateSelected
    :: Ptr Tk -> CString -> CString -> Ptr CInt -> CInt
    -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO CInt

-- | What to make, checked.
data Plan = Plan
  { pDir :: FilePath
  , pLabels :: [String] -- ^ every token, slot 0 first; "" is a blank one
  , pUserPin :: String
  , pSoPin :: String
  , pSeed :: Bool -- ^ --seed-keys: the usual set on the first token
  , pSeedTokens :: [String] -- ^ --seed-token: the usual set on each, independently
  , pImports :: [FilePath]
  }

plan :: Given -> FilePath -> Either String Plan
plan a dir = do
  slots <- case given "--slots" a of
    Nothing -> Right 1
    Just s -> case readMaybe s :: Maybe Int of
      Just n | n >= 1, n <= 16 -> Right n
      _ -> Left ("--slots must be 1..16, not " ++ s)
  let named = givenAll "--label" a
      base = fromMaybe homeLabel (given "--label" a)
      labels = case named of
        _ : _ : _ -> named
        _ -> base : [base ++ "-" ++ show n | n <- [2 .. slots]]
      free = 16 - length labels
  when (length named > 1 && given "--slots" a /= Nothing) $
    Left "--slots goes with one --label, or with none"
  when (free < 0) $ Left "at most 16 tokens"
  blank <- case given "--blank" a of
    Nothing -> Right 0
    Just s -> case readMaybe s :: Maybe Int of
      Just n | n >= 1, n <= free -> Right n
      _ | free == 0 -> Left "--blank: a module has 16 slots at most, and all have a token"
        | otherwise -> Left ("--blank must be 1.." ++ show free
            ++ ", a module has 16 slots at most, not " ++ s)
  unless (all (\l -> not (null l) && all printable l && length l <= 32) labels) $
    Left ("the token label must be 1..32 printable ASCII characters"
          ++ (if slots > 1 then ", with room for the -N suffix of --slots" else ""))
  case [l | l <- nub labels, length (filter (== l) labels) > 1] of
    l : _ -> Left ("two tokens cannot have the name " ++ show l)
    [] -> case paddedCollision labels of
      Just (first, second) -> Left ("two tokens cannot have the names " ++ show first
        ++ " and " ++ show second ++ ": they are the same once padded to 32 spaces")
      Nothing -> Right ()
  userPin <- pin "--user-pin" (fromMaybe "1234" (given "--user-pin" a))
  soPin <- pin "--so-pin" (fromMaybe "5678" (given "--so-pin" a))
  when (any isControl dir) $ Left "the directory name has control characters"
  let seedKeys = not (null (givenAll "--seed-keys" a))
      seedTokens = givenAll "--seed-token" a
  when (seedKeys && not (null seedTokens)) $
    Left "give --seed-keys or --seed-token, not both"
  mapM_ (checkSeed labels) seedTokens
  case [t | t <- nub seedTokens, length (filter (== t) seedTokens) > 1] of
    t : _ -> Left ("two --seed-token options name " ++ show t)
    [] -> Right ()
  pure (Plan dir (labels ++ replicate blank "") userPin soPin seedKeys seedTokens (givenAll "--import" a))
  where
    printable c = c >= ' ' && c <= '~'
    pin name p = case checkPinLength (effectivePolicy defaultRules) (length p) of
      Nothing | all printable p -> Right p
      _ -> Left (name ++ ": a PIN is 4..32 printable ASCII characters")
    checkSeed labels t
      | null t || all isSpace t = Left "--seed-token: blank token name"
      | t `elem` labels = Right ()
      | otherwise = case [l | l <- labels, padLabel32 l == padLabel32 t] of
          _ : _ : _ -> Left ("--seed-token " ++ show t ++ " is ambiguous once padded to 32 spaces")
          [one] -> Left ("--seed-token " ++ show t ++ ": no such token (did you mean " ++ show one ++ "?)")
          [] -> Left ("--seed-token " ++ show t ++ ": no such token (one of " ++ unwords (map show labels) ++ ")")

homeLabel :: String
homeLabel = let (l, _, _) = homeCatalogEntry in l

-- | The token in slot 0, which gets the objects.
firstLabel :: Plan -> String
firstLabel = concat . take 1 . pLabels

tokenNew :: Command
tokenNew = Command
  { cName = ["token", "new"]
  , cWords = ""
  , cConfig = False
  , cOptions =
      [ Option "--dir" "DIR" True False "a new or empty directory"
      , Option "--label" "NAME" False True "the name of the token (haskoki-demo); again for a further token"
      , Option "--user-pin" "PIN" False False "4 to 32 characters (1234)"
      , Option "--so-pin" "PIN" False False "4 to 32 characters (5678)"
      , Option "--slots" "N" False False "N tokens: NAME, NAME-2, ..."
      , Option "--blank" "N" False False "and N more slots with a blank token, for C_InitToken"
      , Option "--seed-keys" "" False False "make RSA, EC, Ed25519 and AES keys and two certificates"
      , Option "--seed-token" "NAME" False True "the same set on this token (again for another; not with --seed-keys)"
      , Option "--import" "FILE.pem" False True "private keys and certificates to put on the token"
      , Option "--module" "LIB" False False "another libhaskoki.so than the one next to this program"
      ]
  , cAbout = "make a token directory: store, configuration, files for clients"
  , cMore = ["A test token: do not put real keys in it."]
  , cRun = \a -> do
      absDir <- dropTrailingPathSeparator . normalise <$> makeAbsolute (fromMaybe "" (given "--dir" a))
      case plan a absDir of
        Left err -> refuse err
        Right p -> do
          r <- try (run (given "--module" a) p) :: IO (Either IOException (Either String String))
          case r of
            Left e -> refuse (show e)
            Right (Left err) -> refuse err
            Right (Right out) -> pure (0, out, "")
  }
  where refuse = refused "token-refused"

run :: Maybe FilePath -> Plan -> IO (Either String String)
run moduleFlag p = do
  tk <- tkNew
  if tk == nullPtr
    then pure (Left "out of memory")
    else (`finally` tkFree tk) $ do
      loaded <- loadObjects tk p
      free <- dirIsFree (pDir p)
      found <- findModule moduleFlag
      case (loaded, free, found) of
        (Left err, _, _) -> pure (Left err)
        (_, Left err, _) -> pure (Left err)
        (_, _, Left err) -> pure (Left err)
        (Right (), Right existed, Right modulePath) -> do
          made <- try (make tk p modulePath existed)
          case made of
            Right (Right out) -> pure (Right out)
            Right (Left err) -> discard existed >> pure (Left err)
            Left e -> discard existed >> pure (Left (show (e :: IOException)))
  where
    -- The directory was absent or empty, so all of it is ours.
    discard existed
      | existed = listDirectory (pDir p) >>= mapM_ (removePathForcibly . (pDir p </>))
      | otherwise = do
          there <- doesDirectoryExist (pDir p)
          when there (removeDirectoryRecursive (pDir p))

-- | Seed keys and PEM files, in memory only.
loadObjects :: Ptr Tk -> Plan -> IO (Either String ())
loadObjects tk p = seed `andThen` imports (pImports p) `andThen` native (tkLink tk)
  where
    seed
      | pSeed p = native (tkSeedKeys tk)
      | otherwise = pure (Right ())
    imports [] = pure (Right ())
    imports (f : fs) = do
      exists <- doesFileExist f
      if not exists
        then pure (Left (f ++ ": no such file"))
        else withCString f (\cf -> withCString (takeBaseName f) (\cl ->
               native (tkAddPem tk cf cl))) `andThen` imports fs
    andThen act next = act >>= either (pure . Left) (const next)

-- | Run a native step that reports into an error buffer.
native :: (Ptr CChar -> CSize -> IO CInt) -> IO (Either String ())
native act = allocaBytes errLen $ \err -> do
  rc <- act err (fromIntegral errLen)
  if rc == 0 then pure (Right ()) else Left <$> peekCString err
  where errLen = 1024

-- | 'True' when the directory exists (and is empty), 'False' when
-- nothing is there.
dirIsFree :: FilePath -> IO (Either String Bool)
dirIsFree dir = do
  there <- doesPathExist dir
  isDir <- doesDirectoryExist dir
  if not there
    then pure (Right False)
    else if not isDir
      then pure (Left (dir ++ " exists and is not a directory"))
      else do
        entries <- listDirectory dir
        pure (if null entries
                then Right True
                else Left (dir ++ " is not empty"))

-- | @--module@, else the module of the bundle or image this binary is
-- in, else @HASKOKI_MODULE@, else the module of the same build tree.
findModule :: Maybe FilePath -> IO (Either String FilePath)
findModule (Just m) = do
  there <- doesFileExist m
  if there then Right <$> makeAbsolute m else pure (Left (m ++ ": no such module"))
findModule Nothing = do
  exe <- getExecutablePath
  let bin = takeDirectory exe
      bundled = takeDirectory bin </> "lib" </> "libhaskoki.so"
      -- <pkg>/x/haskoki-ctl/build/haskoki-ctl/haskoki-ctl
      pkg = iterate takeDirectory bin !! 4
      built = pkg </> "f" </> "haskoki" </> "build" </> "haskoki" </> "libhaskoki.so"
  env <- lookupEnv "HASKOKI_MODULE"
  let candidates = [bundled] ++ [m | Just m <- [env], not (null m)] ++ [built]
      first [] = pure (Left
        ("cannot find libhaskoki.so (tried " ++ unwords candidates ++ "); pass --module"))
      first (c : cs) = do
        there <- doesFileExist c
        if there then Right <$> makeAbsolute c else first cs
  first candidates

-- | For @config check@: whether the module starts at all, with a memory
-- token. The module says on stderr itself why not. Without a module next
-- to this program there is only a note.
startModule :: IO (Either String [String])
startModule = findModule Nothing >>= \found -> case found of
  Left _ -> pure (Right ["no libhaskoki.so next to this program, so it was not started"])
  Right path -> do
    setEnv "HASKOKI_CONFIG" "/dev/null"
    unsetEnv "HASKOKI_TRACE"
    fmap (const []) <$> withCString path (native . tkStart)

make :: Ptr Tk -> Plan -> FilePath -> Bool -> IO (Either String String)
make tk p modulePath existed = do
  createDirectoryIfMissing True (pDir p)
  unless existed (setFileMode (pDir p) 0o700)
  let config = pDir p </> "haskoki.toml"
  writePrivate config (configText p)
  setEnv "HASKOKI_CONFIG" config
  report <- createToken tk p modulePath
  case report of
    Left err -> pure (Left err)
    Right objects -> do
      -- The module is finalized: this is the token contents as
      -- `token reset` puts them back (the IV counters carry
      -- across from the live store instead).
      let store = pDir p </> "token.sqlite"
      copyFile store (pristinePath store)
      writePrivate (pDir p </> "env.sh") (envText p config modulePath)
      writePrivate (pDir p </> "token.env") (unlines [name ++ "=" ++ v | (name, v) <- variables p config modulePath])
      writePrivate (pDir p </> "haskoki.module") (p11KitText config modulePath)
      writePrivate (pDir p </> "openssl.cnf") (opensslText p modulePath)
      pure (Right (summary p modulePath objects))

createToken :: Ptr Tk -> Plan -> FilePath -> IO (Either String String)
createToken tk p modulePath =
  withCString modulePath $ \cmod ->
  withCString (pUserPin p) $ \cuser ->
  allocaBytes reportLen $ \report -> do
    r <- case seedSlots p of
      [] -> native (tkCreate tk cmod cuser
              (if pSeed p then 1 else 0) report (fromIntegral reportLen))
      idxs -> withArray (map fromIntegral idxs :: [CInt]) $ \cidx ->
        native (tkCreateSelected tk cmod cuser cidx (fromIntegral (length idxs))
                report (fromIntegral reportLen))
    either (pure . Left) (\() -> Right <$> peekCString report) r
  where
    reportLen = 65536

-- | Slot positions of @--seed-token@ in token order, empty for the
-- one-token paths. Imports still go to slot 0; the C side mints each
-- selected token its own keys.
seedSlots :: Plan -> [Int]
seedSlots p = [i | (i, l) <- zip [0 ..] (pLabels p), l `elem` pSeedTokens p]

-- | Owner-only, bytes of paths passed through unchanged.
writePrivate :: FilePath -> String -> IO ()
writePrivate path text = do
  enc <- getFileSystemEncoding
  withFile path WriteMode $ \h -> do
    setFileMode path 0o600
    hSetEncoding h enc
    hPutStr h text

configText :: Plan -> String
configText p = unlines
  [ "# A test token made by `haskoki-ctl token new`. Never put real keys in it."
  , "schema_version = 1"
  , ""
  , "[storage]"
  , "kind = \"sqlite\""
  , "path = \"token.sqlite\"   # next to this file"
  , ""
  , "[tokens]"
  , "labels = " ++ list (pLabels p)
  , "so_pins = " ++ list (pins pSoPin)
  , "user_pins = " ++ list (pins pUserPin)
  , ""
  , "[control]"
  , "file = \"live.toml\"   # see haskoki-ctl live --help"
  ]
  where
    pins which = [if null label then "" else which p | label <- pLabels p]
    list xs = "[" ++ foldr1 (\x acc -> x ++ ", " ++ acc) (map quoted xs) ++ "]"
    quoted s = "\"" ++ concatMap (\c -> if c `elem` "\"\\" then ['\\', c] else [c]) s ++ "\""

shellQuote :: String -> String
shellQuote s = "'" ++ concatMap (\c -> if c == '\'' then "'\\''" else [c]) s ++ "'"

envText :: Plan -> FilePath -> FilePath -> String
envText p config modulePath = unlines $
  "# A test token: . this file, then point a PKCS#11 client at $HASKOKI_MODULE."
  : ["export " ++ name ++ "=" ++ shellQuote v | (name, v) <- variables p config modulePath]

-- | What a client needs. @token.env@ has them as plain KEY=VALUE lines,
-- for @docker run --env-file@, systemd and GitHub.
variables :: Plan -> FilePath -> FilePath -> [(String, String)]
variables p config modulePath =
  [ ("HASKOKI_CONFIG", config)
  , ("HASKOKI_MODULE", modulePath)
  , ("HASKOKI_USER_PIN", pUserPin p)
  , ("HASKOKI_SO_PIN", pSoPin p)
  ]

p11KitText :: FilePath -> FilePath -> String
p11KitText config modulePath = unlines
  [ "# p11-kit module file: copy to ~/.config/pkcs11/modules/ (p11-kit run as"
  , "# root reads /etc/pkcs11/modules/ only) and export"
  , "# HASKOKI_CONFIG=" ++ config
  , "module: " ++ modulePath
  ]

opensslText :: Plan -> FilePath -> String
opensslText p modulePath = unlines
  [ "# OpenSSL 3 with pkcs11-provider: export OPENSSL_CONF=<this file> and"
  , "# HASKOKI_CONFIG, then use pkcs11: URIs."
  , "openssl_conf = openssl_init"
  , "[openssl_init]"
  , "providers = provider_sect"
  , "[provider_sect]"
  , "default = default_sect"
  , "pkcs11 = pkcs11_sect"
  , "[default_sect]"
  , "activate = 1"
  , "[pkcs11_sect]"
  , "pkcs11-module-path = " ++ conf modulePath
  , "pkcs11-module-token-pin = " ++ pinConf (pUserPin p)
  , "activate = 1"
  ]
  where
    conf = concatMap (\c -> if c `elem` "\\$#\"'" then ['\\', c] else [c])
    -- NCONF strips unquoted edge spaces and drops an unquoted
    -- backquote, so a PIN with a leading or trailing space is
    -- double-quoted; a backquote is escaped (#115).
    pinConf s
      | " " `isPrefixOf` s || " " `isSuffixOf` s = "\"" ++ concatMap quoted s ++ "\""
      | otherwise = concatMap plain s
    plain c = if c `elem` "\\$#\"'`" then ['\\', c] else [c]
    quoted c = if c `elem` "\\\"" then ['\\', c] else [c]

summary :: Plan -> FilePath -> String -> String
summary p modulePath report = unlines $
  [ "token-new: " ++ pDir p
  , "  module:   " ++ modulePath
  , "  tokens:   " ++ unwords
      ["slot " ++ show n ++ (if null l then " blank" else " \"" ++ l ++ "\"") | (n, l) <- zip [0 :: Int ..] (pLabels p)]
  , "  user PIN: " ++ pUserPin p ++ "   SO PIN: " ++ pSoPin p
  ] ++ objectLines ++
  [ ""
  , "A test token: do not put real keys in it. To use it:"
  , "  . " ++ shellQuote (pDir p </> "env.sh")
  , "  pkcs11-tool --module \"$HASKOKI_MODULE\" --token-label " ++ shellQuote (firstLabel p)
    ++ " --login --pin \"$HASKOKI_USER_PIN\" --list-objects"
  ]
  where
    objectLines = case lines report of
      [] -> ["  objects:  none (see --seed-keys, --seed-token and --import)"]
      ls -> case grouped ls of
        [(tok, objs)] | tok == firstLabel p ->
          ("  objects on \"" ++ tok ++ "\" (type, label, CKA_ID):") : map (("    " ++) . object) objs
        groups -> concat
          [ ("  objects on \"" ++ tok ++ "\" (type, label, CKA_ID):") : map (("    " ++) . object) objs
          | (tok, objs) <- groups ]
    -- The C side reports "slot|kind|type|label|hex"; a four-part line
    -- belongs to the first token. Groups stay in slot order.
    grouped ls = reverse (foldr add [] [splitLine line | line <- ls])
      where
        add (tok, obj) [] = [(tok, [obj])]
        add (tok, obj) ((t, os) : rest)
          | tok == t = (t, obj : os) : rest
          | otherwise = (t, os) : add (tok, obj) rest
    splitLine line = case splitBar line of
      [s, kind, ty, label, hex] | Just n <- readMaybe s :: Maybe Int
        , n >= 0, n < length (pLabels p) -> (pLabels p !! n, kind ++ "|" ++ ty ++ "|" ++ label ++ "|" ++ hex)
      _ -> (firstLabel p, line)
    object line = case splitBar line of
      [kind, ty, label, hex] ->
        pad 12 kind ++ pad 8 ty ++ pad 16 label ++ " " ++ hex
      _ -> line
    pad n s = s ++ replicate (max 1 (n - length s)) ' '
    splitBar s = case break (== '|') s of
      (a, rest) -> a : maybe [] splitBar (stripPrefix "|" rest)
