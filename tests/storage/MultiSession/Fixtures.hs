{- | Multi-session fixtures shared across groups.
-}
{-# LANGUAGE OverloadedStrings #-}
module MultiSession.Fixtures
  ( openAuthSession
  , openAuthSessionOn
  , loginAs
  , sessionLoginOf
  , liveQuarantine
  , callSetPin
  , callInitToken
  , twoTokenConfig
  , OpenWith
  , twoTokenConfigPins
  , withAuthInstanceOnCfg
  ) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC8
import Foreign.C.Types (CULong (..))
import Foreign.Marshal.Alloc (alloca)
import Foreign.Ptr (Ptr, castPtr, nullPtr)
import Foreign.StablePtr (StablePtr, castStablePtrToPtr, deRefStablePtr)
import Foreign.Storable (peek, poke)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure)

import Control.Exception (bracket)

import Haskoki.FFI.Standard
  ( StdAcquisition (..)
  , StdInstance (..)
  , StdStore (..)
  , haskokiStdClose
  , haskokiStdGetSessionInfo
  , haskokiStdInitToken
  , haskokiStdLogin
  , haskokiStdOpenSession
  , haskokiStdSetPin
  , openStdInstanceWith
  )
import Haskoki.Runtime.Storage
  ( FaultInjector (..)
  , Store (..)
  , StoreError (..)
  , StoreLimits
  )
import Haskoki.Runtime.Config
  ( Config (..)
  , StorageCfg (..)
  , StorageKind (..)
  )
import Haskoki.Types
  ( TokenId (..)
  )
import ServedCalls (parseConfig)

-- | Open a store on the case identity with the given limits and faults.
type OpenWith = StoreLimits -> FaultInjector -> IO (Either StoreError Store)

-- | Open one read/write session on slot 0 (fails unless OK).
openAuthSession :: StablePtr StdInstance -> IO CULong
openAuthSession ctx = openAuthSessionOn ctx 0

-- | Open one read/write session on the given slot (fails unless OK).
openAuthSessionOn :: StablePtr StdInstance -> CULong -> IO CULong
openAuthSessionOn ctx slot =
  alloca $ \(phSession :: Ptr CULong) -> do
    poke phSession (CULong 0)
    rv <- haskokiStdOpenSession ctx slot (CULong 0) phSession
    assertEqual "open rv" (CULong 0) rv
    peek phSession

-- | Log in with the given role word (0 SO, 1 user) and PIN bytes.
loginAs :: StablePtr StdInstance -> CULong -> CULong -> String -> IO CULong
loginAs ctx h userType pinStr =
  BS.useAsCStringLen (BC8.pack pinStr) $ \(cstr, len) ->
    haskokiStdLogin ctx h userType (castPtr cstr) (fromIntegral len)

-- | Read one session's provider-local login code (0 public, 1
-- user, 2 SO, 3 context grant; fails unless the info call is OK).
sessionLoginOf :: StablePtr StdInstance -> CULong -> IO CULong
sessionLoginOf ctx h =
  alloca $ \(pSlot :: Ptr CULong) ->
  alloca $ \(pRO :: Ptr CULong) ->
  alloca $ \(pLogin :: Ptr CULong) ->
  alloca $ \(pDevErr :: Ptr CULong) -> do
    rv <- haskokiStdGetSessionInfo ctx h pSlot pRO pLogin pDevErr
    assertEqual "session-info rv" (CULong 0) rv
    peek pLogin

-- | Read the serving instance's live quarantine list (fails
-- unless the instance holds a store).
liveQuarantine :: StablePtr StdInstance -> IO [TokenId]
liveQuarantine ctx = do
  inst <- deRefStablePtr ctx
  case siStore inst of
    Nothing -> assertFailure "expected a stored instance"
    Just ss -> map fst <$> storeQuarantined (stdStore ss)

-- | Call SetPIN on a session with Haskell-string old/new PINs.
callSetPin :: StablePtr StdInstance -> CULong -> String -> String -> IO CULong
callSetPin ctx h oldStr newStr =
  BS.useAsCStringLen (BC8.pack oldStr) $ \(cOld, lenOld) ->
    BS.useAsCStringLen (BC8.pack newStr) $ \(cNew, lenNew) ->
      haskokiStdSetPin ctx h (castPtr cOld) (fromIntegral lenOld)
        (castPtr cNew) (fromIntegral lenNew)

-- | Call InitToken on a slot with a Haskell-string SO PIN and
-- label (the label pads to the fixed 32 C bytes here, as the
-- C caller would).
callInitToken :: StablePtr StdInstance -> CULong -> String -> String -> IO CULong
callInitToken ctx slot pinStr labelStr =
  BS.useAsCStringLen (BC8.pack pinStr) $ \(cPin, lenPin) ->
    BS.useAsCStringLen (BC8.pack (take 32 (labelStr ++ repeat ' '))) $ \(cLabel, _) ->
      haskokiStdInitToken ctx slot (castPtr cPin) (fromIntegral lenPin) (castPtr cLabel)

-- | A two-token SQLite config over the path (positional
-- identities: slot 0 demo, slot 1 ops, with distinct PINs).
twoTokenConfig :: FilePath -> IO Config
twoTokenConfig path = twoTokenConfigPins path ["5678", "6789"] ["1234", "2345"]

-- | 'twoTokenConfig' with explicit SO and user PIN lists.
twoTokenConfigPins :: FilePath -> [String] -> [String] -> IO Config
twoTokenConfigPins path soPins userPins = case parseConfig (unlines
  [ "schema_version = 1"
  , "[tokens]"
  , "labels = [\"haskoki-demo\", \"haskoki-ops\"]"
  , "so_pins = " ++ show soPins
  , "user_pins = " ++ show userPins
  ]) of
    Left err -> assertFailure ("two-token config must parse: " ++ show err)
    Right cfg -> pure (cfg { cfgStorage = StorageCfg StorageSQLite (Just path) })

-- | 'withAuthInstanceOn' over an explicit config (multi-token
-- catalogs).
withAuthInstanceOnCfg
  :: StdAcquisition -> Config -> (StablePtr StdInstance -> IO a) -> IO a
withAuthInstanceOnCfg sa cfg = bracket openIt haskokiStdClose
  where
    openIt = do
      ctx <- openStdInstanceWith sa cfg
      assertBool "instance opens" (castStablePtrToPtr ctx /= nullPtr)
      pure ctx
