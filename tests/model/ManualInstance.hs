{- | A live provider instance seated by hand, for the C-adapter cases.
-}
module ManualInstance
  ( manualInstance
  , openManualInstance
  , withManualInstance
  ) where

import Control.Concurrent.MVar (newMVar)
import Control.Exception (bracket)
import Data.IORef (newIORef)
import qualified Data.Map.Strict as Map
import Foreign.StablePtr (StablePtr, newStablePtr)

import Haskoki.Engine.Backend
  ( BackendEnv
  , CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4)
import Haskoki.FFI.Notify (invokeNativeNotify)
import Haskoki.FFI.Standard (StdInstance (..), StdStore (..), haskokiStdClose, homeTokenId)
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.SlotEvents (SlotDefinition (..), newSlotEvents)
import Haskoki.Runtime.Async (newAsyncTable)
import Haskoki.Runtime.Lifecycle
  ( newEnv
  , seatToken
  )
import Haskoki.Runtime.Storage (Store)
import Haskoki.Types (SlotId (..))

-- | 'manualInstance' without a store, as the C adapters take it.
openManualInstance :: [SlotId] -> IO (StablePtr StdInstance)
openManualInstance slots = manualInstance slots Nothing >>= newStablePtr

-- | A live instance with exactly the given slots seated and the given
-- store (fresh Env, provider init, per-slot 'seatToken', live OpenSSL4
-- backend, empty find cursors). Catalog lookups fall back to the home
-- entry (no catalog data): manual instances test slot mechanics,
-- catalog-driven opens test catalog data.
manualInstance :: [SlotId] -> Maybe Store -> IO StdInstance
manualInstance slots store = do
  env <- newEnv defaultRules
  mapM_ (seatOne env) slots
  eBe <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  be <- case eBe of
    EngineFail err -> fail ("manual backend open failed: " ++ show err)
    EngineOk b -> pure b
  cursors <- newIORef Map.empty
  table <- newAsyncTable 8
  views <- newIORef Map.empty
  bindings <- newIORef Map.empty
  detached <- newIORef Map.empty
  notify <- newIORef Map.empty
  hub <- newSlotEvents [SlotDefinition slot False | slot <- slots]
    >>= either (fail . show) pure
  serving <- newIORef Map.empty
  dirty <- newIORef []
  usdtRetain <- newIORef Map.empty
  ivCounters <- newIORef Map.empty
  turn <- newMVar ()
  let std = (\s -> StdStore s homeTokenId Map.empty) <$> store
  pure (StdInstance env be cursors std Map.empty Map.empty
    serving dirty hub (closeBackend be) table Map.empty views bindings
    detached notify invokeNativeNotify Nothing usdtRetain mempty Nothing ivCounters turn)
  where
    seatOne env slot = do
      eSeat <- seatToken env slot
      case eSeat of
        Left deny -> fail ("manual seat failed: " ++ show deny)
        Right () -> pure ()

-- | Bracket a manually seated instance (closed via the real close).
withManualInstance :: [SlotId] -> (StablePtr StdInstance -> IO a) -> IO a
withManualInstance slots = bracket (openManualInstance slots) haskokiStdClose
