{- | A live provider instance seated by hand, for the C-adapter cases.
-}
module ManualInstance
  ( openManualInstance
  , withManualInstance
  ) where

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
import Haskoki.FFI.Standard (StdInstance (..), haskokiStdClose)
import Haskoki.Rules (defaultRules)
import Haskoki.Runtime.SlotEvents (SlotDefinition (..), newSlotEvents)
import Haskoki.Runtime.Async (newAsyncTable)
import Haskoki.Runtime.Lifecycle
  ( defaultInitArgs
  , initialize
  , newEnv
  , seatToken
  )
import Haskoki.Types (Outcome (..), SlotId (..))

-- | Open a live instance with exactly the given slots seated (fresh
-- Env, provider init, per-slot 'seatToken', live OpenSSL4 backend,
-- empty find cursors, no store). Catalog lookups fall back to the
-- home entry (no catalog data): manual instances test slot
-- mechanics, catalog-driven opens test catalog data.
openManualInstance :: [SlotId] -> IO (StablePtr StdInstance)
openManualInstance slots = do
  env <- newEnv defaultRules
  ini <- initialize env defaultInitArgs
  case ini of
    OutcomeErr code -> fail ("manual init failed: " ++ show code)
    OutcomeOk () -> pure ()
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
  newStablePtr (StdInstance env be cursors Nothing Map.empty Map.empty
    serving dirty hub (closeBackend be) table Map.empty views bindings
    detached notify invokeNativeNotify Nothing usdtRetain mempty Nothing ivCounters)
  where
    seatOne env slot = do
      eSeat <- seatToken env slot
      case eSeat of
        Left deny -> fail ("manual seat failed: " ++ show deny)
        Right () -> pure ()

-- | Bracket a manually seated instance (closed via the real close).
withManualInstance :: [SlotId] -> (StablePtr StdInstance -> IO a) -> IO a
withManualInstance slots = bracket (openManualInstance slots) haskokiStdClose
