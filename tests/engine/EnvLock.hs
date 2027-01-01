{- | The engine suite's process-wide @HASKOKI_CONFIG@ lock.

Tasty runs the cases of a suite in parallel threads of ONE process,
and @HASKOKI_CONFIG@ belongs to the whole process: while
@StdAcquireSpec.withConfigEnv@ publishes a garbage path, any other
case that resolves a configuration would read it and fail.

The rule: every test that changes @HASKOKI_CONFIG@ (@withConfigEnv@)
and every test that resolves a configuration from the environment
runs that section under @withEnvLock@. @Main@ creates one lock per
suite binary and threads it through the specs that need it - there is
deliberately no top-level lock value (the hygiene gate forbids that
shape tree-wide). Sections are short (one open or one dirty window),
never nest, and @bracket@ releases on async exceptions, so a killed
holder cannot wedge the suite.
-}
module EnvLock (withEnvLock) where

import Control.Concurrent.MVar (MVar, withMVar)

-- | Run an env-sensitive section serialized against all other
-- env-sensitive sections in this process. Never nest: the MVar is
-- not reentrant.
withEnvLock :: MVar () -> IO a -> IO a
withEnvLock lock action = withMVar lock (const action)
