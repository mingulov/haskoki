{- | @config init@: a configuration file that has every default. Without
a @[tokens]@ section there is the one token of the default catalog.
-}
module Haskoki.Ctl.Init
  ( configInit
  ) where

import System.Directory (doesFileExist)
import System.IO.Error (tryIOError)

import Haskoki.Ctl.Args
import Haskoki.Runtime.Config (defaultConfig, renderConfig)

configInit :: Command
configInit = Command
  { cName = ["config", "init"]
  , cWords = ""
  , cConfig = False
  , cOptions =
      [ Option "--output" "FILE" True False "the file to write"
      , Option "--force" "" False False "replace a file that is there"
      ]
  , cAbout = "write a configuration file with the defaults"
  , cMore = []
  , cRun = \args -> maybe (pure (usageError configInit "missing --output"))
      (write (not (null (givenAll "--force" args)))) (given "--output" args)
  }
  where
    write force path = do
      exists <- doesFileExist path
      if exists && not force
        then refused "init-refused" (path ++ " exists (pass --force to overwrite)")
        else do
          eWrite <- tryIOError (writeFile path starter)
          case eWrite of
            Left err -> refused "init-failed" ("cannot write " ++ path ++ ": " ++ show err)
            Right () -> pure (0, "config-init: wrote " ++ path ++ "\n", "")
    starter = "# Every value here is the default; docs/configuration.md explains them.\n"
      ++ renderConfig defaultConfig
