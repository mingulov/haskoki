{- | The names of the mechanisms that Haskoki knows: those of the
standard (the whole inventory, served or not) and those of the 3.3
draft that it serves. Everything that shows or reads a name asks here.
-}
module Haskoki.Registry.Names
  ( mechanismIdByName
  , mechanismNameById
  , standardNames
  ) where

import Data.Text (Text)
import Data.Word (Word64)

import Haskoki.NameTable (NameTable, idOfName, nameOfId, nameTable)
import Haskoki.Registry.Experimental.Generated (experimentalInventory)
import Haskoki.Registry.Generated (generatedInventory)

mechanismIdByName :: Text -> Maybe Word64
mechanismIdByName = idOfName names

mechanismNameById :: Word64 -> Maybe Text
mechanismNameById = nameOfId names

names :: NameTable
names = nameTable (generatedInventory ++ experimentalInventory)

-- | The canonical names of the standard.
standardNames :: [Text]
standardNames = [name | (_, name, _) <- generatedInventory]
