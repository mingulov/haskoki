{- | Names and ids of one generated table, in both directions.

The generated modules list their rows; every lookup in them goes
through one 'NameTable' per list. A canonical name wins over an alias.
-}
module Haskoki.NameTable
  ( NameTable
  , nameTable
  , idOfName
  , mustIdOfName
  , nameOfId
  ) where

import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import Data.Word (Word64)

data NameTable = NameTable !(Map Text Word64) !(Map Word64 Text)

-- | The table of @(id, canonical name, aliases)@ rows; of two rows with
-- one name or one id the first counts.
nameTable :: [(Word64, Text, [Text])] -> NameTable
nameTable rows = NameTable
  (Map.union
    (firstOf [(name, w) | (w, name, _) <- rows])
    (firstOf [(alias, w) | (w, _, aliases) <- rows, alias <- aliases]))
  (firstOf [(w, name) | (w, name, _) <- rows])
  where
    firstOf :: Ord k => [(k, v)] -> Map k v
    firstOf = Map.fromListWith (\_ old -> old)

idOfName :: NameTable -> Text -> Maybe Word64
idOfName (NameTable ids _) name = Map.lookup name ids

nameOfId :: NameTable -> Word64 -> Maybe Text
nameOfId (NameTable _ names) w = Map.lookup w names

-- | The id of a name that the code itself spells. PARTIAL: an unknown
-- name is a mistake in the code and calls 'error'.
mustIdOfName :: NameTable -> Text -> Word64
mustIdOfName table name = case idOfName table name of
  Just w -> w
  Nothing -> error ("unknown name in the code: " ++ show name)
