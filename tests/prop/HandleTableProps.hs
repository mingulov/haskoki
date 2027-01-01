-- | The handle table answers both ways. Here the plain list of pairs is
-- the truth: after any changes the table gives the same pairs, and the
-- same lowest handle of every object.
module HandleTableProps (spec) where

import Test.Tasty (TestTree, testGroup)
import Test.Tasty.QuickCheck (Gen, Property, choose, conjoin, forAllShow, listOf, oneof, (===))

import Gen (propWith)
import qualified Haskoki.HandleTable as Handles
import Haskoki.Types (ExternalHandle (..), ObjectId (..))

spec :: Maybe Int -> Int -> TestTree
spec seedOv count = testGroup "handle table"
  [ propWith seedOv "the table agrees with the list of its pairs" 931 count agrees ]

data Change
  = Insert ExternalHandle ObjectId
  | Delete ExternalHandle
  | DropObject ObjectId
  | KeepUpTo ObjectId
  deriving Show

-- Few numbers, so that handles move and objects get several.
change :: Gen Change
change = oneof
  [ Insert <$> handle <*> object, Insert <$> handle <*> object
  , Delete <$> handle, DropObject <$> object, KeepUpTo <$> object ]
  where
    handle = ExternalHandle <$> choose (1, 8)
    object = ObjectId <$> choose (1, 4)

agrees :: Property
agrees = forAllShow (listOf change) show $ \changes ->
  let table = foldl (flip onTable) Handles.empty changes
      pairs = foldl (flip onList) [] changes
      handlesOf oid = [h | (h, o) <- pairs, o == oid]
      least hs = if null hs then Nothing else Just (minimum hs)
  in conjoin
      [ table === Handles.fromList pairs
      , Handles.size table === length pairs
      , Handles.highest table === (if null pairs then Nothing else Just (maximum (map fst pairs)))
      , conjoin [Handles.lookup h table === lookup h pairs | h <- map ExternalHandle [1 .. 8]]
      , conjoin [Handles.handleOf o table === least (handlesOf o) | o <- map ObjectId [1 .. 4]]
      ]

onTable :: Change -> Handles.HandleTable -> Handles.HandleTable
onTable c = case c of
  Insert h o -> Handles.insert h o
  Delete h -> Handles.delete h
  DropObject o -> Handles.dropObject o
  KeepUpTo o -> Handles.keepObjects (<= o)

onList :: Change -> [(ExternalHandle, ObjectId)] -> [(ExternalHandle, ObjectId)]
onList c pairs = case c of
  Insert h o -> (h, o) : filter ((/= h) . fst) pairs
  Delete h -> filter ((/= h) . fst) pairs
  DropObject o -> filter ((/= o) . snd) pairs
  KeepUpTo o -> filter ((<= o) . snd) pairs
