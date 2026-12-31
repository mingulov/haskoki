{- | ImportTests Common: seed models, templates and runners.
-}
{-# LANGUAGE OverloadedStrings #-}
module ImportTests.Common
  ( sid1
  , hex
  , seedModel
  , getSession
  , expectRight
  , withRealEnv
  , doCreate
  , handleOf
  , expectReject
  , doFind
  , dsaP
  , dsaQ
  , dsaG
  , dsaX
  , dsaY
  , dsaSpkiGold
  , dsaPrivTmpl
  , dsaPubTmpl
  , dhP
  , dhG
  , dhY
  , dhX
  , dhSpkiGold
  , dhQP
  , dhQG
  , dhQQ
  , dhQY
  , dhQX
  , dhQSpkiGold
  , dhPrivTmpl
  , dhPubTmpl
  , dhX942PrivTmpl
  , dhX942PubTmpl
  , storedValue
  , ed19SpkiGold
  , ecSpkiGold
  , loadMldsaHalves
  , mldsaOids
  , mldsaPrivTmpl
  , mldsaPubTmpl
  , loadMlkemHalves
  , mlkemOids
  , mlkemPrivTmpl
  , mlkemPubTmpl
  , loadSlhdsaHalves
  , slhdsaPrivTmpl
  , x19Oid
  , x19Point
  , x19Scalar
  , x48Oid
  , x48Scalar
  , xdhPrivTmpl
  , xdhPubTmpl
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Char (digitToInt, isHexDigit)
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der
  ( mldsaPkcs8Fields
  , mldsaSpkiFields
  , mlkemPkcs8Fields
  , mlkemSpkiFields
  , slhdsaCkpOfOid
  , slhdsaPkcs8Fields
  , slhdsaSpkiFields
  )
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , EngineResult (..)
  )
import Haskoki.Engine.OpenSSL4 (OpenSSL4 (..))
import Haskoki.Model
  (Model, ObjectState (..), SessionState, addToken, emptyModel,
   lookupSession)
import Haskoki.Object
  ( decodeHandle
  , planCreateObject
  , planFindObjects
  , resolveHandle
  )
import Haskoki.Operation.KeyManagement
  ( ckoPrivateKey
  , ckoPublicKey
  , ckkDh
  , ckkDsa
  , ckkEcMontgomery
  , ckkMlDsa
  , ckkMlKem
  , ckkSlhDsa
  , ckkX9_42Dh
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Outcome
  (DeltaOp (..), NativeOutput (..), PlanResult (..),
   PreparedCommit (..), Rejection (..), StateDelta (..))
import Haskoki.Transition (publishDelta)
import Haskoki.Types
  (ExternalHandle, ReturnCode (..), SessionId (..), SlotId (..))

slot0 :: SlotId
slot0 = SlotId 0

sid1 :: SessionId
sid1 = SessionId 1

-- | Decode a hex string (whitespace-tolerant).
hex :: String -> ByteString
hex s = BS.pack (go (filter isHexDigit s))
  where
    go [] = []
    go (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : go rest
    go [_] = error "hex: odd digit count"

seedModel :: IO Model
seedModel = do
  let m0 = addToken emptyModel slot0
  expectRight (publishDelta m0 (StateDelta [DeltaOpenSession sid1 slot0 False]))

getSession :: Model -> IO SessionState
getSession m = case lookupSession m sid1 of
  Nothing -> assertFailure "seed session missing" >> undefined
  Just st -> pure st

expectRight :: Show e => Either e a -> IO a
expectRight (Right a) = pure a
expectRight (Left e) = assertFailure ("expected Right, got: " ++ show e) >> undefined

-- | Answer effects against the real OpenSSL4 backend.
withRealEnv :: (BackendEnv OpenSSL4 -> IO a) -> IO a
withRealEnv action = do
  opened <- openBackend "provider=default" :: IO (EngineResult (BackendEnv OpenSSL4))
  case opened of
    EngineFail err -> assertFailure ("openssl4 open failed: " ++ show err) >> undefined
    EngineOk env -> do
      r <- action env
      closeBackend env
      pure r

-- | Create one object, publish it, and return the stored attributes.
doCreate :: Model -> SessionState -> [(AttributeType, AttributeValue)]
  -> IO (Model, ExternalHandle, Map.Map AttributeType AttributeValue)
doCreate m st tmpl = case planCreateObject m st tmpl of
  Immediate c -> do
    m' <- expectRight (publishDelta m (pcDelta c))
    h <- case pcOutputs c of
      [o] -> handleOf o
      _ -> assertFailure "create outputs arity" >> undefined
    case resolveHandle m' h of
      Nothing -> assertFailure "created object unresolvable" >> undefined
      Just ost -> pure (m', h, osAttrs ost)
  Reject rej -> assertFailure ("must create, got: " ++ show (rejCode rej)) >> undefined
  Execute _ _ -> assertFailure "create must not execute" >> undefined

handleOf :: NativeOutput -> IO ExternalHandle
handleOf o = case decodeHandle (outBytes o) of
  Just h -> pure h
  Nothing -> assertFailure "handle output undecodable" >> undefined

expectReject :: ReturnCode -> PlanResult -> IO ()
expectReject want res = case res of
  Reject rej -> assertEqual "reject code" want (rejCode rej)
  Immediate _ -> assertFailure "must reject, created"
  Execute _ _ -> assertFailure "must reject, executed"

-- | Find handles matching a template; fail unless the find commits.
doFind :: Model -> SessionState -> [(AttributeType, AttributeValue)]
  -> IO [ExternalHandle]
doFind m st tmpl = case planFindObjects defaultRules m st tmpl of
  Immediate c -> mapM handleOf (pcOutputs c)
  Reject rej -> assertFailure ("find must commit, got: " ++ show (rejCode rej)) >> undefined
  Execute _ _ -> assertFailure "find must not execute" >> undefined

-- | DSA fixtures: a CLI-generated (2048,224) key (pinned
-- @openssl dsaparam/gendsa@); the DER goldens are openssl-emitted
-- bytes, so golden equality is an independent cross-check of the
-- assembly, not self-agreement.
dsaP :: ByteString
dsaP = hex $ concat
  ["887ba402e537402944fc0b99930fe8dc2cf648f063ca5c40e7d8679f3c584d93125abf9d8e21daba7f1b64c8ed6e11ace9bb"
  , "78ad66d71c71cdc2f3c0ea4341c174006c80f5833311dfd6dd7e902dc806ce1e470e9dfa4fb7581b744b9412c42948d9f5c9"
  , "8cd2a9b3dabb058a6eb9d4adaa11ebf79cc665acaea98729ff6bab6172db75ef22dc55a440f0f89c4a0d018756eb9077b6ba"
  , "d92500238caefe7bb42080a3f071340b8cf8c4ec8128dbad5352fec210030d649a172802d2f92763c02d051c97114d01562c"
  , "c82c8a40d5de28cab2e311a3e6842eaf990d3cb26096ed7a495b81e82472f770b0201a8aea0c27ecf5f6e711f2356f8f262d"
  , "71cf4c6f91fb"
  ]

dsaQ :: ByteString
dsaQ = hex "f9db1760fb0a352f4fed24e43fb2905f7156d7d425fb3a392468cc41"

dsaG :: ByteString
dsaG = hex $ concat
  ["122cdd506b17ee6999e5874f3426a4540ba2bed03c654b69149cad7cac01bbc0124f3881ea856b420eb5ec1d9d4a77b6c364"
  , "d00161d711a32bc8edcc900233dce8814a56758f6e7caba971e135b82d9b37a77e01cae0f7f38249578fec4f78dfaf64f372"
  , "dd3bbd64ca8448199b30fbf44551f2a13b48c2e9a890cb715d87ea7a8060cc8eb36afaa5b9cc89f7947b6345d482bff613b1"
  , "2cadf1cfa006b5694a6bb501ae76c9e759667a53f635757a5db97f50acf4447962b18ac91ce966ed96cf0d6b52c9d5eeb049"
  , "c634917cd450b24627ec12f2d8818f179b4df221d999e75e6835147abf4b0b68956b4db9d85fab096bdf9afac381c367ed0f"
  , "1143f0ea87c3"
  ]

dsaX :: ByteString
dsaX = hex "0017d4566d451940d21d58ac3059302cb8dabcdf2a80adaf36f21bd0"

dsaY :: ByteString
dsaY = hex $ concat
  ["60b8ba1b907936a778f3eb7027a6a6fdecc1ee0ae417fcec01aefbedb60e48bb4999e10d49efcb2db0ada5c429212c8b52f5"
  , "9ecf71982c619a573b42ad63a94dcce71166ee4a9575a0c9188311194f7207f5fb91ff89ac8b11a0b2119f6a0b67da8c5e07"
  , "3f0ad05da9c36a7b1bb7d731b91960d65e361c5e5d2d001d46586b54bbc40a3fa1d1a80db188b5b8deea97ac53e176972607"
  , "ecf8c4dd96a3ed2d7d2817b32ac62c3899470ae8e30412eef07098ab75be9269570d3dfb4bc9db68df75398aee11f2218bcf"
  , "7dca414048a25ac59f8df695e435d0fb0e4a327063fc86bada9db51cc7b1f176f35ce11a985ae2e5a7b2e61bb55af290866f"
  , "e2099f1050a9"
  ]

dsaSpkiGold :: ByteString
dsaSpkiGold = hex $ concat
  ["308203423082023506072a8648ce380401308202280282010100887ba402e537402944fc0b99930fe8dc2cf648f063ca5c40"
  , "e7d8679f3c584d93125abf9d8e21daba7f1b64c8ed6e11ace9bb78ad66d71c71cdc2f3c0ea4341c174006c80f5833311dfd6"
  , "dd7e902dc806ce1e470e9dfa4fb7581b744b9412c42948d9f5c98cd2a9b3dabb058a6eb9d4adaa11ebf79cc665acaea98729"
  , "ff6bab6172db75ef22dc55a440f0f89c4a0d018756eb9077b6bad92500238caefe7bb42080a3f071340b8cf8c4ec8128dbad"
  , "5352fec210030d649a172802d2f92763c02d051c97114d01562cc82c8a40d5de28cab2e311a3e6842eaf990d3cb26096ed7a"
  , "495b81e82472f770b0201a8aea0c27ecf5f6e711f2356f8f262d71cf4c6f91fb021d00f9db1760fb0a352f4fed24e43fb290"
  , "5f7156d7d425fb3a392468cc4102820100122cdd506b17ee6999e5874f3426a4540ba2bed03c654b69149cad7cac01bbc012"
  , "4f3881ea856b420eb5ec1d9d4a77b6c364d00161d711a32bc8edcc900233dce8814a56758f6e7caba971e135b82d9b37a77e"
  , "01cae0f7f38249578fec4f78dfaf64f372dd3bbd64ca8448199b30fbf44551f2a13b48c2e9a890cb715d87ea7a8060cc8eb3"
  , "6afaa5b9cc89f7947b6345d482bff613b12cadf1cfa006b5694a6bb501ae76c9e759667a53f635757a5db97f50acf4447962"
  , "b18ac91ce966ed96cf0d6b52c9d5eeb049c634917cd450b24627ec12f2d8818f179b4df221d999e75e6835147abf4b0b6895"
  , "6b4db9d85fab096bdf9afac381c367ed0f1143f0ea87c303820105000282010060b8ba1b907936a778f3eb7027a6a6fdecc1"
  , "ee0ae417fcec01aefbedb60e48bb4999e10d49efcb2db0ada5c429212c8b52f59ecf71982c619a573b42ad63a94dcce71166"
  , "ee4a9575a0c9188311194f7207f5fb91ff89ac8b11a0b2119f6a0b67da8c5e073f0ad05da9c36a7b1bb7d731b91960d65e36"
  , "1c5e5d2d001d46586b54bbc40a3fa1d1a80db188b5b8deea97ac53e176972607ecf8c4dd96a3ed2d7d2817b32ac62c389947"
  , "0ae8e30412eef07098ab75be9269570d3dfb4bc9db68df75398aee11f2218bcf7dca414048a25ac59f8df695e435d0fb0e4a"
  , "327063fc86bada9db51cc7b1f176f35ce11a985ae2e5a7b2e61bb55af290866fe2099f1050a9"
  ]

dsaPrivTmpl :: [(AttributeType, AttributeValue)]
dsaPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkDsa)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dsaP)
  , (AttrSubprime, ValBytes dsaQ)
  , (AttrBase, ValBytes dsaG)
  , (AttrValue, ValBytes dsaX)
  ]

dsaPubTmpl :: [(AttributeType, AttributeValue)]
dsaPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkDsa)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dsaP)
  , (AttrSubprime, ValBytes dsaQ)
  , (AttrBase, ValBytes dsaG)
  , (AttrValue, ValBytes dsaY)
  ]

-- | DH fixtures: one shim-minted 1024-bit PKCS#3 pair plus one
-- X9.42 pair (openssl-emitted DER goldens, so golden equality is
-- an independent cross-check of the assembly, not self-agreement).
dhP :: ByteString
dhP = hex $ concat
  [ "ce7843fa444ba3e33dd4b2b08ab55fab98da8169a4fa0a685aec06862189bf58"
  , "baf06dab132fe922953c8f86ed63595b3db745ddbc4a8a68669cdc3c4711ec67"
  , "6a99de245bf5edd6a2367727e84f36a8defc2bc7b932e6619786b8853647aeb4"
  , "f8bf6d2e4fee84be8e0a0ce60dfe6316b5e58c155cc85e3c7c2b78bf96f06e37"
  ]

dhG :: ByteString
dhG = hex "02"

dhY :: ByteString
dhY = hex $ concat
  [ "923db54b4889a8d61bf61df12e01179a81c035baf29061008e924b2268b71096"
  , "f80c8df6a4f4defcf7eaf635f105531c8cae13c3581738f1f157d08069251d2a"
  , "14ab389dec1a1dd32e6c46960ffbcef653c48b3181b0b060e7beaec98c7952a0"
  , "e35e2481495ba65ddf617aa262a4a4fcb2d07fd8a260f7c83b4b59968843db1b"
  ]

dhX :: ByteString
dhX = hex $ concat
  [ "287b9f838bd97cca9580063359a16b18465c5cee4a09d49ba9d619d10c00d109"
  , "d97fb09afaf33ec36948c8904730472aa91fbdb4c70ea232f1eaad9d5e67c4f5"
  , "1920efc410bb73aa547494ee24b5151d1f736edaa4c7a10807d15d5125b7c7c9"
  , "f625883a981b9e1b4ce47e92039646b5f70bccafcde06564c3fa58ac400f950f"
  ]

dhSpkiGold :: ByteString
dhSpkiGold = hex $ concat
  [ "3082012030819506092a864886f70d01030130818702818100ce7843fa444ba3"
  , "e33dd4b2b08ab55fab98da8169a4fa0a685aec06862189bf58baf06dab132fe9"
  , "22953c8f86ed63595b3db745ddbc4a8a68669cdc3c4711ec676a99de245bf5ed"
  , "d6a2367727e84f36a8defc2bc7b932e6619786b8853647aeb4f8bf6d2e4fee84"
  , "be8e0a0ce60dfe6316b5e58c155cc85e3c7c2b78bf96f06e3702010203818500"
  , "02818100923db54b4889a8d61bf61df12e01179a81c035baf29061008e924b22"
  , "68b71096f80c8df6a4f4defcf7eaf635f105531c8cae13c3581738f1f157d080"
  , "69251d2a14ab389dec1a1dd32e6c46960ffbcef653c48b3181b0b060e7beaec9"
  , "8c7952a0e35e2481495ba65ddf617aa262a4a4fcb2d07fd8a260f7c83b4b5996"
  , "8843db1b"
  ]

dhQP :: ByteString
dhQP = hex $ concat
  [ "ddc17b058e1ec15b51996f85eae0b678ea9bb72444159fe2fcd0f44f7be7e737"
  , "eeebe94c47e751bcd826c53960d7e1af0f0f421f4f31104d07b13af401ed7656"
  , "7b31d2ebf1eaac37c626698e60dff128c671f9055600740581508c100814444f"
  , "fa21fada6af011260c1bc070a3d58f9a098607d92a938eff5a16fdc388e41e09"
  ]

dhQG :: ByteString
dhQG = hex $ concat
  [ "d1a4428b2e04060534ad2a284a7039276bf6306a88bfde2d92332a824da21782"
  , "e30b3642625f08ca00c5997626d6733d00eafcc206afbbdafb0086ddf1d06d48"
  , "87ff77e549937bdde181e6955cec0b29e710168d891687515c1ad3e03eee3f60"
  , "f96a9063d540b7907cdb24b99dfd490e3cc447be9d47cdefde5aa30c857a9cfa"
  ]

dhQQ :: ByteString
dhQQ = hex "fcbd52881b3c3975a661ce18c867832617b49b0dc2c467c10c264a67"

dhQY :: ByteString
dhQY = hex $ concat
  [ "368c5da062e25de6b141f5dbebb9c92e89245d9450fcd298342cc5c19d605615"
  , "5f5cee5b15d9d06828cbf6b1c67229c5264c32ce9db210e4453ee989ef2adf16"
  , "a5c447d1b565a18eb79d815f0c13da8bf4f9b2f7771d1ffd7a2212ff577a07fc"
  , "8f9b14759cc55e85dcc9c824aec6bf1b05edb5bb8eb4fb6e966fee1d35f0c075"
  ]

dhQX :: ByteString
dhQX = hex "0d6273388a45982a65d5e8231c0f0bd12a410d2594fac66990f81a15"

dhQSpkiGold :: ByteString
dhQSpkiGold = hex $ concat
  [ "308201bf3082013406072a8648ce3e02013082012702818100ddc17b058e1ec1"
  , "5b51996f85eae0b678ea9bb72444159fe2fcd0f44f7be7e737eeebe94c47e751"
  , "bcd826c53960d7e1af0f0f421f4f31104d07b13af401ed76567b31d2ebf1eaac"
  , "37c626698e60dff128c671f9055600740581508c100814444ffa21fada6af011"
  , "260c1bc070a3d58f9a098607d92a938eff5a16fdc388e41e0902818100d1a442"
  , "8b2e04060534ad2a284a7039276bf6306a88bfde2d92332a824da21782e30b36"
  , "42625f08ca00c5997626d6733d00eafcc206afbbdafb0086ddf1d06d4887ff77"
  , "e549937bdde181e6955cec0b29e710168d891687515c1ad3e03eee3f60f96a90"
  , "63d540b7907cdb24b99dfd490e3cc447be9d47cdefde5aa30c857a9cfa021d00"
  , "fcbd52881b3c3975a661ce18c867832617b49b0dc2c467c10c264a6703818400"
  , "028180368c5da062e25de6b141f5dbebb9c92e89245d9450fcd298342cc5c19d"
  , "6056155f5cee5b15d9d06828cbf6b1c67229c5264c32ce9db210e4453ee989ef"
  , "2adf16a5c447d1b565a18eb79d815f0c13da8bf4f9b2f7771d1ffd7a2212ff57"
  , "7a07fc8f9b14759cc55e85dcc9c824aec6bf1b05edb5bb8eb4fb6e966fee1d35"
  , "f0c075"
  ]

dhPrivTmpl :: [(AttributeType, AttributeValue)]
dhPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkDh)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dhP)
  , (AttrBase, ValBytes dhG)
  , (AttrValue, ValBytes dhX)
  ]

dhPubTmpl :: [(AttributeType, AttributeValue)]
dhPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkDh)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dhP)
  , (AttrBase, ValBytes dhG)
  , (AttrValue, ValBytes dhY)
  ]

dhX942PrivTmpl :: [(AttributeType, AttributeValue)]
dhX942PrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkX9_42Dh)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dhQP)
  , (AttrSubprime, ValBytes dhQQ)
  , (AttrBase, ValBytes dhQG)
  , (AttrValue, ValBytes dhQX)
  ]

dhX942PubTmpl :: [(AttributeType, AttributeValue)]
dhX942PubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkX9_42Dh)
  , (AttrToken, ValBool False)
  , (AttrPrime, ValBytes dhQP)
  , (AttrSubprime, ValBytes dhQQ)
  , (AttrBase, ValBytes dhQG)
  , (AttrValue, ValBytes dhQY)
  ]

storedValue :: Map.Map AttributeType AttributeValue -> IO ByteString
storedValue attrs = case Map.lookup AttrValue attrs of
  Just (ValBytes bs) -> pure bs
  _ -> assertFailure "stored value missing" >> undefined

ed19SpkiGold :: ByteString
ed19SpkiGold = hex $ concat
  ["302a300506032b6570032100e3066819aa9f7d91c3c4ebad5584adeef588d8a1cbf2a09a8081d41cc5183402"
  ]

ecSpkiGold :: ByteString
ecSpkiGold = hex $ concat
    [ "3059301306072a8648ce3d020106082a8648ce3d03010703420004a113ffac94"
    , "1b89a293f5bb308496c60f74732c92b5724a97191ba3f76dafa9b00ba2798527"
    , "42b80f7e8bc51f7fd41b368d1c611c391a4abd0559ddf16b63ee01"
    ]

-- | ML-DSA fixtures: CLI-generated halves per level (pinned
-- @openssl genpkey@, read from tests/fixtures/); the DER files
-- are openssl-emitted bytes, so golden equality is an
-- independent cross-check of the assembly, not self-agreement.
loadMldsaHalves :: String -> IO (ByteString, ByteString, ByteString, ByteString, ByteString)
loadMldsaHalves tag = do
  pubDer <- BS.readFile ("tests/fixtures/mldsa" ++ tag ++ "-pub.der")
  privDer <- BS.readFile ("tests/fixtures/mldsa" ++ tag ++ "-priv.der")
  case (mldsaSpkiFields pubDer, mldsaPkcs8Fields privDer) of
    (Just (pubOid, raw), Just (privOid, seed, expanded))
      | pubOid == privOid -> pure (pubOid, raw, seed, expanded, pubDer)
    _ -> assertFailure ("ML-DSA fixture halves disagree: " ++ tag) >> undefined

mldsaOids :: [(String, Int, ByteString)]
mldsaOids =
  [ ("44", 1, hex "0609608648016503040311")
  , ("65", 2, hex "0609608648016503040312")
  , ("87", 3, hex "0609608648016503040313")
  ]

mldsaCkp :: ByteString -> Word64
mldsaCkp o
  | o == hex "0609608648016503040311" = 1
  | o == hex "0609608648016503040312" = 2
  | otherwise = 3

mldsaPrivTmpl :: ByteString -> ByteString -> [(AttributeType, AttributeValue)]
mldsaPrivTmpl oid expanded =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkMlDsa)
  , (AttrToken, ValBool False)
  , (AttrParameterSet, ValULong (mldsaCkp oid))
  , (AttrValue, ValBytes expanded)
  ]

mldsaPubTmpl :: ByteString -> ByteString -> [(AttributeType, AttributeValue)]
mldsaPubTmpl oid raw =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkMlDsa)
  , (AttrToken, ValBool False)
  , (AttrParameterSet, ValULong (mldsaCkp oid))
  , (AttrValue, ValBytes raw)
  ]

loadMlkemHalves :: String -> IO (ByteString, ByteString, ByteString, ByteString, ByteString)
loadMlkemHalves tag = do
  pubDer <- BS.readFile ("tests/fixtures/mlkem" ++ tag ++ "-pub.der")
  privDer <- BS.readFile ("tests/fixtures/mlkem" ++ tag ++ "-priv.der")
  case (mlkemSpkiFields pubDer, mlkemPkcs8Fields privDer) of
    (Just (pubOid, ek), Just (privOid, seed, dk))
      | pubOid == privOid -> pure (pubOid, ek, seed, dk, pubDer)
    _ -> assertFailure ("ML-KEM fixture halves disagree: " ++ tag) >> undefined

mlkemOids :: [(String, Int, ByteString)]
mlkemOids =
  [ ("512", 1, hex "0609608648016503040401")
  , ("768", 2, hex "0609608648016503040402")
  , ("1024", 3, hex "0609608648016503040403")
  ]

mlkemCkp :: ByteString -> Word64
mlkemCkp o
  | o == hex "0609608648016503040401" = 1
  | o == hex "0609608648016503040402" = 2
  | otherwise = 3

mlkemPrivTmpl :: ByteString -> ByteString -> [(AttributeType, AttributeValue)]
mlkemPrivTmpl oid dk =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkMlKem)
  , (AttrToken, ValBool False)
  , (AttrParameterSet, ValULong (mlkemCkp oid))
  , (AttrValue, ValBytes dk)
  ]

mlkemPubTmpl :: ByteString -> ByteString -> [(AttributeType, AttributeValue)]
mlkemPubTmpl oid ek =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkMlKem)
  , (AttrToken, ValBool False)
  , (AttrParameterSet, ValULong (mlkemCkp oid))
  , (AttrValue, ValBytes ek)
  ]

loadSlhdsaHalves :: String -> IO (Int, ByteString, ByteString)
loadSlhdsaHalves tag = do
  pubDer <- BS.readFile ("tests/fixtures/slhdsa-" ++ tag ++ "-pub.der")
  privDer <- BS.readFile ("tests/fixtures/slhdsa-" ++ tag ++ "-priv.der")
  case (slhdsaSpkiFields pubDer, slhdsaPkcs8Fields privDer) of
    (Just (pubOid, _), Just (privOid, raw))
      | pubOid == privOid -> case slhdsaCkpOfOid pubOid of
          Just ckp -> pure (ckp, pubOid, raw)
          Nothing -> assertFailure ("SLH-DSA fixture set unknown: " ++ tag) >> undefined
    _ -> assertFailure ("SLH-DSA fixture halves disagree: " ++ tag) >> undefined

slhdsaPrivTmpl :: Word64 -> ByteString -> [(AttributeType, AttributeValue)]
slhdsaPrivTmpl ckp raw =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkSlhDsa)
  , (AttrToken, ValBool False)
  , (AttrParameterSet, ValULong ckp)
  , (AttrValue, ValBytes raw)
  ]

-- | Montgomery fixtures: CLI-generated X25519/X448 keys (pinned
-- @openssl genpkey@); the DER goldens are openssl-emitted bytes,
-- so golden equality is an independent cross-check of the
-- assembly, not self-agreement.
x19Oid :: ByteString
x19Oid = hex "06032b656e"

x19Point :: ByteString
x19Point = hex "684cd5fbe3473e3cb8dc7263ec9f0a837d770e5c9e2db619c8e9b0294b0e991d"

x19Scalar :: ByteString
x19Scalar = hex "107c0296168df7ef1da8bf471f5ac2d793788e84eb8b34d86a2605b2424d0847"

x48Oid :: ByteString
x48Oid = hex "06032b656f"

x48Scalar :: ByteString
x48Scalar = hex $ concat
  ["f0b746caef9d715d94ecf3cc83b6b5caf0140402ff06b3043a56f2904b1594350ce4b752"
  ,"3116d8422a97365bb37c3f11f746e4765e71efad"
  ]

xdhPrivTmpl :: [(AttributeType, AttributeValue)]
xdhPrivTmpl =
  [ (AttrClass, ValULong ckoPrivateKey)
  , (AttrKeyType, ValULong ckkEcMontgomery)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes x19Oid)
  , (AttrValue, ValBytes x19Scalar)
  ]

xdhPubTmpl :: [(AttributeType, AttributeValue)]
xdhPubTmpl =
  [ (AttrClass, ValULong ckoPublicKey)
  , (AttrKeyType, ValULong ckkEcMontgomery)
  , (AttrToken, ValBool False)
  , (AttrEcParams, ValBytes x19Oid)
  , (AttrEcPoint, ValBytes x19Point)
  ]
