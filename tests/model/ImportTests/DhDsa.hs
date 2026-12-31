{- | ImportTests DhDsa: DH, X9.42, XDH, Montgomery and DSA imports.
-}
{-# LANGUAGE OverloadedStrings #-}
module ImportTests.DhDsa
  ( caseDhPrivate
  , caseDhPublic
  , caseDhX942
  , caseDhDerReaders
  , casePartialDh
  , caseBadDhSubprime
  , caseDhExecutes
  , caseDsaPrivate
  , caseDsaPublic
  , caseDsaDerReaders
  , casePartialDsa
  , caseBadDsaValue
  , caseDsaExecutes
  , caseXdhPrivate
  , caseXdhPublic
  , casePartialXdh
  , caseBadXdhValue
  , caseMontgomeryDerGoldens
  , caseMontgomeryDerReaders
  , caseMontgomeryTableAgreement
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BS8
import qualified Data.Map.Strict as Map
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import Haskoki.Attribute
  ( AttributeType (..)
  , AttributeValue (..)
  )
import Haskoki.Der
  ( dhPkcs8Fields
  , dhSpkiFields
  , dsaPkcs8Fields
  , dsaSpkiFields
  , montgomeryNameOfOid
  , montgomeryOidOfParams
  , montgomeryPkcs8Fields
  , montgomeryPrivateDer
  , montgomeryPublicDer
  , montgomerySpkiFields
  , montgomeryTable
  , montgomeryWidthOfParams
  , parseDsaParams
  , unwrapMontgomeryPoint
  )
import Haskoki.Engine.Backend
  ( CryptoBackend (..)
  , DhSpec (..)
  , DigestAlg (..)
  , EngineResult (..)
  , KeyMaterial (..)
  , SigSpec (..)
  )
import Haskoki.FFI.Standard
  ( ecParamsFromWire
  , ecParamsToWire
  )
import Haskoki.Object (planCreateObject)
import Haskoki.Outcome
  ( PlanResult (..)
  , Rejection (..)
  )
import Haskoki.Types
  ( ReturnCode (..)
  )
import ImportTests.Common

dsaP8Gold :: ByteString
dsaP8Gold = hex $ concat
  ["3082025b0201003082023506072a8648ce380401308202280282010100887ba402e537402944fc0b99930fe8dc2cf648f063"
  , "ca5c40e7d8679f3c584d93125abf9d8e21daba7f1b64c8ed6e11ace9bb78ad66d71c71cdc2f3c0ea4341c174006c80f58333"
  , "11dfd6dd7e902dc806ce1e470e9dfa4fb7581b744b9412c42948d9f5c98cd2a9b3dabb058a6eb9d4adaa11ebf79cc665acae"
  , "a98729ff6bab6172db75ef22dc55a440f0f89c4a0d018756eb9077b6bad92500238caefe7bb42080a3f071340b8cf8c4ec81"
  , "28dbad5352fec210030d649a172802d2f92763c02d051c97114d01562cc82c8a40d5de28cab2e311a3e6842eaf990d3cb260"
  , "96ed7a495b81e82472f770b0201a8aea0c27ecf5f6e711f2356f8f262d71cf4c6f91fb021d00f9db1760fb0a352f4fed24e4"
  , "3fb2905f7156d7d425fb3a392468cc4102820100122cdd506b17ee6999e5874f3426a4540ba2bed03c654b69149cad7cac01"
  , "bbc0124f3881ea856b420eb5ec1d9d4a77b6c364d00161d711a32bc8edcc900233dce8814a56758f6e7caba971e135b82d9b"
  , "37a77e01cae0f7f38249578fec4f78dfaf64f372dd3bbd64ca8448199b30fbf44551f2a13b48c2e9a890cb715d87ea7a8060"
  , "cc8eb36afaa5b9cc89f7947b6345d482bff613b12cadf1cfa006b5694a6bb501ae76c9e759667a53f635757a5db97f50acf4"
  , "447962b18ac91ce966ed96cf0d6b52c9d5eeb049c634917cd450b24627ec12f2d8818f179b4df221d999e75e6835147abf4b"
  , "0b68956b4db9d85fab096bdf9afac381c367ed0f1143f0ea87c3041d021b17d4566d451940d21d58ac3059302cb8dabcdf2a"
  , "80adaf36f21bd0"
  ]

dhP8Gold :: ByteString
dhP8Gold = hex $ concat
  [ "3082012102010030819506092a864886f70d01030130818702818100ce7843fa"
  , "444ba3e33dd4b2b08ab55fab98da8169a4fa0a685aec06862189bf58baf06dab"
  , "132fe922953c8f86ed63595b3db745ddbc4a8a68669cdc3c4711ec676a99de24"
  , "5bf5edd6a2367727e84f36a8defc2bc7b932e6619786b8853647aeb4f8bf6d2e"
  , "4fee84be8e0a0ce60dfe6316b5e58c155cc85e3c7c2b78bf96f06e3702010204"
  , "8183028180287b9f838bd97cca9580063359a16b18465c5cee4a09d49ba9d619"
  , "d10c00d109d97fb09afaf33ec36948c8904730472aa91fbdb4c70ea232f1eaad"
  , "9d5e67c4f51920efc410bb73aa547494ee24b5151d1f736edaa4c7a10807d15d"
  , "5125b7c7c9f625883a981b9e1b4ce47e92039646b5f70bccafcde06564c3fa58"
  , "ac400f950f"
  ]

-- | Self-agreement KAT for the golden pair (pow dhY dhX dhP,
-- computed independently in Python).
dhSelfGold :: ByteString
dhSelfGold = hex $ concat
  [ "94e0da51ab4315a6904aca2317a288abb9e3905328f4dea72f901a6a7b04ab66"
  , "b51e4a9ca1a460a800be3a811a8607d851e578dab29f6ce6af9bc1e8aa075e0f"
  , "373d322fa5d73e5f95f83b8ab6e5d3b5a3e107179dc2774f2424b044767af5e1"
  , "36cb3216ba5e4f072fd146aea7eabaccb9db57d943ed677c36c2b8b43d4258d9"
  ]

dhQP8Gold :: ByteString
dhQP8Gold = hex $ concat
  [ "3082015b0201003082013406072a8648ce3e02013082012702818100ddc17b05"
  , "8e1ec15b51996f85eae0b678ea9bb72444159fe2fcd0f44f7be7e737eeebe94c"
  , "47e751bcd826c53960d7e1af0f0f421f4f31104d07b13af401ed76567b31d2eb"
  , "f1eaac37c626698e60dff128c671f9055600740581508c100814444ffa21fada"
  , "6af011260c1bc070a3d58f9a098607d92a938eff5a16fdc388e41e0902818100"
  , "d1a4428b2e04060534ad2a284a7039276bf6306a88bfde2d92332a824da21782"
  , "e30b3642625f08ca00c5997626d6733d00eafcc206afbbdafb0086ddf1d06d48"
  , "87ff77e549937bdde181e6955cec0b29e710168d891687515c1ad3e03eee3f60"
  , "f96a9063d540b7907cdb24b99dfd490e3cc447be9d47cdefde5aa30c857a9cfa"
  , "021d00fcbd52881b3c3975a661ce18c867832617b49b0dc2c467c10c264a6704"
  , "1e021c0d6273388a45982a65d5e8231c0f0bd12a410d2594fac66990f81a15"
  ]

caseDsaPrivate :: IO ()
caseDsaPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st dsaPrivTmpl
  der <- storedValue attrs
  assertEqual "PKCS#8 golden" dsaP8Gold der
  assertEqual "prime kept" (Just (ValBytes dsaP)) (Map.lookup AttrPrime attrs)
  assertEqual "subprime kept" (Just (ValBytes dsaQ)) (Map.lookup AttrSubprime attrs)
  assertEqual "base kept" (Just (ValBytes dsaG)) (Map.lookup AttrBase attrs)

caseDsaPublic :: IO ()
caseDsaPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st dsaPubTmpl
  der <- storedValue attrs
  assertEqual "SPKI golden" dsaSpkiGold der
  assertEqual "prime kept" (Just (ValBytes dsaP)) (Map.lookup AttrPrime attrs)
  assertEqual "subprime kept" (Just (ValBytes dsaQ)) (Map.lookup AttrSubprime attrs)
  assertEqual "base kept" (Just (ValBytes dsaG)) (Map.lookup AttrBase attrs)

caseDhPrivate :: IO ()
caseDhPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st dhPrivTmpl
  der <- storedValue attrs
  assertEqual "PKCS#8 golden" dhP8Gold der
  assertEqual "prime kept" (Just (ValBytes dhP)) (Map.lookup AttrPrime attrs)
  assertEqual "base kept" (Just (ValBytes dhG)) (Map.lookup AttrBase attrs)

caseDhPublic :: IO ()
caseDhPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st dhPubTmpl
  der <- storedValue attrs
  assertEqual "SPKI golden" dhSpkiGold der
  assertEqual "prime kept" (Just (ValBytes dhP)) (Map.lookup AttrPrime attrs)
  assertEqual "base kept" (Just (ValBytes dhG)) (Map.lookup AttrBase attrs)

caseDhX942 :: IO ()
caseDhX942 = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, privAttrs) <- doCreate m0 st dhX942PrivTmpl
  privDer <- storedValue privAttrs
  assertEqual "X9.42 PKCS#8 golden" dhQP8Gold privDer
  (m1, _, _) <- doCreate m0 st dhX942PrivTmpl
  (_, _, pubAttrs) <- doCreate m1 st dhX942PubTmpl
  pubDer <- storedValue pubAttrs
  assertEqual "X9.42 SPKI golden" dhQSpkiGold pubDer
  assertEqual "subprime kept" (Just (ValBytes dhQQ)) (Map.lookup AttrSubprime pubAttrs)

caseDhDerReaders :: IO ()
caseDhDerReaders = do
  case dhSpkiFields dhSpkiGold of
    Just (p, g, q, y) -> do
      assertEqual "spki p" dhP p
      assertEqual "spki g" dhG g
      assertEqual "spki q" Nothing q
      assertEqual "spki y" dhY y
    Nothing -> assertFailure "SPKI golden failed to parse"
  case dhPkcs8Fields dhP8Gold of
    Just (p, g, q, x) -> do
      assertEqual "p8 p" dhP p
      assertEqual "p8 g" dhG g
      assertEqual "p8 q" Nothing q
      assertEqual "p8 x" dhX x
    Nothing -> assertFailure "PKCS#8 golden failed to parse"
  case dhSpkiFields dhQSpkiGold of
    Just (p, g, q, y) -> do
      assertEqual "x942 spki p" dhQP p
      assertEqual "x942 spki g" dhQG g
      assertEqual "x942 spki q" (Just dhQQ) q
      assertEqual "x942 spki y" dhQY y
    Nothing -> assertFailure "X9.42 SPKI golden failed to parse"
  case dhPkcs8Fields dhQP8Gold of
    Just (p, g, q, x) -> do
      assertEqual "x942 p8 p" dhQP p
      assertEqual "x942 p8 g" dhQG g
      assertEqual "x942 p8 q" (Just dhQQ) q
      assertEqual "x942 p8 x" dhQX x
    Nothing -> assertFailure "X9.42 PKCS#8 golden failed to parse"

casePartialDh :: IO ()
casePartialDh = do
  m0 <- seedModel
  st <- getSession m0
  let noG = filter ((/= AttrBase) . fst) dhPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noG)
  let noY = filter ((/= AttrValue) . fst) dhPubTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noY)
  let noQ = filter ((/= AttrSubprime) . fst) dhX942PubTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noQ)

caseBadDhSubprime :: IO ()
caseBadDhSubprime = do
  m0 <- seedModel
  st <- getSession m0
  let withQ = dhPubTmpl ++ [(AttrSubprime, ValBytes dhQQ)]
  expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st withQ)

caseDhExecutes :: IO ()
caseDhExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, _, privAttrs) <- doCreate m0 st dhPrivTmpl
  privDer <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st dhPubTmpl
  pubDer <- storedValue pubAttrs
  y <- case dhSpkiFields pubDer of
    Just (_, _, _, y') -> pure y'
    Nothing -> assertFailure "imported SPKI failed to parse" >> undefined
  rres <- dhDerive env DhPlain (KeyDer privDer) (KeyDer y)
  case rres of
    EngineOk s -> assertEqual "self-agreement KAT" dhSelfGold s
    EngineFail err -> assertFailure ("imported DH agree failed: " ++ show err)

caseDsaDerReaders :: IO ()
caseDsaDerReaders = do
  -- The openssl-emitted goldens parse back to the fixture components
  -- (independent cross-check of the keygen-stamping readers).
  -- Note: dsaX carries a leading zero octet on the wire; readers
  -- return minimal unsigned bytes.
  assertEqual "SPKI fields" (Just (dsaP, dsaQ, dsaG, dsaY))
    (dsaSpkiFields dsaSpkiGold)
  assertEqual "PKCS#8 fields" (Just (dsaP, dsaQ, dsaG, BS.drop 1 dsaX))
    (dsaPkcs8Fields dsaP8Gold)
  -- DSS-Parms extraction from the SPKI algorithm parameters.
  case dsaSpkiFields dsaSpkiGold of
    Just (p, q, g, _) -> do
      assertEqual "params p" dsaP p
      assertEqual "params q" dsaQ q
      assertEqual "params g" dsaG g
    Nothing -> assertFailure "SPKI golden must parse"
  -- Malformed input refuses.
  assertEqual "truncated SPKI" Nothing
    (dsaSpkiFields (BS.take (BS.length dsaSpkiGold - 1) dsaSpkiGold))
  assertEqual "truncated PKCS#8" Nothing
    (dsaPkcs8Fields (BS.take 10 dsaP8Gold))
  assertEqual "garbage params" Nothing (parseDsaParams "nope")
  assertEqual "wrong tag" Nothing
    (parseDsaParams (BS.cons 0x31 (BS.drop 1 dsaSpkiGold)))

casePartialDsa :: IO ()
casePartialDsa = do
  m0 <- seedModel
  st <- getSession m0
  let noQ = filter ((/= AttrSubprime) . fst) dsaPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noQ)
  let noY = filter ((/= AttrValue) . fst) dsaPubTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noY)

caseBadDsaValue :: IO ()
caseBadDsaValue = do
  m0 <- seedModel
  st <- getSession m0
  let bads =
        [ ("empty value", (AttrValue, ValBytes BS.empty), dsaPrivTmpl)
        , ("empty prime", (AttrPrime, ValBytes BS.empty), dsaPubTmpl)
        , ("empty subprime", (AttrSubprime, ValBytes BS.empty), dsaPubTmpl)
        , ("empty base", (AttrBase, ValBytes BS.empty), dsaPubTmpl)
        ]
  mapM_ (\(label, (t, v), tmpl) -> do
    let tmpl' = (t, v) : filter ((/= t) . fst) tmpl
    case planCreateObject m0 st tmpl' of
      Reject rej -> assertEqual ("bad DSA " ++ label) CKR_ATTRIBUTE_VALUE_INVALID (rejCode rej)
      Immediate _ -> assertFailure ("bad DSA accepted: " ++ label)
      Execute _ _ -> assertFailure ("bad DSA executed: " ++ label)
    ) bads

caseDsaExecutes :: IO ()
caseDsaExecutes = withRealEnv $ \env -> do
  m0 <- seedModel
  st <- getSession m0
  (m1, _, privAttrs) <- doCreate m0 st dsaPrivTmpl
  privDer <- storedValue privAttrs
  (_, _, pubAttrs) <- doCreate m1 st dsaPubTmpl
  pubDer <- storedValue pubAttrs
  let dsaSpec = SigDSA "RAW" (Just D_SHA256)
  sres <- sign env dsaSpec (KeyDer privDer) "import-msg"
  sig <- case sres of
    EngineOk s -> pure s
    EngineFail err -> assertFailure ("imported DSA sign failed: " ++ show err) >> undefined
  assertEqual "raw signature length" 56 (BS.length sig)
  vres <- verify env dsaSpec (KeyDer pubDer) "import-msg" sig
  case vres of
    EngineOk () -> pure ()
    EngineFail err -> assertFailure ("imported DSA verify failed: " ++ show err)

x19SpkiGold :: ByteString
x19SpkiGold = hex "302a300506032b656e032100684cd5fbe3473e3cb8dc7263ec9f0a837d770e5c9e2db619c8e9b0294b0e991d"

x19P8Gold :: ByteString
x19P8Gold = hex "302e020100300506032b656e04220420107c0296168df7ef1da8bf471f5ac2d793788e84eb8b34d86a2605b2424d0847"

x48Point :: ByteString
x48Point = hex $ concat
  ["a661ed99e0dfbb6c4985d6affe9247682f0a809ffab3e351e1142820c636c30c6947fb4c"
  ,"69833ba7e4ec2ec0638016f5ddbcd72e77ebf670"
  ]

x48SpkiGold :: ByteString
x48SpkiGold = hex $ concat
  ["3042300506032b656f033900a661ed99e0dfbb6c4985d6affe9247682f0a809ffab3e351"
  ,"e1142820c636c30c6947fb4c69833ba7e4ec2ec0638016f5ddbcd72e77ebf670"
  ]

x48P8Gold :: ByteString
x48P8Gold = hex $ concat
  ["3046020100300506032b656f043a0438f0b746caef9d715d94ecf3cc83b6b5caf0140402"
  ,"ff06b3043a56f2904b1594350ce4b7523116d8422a97365bb37c3f11f746e4765e71efad"
  ]

caseXdhPrivate :: IO ()
caseXdhPrivate = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st xdhPrivTmpl
  der <- storedValue attrs
  assertEqual "X25519 PKCS#8 golden" x19P8Gold der
  assertEqual "params kept" (Just (ValBytes x19Oid)) (Map.lookup AttrEcParams attrs)
  -- X448 assembles its wider golden the same way.
  let tmpl48 = map (\(t, v) -> case t of
        AttrEcParams -> (t, ValBytes x48Oid)
        AttrValue -> (t, ValBytes x48Scalar)
        _ -> (t, v)) xdhPrivTmpl
  (_, _, attrs48) <- doCreate m0 st tmpl48
  der48 <- storedValue attrs48
  assertEqual "X448 PKCS#8 golden" x48P8Gold der48
  -- Engine-name params (the post-wire form) assemble identically.
  let named = map (\(t, v) -> if t == AttrEcParams then (t, ValBytes "X25519") else (t, v)) xdhPrivTmpl
  (_, _, attrsN) <- doCreate m0 st named
  derN <- storedValue attrsN
  assertEqual "named-params PKCS#8 golden" x19P8Gold derN

caseXdhPublic :: IO ()
caseXdhPublic = do
  m0 <- seedModel
  st <- getSession m0
  (_, _, attrs) <- doCreate m0 st xdhPubTmpl
  der <- storedValue attrs
  assertEqual "X25519 SPKI golden" x19SpkiGold der
  assertEqual "point kept" (Just (ValBytes x19Point)) (Map.lookup AttrEcPoint attrs)
  -- A DER OCTET STRING wrapper around the point unwraps to the
  -- same golden (the EdDSA precedent).
  let wrapped = map (\(t, v) -> if t == AttrEcPoint
        then (t, ValBytes (BS.pack [0x04, 0x20] <> x19Point)) else (t, v)) xdhPubTmpl
  (_, _, attrsW) <- doCreate m0 st wrapped
  derW <- storedValue attrsW
  assertEqual "wrapped-point SPKI golden" x19SpkiGold derW

casePartialXdh :: IO ()
casePartialXdh = do
  m0 <- seedModel
  st <- getSession m0
  let noParams = filter ((/= AttrEcParams) . fst) xdhPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noParams)
  let noScalar = filter ((/= AttrValue) . fst) xdhPrivTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noScalar)
  let noPoint = filter ((/= AttrEcPoint) . fst) xdhPubTmpl
  expectReject CKR_TEMPLATE_INCOMPLETE (planCreateObject m0 st noPoint)

caseBadXdhValue :: IO ()
caseBadXdhValue = do
  m0 <- seedModel
  st <- getSession m0
  let setT tmpl t v = (t, v) : filter ((/= t) . fst) tmpl
      p256 = hex "06082a8648ce3d030107"
  -- Off-width scalar/point refuse invalid.
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT xdhPrivTmpl AttrValue (ValBytes (BS.take 31 x19Scalar))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT xdhPrivTmpl AttrValue (ValBytes (x19Scalar <> BS.singleton 0))))
  expectReject CKR_ATTRIBUTE_VALUE_INVALID (planCreateObject m0 st
    (setT xdhPubTmpl AttrEcPoint (ValBytes (BS.take 31 x19Point))))
  -- A foreign curve refuses CURVE_NOT_SUPPORTED (the EC precedent).
  expectReject CKR_CURVE_NOT_SUPPORTED (planCreateObject m0 st
    (setT xdhPrivTmpl AttrEcParams (ValBytes p256)))
  expectReject CKR_CURVE_NOT_SUPPORTED (planCreateObject m0 st
    (setT xdhPubTmpl AttrEcParams (ValBytes p256)))
  -- An explicit value next to public components contradicts.
  expectReject CKR_TEMPLATE_INCONSISTENT (planCreateObject m0 st
    (xdhPubTmpl ++ [(AttrValue, ValBytes "x")]))

caseMontgomeryDerGoldens :: IO ()
caseMontgomeryDerGoldens = do
  assertEqual "X25519 SPKI golden" x19SpkiGold
    (montgomeryPublicDer x19Oid x19Point)
  assertEqual "X448 SPKI golden" x48SpkiGold
    (montgomeryPublicDer x48Oid x48Point)
  assertEqual "X25519 PKCS#8 golden" x19P8Gold
    (montgomeryPrivateDer x19Oid x19Scalar)
  assertEqual "X448 PKCS#8 golden" x48P8Gold
    (montgomeryPrivateDer x48Oid x48Scalar)
  assertEqual "table rows" [("X25519", x19Oid, 32), ("X448", x48Oid, 56)]
    montgomeryTable
  assertEqual "X25519 width" (Just 32) (montgomeryWidthOfParams x19Oid)
  assertEqual "X448 width" (Just 56) (montgomeryWidthOfParams x48Oid)
  assertEqual "P-256 has no Montgomery width" Nothing
    (montgomeryWidthOfParams (hex "06082a8648ce3d030107"))
  assertEqual "Ed25519 has no Montgomery width" Nothing
    (montgomeryWidthOfParams (hex "06032b6570"))
  assertEqual "garbage has no Montgomery width" Nothing
    (montgomeryWidthOfParams "nope")
  -- Point unwrap: raw RFC 7748 bytes pass through; a DER OCTET
  -- STRING wrapper unwraps; widths are enforced either way.
  assertEqual "raw point passes" (Just x19Point)
    (unwrapMontgomeryPoint 32 x19Point)
  assertEqual "wrapped point unwraps" (Just x19Point)
    (unwrapMontgomeryPoint 32 (BS.pack [0x04, 0x20] <> x19Point))
  assertEqual "wrapped X448 unwraps" (Just x48Point)
    (unwrapMontgomeryPoint 56 (BS.pack [0x04, 0x38] <> x48Point))
  assertEqual "short raw refuses" Nothing
    (unwrapMontgomeryPoint 32 (BS.take 31 x19Point))
  assertEqual "long raw refuses" Nothing
    (unwrapMontgomeryPoint 32 (x19Point <> BS.singleton 0x00))
  assertEqual "wrong-width wrap refuses" Nothing
    (unwrapMontgomeryPoint 32 (BS.pack [0x04, 0x38] <> x48Point))
  assertEqual "truncated wrap refuses" Nothing
    (unwrapMontgomeryPoint 32 (BS.pack [0x04, 0x20] <> BS.take 31 x19Point))
  assertEqual "garbage refuses" Nothing
    (unwrapMontgomeryPoint 32 "nope")

caseMontgomeryDerReaders :: IO ()
caseMontgomeryDerReaders = do
  -- The openssl-emitted goldens parse back to the fixture
  -- components (independent cross-check of the
  -- keygen-stamping readers).
  assertEqual "X25519 SPKI fields" (Just (x19Oid, x19Point))
    (montgomerySpkiFields x19SpkiGold)
  assertEqual "X448 SPKI fields" (Just (x48Oid, x48Point))
    (montgomerySpkiFields x48SpkiGold)
  assertEqual "X25519 PKCS#8 fields" (Just (x19Oid, x19Scalar))
    (montgomeryPkcs8Fields x19P8Gold)
  assertEqual "X448 PKCS#8 fields" (Just (x48Oid, x48Scalar))
    (montgomeryPkcs8Fields x48P8Gold)
  -- Malformed input refuses.
  assertEqual "truncated SPKI" Nothing
    (montgomerySpkiFields (BS.take (BS.length x19SpkiGold - 1) x19SpkiGold))
  assertEqual "truncated PKCS#8" Nothing
    (montgomeryPkcs8Fields (BS.take 10 x19P8Gold))
  assertEqual "garbage SPKI" Nothing (montgomerySpkiFields "nope")
  assertEqual "garbage PKCS#8" Nothing (montgomeryPkcs8Fields "nope")
  assertEqual "wrong tag" Nothing
    (montgomerySpkiFields (BS.cons 0x31 (BS.drop 1 x19SpkiGold)))
  -- Foreign algorithms refuse (OID membership, not shape).
  assertEqual "EC SPKI refuses" Nothing (montgomerySpkiFields ecSpkiGold)
  assertEqual "Ed25519 SPKI refuses" Nothing (montgomerySpkiFields ed19SpkiGold)

caseMontgomeryTableAgreement :: IO ()
caseMontgomeryTableAgreement = do
  -- The core Montgomery table and the FFI wire mapping agree both
  -- ways (the Edwards agreement precedent); anything else passes
  -- through untouched.
  let curves =
        [ ("X25519", "06032b656e", 32)
        , ("X448", "06032b656f", 56)
        ]
  mapM_ (\(name, oid, w) -> do
    assertEqual ("core resolves " ++ name) (Just (hex oid)) (montgomeryOidOfParams (BS8.pack name))
    assertEqual ("core resolves DER " ++ name) (Just (hex oid)) (montgomeryOidOfParams (hex oid))
    assertEqual ("core names " ++ name) (Just (BS8.pack name)) (montgomeryNameOfOid (hex oid))
    assertEqual ("core width " ++ name) (Just w) (montgomeryWidthOfParams (hex oid))
    assertEqual ("ffi emits " ++ name) (hex oid) (ecParamsToWire (BS8.pack name))
    assertEqual ("ffi parses " ++ name) (BS8.pack name) (ecParamsFromWire (hex oid))
    ) curves
