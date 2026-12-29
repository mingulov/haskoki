{- | Experimental SSH-KDF recipe pins: the one-row table, lookup,
codec identity, the parameter matrix (hash 0..9 structurally
valid, selector 1..6, the H\/session ceiling), the hash and
selector maps, mpint edges, planDerive accept\/deny set, and
the driver mapping.
-}
{-# LANGUAGE OverloadedStrings #-}
module RecipeSshKdfSpec (spec) where

import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Word (Word64)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, assertEqual, assertFailure, testCase)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Engine.Backend (DigestAlg (..))
import Haskoki.Engine.Driver (SshExec (..), sshParamsFor)
import Haskoki.FFI.NativeParams (sshKdfStructToCanonical)
import Haskoki.Model
  ( HandleBinding (..)
  , Model (..)
  , ObjectState (..)
  , emptyModel
  )
import Haskoki.Operation.Derive
  ( encodeDeriveParams
  , planDerive
  )
import Haskoki.Operation.Effect (CryptoEffect (..))
import Haskoki.Operation.KeyManagement
  ( KeyDeny (..)
  , KeyPlan (..)
  , PendingWork (..)
  , ckkAes
  , ckkGenericSecret
  , ckkSha256Hmac
  , ckoData
  , ckoSecretKey
  , poAttrs
  )
import Haskoki.Recipe.SshKdf
import Haskoki.Registry.Experimental.Generated (xckm_HASKOKI_SSH_KDF)
import Haskoki.Registry.Generated
  ( ckm_AES_ECB
  , ckm_SHA256
  , ckm_SHA3_256
  , ckm_SHA_1
  )
import Haskoki.Registry.Types (MechanismId (..), ParameterCodec (..))
import Haskoki.Rules (experimentalRules)
import Haskoki.Types
  ( ExternalHandle (..)
  , ObjectId (..)
  , ReturnCode (..)
  , Revision (..)
  , SlotId (..)
  )
import TestSession (testSession)

spec :: TestTree
spec = testGroup "SSH-KDF recipe"
  [ testCase "table: one row with kind" caseTable
  , testCase "lookup: the id resolves, others do not" caseLookup
  , testCase "codec identity" caseCodec
  , testCase "params: matrix" caseParams
  , testCase "hash codes map to digests" caseHashCodes
  , testCase "selectors map to characters" caseSelectors
  , testCase "mpint edges" caseMpint
  , testCase "planDerive: accept and deny" casePlan
  , testCase "driver maps the pair to the exec tuple" caseDriverMap
  , testCase "native structs translate" caseNative
  ]

sshMech :: MechanismId
sshMech = MechanismId xckm_HASKOKI_SSH_KDF

resolveSsh :: IO SshRecipe
resolveSsh = case sshRecipeFor sshMech of
  Just r -> pure r
  Nothing -> assertFailure "ssh recipe must resolve"

caseTable :: IO ()
caseTable = assertEqual "one row" [("CKM_HASKOKI_SSH_KDF", SshKdf)]
  [(sshName r, sshKind r) | r <- sshRecipes]

caseLookup :: IO ()
caseLookup = do
  resolveSsh >> pure ()
  assertEqual "IKE multi" Nothing (sshRecipeFor (MechanismId 0x54))
  assertEqual "zero" Nothing (sshRecipeFor (MechanismId 0))
  assertEqual "AES" Nothing (sshRecipeFor (MechanismId ckm_AES_ECB))

caseCodec :: IO ()
caseCodec = do
  r <- resolveSsh
  assertEqual "codec" (ParameterCodec "ssh-kdf-params" 1) (sshCodecFor r)
  assertEqual "codec name" "CKM_HASKOKI_SSH_KDF" (sshName r)

h32 :: BS.ByteString
h32 = BS.replicate 32 0xa0

s32 :: BS.ByteString
s32 = BS.replicate 32 0xc0

caseParams :: IO ()
caseParams = do
  r <- resolveSsh
  let ok h s = encodeSshKdfParams 3 3 h s
  assertBool "valid frame" (sshKdfParamsValid r (ok h32 s32))
  assertBool "hash 0 structurally valid (planner denies PARAM_INVALID)"
    (sshKdfParamsValid r (encodeSshKdfParams 0 3 h32 s32))
  assertBool "hash 9 valid"
    (sshKdfParamsValid r (encodeSshKdfParams 9 6 h32 s32))
  assertBool "hash 10 refused"
    (not (sshKdfParamsValid r (encodeSshKdfParams 10 3 h32 s32)))
  assertBool "selector 0 refused"
    (not (sshKdfParamsValid r (encodeSshKdfParams 3 0 h32 s32)))
  assertBool "selector 7 refused"
    (not (sshKdfParamsValid r (encodeSshKdfParams 3 7 h32 s32)))
  mapM_ (\sel -> assertBool ("selector " ++ show sel ++ " valid")
    (sshKdfParamsValid r (encodeSshKdfParams 3 sel h32 s32))) [1 .. 6]
  assertBool "empty H and session valid"
    (sshKdfParamsValid r (ok BS.empty BS.empty))
  assertBool "H plus session over the ceiling refused"
    (not (sshKdfParamsValid r
      (ok (BS.replicate (maxSshKdfInput `div` 2 + 1) 1)
        (BS.replicate (maxSshKdfInput `div` 2 + 1) 2))))
  assertBool "truncation refused"
    (not (sshKdfParamsValid r (BS.init (ok h32 s32))))
  assertBool "trailing byte refused"
    (not (sshKdfParamsValid r (ok h32 s32 <> "x")))
  assertBool "junk refused" (not (sshKdfParamsValid r "junk"))

caseHashCodes :: IO ()
caseHashCodes = do
  assertEqual "stems"
    (map Just ["SHA_1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"])
    (map sshCodeDigest [1 .. 9])
  assertBool "0 unmapped" (sshCodeDigest 0 == Nothing)
  assertBool "10 unmapped" (sshCodeDigest 10 == Nothing)
  assertEqual "widths"
    (map Just [20, 28, 32, 48, 64, 28, 32, 48, 64])
    (map sshCodeWidth [1 .. 9])
  assertBool "width 0 unmapped" (sshCodeWidth 0 == Nothing)
  assertEqual "SHA-1 id maps" (Just 1)
    (sshHashCodeFor (MechanismId ckm_SHA_1))
  assertEqual "SHA-256 id maps" (Just 3)
    (sshHashCodeFor (MechanismId ckm_SHA256))
  assertEqual "SHA3-256 id maps" (Just 7)
    (sshHashCodeFor (MechanismId ckm_SHA3_256))
  assertBool "AES id unmapped"
    (sshHashCodeFor (MechanismId ckm_AES_ECB) == Nothing)

caseSelectors :: IO ()
caseSelectors = do
  assertEqual "chars" (map Just "ABCDEF") (map sshSelectorChar [1 .. 6])
  assertBool "0 unmapped" (sshSelectorChar 0 == Nothing)
  assertBool "7 unmapped" (sshSelectorChar 7 == Nothing)
  assertEqual "IV role" [Just SshIv, Just SshIv]
    (map sshSelectorRole [1, 2])
  assertEqual "ENC role" [Just SshEnc, Just SshEnc]
    (map sshSelectorRole [3, 4])
  assertEqual "MAC role" [Just SshMac, Just SshMac]
    (map sshSelectorRole [5, 6])
  assertBool "0 has no role" (sshSelectorRole 0 == Nothing)

caseMpint :: IO ()
caseMpint = do
  assertEqual "empty" (BS.pack [0, 0, 0, 0]) (encodeMpint BS.empty)
  assertEqual "zero" (BS.pack [0, 0, 0, 0]) (encodeMpint (BS.pack [0]))
  assertEqual "one" (BS.pack [0, 0, 0, 1, 1]) (encodeMpint (BS.pack [1]))
  assertEqual "high bit prefixes 00"
    (BS.pack [0, 0, 0, 2, 0, 0x80]) (encodeMpint (BS.pack [0x80]))
  assertEqual "leading zeros strip"
    (BS.pack [0, 0, 0, 1, 1]) (encodeMpint (BS.pack [0, 0, 1]))
  assertEqual "strip then prefix"
    (BS.pack [0, 0, 0, 2, 0, 0x80]) (encodeMpint (BS.pack [0, 0x80]))

-- planDerive pins (light model harness: one generic base)
-- ---------------------------------------------------------------------------

baseOid :: ObjectId
baseOid = ObjectId 44

baseHandle :: ExternalHandle
baseHandle = ExternalHandle 404

mkSecret :: ObjectId -> Word64 -> BS.ByteString -> Bool -> ObjectState
mkSecret oid kty mat canDerive = ObjectState
  { osId = oid
  , osRevision = Revision 1
  , osAttrs = Map.fromList
      [ (AttrClass, ValULong ckoSecretKey)
      , (AttrKeyType, ValULong kty)
      , (AttrPrivate, ValBool False)
      , (AttrDerive, ValBool canDerive)
      , (AttrValue, ValBytes mat)
      ]
  , osOwner = Nothing
  , osSlot = SlotId 7
  }

mkSshModel :: Word64 -> Bool -> Model
mkSshModel baseType canDerive = emptyModel
  { mObjects = Map.fromList
      [ (baseOid, mkSecret baseOid baseType "shared-secret-material" canDerive)
      ]
  , mHandles = Map.fromList
      [ (baseHandle, HandleBinding baseOid)
      ]
  }

secretTmpl :: Word64 -> Int -> [(AttributeType, AttributeValue)]
secretTmpl kty n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong kty)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

secretTmplNoLen :: Word64 -> [(AttributeType, AttributeValue)]
secretTmplNoLen kty =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrKeyType, ValULong kty)
  , (AttrToken, ValBool False)
  ]

secretTmplNoType :: Int -> [(AttributeType, AttributeValue)]
secretTmplNoType n =
  [ (AttrClass, ValULong ckoSecretKey)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

dataTmpl :: Int -> [(AttributeType, AttributeValue)]
dataTmpl n =
  [ (AttrClass, ValULong ckoData)
  , (AttrValueLen, ValULong (fromIntegral n))
  , (AttrToken, ValBool False)
  ]

encFrame :: BS.ByteString
encFrame = encodeSshKdfParams 3 3 h32 s32

macFrame :: BS.ByteString
macFrame = encodeSshKdfParams 3 5 h32 s32

ivFrame :: BS.ByteString
ivFrame = encodeSshKdfParams 3 1 h32 s32

blob :: BS.ByteString -> [[(AttributeType, AttributeValue)]] -> BS.ByteString
blob frame tmpls = encodeDeriveParams frame tmpls

plan :: Model -> BS.ByteString -> [[(AttributeType, AttributeValue)]] -> KeyPlan
plan m frame tmpls = planDerive experimentalRules m testSession sshMech baseHandle (blob frame tmpls)

expectDeny :: String -> ReturnCode -> KeyPlan -> IO ()
expectDeny label code p = case p of
  KeyDenied (KeyDeny c _) -> assertEqual ("deny " ++ label) code c
  other -> assertFailure ("expected denial, got " ++ show other)

expectUsage :: String -> AttributeType -> Map.Map AttributeType AttributeValue -> IO ()
expectUsage label attr attrs =
  assertEqual ("usage " ++ label) (Just (ValBool True)) (Map.lookup attr attrs)

casePlan :: IO ()
casePlan = do
  let m = mkSshModel ckkGenericSecret True
  -- Accepted: ENC over a generic base onto AES-256; the token
  -- fills the role usages the caller omits.
  case plan m encFrame [secretTmpl ckkAes 32] of
    KeyEffect (PwDerive [po] [32]) (FxDerive mech (Just oid) Nothing params info total) -> do
      assertEqual "mech" sshMech mech
      assertEqual "base" baseOid oid
      assertEqual "params ride the frame" encFrame params
      assertEqual "no info segment" BS.empty info
      assertEqual "total" 32 total
      let attrs = poAttrs po
      expectUsage "encrypt filled" AttrEncrypt attrs
      expectUsage "decrypt filled" AttrDecrypt attrs
    other -> assertFailure ("expected ENC effect, got " ++ show other)
  -- An explicit role usage the sample sets stays; the token
  -- fills the other one.
  case plan m encFrame [secretTmpl ckkAes 32 ++ [(AttrEncrypt, ValBool True)]] of
    KeyEffect (PwDerive [po] _) _ -> do
      let attrs = poAttrs po
      expectUsage "encrypt kept" AttrEncrypt attrs
      expectUsage "decrypt filled" AttrDecrypt attrs
    other -> assertFailure ("expected ENC effect, got " ++ show other)
  -- ENC without a key type defaults to generic-secret.
  case plan m encFrame [secretTmplNoType 32] of
    KeyEffect (PwDerive [po] [32]) _ ->
      assertEqual "generic default" (Just (ValULong ckkGenericSecret))
        (Map.lookup AttrKeyType (poAttrs po))
    other -> assertFailure ("expected generic default, got " ++ show other)
  -- MAC fills sign and verify.
  case plan m macFrame [secretTmpl ckkGenericSecret 20] of
    KeyEffect (PwDerive [po] [20]) _ -> do
      let attrs = poAttrs po
      expectUsage "sign filled" AttrSign attrs
      expectUsage "verify filled" AttrVerify attrs
    other -> assertFailure ("expected MAC effect, got " ++ show other)
  -- IV secret forces readable.
  case plan m ivFrame [secretTmpl ckkGenericSecret 16] of
    KeyEffect (PwDerive [po] [16]) _ -> do
      let attrs = poAttrs po
      assertEqual "extractable forced" (Just (ValBool True))
        (Map.lookup AttrExtractable attrs)
      assertEqual "sensitive forced" (Just (ValBool False))
        (Map.lookup AttrSensitive attrs)
    other -> assertFailure ("expected IV effect, got " ++ show other)
  -- IV data template gives a data object.
  case plan m ivFrame [dataTmpl 16] of
    KeyEffect (PwDerive [po] [16]) _ ->
      assertEqual "data class" (Just (ValULong ckoData))
        (Map.lookup AttrClass (poAttrs po))
    other -> assertFailure ("expected IV data effect, got " ++ show other)
  -- Denials: length, base, type, usage, class, frame.
  expectDeny "no length" CKR_TEMPLATE_INCOMPLETE
    (plan m encFrame [secretTmplNoLen ckkAes])
  expectDeny "zero length" CKR_KEY_SIZE_RANGE
    (plan m encFrame [secretTmpl ckkAes 0])
  expectDeny "over the 255-block ceiling" CKR_KEY_SIZE_RANGE
    (plan m encFrame [secretTmpl ckkGenericSecret (255 * 32 + 1)])
  expectDeny "non-generic base" CKR_KEY_TYPE_INCONSISTENT
    (plan (mkSshModel ckkSha256Hmac True) encFrame [secretTmpl ckkAes 32])
  expectDeny "base without the derive mark" CKR_KEY_FUNCTION_NOT_PERMITTED
    (plan (mkSshModel ckkGenericSecret False) encFrame [secretTmpl ckkAes 32])
  expectDeny "IV with a typed target" CKR_TEMPLATE_INCONSISTENT
    (plan m ivFrame [secretTmpl ckkAes 16])
  expectDeny "MAC with sign false" CKR_TEMPLATE_INCONSISTENT
    (plan m macFrame [secretTmpl ckkGenericSecret 20 ++ [(AttrSign, ValBool False)]])
  expectDeny "ENC with decrypt false" CKR_TEMPLATE_INCONSISTENT
    (plan m encFrame [secretTmpl ckkAes 32 ++ [(AttrDecrypt, ValBool False)]])
  expectDeny "IV secret with sensitive true" CKR_TEMPLATE_INCONSISTENT
    (plan m ivFrame [secretTmpl ckkGenericSecret 16 ++ [(AttrSensitive, ValBool True)]])
  expectDeny "IV secret with extractable false" CKR_TEMPLATE_INCONSISTENT
    (plan m ivFrame [secretTmpl ckkGenericSecret 16 ++ [(AttrExtractable, ValBool False)]])
  expectDeny "mixed data and key templates" CKR_TEMPLATE_INCONSISTENT
    (plan m ivFrame [dataTmpl 16, secretTmpl ckkGenericSecret 16])
  expectDeny "data on ENC" CKR_TEMPLATE_INCONSISTENT
    (plan m encFrame [dataTmpl 16])
  expectDeny "junk frame" CKR_MECHANISM_PARAM_INVALID
    (plan m "junk" [secretTmpl ckkAes 32])
  expectDeny "unmapped hash" CKR_MECHANISM_PARAM_INVALID
    (plan m (encodeSshKdfParams 0 3 h32 s32) [secretTmpl ckkAes 32])
  expectDeny "bad handle" CKR_KEY_HANDLE_INVALID
    (planDerive experimentalRules m testSession sshMech (ExternalHandle 999)
      (blob encFrame [secretTmpl ckkAes 32]))

caseDriverMap :: IO ()
caseDriverMap = do
  ex <- case sshParamsFor sshMech encFrame of
    Just e -> pure e
    Nothing -> assertFailure "ssh params must map"
  assertEqual "hash" D_SHA256 (sshAlg ex)
  assertEqual "selector" 'C' (sshSelector ex)
  assertEqual "H" h32 (sshH ex)
  assertEqual "session" s32 (sshSession ex)
  assertBool "junk refused" (sshParamsFor sshMech "junk" == Nothing)
  assertBool "foreign id refused"
    (sshParamsFor (MechanismId ckm_AES_ECB) encFrame == Nothing)

caseNative :: IO ()
caseNative = do
  assertEqual "valid struct"
    (Just encFrame)
    (sshKdfStructToCanonical (unMechanismId (MechanismId ckm_SHA256)) 3 h32 s32)
  assertEqual "selector F"
    (Just (encodeSshKdfParams 7 6 h32 s32))
    (sshKdfStructToCanonical (unMechanismId (MechanismId ckm_SHA3_256)) 6 h32 s32)
  assertBool "foreign hash refused"
    (sshKdfStructToCanonical ckm_AES_ECB 3 h32 s32 == Nothing)
  assertBool "foreign selector refused"
    (sshKdfStructToCanonical (unMechanismId (MechanismId ckm_SHA256)) 7 h32 s32 == Nothing)
  assertBool "over-ceiling H refused"
    (sshKdfStructToCanonical (unMechanismId (MechanismId ckm_SHA256)) 3
      (BS.replicate (maxSshKdfInput + 1) 1) s32 == Nothing)
