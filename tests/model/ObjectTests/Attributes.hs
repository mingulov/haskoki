{- | ObjectTests Attributes: codec, reads, find, defaults and sizes.
-}
{-# LANGUAGE OverloadedStrings #-}
module ObjectTests.Attributes
  ( caseMixedRead
  , caseCodecRoundtrip
  , caseCodecBounds
  , caseCodecNegativeULong
  , caseTemplateEntryBound
  , caseKeyEffectiveSeal
  , caseKeyEffectiveFind
  , caseKeyEffectiveRatchets
  , caseDataUnchanged
  , caseDataRefusesKeyUsage
  , casePublicKeysStayReadable
  , caseDeriveDefaultReadFalse
  , caseStandardAttributeDefaults
  , caseEveryKeyTypeDefaults
  , caseRsaPrivateFindWithholds
  , casePublicEnforcementFollowsReported
  , caseSealedValueFindStandsAlone
  , caseFindFlow
  , caseFindSealedNoOracle
  , caseFindContradiction
  , caseBadArgs
  , caseRedactionMixes
  , casePartialOutcome
  , caseReadAllOk
  , caseObjectSizeStoredSum
  , caseObjectSizeDefaultsExcluded
  , caseObjectSizeInvisibleRefused
  , caseNoValueLen
  , caseStorageDefaultsRead
  , caseStorageDefaultsFind
  , caseStorageDefaultsEnforced
  , caseStorageDefaultsNotStored
  , caseStorageDefaultsExplicitWins
  , caseStorageDefaultsNonStorage
  , caseStorageDefaultsPrecedence
  ) where

import qualified Data.Map.Strict as Map
import Data.Foldable (for_)
import Data.List (isInfixOf)
import Data.Maybe (isJust)
import qualified Data.Text as T
import Data.Word (Word64)
import Test.Tasty.HUnit
  ( assertEqual
  , assertFailure
  )

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 as BC8
import Test.Tasty.HUnit (assertBool)

import qualified Haskoki.HandleTable as Handles
import Haskoki.Attribute
  ( AttributeResult (..)
  , AttributeType (..)
  , AttributeValue (..)
  , PartialReads (..)
  , decodeValue
  , encodeValue
  , getAttributes
  , maxAttributeBytes
  )
import Haskoki.Attribute.Generated (keyTypeNameById, mustClassId, mustKeyTypeId)
import Haskoki.Model
  ( Model (..)
  , ObjectState (..)
  , lookupSession
  )
import Haskoki.Object
  ( encodeTemplate
  , effectiveAttrs
  , objectVisible
  , readView
  , parseTemplate
  , resolveHandle
  )
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Request
  ( FunctionId (..)
  , Request (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Transition
  ( planCall
  , publishDelta
  )
import Haskoki.Types
  ( ExternalHandle (..)
  , ReturnCode (..)
  , SessionId (..)
  )
import ObjectTests.Fixtures

-- | A sensitive, unextractable object read for a readable label, its
-- withheld payload, and an absent type: the label value must arrive
-- alongside the failures in ONE outcome with a failing overall code.
caseMixedRead :: IO ()
caseMixedRead = do
  let attrs = Map.fromList
        [ (AttrLabel, ValBytes "greeting")
        , (AttrSensitive, ValBool True)
        , (AttrExtractable, ValBool False)
        , (AttrValue, ValBytes "s3cret")
        ]
      got = getAttributes attrs [AttrLabel, AttrValue, AttrApplication]
  assertEqual "overall code" CKR_ATTRIBUTE_SENSITIVE (prCode got)
  assertEqual "per-attribute results"
    [ (AttrLabel, ResOk (ValBytes "greeting"))
    , (AttrValue, ResSensitive)
    , (AttrApplication, ResUnavailable)
    ]
    (prResults got)

-- | Every value shape survives an encode/decode roundtrip through its
-- owning attribute type.
caseCodecRoundtrip :: IO ()
caseCodecRoundtrip = do
  mapM_ check
    [ (AttrSensitive, ValBool True)
    , (AttrSensitive, ValBool False)
    , (AttrClass, ValULong 0)
    , (AttrClass, ValULong 42)
    , (AttrLabel, ValBytes "greeting")
    , (AttrLabel, ValBytes "")
    ]
  where
    check :: (AttributeType, AttributeValue) -> IO ()
    check (t, v) =
      assertEqual ("roundtrip " ++ show t ++ " " ++ show v)
        (Just v) (decodeValue t (encodeValue v))

-- | Decoding rejects cross-shape bytes (bool where a ULong belongs and
-- vice versa), malformed scalars, and byte arrays past the bound.
caseCodecBounds :: IO ()
caseCodecBounds = do
  assertEqual "bool byte is not a ULong" Nothing
    (decodeValue AttrClass (encodeValue (ValBool True)))
  assertEqual "ULong bytes are not a bool" Nothing
    (decodeValue AttrSensitive (encodeValue (ValULong 1)))
  assertEqual "two bytes are not a bool" Nothing
    (decodeValue AttrSensitive (BS.pack [0, 1]))
  assertEqual "short bytes are not a ULong" Nothing
    (decodeValue AttrClass (BS.pack [1, 2, 3]))
  let huge = BC8.pack (replicate (maxAttributeBytes + 1) 'x')
  assertEqual "overlong bytes rejected" Nothing
    (decodeValue AttrLabel huge)
  assertBool "bound is positive" (maxAttributeBytes > 0)

-- | 'ValULong' is unsigned: the codec is total over the
-- 'Word64' domain. The old wrap-then-reject contract for negatives
-- retired with the 'Int' payload: all-ones bytes are the
-- first-class value 'maxBound', and the old 'Int'-range edges
-- round-trip with the same wire bytes.
caseCodecNegativeULong :: IO ()
caseCodecNegativeULong = do
  assertEqual "maxBound roundtrips" (Just (ValULong maxBound))
    (decodeValue AttrClass (encodeValue (ValULong maxBound)))
  assertEqual "old Int maxBound roundtrips"
    (Just (ValULong (fromIntegral (maxBound :: Int))))
    (decodeValue AttrClass
      (encodeValue (ValULong (fromIntegral (maxBound :: Int)))))
  assertEqual "zero roundtrips" (Just (ValULong 0))
    (decodeValue AttrClass (encodeValue (ValULong 0)))

-- ---------------------------------------------------------------------------
-- Part 3 harness: sessions plus object call helpers
-- ---------------------------------------------------------------------------

-- | The in-process template codec enforces the same 64-entry bound
-- the C packer and FFI frame decode enforce on native paths
-- (previously the 65-entry template decoded here).
caseTemplateEntryBound :: IO ()
caseTemplateEntryBound = do
  let big = replicate 65 (AttrLabel, ValBytes "pad")
      fit = replicate 64 (AttrLabel, ValBytes "pad")
  assertEqual "65 entries refused" Nothing
    (parseTemplate (encodeTemplate big))
  case parseTemplate (encodeTemplate fit) of
    Just tmpl -> assertEqual "64 entries admitted" 64 (length tmpl)
    Nothing -> assertFailure "64-entry template refused"

sizeReq :: SessionId -> ExternalHandle -> Request
sizeReq sid h =
  (mkRequest F_GetObjectSize (Just sid)) { reqHandle = Just h }

-- | A legacy key (no protection flags stored) seals: its absent
-- EXTRACTABLE reads as unextractable, so the value redacts.
caseKeyEffectiveSeal :: IO ()
caseKeyEffectiveSeal = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  (rej, _) <- runRejectFull m1 (getReq sid h [AttrValue])
  assertEqual "legacy key value seals" CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
  assertEqual "no payload bytes escape" [] (rejOutputs rej)

-- | Find matches a legacy key by its effective protection: the
-- reported EXTRACTABLE=false hits, true misses, and the sealed
-- payload never matches a value guess.
caseKeyEffectiveFind :: IO ()
caseKeyEffectiveFind = do
  (sid, m0) <- openSession seeded
  let keyBytes = BS.replicate 16 7
  (pc, m1) <- runCommit m0 (createReq sid (secretAes keyBytes))
  h <- commitHandle pc
  (pcF, _) <- runCommit m1 (findReq sid [(AttrExtractable, ValBool False)])
  hits <- findHandles pcF
  assertEqual "effective false matches" [h] hits
  (pcT, _) <- runCommit m1 (findReq sid [(AttrExtractable, ValBool True)])
  misses <- findHandles pcT
  assertEqual "effective true misses" [] misses
  (pcV, _) <- runCommit m1 (findReq sid [(AttrValue, ValBytes keyBytes)])
  oracle <- findHandles pcV
  assertEqual "sealed value never matches" [] oracle

-- | Set ratchets on a legacy key follow the reported values:
-- EXTRACTABLE cannot flip up from its reported false, writing the
-- reported SENSITIVE=false is a no-op, and the four stamped
-- attributes refuse as immutable.
caseKeyEffectiveRatchets :: IO ()
caseKeyEffectiveRatchets = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  h <- commitHandle pc
  (codeE, _) <- runReject m1 (setReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "extractable cannot flip up" CKR_ATTRIBUTE_READ_ONLY codeE
  (pcS, _) <- runCommit m1 (setReq sid h [(AttrSensitive, ValBool False)])
  assertEqual "reported no-op writes" CKR_OK (pcCode pcS)
  -- Direction pin: false->true succeeds, then true->false refuses.
  -- A swapped ratchet would refuse the first and allow the second.
  (pcT, mT) <- runCommit m1 (setReq sid h [(AttrSensitive, ValBool True)])
  assertEqual "sensitive flips up" CKR_OK (pcCode pcT)
  (codeD, _) <- runReject mT (setReq sid h [(AttrSensitive, ValBool False)])
  assertEqual "sensitive cannot flip down" CKR_ATTRIBUTE_READ_ONLY codeD
  mapM_ (\(t, v) -> do
    (code, _) <- runReject m1 (setReq sid h [(t, v)])
    assertEqual ("stamped attribute is immutable: " ++ show t)
      CKR_ATTRIBUTE_READ_ONLY code)
    [ (AttrAlwaysSensitive, ValBool False)
    , (AttrNeverExtractable, ValBool False)
    , (AttrLocal, ValBool False)
    , (AttrKeyGenMechanism, ValULong maxBound)
    ]

-- | Non-key classes are untouched by the key view: a data object
-- with no flags still reads its value, still reports SENSITIVE
-- unavailable, never matches a protection default in find, and
-- still matches its reported label default.
caseDataUnchanged :: IO ()
caseDataUnchanged = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid [classData, (AttrValue, ValBytes "payload")])
  h <- commitHandle pc
  (pcG, _) <- runCommit m1 (getReq sid h [AttrValue])
  assertEqual "data value reads" CKR_OK (pcCode pcG)
  (codeS, _) <- runReject m1 (getReq sid h [AttrSensitive])
  assertEqual "data sensitive unavailable" CKR_ATTRIBUTE_TYPE_INVALID codeS
  (pcF, _) <- runCommit m1 (findReq sid [(AttrSensitive, ValBool False)])
  misses <- findHandles pcF
  assertEqual "data misses protection default" [] misses
  (pcL, _) <- runCommit m1 (findReq sid [(AttrLabel, ValBytes "")])
  hits <- findHandles pcL
  assertEqual "data label default still matches" [h] hits

-- | Data objects refuse key-usage attributes (issue #114): create,
-- set and copy each refuse, refused changes leave the object
-- unchanged, and the same SIGN search still finds an actual
-- signing key alongside the data objects, including after a
-- refused change.
caseDataRefusesKeyUsage :: IO ()
caseDataRefusesKeyUsage = do
  (sid, m0) <- openSession seeded
  -- Create with a usage flag refuses.
  (codeC, m1) <- runReject m0
    (createReq sid [classData, label "b", (AttrSign, ValBool True)])
  assertEqual "create data with SIGN refuses" CKR_TEMPLATE_INCONSISTENT codeC
  (codeE, m1b) <- runReject m1
    (createReq sid [classData, label "e", (AttrEncrypt, ValBool True)])
  assertEqual "create data with ENCRYPT refuses" CKR_TEMPLATE_INCONSISTENT codeE
  -- A plain data object creates fine.
  (pcA, m2) <- runCommit m1b (createReq sid [classData, label "a"])
  h <- commitHandle pcA
  -- Set refuses and stores nothing.
  (codeS, m3) <- runReject m2 (setReq sid h [(AttrSign, ValBool True)])
  assertEqual "set SIGN on data refuses" CKR_ATTRIBUTE_READ_ONLY codeS
  (codeG, _) <- runReject m3 (getReq sid h [AttrSign])
  assertEqual "refused set stores nothing" CKR_ATTRIBUTE_TYPE_INVALID codeG
  -- Copy refuses and creates nothing.
  let before = Map.size (mObjects m3)
  (codeP, m4) <- runReject m3 (copyReq sid h [(AttrSign, ValBool True)])
  assertEqual "copy data with SIGN refuses" CKR_ATTRIBUTE_READ_ONLY codeP
  assertEqual "refused copy creates nothing" before (Map.size (mObjects m4))
  -- The same search still finds a signing key, not the data objects.
  (pcK, m5) <- runCommit m4
    (createReq sid (secretAes (BS.replicate 16 7) ++ [(AttrSign, ValBool True)]))
  k <- commitHandle pcK
  (pcF, _) <- runCommit m5 (findReq sid [(AttrSign, ValBool True)])
  hits <- findHandles pcF
  assertEqual "SIGN search finds the key only" [k] hits
  -- Including after a refused change.
  (codeS2, m6) <- runReject m5 (setReq sid h [(AttrSign, ValBool True)])
  assertEqual "second refused set" CKR_ATTRIBUTE_READ_ONLY codeS2
  (pcF2, _) <- runCommit m6 (findReq sid [(AttrSign, ValBool True)])
  hits2 <- findHandles pcF2
  assertEqual "SIGN search still finds the key only" [k] hits2

-- | Public key material never seals: a legacy public row (no
-- protection flags stored) reads its value and reports the public
-- defaults, and a public row carrying explicit sealing flags still
-- reads its value while reporting the stored marks.
casePublicKeysStayReadable :: IO ()
casePublicKeysStayReadable = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid publicRsa)
  h <- commitHandle pc
  (pcV, _) <- runCommit m1 (getReq sid h [AttrModulus])
  assertEqual "legacy public modulus reads" CKR_OK (pcCode pcV)
  (pcE, _) <- runCommit m1 (getReq sid h [AttrSensitive, AttrExtractable])
  assertEqual "legacy public reports the public defaults"
    [encodeValue (ValBool False), encodeValue (ValBool True)]
    [outBytes o | o <- pcOutputs pcE]
  (pcF, _) <- runCommit m1 (findReq sid [(AttrExtractable, ValBool True)])
  found <- findHandles pcF
  assertEqual "legacy public matches reported true" [h] found
  (pcS, m2) <- runCommit m1 (createReq sid
    (publicRsa ++ [(AttrSensitive, ValBool True), (AttrExtractable, ValBool False)]))
  hs <- commitHandle pcS
  (pcSV, _) <- runCommit m2 (getReq sid hs [AttrModulus])
  assertEqual "flagged public modulus reads" CKR_OK (pcCode pcSV)
  (pcSE, _) <- runCommit m2 (getReq sid hs [AttrSensitive, AttrExtractable])
  assertEqual "flagged public reports stored marks"
    [encodeValue (ValBool True), encodeValue (ValBool False)]
    [outBytes o | o <- pcOutputs pcSE]
  -- History attributes are private/secret-only: a public read of
  -- either one is an unknown type, and a public key never matches
  -- a history default in find.
  (codeA, _) <- runReject m1 (getReq sid h [AttrAlwaysSensitive])
  assertEqual "public always-sensitive unknown" CKR_ATTRIBUTE_TYPE_INVALID codeA
  (codeN, _) <- runReject m1 (getReq sid h [AttrNeverExtractable])
  assertEqual "public never-extractable unknown" CKR_ATTRIBUTE_TYPE_INVALID codeN
  (pcHA, _) <- runCommit m1 (findReq sid [(AttrAlwaysSensitive, ValBool False)])
  histA <- findHandles pcHA
  assertEqual "public misses always-sensitive default" [] histA
  (pcHN, _) <- runCommit m1 (findReq sid [(AttrNeverExtractable, ValBool False)])
  histN <- findHandles pcHN
  assertEqual "public misses never-extractable default" [] histN

-- | Keys created without CKA_DERIVE (secret, private, public)
-- read CK_FALSE through the read view, and find matches them on
-- CKA_DERIVE=false while true matches none. The stored maps stay
-- without the attribute (the legacy store shape); an explicit
-- true still stores and reads true.
caseDeriveDefaultReadFalse :: IO ()
caseDeriveDefaultReadFalse = do
  (sid, m0) <- openSession seeded
  (pcS, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  hSec <- commitHandle pcS
  (pcP, m2) <- runCommit m1 (createReq sid privateRsaLegacy)
  hPriv <- commitHandle pcP
  (pcU, m3) <- runCommit m2 (createReq sid publicRsa)
  hPub <- commitHandle pcU
  -- The stored maps lack the attribute (the legacy store shape).
  mapM_ (assertStoredAbsent m3)
    [("secret", hSec), ("private", hPriv), ("public", hPub)]
  -- Reads report CK_FALSE.
  mapM_ (assertReadsFalse m3 sid)
    [("secret", hSec), ("private", hPriv), ("public", hPub)]
  -- Find on false matches all three; true matches none.
  (pcF, _) <- runCommit m3 (findReq sid [(AttrDerive, ValBool False)])
  found <- findHandles pcF
  assertEqual "derive-false find hits" [hSec, hPriv, hPub] found
  (pcT, _) <- runCommit m3 (findReq sid [(AttrDerive, ValBool True)])
  foundT <- findHandles pcT
  assertEqual "derive-true find misses" [] foundT
  -- An explicit true still stores and reads true.
  (pcE, m4) <- runCommit m3
    (createReq sid (secretAes (BS.replicate 16 9) ++ [(AttrDerive, ValBool True)]))
  hExp <- commitHandle pcE
  case resolveHandle m4 hExp of
    Nothing -> assertFailure "explicit handle lost"
    Just ost -> assertEqual "explicit true stored" (Just (ValBool True))
      (Map.lookup AttrDerive (osAttrs ost))
  (pcER, _) <- runCommit m4 (getReq sid hExp [AttrDerive])
  assertEqual "explicit true read code" CKR_OK (pcCode pcER)
  assertEqual "explicit true reads"
    [encodeValue (ValBool True)] [outBytes o | o <- pcOutputs pcER]
  (pcEF, _) <- runCommit m4 (findReq sid [(AttrDerive, ValBool True)])
  foundE <- findHandles pcEF
  assertEqual "explicit true find hits" [hExp] foundE
  where
    assertStoredAbsent m (tag, h) = case resolveHandle m h of
      Nothing -> assertFailure (tag ++ ": handle lost")
      Just ost -> assertEqual (tag ++ " stored lacks derive") Nothing
        (Map.lookup AttrDerive (osAttrs ost))
    assertReadsFalse m sid (tag, h) = do
      (pc, _) <- runCommit m (getReq sid h [AttrDerive])
      assertEqual (tag ++ " derive read code") CKR_OK (pcCode pc)
      assertEqual (tag ++ " derive reads false")
        [encodeValue (ValBool False)] [outBytes o | o <- pcOutputs pc]

-- | Attributes with a standard default read on keys that do not
-- store them, a find on the default matches, and each class reports
-- only its own attributes. Supplied values win.
caseStandardAttributeDefaults :: IO ()
caseStandardAttributeDefaults = do
  (sid, opened) <- openSession seeded
  m0 <- loginAs opened sid
  (pcS, m1) <- runCommit m0 (createReq sid (secretAes (BS.replicate 16 7)))
  hSec <- commitHandle pcS
  (pcP, m2) <- runCommit m1 (createReq sid privateRsaLegacy)
  hPriv <- commitHandle pcP
  (pcU, m3) <- runCommit m2 (createReq sid publicRsa)
  hPub <- commitHandle pcU
  (pcD, m4) <- runCommit m3 (createReq sid
    [(AttrClass, ValULong (mustClassId "CKO_DOMAIN_PARAMETERS")), (AttrKeyType, ValULong 1)])
  hDom <- commitHandle pcD
  (pcO, m5) <- runCommit m4 (createReq sid [classData, label "plain"])
  hData <- commitHandle pcO
  let empty = ValBytes BS.empty
      no = ValBool False
      common = [(AttrId, empty), (AttrStartDate, empty), (AttrEndDate, empty)]
      private = (AttrSubject, empty) : [ (t, no) | t <-
        [ AttrAlwaysAuthenticate, AttrDecrypt, AttrSign, AttrSignRecover
        , AttrUnwrap, AttrDecapsulate, AttrWrapWithTrusted ] ]
      public = (AttrSubject, empty) : [ (t, no) | t <-
        [ AttrTrusted, AttrEncrypt, AttrVerify, AttrVerifyRecover
        , AttrWrap, AttrEncapsulate ] ]
      secret = [ (t, no) | t <-
        [ AttrTrusted, AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify
        , AttrWrap, AttrUnwrap, AttrWrapWithTrusted ] ]
      rows =
        [ ("secret", hSec, common ++ secret)
        , ("private", hPriv, common ++ private)
        , ("public", hPub, common ++ public)
        , ("domain parameters", hDom, [(AttrLocal, no)])
        , ("data", hData, [])
        ]
      everything = map fst (common ++ private ++ public ++ secret) ++ [AttrLocal]
  mapM_ (\(tag, h, owned) -> do
    Just stored <- pure (osAttrs <$> resolveHandle m5 h)
    mapM_ (\(t, v) -> if Map.member t stored then pure () else do
      (pc, _) <- runCommit m5 (getReq sid h [t])
      assertEqual (tag ++ " reads " ++ show t) [encodeValue v] [outBytes o | o <- pcOutputs pc]
      (pcF, _) <- runCommit m5 (findReq sid [(t, v)])
      found <- findHandles pcF
      assertBool (tag ++ " found by " ++ show t) (h `elem` found)) owned
    mapM_ (\t -> if Map.member t stored || t `elem` (AttrLocal : map fst owned) then pure () else do
      (code, _) <- runReject m5 (getReq sid h [t])
      assertEqual (tag ++ " lacks " ++ show t) CKR_ATTRIBUTE_TYPE_INVALID code) everything) rows
  let given = [ (AttrAlwaysAuthenticate, ValBool True), (AttrPrivate, ValBool True)
              , (AttrStartDate, ValBytes "20260102")
              , (AttrId, ValBytes "k1"), (AttrSignRecover, ValBool True) ]
  (pcG, m6) <- runCommit m5 (createReq sid (privateRsaLegacy ++ given))
  hG <- commitHandle pcG
  (pcR, _) <- runCommit m6 (getReq sid hG (map fst given))
  assertEqual "supplied values win" (map (encodeValue . snd) given) [outBytes o | o <- pcOutputs pcR]

-- | A key object of any key type that stores only its class and type
-- (as one from an older store may) answers the common attributes of
-- its class (PKCS#11 v3.2 tables 26, 27, 29 and 30).
-- @CKA_WRAP_WITH_TRUSTED@ changes from false to true only.
caseEveryKeyTypeDefaults :: IO ()
caseEveryKeyTypeDefaults = do
  let common =
        [ AttrKeyType, AttrId, AttrStartDate, AttrEndDate, AttrDerive
        , AttrLocal, AttrKeyGenMechanism ]
      classes =
        [ ("CKO_PUBLIC_KEY",
            [ AttrSubject, AttrEncrypt, AttrVerify, AttrVerifyRecover
            , AttrWrap, AttrEncapsulate, AttrTrusted ])
        , ("CKO_PRIVATE_KEY",
            [ AttrSubject, AttrSensitive, AttrDecrypt, AttrSign
            , AttrSignRecover, AttrUnwrap, AttrDecapsulate, AttrExtractable
            , AttrAlwaysSensitive, AttrNeverExtractable, AttrWrapWithTrusted
            , AttrAlwaysAuthenticate ])
        , ("CKO_SECRET_KEY",
            [ AttrSensitive, AttrEncrypt, AttrDecrypt, AttrSign, AttrVerify
            , AttrWrap, AttrUnwrap, AttrExtractable, AttrAlwaysSensitive
            , AttrNeverExtractable, AttrWrapWithTrusted, AttrTrusted ])
        ]
      keyTypes = [ k | k <- [0 .. 0x100], isJust (keyTypeNameById k) ]
  assertBool "key types known" (length keyTypes > 40)
  for_ classes $ \(cls, own) ->
    for_ keyTypes $ \k -> do
      let stored = Map.fromList
            [ (AttrClass, ValULong (mustClassId cls)), (AttrKeyType, ValULong k) ]
          PartialReads code results = getAttributes (readView stored) (common ++ own)
      assertEqual (T.unpack cls ++ " " ++ show k ++ ": " ++ show
        [ t | (t, ResUnavailable) <- results ]) CKR_OK code
  (sid, m0) <- openSession seeded
  (code, _) <- runReject m0 (createReq sid [classData, (AttrWrapWithTrusted, ValBool True)])
  assertEqual "wrap-with-trusted on data" CKR_TEMPLATE_INCONSISTENT code
  -- False is accepted and not kept, on create, copy and set.
  let no = (AttrWrapWithTrusted, ValBool False)
      attrsAfter req model = do
        (pc, m') <- runCommit model req
        h <- commitHandle pc
        pure (h, m', osAttrs <$> resolveHandle m' h)
  (h, m1, plain) <- attrsAfter (createReq sid (secretAes (BS.replicate 16 7))) m0
  (_, _, made) <- attrsAfter
    (createReq sid (secretAes (BS.replicate 16 7) ++ [no])) m0
  assertEqual "create" plain made
  (_, _, copied) <- attrsAfter (copyReq sid h [no]) m1
  assertEqual "copy" plain copied
  (_, m2) <- runCommit m1 (setReq sid h [no])
  assertEqual "set" plain (osAttrs <$> resolveHandle m2 h)
  -- True is kept, and stays.
  let yes = (AttrWrapWithTrusted, ValBool True)
      kept = Map.insert AttrWrapWithTrusted (ValBool True) <$> plain
  (_, _, madeTrue) <- attrsAfter
    (createReq sid (secretAes (BS.replicate 16 7) ++ [yes])) m0
  assertEqual "create true" kept madeTrue
  (_, _, copiedTrue) <- attrsAfter (copyReq sid h [yes]) m1
  assertEqual "copy true" kept copiedTrue
  (_, m3) <- runCommit m1 (setReq sid h [yes])
  assertEqual "set true" kept (osAttrs <$> resolveHandle m3 h)
  (setCode, _) <- runReject m3 (setReq sid h [no])
  assertEqual "set false refused" CKR_ATTRIBUTE_READ_ONLY setCode
  (copyCode, _) <- runReject m3 (copyReq sid h [no])
  assertEqual "copy false refused" CKR_ATTRIBUTE_READ_ONLY copyCode

-- | A sealed RSA private key withholds every private component in
-- find, not only the value: a guessed private exponent, prime,
-- exponent or coefficient never matches, while the public modulus
-- still does. The read path already seals these; find must agree.
caseRsaPrivateFindWithholds :: IO ()
caseRsaPrivateFindWithholds = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid privateRsaLegacy)
  h <- commitHandle pc
  (rej, _) <- runRejectFull m1 (getReq sid h [AttrPrivateExponent])
  assertEqual "legacy private exponent seals" CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
  (rejP2, _) <- runRejectFull m1 (getReq sid h [AttrPrime2])
  assertEqual "legacy prime2 seals" CKR_ATTRIBUTE_SENSITIVE (rejCode rejP2)
  (rejE1, _) <- runRejectFull m1 (getReq sid h [AttrExponent1])
  assertEqual "legacy exponent1 seals" CKR_ATTRIBUTE_SENSITIVE (rejCode rejE1)
  (rejE2, _) <- runRejectFull m1 (getReq sid h [AttrExponent2])
  assertEqual "legacy exponent2 seals" CKR_ATTRIBUTE_SENSITIVE (rejCode rejE2)
  (pcG, _) <- runCommit m1
    (findReq sid [(AttrPrivateExponent, ValBytes "legacy-privexp-guess")])
  oracle <- findHandles pcG
  assertEqual "sealed private exponent never matches" [] oracle
  (pcP, _) <- runCommit m1 (findReq sid [(AttrPrime1, ValBytes "legacy-prime1")])
  oracleP <- findHandles pcP
  assertEqual "sealed prime never matches" [] oracleP
  (pcP2, _) <- runCommit m1 (findReq sid [(AttrPrime2, ValBytes "legacy-prime2")])
  oracleP2 <- findHandles pcP2
  assertEqual "sealed prime2 never matches" [] oracleP2
  (pcE1, _) <- runCommit m1 (findReq sid [(AttrExponent1, ValBytes "legacy-exp1")])
  oracleE1 <- findHandles pcE1
  assertEqual "sealed exponent1 never matches" [] oracleE1
  (pcE2, _) <- runCommit m1 (findReq sid [(AttrExponent2, ValBytes "legacy-exp2")])
  oracleE2 <- findHandles pcE2
  assertEqual "sealed exponent2 never matches" [] oracleE2
  (pcC, _) <- runCommit m1
    (findReq sid [(AttrCoefficient, ValBytes "legacy-coeff")])
  oracleC <- findHandles pcC
  assertEqual "sealed coefficient never matches" [] oracleC
  (pcM, _) <- runCommit m1 (findReq sid [(AttrModulus, ValBytes "legacy-modulus")])
  modHits <- findHandles pcM
  assertEqual "public modulus still matches" [h] modHits

-- | Public enforcement follows the reported extractable-true: on a
-- flag-less public key, writing the reported value is a no-op and
-- copying to it is allowed. A literal absent-means-false default
-- would refuse both.
casePublicEnforcementFollowsReported :: IO ()
casePublicEnforcementFollowsReported = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid publicRsa)
  h <- commitHandle pc
  (pcS, m2) <- runCommit m1 (setReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "public set of reported true" CKR_OK (pcCode pcS)
  (pcC, _) <- runCommit m2 (copyReq sid h [(AttrExtractable, ValBool True)])
  assertEqual "public copy to reported true" CKR_OK (pcCode pcC)

-- | The sealed-value find guard as a standalone pin: a legacy key
-- never matches a value guess. Kept separate so the assertion runs
-- even when earlier legs in the grouped case change.
caseSealedValueFindStandsAlone :: IO ()
caseSealedValueFindStandsAlone = do
  (sid, m0) <- openSession seeded
  let keyBytes = BS.replicate 16 7
  (pc, m1) <- runCommit m0 (createReq sid (secretAes keyBytes))
  _ <- commitHandle pc
  (pcV, _) <- runCommit m1 (findReq sid [(AttrValue, ValBytes keyBytes)])
  oracle <- findHandles pcV
  assertEqual "sealed value never matches" [] oracle

caseFindFlow :: IO ()
caseFindFlow = do
  (sid, m1) <- openSession seeded
  (pcA, m2) <- runCommit m1 (createReq sid [classData, label "a"])
  ha <- commitHandle pcA
  (pcB, m3) <- runCommit m2 (createReq sid [classData, label "b"])
  hb <- commitHandle pcB
  (pcF, _) <- runCommit m3 (findReq sid [label "a"])
  found <- findHandles pcF
  assertEqual "template match" [ha] found
  (pcAll, _) <- runCommit m3 (findReq sid [])
  foundAll <- findHandles pcAll
  assertEqual "empty template finds all" [ha, hb] foundAll
  (pcNone, _) <- runCommit m3 (findReq sid [label "zzz"])
  foundNone <- findHandles pcNone
  assertEqual "no match is successful emptiness" [] foundNone

-- | No find guess-oracle on sealed payloads: a template naming
-- 'AttrValue' matches unsealed objects only. The sealed object is
-- still discoverable by its label, and a wrong guess matches
-- nothing at all.
caseFindSealedNoOracle :: IO ()
caseFindSealedNoOracle = do
  (sid, m1) <- openSession seeded
  (pcS, m2) <- runCommit m1
    (createReq sid
      [ classData
      , label "sealed"
      , (AttrSensitive, ValBool True)
      , (AttrValue, ValBytes "s3cret")
      ])
  hs <- commitHandle pcS
  (pcU, m3) <- runCommit m2
    (createReq sid [classData, label "open", (AttrValue, ValBytes "s3cret")])
  hu <- commitHandle pcU
  (pcGuess, _) <- runCommit m3 (findReq sid [(AttrValue, ValBytes "s3cret")])
  guess <- findHandles pcGuess
  assertEqual "value guess matches the unsealed object only" [hu] guess
  (pcWrong, _) <- runCommit m3 (findReq sid [(AttrValue, ValBytes "nope")])
  wrong <- findHandles pcWrong
  assertEqual "wrong guess matches nothing" [] wrong
  (pcLab, _) <- runCommit m3 (findReq sid [label "sealed"])
  byLabel <- findHandles pcLab
  assertEqual "sealed object still found by label" [hs] byLabel

-- | A contradictory find template is rejected, never silently
-- emptied, and mints no bindings.
caseFindContradiction :: IO ()
caseFindContradiction = do
  (sid, m1) <- openSession seeded
  (code, m2) <- runReject m1 (findReq sid [label "x", label "y"])
  assertEqual "code" CKR_TEMPLATE_INCONSISTENT code
  assertEqual "no bindings minted" 0 (Handles.size (mHandles m2))

-- | Malformed object calls on every route reject with
-- 'CKR_ARGUMENTS_BAD': missing handles and undecodable bodies.
caseBadArgs :: IO ()
caseBadArgs = do
  (sid, m1) <- openSession seeded
  (codeD, _) <- runReject m1 (mkRequest F_DestroyObject (Just sid))
  assertEqual "destroy without handle" CKR_ARGUMENTS_BAD codeD
  (codeG, _) <- runReject m1 (mkRequest F_GetAttributeValue (Just sid))
  assertEqual "get without handle" CKR_ARGUMENTS_BAD codeG
  (codeC, _) <- runReject m1 (mkRequest F_CopyObject (Just sid))
  assertEqual "copy without handle" CKR_ARGUMENTS_BAD codeC
  let truncated = (createReq sid []) { reqInput = BS.pack [1, 2, 3] }
  (codeT, _) <- runReject m1 truncated
  assertEqual "truncated create template" CKR_ARGUMENTS_BAD codeT
  let badFind = (findReq sid []) { reqInput = BS.pack [1, 2, 3] }
  (codeF, _) <- runReject m1 badFind
  assertEqual "truncated find template" CKR_ARGUMENTS_BAD codeF
  let badWanted = (getReq sid (ExternalHandle 1) []) { reqInput = BS.singleton 255 }
  (codeW, _) <- runReject m1 badWanted
  assertEqual "unknown wanted tag" CKR_ARGUMENTS_BAD codeW

-- ---------------------------------------------------------------------------
-- Handle-guard generated sequence (LCG harness style)
-- ---------------------------------------------------------------------------

secretVal :: AttributeValue
secretVal = ValBytes "s3cret"

labelTag :: AttributeValue
labelTag = ValBytes "tag"

-- | Every combination of the sealing flags: either flag alone seals
-- the payload; only (false, true) and (absent, absent) read it back.
flagMixes :: [(Maybe Bool, Maybe Bool, Bool)]
flagMixes =
  [ (Just True, Just True, True)
  , (Just True, Just False, True)
  , (Just False, Just True, False)
  , (Just False, Just False, True)
  , (Nothing, Just False, True)
  , (Just True, Nothing, True)
  , (Just False, Nothing, False)
  , (Nothing, Just True, False)
  , (Nothing, Nothing, False)
  ]

caseRedactionMixes :: IO ()
caseRedactionMixes = do
  (sid, m0) <- openSession seeded
  mapM_ (checkMix sid m0) flagMixes
  -- Direct-map garbage flags follow the documented exact-match rule
  -- (unreachable via routes: the template codec rejects cross-shape
  -- bytes, so stored flags are always well-shaped booleans).
  let garbage = Map.fromList
        [ (AttrSensitive, ValBytes "yes")
        , (AttrValue, secretVal)
        ]
      got = getAttributes garbage [AttrValue]
  assertEqual "garbage flag code" CKR_OK (prCode got)
  assertEqual "garbage flag reads back" [(AttrValue, ResOk secretVal)] (prResults got)
  where
    checkMix :: SessionId -> Model -> (Maybe Bool, Maybe Bool, Bool) -> IO ()
    checkMix sid m0 (mSens, mExt, sealed) = do
      let tag = " sens=" ++ show mSens ++ " ext=" ++ show mExt
          tmpl = [classData, (AttrLabel, labelTag)]
            ++ [(AttrSensitive, ValBool b) | Just b <- [mSens]]
            ++ [(AttrExtractable, ValBool b) | Just b <- [mExt]]
            ++ [(AttrValue, secretVal)]
      (pc, m1) <- runCommit m0 (createReq sid tmpl)
      h <- commitHandle pc
      let secretBs = encodeValue secretVal
          leaked outs reasons =
            any (secretBs `BS.isInfixOf`) outs || "s3cret" `isInfixOf` unwords reasons
      if sealed
        then do
          (rej, _) <- runRejectFull m1 (getReq sid h [AttrLabel, AttrValue])
          assertEqual ("code" ++ tag) CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
          let outs = [outBytes o | o <- rejOutputs rej]
          assertEqual ("only the label escapes" ++ tag) [encodeValue labelTag] outs
          assertBool ("secret leaks" ++ tag)
            (not (leaked outs (rejReasons rej)))
        else do
          (pcG, _) <- runCommit m1 (getReq sid h [AttrLabel, AttrValue])
          assertEqual ("code" ++ tag) CKR_OK (pcCode pcG)
          let outs = [outBytes o | o <- pcOutputs pcG]
          assertEqual ("both values" ++ tag)
            [encodeValue labelTag, secretBs] outs

-- | Parked item, closed with a production path: one 'planCall'
-- yields an error code TOGETHER WITH the readable partial outputs
-- (plus the per-attribute reasons and a publishable delta) in a
-- single outcome - nothing hand-constructed.
casePartialOutcome :: IO ()
casePartialOutcome = do
  (sid, m1) <- openSession seeded
  (pc, m2) <- runCommit m1
    (createReq sid
      [ classData
      , (AttrLabel, ValBytes "greeting")
      , (AttrSensitive, ValBool True)
      , (AttrExtractable, ValBool False)
      , (AttrValue, ValBytes "s3cret")
      ])
  h <- commitHandle pc
  let objsBefore = mObjects m2
      handlesBefore = mHandles m2
  case planCall defaultRules m2 (getReq sid h [AttrLabel, AttrValue, AttrKeyType]) of
    Reject rej -> do
      assertEqual "overall code" CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
      assertEqual "readable value rides along"
        [encodeValue (ValBytes "greeting")] [outBytes o | o <- rejOutputs rej]
      assertEqual "per-attribute reasons"
        [ "AttrLabel: ok"
        , "AttrValue: sensitive"
        , "AttrKeyType: unavailable"
        ]
        (rejReasons rej)
      case publishDelta m2 (rejDelta rej) of
        Left fault -> assertFailure ("rejection delta must publish: " ++ show fault)
        Right m3 -> do
          assertEqual "reads do not mutate objects" objsBefore (mObjects m3)
          assertEqual "reads do not mutate handles" handlesBefore (mHandles m3)
    other -> assertFailure ("expected a partial-outcome rejection, got: " ++ show other)

caseReadAllOk :: IO ()
caseReadAllOk = do
  (sid, m1) <- openSession seeded
  (pc, m2) <- runCommit m1
    (createReq sid [classData, label "x", (AttrApplication, ValBytes "app")])
  h <- commitHandle pc
  (pcG, _) <- runCommit m2 (getReq sid h [AttrLabel, AttrApplication])
  assertEqual "code" CKR_OK (pcCode pcG)
  assertEqual "wanted order"
    [encodeValue (ValBytes "x"), encodeValue (ValBytes "app")]
    [outBytes o | o <- pcOutputs pcG]
  (pcE, _) <- runCommit m2 (getReq sid h [])
  assertEqual "empty read" CKR_OK (pcCode pcE)
  assertEqual "no outputs" [] (pcOutputs pcE)

-- | Plan an object-size query and decode its single 8-byte output.
mustSize :: Model -> SessionId -> ExternalHandle -> IO Word64
mustSize m sid h = case planCall defaultRules m (sizeReq sid h) of
  Immediate pc -> do
    assertEqual "size code" CKR_OK (pcCode pc)
    case pcOutputs pc of
      [NativeOutput _ bs] -> case decodeValue AttrClass bs of
        Just (ValULong n) -> pure n
        _ -> assertFailure ("size output undecodable: " ++ show bs)
      outs -> assertFailure ("expected one size output, got: " ++ show outs)
  Reject rej -> assertFailure ("size rejected: " ++ show (rejCode rej))
  Execute _ _ -> assertFailure "size must not execute"

-- | Object size is the stored-only canonical sum: a bare-created
-- data object sizes to the sum of 'encodeValue' lengths over its
-- stored attribute map, and the size is stable across reads and
-- finds (same object, both paths, equal - the size path is
-- effect-free).
caseObjectSizeStoredSum :: IO ()
caseObjectSizeStoredSum = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid [classData, label "sized", dfltTag "sz"])
  h <- commitHandle pc
  ost <- mustResolve m1 h
  let want = sum
        [ fromIntegral (BS.length (encodeValue v))
        | v <- Map.elems (osAttrs ost)
        ] :: Word64
  size1 <- mustSize m1 sid h
  assertEqual "size is the stored-only sum" want size1
  (pcG, _) <- runCommit m1 (getReq sid h [AttrLabel, AttrApplication])
  assertEqual "read code" CKR_OK (pcCode pcG)
  (pcF, _) <- runCommit m1 (findReq sid [dfltTag "sz"])
  found <- findHandles pcF
  assertEqual "find sees it" [h] found
  size2 <- mustSize m1 sid h
  assertEqual "size stable across read/find" size1 size2

-- | Reported storage defaults are excluded from the size: a
-- minimally-created data object reports defaults on read but sizes
-- to its stored map only (the reported defaults would add bytes if
-- counted).
caseObjectSizeDefaultsExcluded :: IO ()
caseObjectSizeDefaultsExcluded = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid [classData, dfltTag "nodflt"])
  h <- commitHandle pc
  ost <- mustResolve m1 h
  assertBool "defaults absent from the stored map"
    (all (\(t, _) -> Map.notMember t (osAttrs ost)) expectedDefaults)
  let stored = sum
        [ fromIntegral (BS.length (encodeValue v))
        | v <- Map.elems (osAttrs ost)
        ] :: Word64
      withDefaults = stored
        + sum [ fromIntegral (BS.length (encodeValue v))
              | (_, v) <- expectedDefaults
              ]
  assertBool "defaults would add bytes" (withDefaults > stored)
  (pcAll, _) <- runCommit m1 (getReq sid h (map fst expectedDefaults))
  assertEqual "defaults read back" CKR_OK (pcCode pcAll)
  size <- mustSize m1 sid h
  assertEqual "size excludes reported defaults" stored size

-- | An object invisible to the calling session refuses sizing with
-- the invalid-handle code (the resolve+visibility gate, shared with
-- reads); unknown handles refuse the same way.
caseObjectSizeInvisibleRefused :: IO ()
caseObjectSizeInvisibleRefused = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  (pc, m2) <- runCommit m1
    (createReq sid [classData, label "hid", isToken True, isPrivate True])
  h <- commitHandle pc
  size <- mustSize m2 sid h
  assertBool "visible size is positive" (size > 0)
  m3 <- snd <$> runCommit m2 (logoutReq sid)
  (code, m4) <- runReject m3 (sizeReq sid h)
  assertEqual "invisible size refuses" CKR_OBJECT_HANDLE_INVALID code
  (codeBad, _) <- runReject m4 (sizeReq sid (ExternalHandle 9999))
  assertEqual "unknown handle refuses" CKR_OBJECT_HANDLE_INVALID codeBad

-- ---------------------------------------------------------------------------
-- Part 5 cases: visibility, logout invalidation, creator-close
-- ---------------------------------------------------------------------------

-- | The tables of the DES types, SEED and GOST 28147 have no
-- CKA_VALUE_LEN (IDEA has no table): a key stored without it does
-- not report it, a key stored with it keeps answering.
caseNoValueLen :: IO ()
caseNoValueLen =
  for_ ["CKK_DES", "CKK_DES2", "CKK_DES3", "CKK_SEED", "CKK_GOST28147", "CKK_IDEA"] $ \name -> do
    let stored = Map.fromList
          [ (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
          , (AttrKeyType, ValULong (mustKeyTypeId name))
          , (AttrValue, ValBytes (BS.replicate 16 7)) ]
        len = Map.lookup AttrValueLen . effectiveAttrs
    assertEqual (T.unpack name ++ " derived") Nothing (len stored)
    assertEqual (T.unpack name ++ " stored") (Just (ValULong 16))
      (len (Map.insert AttrValueLen (ValULong 16) stored))

-- | The value each common storage-object attribute must report when
-- the creating template omitted it. Written out here, independently
-- of the provider's own table, from what the provider enforces:
-- absent TOKEN is a session object, absent PRIVATE is public, and
-- absent MODIFIABLE, COPYABLE and DESTROYABLE refuse nothing.
-- LABEL is the PKCS#11 empty default.
expectedDefaults :: [(AttributeType, AttributeValue)]
expectedDefaults =
  [ (AttrToken, ValBool False)
  , (AttrPrivate, ValBool False)
  , (AttrModifiable, ValBool True)
  , (AttrCopyable, ValBool True)
  , (AttrDestroyable, ValBool True)
  , (AttrLabel, ValBytes "")
  ]

-- | A value that differs from the expected default, per attribute.
otherThan :: AttributeValue -> AttributeValue
otherThan v = case v of
  ValBool b -> ValBool (not b)
  ValBytes _ -> ValBytes "not-empty"
  ValULong n -> ValULong (n + 1)

-- | Search tag shared by the objects the default cases create: an
-- APPLICATION value, so no case needs the label it inspects.
dfltTag :: ByteString -> (AttributeType, AttributeValue)
dfltTag s = (AttrApplication, ValBytes s)

-- | Storage-class templates that omit every common storage attribute.
storageTemplates :: [(String, [(AttributeType, AttributeValue)])]
storageTemplates =
  [ ("data", [classData, dfltTag "dflt-data"])
  , ("certificate",
      [ (AttrClass, ValULong (mustClassId "CKO_CERTIFICATE"))
      , (AttrCertificateType, ValULong 0)
      , (AttrValue, ValBytes "der")
      , (AttrSubject, ValBytes "cn")
      , dfltTag "dflt-cert"
      ])
  , ("secret key",
      [ (AttrClass, ValULong (mustClassId "CKO_SECRET_KEY"))
      , (AttrKeyType, ValULong (mustKeyTypeId "CKK_AES"))
      , (AttrValue, ValBytes (BS.replicate 16 7))
      , dfltTag "dflt-secret"
      ])
  ]

-- | Per class and per attribute: a read of the absent attribute
-- returns CKR_OK with the enforced default, alone and in one read.
caseStorageDefaultsRead :: IO ()
caseStorageDefaultsRead = mapM_ one storageTemplates
  where
    one (cls, tmpl) = do
      (sid, m0) <- openSession seeded
      (pc, m1) <- runCommit m0 (createReq sid tmpl)
      h <- commitHandle pc
      mapM_ (readOne cls sid m1 h) expectedDefaults
      (pcAll, _) <- runCommit m1 (getReq sid h (map fst expectedDefaults))
      assertEqual (cls ++ ": all defaults in one read")
        [encodeValue v | (_, v) <- expectedDefaults]
        [outBytes o | o <- pcOutputs pcAll]
    readOne cls sid m h (t, v) = case planCall defaultRules m (getReq sid h [t]) of
      Immediate pcG -> do
        assertEqual (cls ++ " " ++ show t ++ ": code") CKR_OK (pcCode pcG)
        assertEqual (cls ++ " " ++ show t ++ ": value")
          [encodeValue v] [outBytes o | o <- pcOutputs pcG]
      Reject rej -> assertFailure
        (cls ++ " " ++ show t ++ ": absent attribute must read its default, got "
          ++ show (rejCode rej))
      Execute _ _ -> assertFailure "read must not execute"

-- | Per class and per attribute: a find naming the reported default
-- matches the object, and a find naming any other value does not.
caseStorageDefaultsFind :: IO ()
caseStorageDefaultsFind = mapM_ one storageTemplates
  where
    one (cls, tmpl) = do
      (sid, m0) <- openSession seeded
      (pc, m1) <- runCommit m0 (createReq sid tmpl)
      h <- commitHandle pc
      let tag = [e | e@(AttrApplication, _) <- tmpl]
      mapM_ (findOne cls sid m1 h tag) expectedDefaults
    findOne cls sid m h tag (t, v) = do
      (pcHit, _) <- runCommit m (findReq sid (tag ++ [(t, v)]))
      hits <- findHandles pcHit
      assertEqual (cls ++ " " ++ show t ++ ": default matches") [h] hits
      (pcMiss, _) <- runCommit m (findReq sid (tag ++ [(t, otherThan v)]))
      misses <- findHandles pcMiss
      assertEqual (cls ++ " " ++ show t ++ ": other value misses") [] misses

-- | What is reported is what is enforced: the object read as
-- PRIVATE=false is visible to a public session, TOKEN=false is
-- session-owned, MODIFIABLE=true accepts a label change,
-- COPYABLE=true copies, DESTROYABLE=true destroys, and writing a
-- reported default back is a no-op write that succeeds.
caseStorageDefaultsEnforced :: IO ()
caseStorageDefaultsEnforced = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0 (createReq sid [classData, dfltTag "enforced"])
  h <- commitHandle pc
  ost <- mustResolve m1 h
  st <- case lookupSession m1 sid of
    Just s -> pure s
    Nothing -> assertFailure "session lost"
  assertBool "public session sees the PRIVATE=false object" (objectVisible st ost)
  assertEqual "TOKEN=false object is session-owned" (Just sid) (osOwner ost)
  (pcFind, _) <- runCommit m1 (findReq sid [dfltTag "enforced"])
  found <- findHandles pcFind
  assertEqual "logged-out find sees it" [h] found
  (_, mSet) <- runCommit m1 (setReq sid h [label "changed"])
  _ <- mustResolve mSet h
  (pcCopy, _) <- runCommit m1 (copyReq sid h [])
  assertEqual "COPYABLE=true copies" CKR_OK (pcCode pcCopy)
  (pcDestroy, _) <- runCommit m1 (destroyReq sid h)
  assertEqual "DESTROYABLE=true destroys" CKR_OK (pcCode pcDestroy)
  -- Writing back a reported default is a no-op write that succeeds
  -- for every settable common attribute. PRIVATE and MODIFIABLE are
  -- not settable after creation, for any value.
  mapM_ (\(t, v) ->
          let code = case planCall defaultRules m1 (setReq sid h [(t, v)]) of
                Immediate pcW -> pcCode pcW
                Reject rej -> rejCode rej
                Execute _ _ -> CKR_GENERAL_ERROR
          in assertEqual ("write back " ++ show t) CKR_OK code)
    [ e | e@(t, _) <- expectedDefaults
        , t `elem` [AttrToken, AttrCopyable, AttrDestroyable, AttrLabel] ]
  mapM_ (\(t, v) -> do
          (code, _) <- runReject m1 (setReq sid h [(t, v)])
          assertEqual ("not settable " ++ show t) CKR_ATTRIBUTE_READ_ONLY code)
    [ e | e@(t, _) <- expectedDefaults, t `elem` [AttrPrivate, AttrModifiable] ]

-- | Reporting and matching read effective values; they never write
-- them. The stored map stays exactly the creation template after
-- create, read, find, and copy, so durable bytes do not change.
caseStorageDefaultsNotStored :: IO ()
caseStorageDefaultsNotStored = do
  (sid, m0) <- openSession seeded
  let tmpl = [classData, dfltTag "not-stored"]
  (pc, m1) <- runCommit m0 (createReq sid tmpl)
  h <- commitHandle pc
  (_, m2) <- runCommit m1 (getReq sid h (map fst expectedDefaults))
  (_, m3) <- runCommit m2 (findReq sid (dfltTag "not-stored" : expectedDefaults))
  (pcC, m4) <- runCommit m3 (copyReq sid h [])
  hc <- commitHandle pcC
  ost <- mustResolve m4 h
  assertEqual "stored map is the template" (Map.fromList tmpl) (osAttrs ost)
  cpy <- mustResolve m4 hc
  assertEqual "copy stores the source map" (Map.fromList tmpl) (osAttrs cpy)

-- | Explicitly stored values win over the defaults, on read and find.
caseStorageDefaultsExplicitWins :: IO ()
caseStorageDefaultsExplicitWins = do
  (sid, m0) <- openSession seeded
  m1 <- loginAs m0 sid
  let explicit =
        [ (AttrPrivate, ValBool True)
        , (AttrModifiable, ValBool False)
        , (AttrCopyable, ValBool False)
        , (AttrDestroyable, ValBool False)
        , (AttrLabel, ValBytes "explicit")
        ]
  (pc, m2) <- runCommit m1 (createReq sid (classData : dfltTag "explicit" : explicit))
  h <- commitHandle pc
  (pcG, _) <- runCommit m2 (getReq sid h (map fst explicit))
  assertEqual "explicit values read back"
    [encodeValue v | (_, v) <- explicit] [outBytes o | o <- pcOutputs pcG]
  mapM_ (\(t, v) -> do
          (pcF, _) <- runCommit m2 (findReq sid [dfltTag "explicit", (t, otherThan v)])
          hits <- findHandles pcF
          assertEqual ("default does not match explicit " ++ show t) [] hits)
    explicit

-- | Only storage objects own the common storage attributes: a
-- hardware feature or mechanism object created without them still
-- reports them unavailable and never matches a default in find.
caseStorageDefaultsNonStorage :: IO ()
caseStorageDefaultsNonStorage = mapM_ one
  -- CKO_MECHANISM objects are token-made since the 3.3 discovery
  -- row (creation refuses); HW_FEATURE carries the case.
  [ ("CKO_HW_FEATURE", mustClassId "CKO_HW_FEATURE")
  ]
  where
    one (name, cls) = do
      (sid, m0) <- openSession seeded
      let tag = dfltTag (BC8.pack name)
      (pc, m1) <- runCommit m0
        (createReq sid [(AttrClass, ValULong cls), tag])
      h <- commitHandle pc
      mapM_ (\(t, v) -> do
              (code, _) <- runReject m1 (getReq sid h [t])
              assertEqual (name ++ " " ++ show t ++ " unavailable")
                CKR_ATTRIBUTE_TYPE_INVALID code
              (pcF, _) <- runCommit m1 (findReq sid [tag, (t, v)])
              hits <- findHandles pcF
              assertEqual (name ++ " " ++ show t ++ " no default match") [] hits)
        expectedDefaults

-- | Failure precedence is unchanged for attributes that really are
-- unavailable: sensitive still dominates, an attribute a data object
-- does not own (CKA_KEY_TYPE) still fails the read, and the defaulted attribute rides
-- along as a readable value in the same outcome.
caseStorageDefaultsPrecedence :: IO ()
caseStorageDefaultsPrecedence = do
  (sid, m0) <- openSession seeded
  (pc, m1) <- runCommit m0
    (createReq sid
      [ classData
      , (AttrSensitive, ValBool True)
      , (AttrValue, ValBytes "s3cret")
      ])
  h <- commitHandle pc
  (rej, _) <- runRejectFull m1 (getReq sid h [AttrValue, AttrPrivate, AttrKeyType])
  assertEqual "sensitive dominates" CKR_ATTRIBUTE_SENSITIVE (rejCode rej)
  assertEqual "default rides along" [encodeValue (ValBool False)]
    [outBytes o | o <- rejOutputs rej]
  assertEqual "per-attribute reasons"
    ["AttrValue: sensitive", "AttrPrivate: ok", "AttrKeyType: unavailable"]
    (rejReasons rej)
  (rej2, _) <- runRejectFull m1 (getReq sid h [AttrPrivate, AttrKeyType])
  assertEqual "unavailable still fails" CKR_ATTRIBUTE_TYPE_INVALID (rejCode rej2)
  assertEqual "default still delivered" [encodeValue (ValBool False)]
    [outBytes o | o <- rejOutputs rej2]

-- ---------------------------------------------------------------------------
-- Role matrix: role x session mode x visibility x lifetime for
-- create/copy/set/destroy, with the exact refusal codes.
-- ---------------------------------------------------------------------------
--
-- Expected codes (each table cell runs on a fresh model; the setup
-- session creates the target, then the test login - if any - is the
-- only one, since token login is token-global):
--
--   create: public mints public only (private answers
--     CKR_USER_NOT_LOGGED_IN); the user mints everything; SO
--     administers public objects only (private answers
--     CKR_USER_NOT_LOGGED_IN, like public); token targets on a
--     read-only session answer CKR_SESSION_READ_ONLY; the role
--     check precedes the mode check, so public-RO private shapes
--     answer CKR_USER_NOT_LOGGED_IN. Public read/write sessions
--     mutating ordinary public token objects is the retained
--     baseline (PKCS #11 3.2 sections 5.7.1-5.7.3, usage
--     guide 2.6.3-2.6.4): no universal login check exists, and
--     the positive control below pins create/copy/set/destroy
--     all committing there.
--   copy/set/destroy: sampled - one cell per (role, mode,
--     visibility, lifetime) refusal class - since copy/set/destroy
--     share the create admission gates plus visibility.
--   trusted: only SO mints or marks TRUSTED=true; admission
--     outranks the trusted check (public-RO set of TRUSTED=true
--     on a public token target answers CKR_SESSION_READ_ONLY).
--   find: public and SO find-all see exactly the public handle;
--     logout kills private bindings, so a remembered private
--     handle answers CKR_OBJECT_HANDLE_INVALID afterwards.
--   login exclusion: SO login while any read-only session is
--     open answers CKR_SESSION_READ_ONLY_EXISTS.
--
-- Read-only-token has no cell: the token-level write-protect flag
-- is unoffered (it exists only in the vendored headers), so there
-- is no provider behavior to pin - recorded here, never as a pass.
